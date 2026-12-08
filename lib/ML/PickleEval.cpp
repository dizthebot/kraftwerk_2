//===- PickleEval.cpp - Static evaluation of pickles ----------------------===//
//
// An abstract version of Python's Unpickler: the same stack, mark stack and
// memo, but values are descriptions (constants, containers, imports, call
// results) and nothing is imported or called. Calls whose result is known
// without running anything (getattr on a module, string concatenation,
// base64 decoding) are folded so computed import names resolve.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/ML/Pickle.h"

#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/Base64.h"
#include "llvm/Support/FormatVariadic.h"

#include <map>
#include <set>

using namespace llvm;

namespace kraftwerk::ml {

namespace {

using K = Value::Kind;

/// The arena of the evaluation running on this thread.
thread_local ValueArena *currentArena = nullptr;

ValueRef mk(K kind, uint64_t off) {
  auto v = std::make_shared<Value>();
  v->kind = kind;
  v->offset = off;
  if (currentArena)
    currentArena->all.push_back(v);
  return v;
}

ValueRef mkStr(std::string s, uint64_t off) {
  auto v = mk(K::Str, off);
  v->s = std::move(s);
  return v;
}

ValueRef mkBytes(std::string s, uint64_t off) {
  auto v = mk(K::Bytes, off);
  v->s = std::move(s);
  return v;
}

ValueRef mkUnknown(std::string why, uint64_t off) {
  auto v = mk(K::Unknown, off);
  v->s = std::move(why);
  return v;
}

/// The value a call stands for when its result is known.
const Value &eff(const Value &v) {
  if (v.kind == K::Call && v.folded)
    return *v.folded;
  return v;
}

bool isStr(const Value &v) { return eff(v).kind == K::Str; }
bool isBytesLike(const Value &v) {
  return eff(v).kind == K::Bytes || eff(v).kind == K::ByteArray;
}

std::string wtf8ToLatin1(StringRef s, bool &ok) {
  // Code points <= 0xFF to bytes.
  std::string out;
  ok = true;
  for (size_t i = 0; i < s.size();) {
    uint8_t c = s[i];
    if (c < 0x80) {
      out.push_back(char(c));
      ++i;
    } else if ((c & 0xE0) == 0xC0 && i + 1 < s.size()) {
      uint32_t cp = ((c & 0x1F) << 6) | (uint8_t(s[i + 1]) & 0x3F);
      if (cp > 0xFF)
        ok = false;
      out.push_back(char(cp & 0xFF));
      i += 2;
    } else {
      ok = false;
      ++i;
    }
  }
  return out;
}

std::string latin1ToUtf8(StringRef b) {
  std::string out;
  for (char ch : b) {
    uint8_t c = ch;
    if (c < 0x80) {
      out.push_back(char(c));
    } else {
      out.push_back(char(0xC0 | (c >> 6)));
      out.push_back(char(0x80 | (c & 0x3F)));
    }
  }
  return out;
}

std::string rot13(StringRef s) {
  std::string out = s.str();
  for (char &c : out) {
    if (c >= 'a' && c <= 'z')
      c = char('a' + (c - 'a' + 13) % 26);
    else if (c >= 'A' && c <= 'Z')
      c = char('A' + (c - 'A' + 13) % 26);
  }
  return out;
}

class Evaluator {
public:
  explicit Evaluator(const DecodedPickle &p) : p(p) {}

  Evaluation run();

private:
  const DecodedPickle &p;
  Evaluation e;
  std::vector<ValueRef> stack;
  std::vector<std::vector<ValueRef>> metastack;
  int metaDepth = 0; // values below the topmost mark, plus one per mark
  std::map<int64_t, ValueRef> memo;
  uint64_t off = 0; // current opcode

  void finding(Severity s, std::string msg) {
    e.findings.push_back({off, s, std::move(msg)});
  }

  void push(ValueRef v) { stack.push_back(std::move(v)); }

  ValueRef pop() {
    if (stack.empty()) {
      finding(Severity::Error, metastack.empty()
                                   ? "stack underflow"
                                   : "stack underflow (pops across a MARK)");
      return mkUnknown("stack underflow", off);
    }
    ValueRef v = std::move(stack.back());
    stack.pop_back();
    return v;
  }

  ValueRef top() {
    if (stack.empty()) {
      finding(Severity::Error, "stack underflow (needs a value on the stack)");
      return mkUnknown("stack underflow", off);
    }
    return stack.back();
  }

  std::vector<ValueRef> popMark() {
    if (metastack.empty()) {
      finding(Severity::Error, "no MARK on the stack");
      std::vector<ValueRef> items = std::move(stack);
      stack.clear();
      return items;
    }
    std::vector<ValueRef> items = std::move(stack);
    stack = std::move(metastack.back());
    metastack.pop_back();
    metaDepth -= int(stack.size()) + 1;
    return items;
  }

  int depth() const { return metaDepth + int(stack.size()); }

  ValueRef makeGlobal(StringRef module, StringRef name, uint64_t at,
                      ValueRef via = nullptr) {
    auto g = mk(K::Global, at);
    g->module = normalizeModule(module);
    g->name = name.str();
    g->via = std::move(via);
    e.imports.push_back({g->module, g->name, at, g});
    return g;
  }

  ValueRef makeCall(ValueRef callee, ValueRef args, Value::CallHow how,
                    ValueRef kwargs = nullptr);
  void fold(Value &call);
  /// Attribute access on a known object, without running anything.
  ValueRef getattrOf(const Value &obj, StringRef name, ValueRef via);
  void store(int64_t idx);
  void step(const PickleOp &op);
};

ValueRef Evaluator::getattrOf(const Value &obj0, StringRef name, ValueRef via) {
  const Value &obj = eff(obj0);
  if (obj.kind == K::Module)
    return makeGlobal(obj.module, name, off, std::move(via));
  if (obj.kind == K::Global && obj.resolved)
    return makeGlobal(obj.module, (obj.name + "." + name).str(), off,
                      std::move(via));
  return nullptr;
}

ValueRef Evaluator::makeCall(ValueRef callee, ValueRef args,
                             Value::CallHow how, ValueRef kwargs) {
  auto c = mk(K::Call, off);
  c->callee = std::move(callee);
  c->args = std::move(args);
  c->kwargs = std::move(kwargs);
  c->how = how;
  e.calls.push_back(c);
  fold(*c);
  return c;
}

void Evaluator::fold(Value &call) {
  const std::vector<ValueRef> empty;
  const std::vector<ValueRef> &a =
      call.args && eff(*call.args).kind == K::Tuple ? eff(*call.args).items
                                                    : empty;
  ValueRef self; // shared_ptr to `call`, for `via`
  for (auto it = e.calls.rbegin(); it != e.calls.rend(); ++it)
    if (it->get() == &call) {
      self = *it;
      break;
    }

  // A callee that is itself a folded call (operator.attrgetter("x")(obj)).
  const Value &callee = eff(*call.callee);
  if (callee.kind == K::Call) {
    const Value *g = calleeGlobal(callee);
    if (g && (globalName(*g) == "operator.attrgetter" ||
              globalName(*g) == "_operator.attrgetter")) {
      const auto &ca = callee.args && eff(*callee.args).kind == K::Tuple
                           ? eff(*callee.args).items
                           : empty;
      if (ca.size() == 1 && isStr(*ca[0]) && a.size() == 1) {
        // attrgetter("a.b")(obj) walks dotted names.
        if (ValueRef r = getattrOf(*a[0], eff(*ca[0]).s, self))
          call.folded = r;
      }
    }
    return;
  }
  if (callee.kind != K::Global || !callee.resolved)
    return;
  std::string f = globalName(callee);

  if (f == "builtins.getattr" && (a.size() == 2 || a.size() == 3) &&
      isStr(*a[1])) {
    if (ValueRef r = getattrOf(*a[0], eff(*a[1]).s, self))
      call.folded = r;
    return;
  }
  if ((f == "builtins.__import__" || f == "importlib.import_module") &&
      !a.empty() && isStr(*a[0])) {
    auto m = mk(K::Module, off);
    m->module = normalizeModule(eff(*a[0]).s);
    m->via = self;
    call.folded = m;
    return;
  }
  if ((f == "operator.add" || f == "operator.concat" || f == "_operator.add" ||
       f == "_operator.concat") &&
      a.size() == 2) {
    const Value &x = eff(*a[0]), &y = eff(*a[1]);
    if (x.kind == K::Str && y.kind == K::Str)
      call.folded = mkStr(x.s + y.s, off);
    else if (isBytesLike(x) && isBytesLike(y))
      call.folded = mkBytes(x.s + y.s, off);
    return;
  }
  if (f == "builtins.str.join" && a.size() == 2 && isStr(*a[0])) {
    const Value &seq = eff(*a[1]);
    if (seq.kind == K::List || seq.kind == K::Tuple) {
      std::string out;
      for (size_t k = 0; k < seq.items.size(); ++k) {
        if (!isStr(*seq.items[k]))
          return;
        if (k)
          out += eff(*a[0]).s;
        out += eff(*seq.items[k]).s;
      }
      call.folded = mkStr(out, off);
    }
    return;
  }
  if (f == "builtins.chr" && a.size() == 1 && eff(*a[0]).kind == K::Int) {
    int64_t cp = eff(*a[0]).i;
    if (cp >= 0 && cp <= 0x10FFFF) {
      std::string s;
      // UTF-8 (WTF-8 for surrogates).
      uint32_t c = uint32_t(cp);
      if (c < 0x80) {
        s.push_back(char(c));
      } else if (c < 0x800) {
        s.push_back(char(0xC0 | (c >> 6)));
        s.push_back(char(0x80 | (c & 0x3F)));
      } else if (c < 0x10000) {
        s.push_back(char(0xE0 | (c >> 12)));
        s.push_back(char(0x80 | ((c >> 6) & 0x3F)));
        s.push_back(char(0x80 | (c & 0x3F)));
      } else {
        s.push_back(char(0xF0 | (c >> 18)));
        s.push_back(char(0x80 | ((c >> 12) & 0x3F)));
        s.push_back(char(0x80 | ((c >> 6) & 0x3F)));
        s.push_back(char(0x80 | (c & 0x3F)));
      }
      call.folded = mkStr(s, off);
    }
    return;
  }
  // _codecs.encode(str, "latin1"): how protocol 2 pickles store bytes.
  if ((f == "_codecs.encode" || f == "codecs.encode") && !a.empty() &&
      isStr(*a[0])) {
    std::string enc = a.size() >= 2 && isStr(*a[1])
                          ? StringRef(eff(*a[1]).s).lower()
                          : std::string("utf-8");
    if (enc == "latin1" || enc == "latin-1" || enc == "iso-8859-1") {
      bool ok;
      std::string b = wtf8ToLatin1(eff(*a[0]).s, ok);
      if (ok)
        call.folded = mkBytes(b, off);
    } else if (enc == "utf-8" || enc == "utf8") {
      call.folded = mkBytes(eff(*a[0]).s, off);
    } else if (enc == "rot13" || enc == "rot_13") {
      call.folded = mkStr(rot13(eff(*a[0]).s), off);
    }
    return;
  }
  if ((f == "codecs.decode" || f == "_codecs.decode") && a.size() >= 2 &&
      isStr(*a[1])) {
    std::string enc = StringRef(eff(*a[1]).s).lower();
    const Value &x = eff(*a[0]);
    if ((enc == "rot13" || enc == "rot_13") && x.kind == K::Str) {
      call.folded = mkStr(rot13(x.s), off);
    } else if ((enc == "hex" || enc == "hex_codec") && isBytesLike(x)) {
      std::string out;
      if (tryGetFromHex(x.s, out))
        call.folded = mkBytes(out, off);
    } else if ((enc == "base64" || enc == "base64_codec") &&
               isBytesLike(x)) {
      std::vector<char> out;
      if (!errorToBool(decodeBase64(x.s, out)))
        call.folded = mkBytes(std::string(out.begin(), out.end()), off);
    } else if ((enc == "latin1" || enc == "latin-1") && isBytesLike(x)) {
      call.folded = mkStr(latin1ToUtf8(x.s), off);
    } else if ((enc == "utf-8" || enc == "utf8") && isBytesLike(x)) {
      call.folded = mkStr(x.s, off);
    }
    return;
  }
  if ((f == "base64.b64decode" || f == "base64.decodebytes" ||
       f == "base64.standard_b64decode" || f == "binascii.a2b_base64") &&
      !a.empty() && (isStr(*a[0]) || isBytesLike(*a[0]))) {
    std::string in;
    for (char c : eff(*a[0]).s)
      if (!isSpace(c))
        in.push_back(c);
    std::vector<char> out;
    if (!errorToBool(decodeBase64(in, out)))
      call.folded = mkBytes(std::string(out.begin(), out.end()), off);
    return;
  }
  if ((f == "builtins.bytes.fromhex" || f == "binascii.unhexlify" ||
       f == "binascii.a2b_hex") &&
      a.size() == 1 && (isStr(*a[0]) || isBytesLike(*a[0]))) {
    std::string in;
    for (char c : eff(*a[0]).s)
      if (!isSpace(c))
        in.push_back(c);
    std::string out;
    if (tryGetFromHex(in, out))
      call.folded = mkBytes(out, off);
    return;
  }
  if (f == "builtins.bytes.decode" && !a.empty() && isBytesLike(*a[0])) {
    call.folded = mkStr(eff(*a[0]).s, off);
    return;
  }
  // _rebuild_from_type_v2(func, new_type, args, state) calls func(*args):
  // record that call so its callee is judged too.
  if (f == "torch._tensor._rebuild_from_type_v2" && a.size() >= 3) {
    // Linked through `via` so it is reachable when the outer call is.
    call.via = makeCall(a[0], a[2], Value::CallHow::Reduce);
    return;
  }
}

void Evaluator::store(int64_t idx) {
  if (idx < 0) {
    finding(Severity::Error, "negative memo index");
    return;
  }
  ValueRef v = top();
  if (memo.count(idx))
    finding(Severity::Info, formatv("memo slot {0} overwritten", idx).str());
  memo[idx] = v;
  if (v->memoSlot < 0)
    v->memoSlot = int(idx);
}

void Evaluator::step(const PickleOp &op) {
  const PickleArg &a = op.arg;
  auto argValue = [&]() -> ValueRef {
    switch (a.type) {
    case PickleArg::Type::Bool: {
      auto v = mk(K::Bool, off);
      v->i = a.i;
      return v;
    }
    case PickleArg::Type::Int: {
      auto v = mk(K::Int, off);
      v->i = a.i;
      return v;
    }
    case PickleArg::Type::BigInt: {
      auto v = mk(K::BigInt, off);
      v->s = a.s;
      return v;
    }
    case PickleArg::Type::Float: {
      auto v = mk(K::Float, off);
      v->f = a.f;
      return v;
    }
    case PickleArg::Type::Str:
      return mkStr(a.s, off);
    case PickleArg::Type::Bytes:
      return mkBytes(a.s, off);
    case PickleArg::Type::None:
      break;
    }
    return mk(K::None, off);
  };
  auto tupleOf = [&](std::vector<ValueRef> items) {
    auto t = mk(K::Tuple, off);
    t->items = std::move(items);
    return t;
  };

  switch (op.code) {
  case '(': // MARK
    metaDepth += int(stack.size()) + 1;
    metastack.push_back(std::move(stack));
    stack.clear();
    break;
  case '.': // STOP
    e.result = pop();
    break;
  case '0': // POP: on an empty stack it pops a mark (Python's load_pop).
    if (!stack.empty())
      stack.pop_back();
    else
      popMark();
    break;
  case '1': // POP_MARK
    popMark();
    break;
  case '2': // DUP
    push(top());
    break;
  case 'F': case 'G': case 'I': case 'J': case 'K': case 'M': case 'L':
  case 0x8a: case 0x8b:
    push(argValue());
    break;
  case 'N':
    push(mk(K::None, off));
    break;
  case 0x88: case 0x89: {
    auto v = mk(K::Bool, off);
    v->i = op.code == 0x88;
    push(v);
    break;
  }
  case 'P': case 'Q': { // PERSID, BINPERSID
    auto v = mk(K::PersistentRef, off);
    v->pid = op.code == 'P' ? mkStr(a.s, off) : pop();
    push(v);
    break;
  }
  case 'R': { // REDUCE
    ValueRef args = pop();
    ValueRef callee = pop();
    push(makeCall(callee, args, Value::CallHow::Reduce));
    break;
  }
  case 'S': case 'T': case 'U': case 'V': case 'X': case 0x8c:
  case 0x8d:
    push(mkStr(a.s, off));
    break;
  case 'B': case 'C': case 0x8e:
    push(mkBytes(a.s, off));
    break;
  case 0x96: {
    auto v = mk(K::ByteArray, off);
    v->s = a.s;
    push(v);
    break;
  }
  case 'a': { // APPEND
    ValueRef v = pop();
    ValueRef l = top();
    if (l->kind == K::List)
      l->items.push_back(v);
    else
      l->appended.push_back(v);
    break;
  }
  case 'e': { // APPENDS
    std::vector<ValueRef> items = popMark();
    ValueRef l = top();
    auto &dst = l->kind == K::List ? l->items : l->appended;
    dst.insert(dst.end(), items.begin(), items.end());
    break;
  }
  case 'b': { // BUILD
    ValueRef state = pop();
    ValueRef inst = top();
    const Value &ei = eff(*inst);
    if (ei.kind == K::Global || ei.kind == K::Module) {
      e.buildOnGlobal.push_back(off);
      finding(Severity::Error,
              "BUILD on " + globalName(ei) +
                  ": sets attributes of an imported object");
    }
    inst->buildStates.push_back(state);
    e.builds.push_back({off, inst});
    break;
  }
  case 'c': // GLOBAL
    push(makeGlobal(a.s, a.s2, off));
    break;
  case 0x93: { // STACK_GLOBAL
    ValueRef name = pop();
    ValueRef module = pop();
    if (isStr(*module) && isStr(*name)) {
      ValueRef g = makeGlobal(eff(*module).s, eff(*name).s, off);
      g->items = {module, name}; // where the names came from
      push(g);
    } else {
      finding(Severity::Warning,
              "STACK_GLOBAL with a module or name that is not a constant "
              "string: " +
                  valueExpr(*module, PrintOptions{80, 8, true, 400}) + ", " +
                  valueExpr(*name, PrintOptions{80, 8, true, 400}));
      auto g = mk(K::Global, off);
      g->resolved = false;
      g->items = {module, name};
      e.imports.push_back({"", "", off, g});
      push(g);
    }
    break;
  }
  case 'd': { // DICT
    std::vector<ValueRef> items = popMark();
    if (items.size() % 2) {
      finding(Severity::Error, "DICT with an odd number of items");
      items.pop_back();
    }
    auto d = mk(K::Dict, off);
    d->items = std::move(items);
    push(d);
    break;
  }
  case '}':
    push(mk(K::Dict, off));
    break;
  case ']':
    push(mk(K::List, off));
    break;
  case ')':
    push(mk(K::Tuple, off));
    break;
  case 0x8f:
    push(mk(K::Set, off));
    break;
  case 'g': case 'h': case 'j': { // GET
    int64_t idx = a.type == PickleArg::Type::Bool ? a.i : a.i;
    auto it = memo.find(idx);
    if (it == memo.end()) {
      finding(Severity::Error,
              formatv("memo slot {0} read before it was set", idx).str());
      push(mkUnknown(formatv("memo[{0}]", idx).str(), off));
    } else {
      push(it->second);
    }
    break;
  }
  case 'i': { // INST
    std::vector<ValueRef> args = popMark();
    ValueRef cls = makeGlobal(a.s, a.s2, off);
    push(makeCall(cls, tupleOf(std::move(args)), Value::CallHow::Inst));
    break;
  }
  case 'o': { // OBJ
    std::vector<ValueRef> items = popMark();
    if (items.empty()) {
      finding(Severity::Error, "OBJ without a class");
      push(mkUnknown("OBJ without a class", off));
      break;
    }
    ValueRef cls = items.front();
    items.erase(items.begin());
    push(makeCall(cls, tupleOf(std::move(items)), Value::CallHow::Obj));
    break;
  }
  case 'l': { // LIST
    auto l = mk(K::List, off);
    l->items = popMark();
    push(l);
    break;
  }
  case 't': // TUPLE
    push(tupleOf(popMark()));
    break;
  case 0x85: case 0x86: case 0x87: { // TUPLE1/2/3
    size_t k = op.code - 0x85 + 1;
    std::vector<ValueRef> items(k);
    for (size_t j = k; j-- > 0;)
      items[j] = pop();
    push(tupleOf(std::move(items)));
    break;
  }
  case 'p': case 'q': case 'r': // PUT
    store(a.i);
    break;
  case 0x94: // MEMOIZE
    store(int64_t(memo.size()));
    break;
  case 's': { // SETITEM
    ValueRef v = pop();
    ValueRef k = pop();
    ValueRef d = top();
    if (d->kind == K::Dict) {
      d->items.push_back(k);
      d->items.push_back(v);
    } else {
      d->setItems.push_back({k, v});
    }
    break;
  }
  case 'u': { // SETITEMS
    std::vector<ValueRef> items = popMark();
    if (items.size() % 2) {
      finding(Severity::Error, "SETITEMS with an odd number of items");
      items.pop_back();
    }
    ValueRef d = top();
    for (size_t k = 0; k + 1 < items.size(); k += 2) {
      if (d->kind == K::Dict) {
        d->items.push_back(items[k]);
        d->items.push_back(items[k + 1]);
      } else {
        d->setItems.push_back({items[k], items[k + 1]});
      }
    }
    break;
  }
  case 0x81: { // NEWOBJ
    ValueRef args = pop();
    ValueRef cls = pop();
    push(makeCall(cls, args, Value::CallHow::NewObj));
    break;
  }
  case 0x92: { // NEWOBJ_EX
    ValueRef kwargs = pop();
    ValueRef args = pop();
    ValueRef cls = pop();
    push(makeCall(cls, args, Value::CallHow::NewObjEx, kwargs));
    break;
  }
  case 0x82: case 0x83: case 0x84: { // EXT1/2/4
    auto x = mk(K::Ext, off);
    x->i = a.i;
    x->resolved = false;
    e.imports.push_back({"", "", off, x});
    finding(Severity::Warning,
            formatv("extension code {0}: resolved through copyreg's "
                    "extension registry (empty by default; the load fails "
                    "unless the loading program registered it)",
                    a.i)
                .str());
    push(x);
    break;
  }
  case 0x90: { // ADDITEMS
    std::vector<ValueRef> items = popMark();
    ValueRef s = top();
    auto &dst = s->kind == K::Set ? s->items : s->addedItems;
    dst.insert(dst.end(), items.begin(), items.end());
    break;
  }
  case 0x91: { // FROZENSET
    auto s = mk(K::FrozenSet, off);
    s->items = popMark();
    push(s);
    break;
  }
  case 0x95: // FRAME
  case 0x80: // PROTO
    break;
  case 0x97: // NEXT_BUFFER
    finding(Severity::Info, "NEXT_BUFFER: needs out-of-band buffers from "
                            "the loading program");
    push(mk(K::Buffer, off));
    break;
  case 0x98: // READONLY_BUFFER
    top();
    break;
  default:
    finding(Severity::Error, "opcode not evaluated");
    break;
  }
}

void markReachable(const ValueRef &root) {
  std::vector<Value *> work;
  auto add = [&](const ValueRef &v) {
    if (v && !v->reachable) {
      v->reachable = true;
      work.push_back(v.get());
    }
  };
  add(root);
  while (!work.empty()) {
    Value *v = work.back();
    work.pop_back();
    for (const ValueRef &c : v->items)
      add(c);
    add(v->callee);
    add(v->args);
    add(v->kwargs);
    add(v->folded);
    add(v->pid);
    add(v->via);
    for (const ValueRef &c : v->buildStates)
      add(c);
    for (const ValueRef &c : v->appended)
      add(c);
    for (const ValueRef &c : v->addedItems)
      add(c);
    for (const auto &[k, x] : v->setItems) {
      add(k);
      add(x);
    }
  }
}

Evaluation Evaluator::run() {
  e.arena = std::make_shared<ValueArena>();
  ValueArena *saved = currentArena;
  currentArena = e.arena.get();
  for (const PickleOp &op : p.ops) {
    off = op.offset;
    size_t before = stack.size();
    const Value *topBefore = stack.empty() ? nullptr : stack.back().get();
    step(op);
    e.depthAfter.push_back(depth());
    // The value this opcode pushed (for hovering in the listing).
    if (!stack.empty() && (stack.size() > before || stack.back().get() != topBefore) &&
        op.code != '(')
      e.pushed.push_back(stack.back());
    else
      e.pushed.push_back(nullptr);
  }
  if (e.result) {
    markReachable(e.result);
    if (!stack.empty() || !metastack.empty())
      e.findings.push_back(
          {p.end ? p.end - 1 : 0, Severity::Warning,
           formatv("STOP leaves {0} value(s) on the stack", depth()).str()});
  }
  for (auto &[k, v] : memo)
    e.memo.push_back({uint64_t(k), v});
  currentArena = saved;
  return std::move(e);
}

//===----------------------------------------------------------------------===//
// Printing
//===----------------------------------------------------------------------===//

const char *torchDtype(StringRef storage) {
  static const std::pair<const char *, const char *> map[] = {
      {"FloatStorage", "float32"},     {"DoubleStorage", "float64"},
      {"HalfStorage", "float16"},      {"BFloat16Storage", "bfloat16"},
      {"LongStorage", "int64"},        {"IntStorage", "int32"},
      {"ShortStorage", "int16"},       {"CharStorage", "int8"},
      {"ByteStorage", "uint8"},        {"BoolStorage", "bool"},
      {"ComplexFloatStorage", "complex64"},
      {"ComplexDoubleStorage", "complex128"},
      {"QInt8Storage", "qint8"},       {"QUInt8Storage", "quint8"},
      {"QInt32Storage", "qint32"},
  };
  for (auto &[s, d] : map)
    if (storage == s)
      return d;
  return nullptr;
}

class Printer {
public:
  Printer(const PrintOptions &o) : o(o) {}
  /// Names for values that got their own statement.
  std::map<const Value *, std::string> names;
  /// The statement being printed (printed in full, not by name).
  const Value *defining = nullptr;

  std::string expr(const Value &v, int depth = 0);
  std::string pretty(const Value &v, unsigned indent);

private:
  const PrintOptions &o;
  DenseSet<const Value *> active;
  size_t spent = 0; // characters produced so far (nested ones counted again)

  std::string list(const std::vector<ValueRef> &items, int depth,
                   size_t limit = 0);
  std::string dictItems(const std::vector<ValueRef> &items, int depth);
  std::string callExpr(const Value &v, int depth);
  std::string tensorExpr(const Value &v);
  std::string storageExpr(const Value &pid);
  std::string effects(const Value &v, std::string base, int depth);
};

std::string Printer::list(const std::vector<ValueRef> &items, int depth,
                          size_t limit) {
  if (!limit)
    limit = o.maxItems;
  std::string s;
  for (size_t k = 0; k < items.size(); ++k) {
    if (k == limit) {
      s += formatv(", ...  # {0} more", items.size() - k).str();
      break;
    }
    if (k)
      s += ", ";
    s += expr(*items[k], depth + 1);
  }
  return s;
}

std::string Printer::dictItems(const std::vector<ValueRef> &items, int depth) {
  std::string s;
  for (size_t k = 0; k + 1 < items.size(); k += 2) {
    if (k / 2 == o.maxItems) {
      s += formatv(", ...  # {0} more", (items.size() - k) / 2).str();
      break;
    }
    if (k)
      s += ", ";
    s += expr(*items[k], depth + 1) + ": " + expr(*items[k + 1], depth + 1);
  }
  return s;
}

std::string Printer::storageExpr(const Value &pid0) {
  const Value &pid = eff(pid0);
  // torch: ('storage', torch.FloatStorage, key, location, numel[, view])
  if (pid.kind == K::Tuple && pid.items.size() >= 5 &&
      eff(*pid.items[0]).kind == K::Str && eff(*pid.items[0]).s == "storage") {
    return "storage(" + expr(*pid.items[2]) + ", " + expr(*pid.items[1]) +
           ", " + expr(*pid.items[3]) + ", " + expr(*pid.items[4]) + ")";
  }
  return "persistent_load(" + expr(pid) + ")";
}

/// torch._utils._rebuild_tensor_v2(storage, offset, size, stride, ...) as
/// tensor(float32[64, 64], data/0); empty if it does not have that shape.
std::string Printer::tensorExpr(const Value &v) {
  const Value *g = calleeGlobal(v);
  if (!g || !v.args)
    return "";
  std::string f = globalName(*g);
  const Value &args = eff(*v.args);
  if (args.kind != K::Tuple)
    return "";
  if (f == "torch._utils._rebuild_parameter" ||
      f == "torch._utils._rebuild_parameter_with_state") {
    if (args.items.empty() || eff(*args.items[0]).kind != K::Call)
      return "";
    std::string t = tensorExpr(eff(*args.items[0]));
    return t.empty() ? "" : "Parameter(" + t + ")";
  }
  if (f != "torch._utils._rebuild_tensor_v2" &&
      f != "torch._utils._rebuild_tensor" &&
      f != "torch._utils._rebuild_tensor_v3")
    return "";
  if (args.items.size() < 4 || eff(*args.items[0]).kind != K::PersistentRef)
    return "";
  const Value &pid = eff(*eff(*args.items[0]).pid);
  if (pid.kind != K::Tuple || pid.items.size() < 5)
    return "";
  const Value &type = eff(*pid.items[1]);
  const char *dtype =
      type.kind == K::Global ? torchDtype(type.name) : nullptr;
  std::string ds = dtype ? dtype : (type.kind == K::Global ? type.name : "?");
  const Value &size = eff(*args.items[2]);
  if (size.kind != K::Tuple)
    return "";
  std::string shape;
  for (size_t k = 0; k < size.items.size(); ++k) {
    if (k)
      shape += ", ";
    shape += expr(*size.items[k]);
  }
  const Value &key = eff(*pid.items[2]);
  std::string where = key.kind == K::Str ? "data/" + key.s : expr(key);
  const Value &loc = eff(*pid.items[3]);
  if (loc.kind == K::Str && loc.s != "cpu")
    where += ", " + loc.s;
  const Value &offset = eff(*args.items[1]);
  if (offset.kind == K::Int && offset.i != 0)
    where += formatv(" +{0}", offset.i).str();
  return "tensor(" + ds + "[" + shape + "], " + where + ")";
}

std::string Printer::callExpr(const Value &v, int depth) {
  if (o.foldTensors) {
    std::string t = tensorExpr(v);
    if (!t.empty())
      return effects(v, t, depth);
  }
  std::string callee = expr(*v.callee, depth + 1);
  std::string args;
  if (v.args) {
    const Value &a = eff(*v.args);
    if (a.kind == K::Tuple)
      args = list(a.items, depth);
    else
      args = "*" + expr(a, depth + 1);
  }
  if (v.kwargs) {
    const Value &kw = eff(*v.kwargs);
    std::string k;
    if (kw.kind == K::Dict) {
      for (size_t j = 0; j + 1 < kw.items.size(); j += 2) {
        if (!k.empty())
          k += ", ";
        const Value &key = eff(*kw.items[j]);
        k += (key.kind == K::Str ? key.s : expr(key)) + "=" +
             expr(*kw.items[j + 1], depth + 1);
      }
    } else {
      k = "**" + expr(kw, depth + 1);
    }
    if (!k.empty())
      args += (args.empty() ? "" : ", ") + k;
  }
  std::string base;
  if (v.how == Value::CallHow::NewObj || v.how == Value::CallHow::NewObjEx)
    base = callee + ".__new__(" + callee + (args.empty() ? "" : ", ") + args +
           ")";
  else
    base = callee + "(" + args + ")";

  // collections.OrderedDict() filled by SETITEMS: show the items in it.
  const Value *g = calleeGlobal(v);
  if (g && globalName(*g) == "collections.OrderedDict" && args.empty() &&
      !v.setItems.empty() && v.buildStates.empty() && v.appended.empty()) {
    std::string items;
    for (size_t k = 0; k < v.setItems.size(); ++k) {
      if (k == o.maxItems) {
        items += formatv(", ...  # {0} more", v.setItems.size() - k).str();
        break;
      }
      if (k)
        items += ", ";
      items += "(" + expr(*v.setItems[k].first, depth + 1) + ", " +
               expr(*v.setItems[k].second, depth + 1) + ")";
    }
    return callee + "([" + items + "])";
  }
  return effects(v, base, depth);
}

std::string Printer::effects(const Value &v, std::string base, int depth) {
  if (!v.appended.empty())
    base += ".extend([" + list(v.appended, depth) + "])";
  if (!v.setItems.empty()) {
    std::vector<ValueRef> flat;
    for (const auto &[k, x] : v.setItems) {
      flat.push_back(k);
      flat.push_back(x);
    }
    base += ".update({" + dictItems(flat, depth) + "})";
  }
  if (!v.addedItems.empty())
    base += ".update({" + list(v.addedItems, depth) + "})";
  for (const ValueRef &s : v.buildStates)
    base += ".__setstate__(" + expr(*s, depth + 1) + ")";
  return base;
}

std::string Printer::expr(const Value &v0, int depth) {
  if (v0.kind == K::Call && v0.folded)
    return expr(*v0.folded, depth);
  const Value &v = v0;
  if (&v != defining) {
    auto it = names.find(&v);
    if (it != names.end())
      return it->second;
  }
  if (depth > 24 || spent > o.maxTotal)
    return "...";
  if (active.contains(&v))
    return v.memoSlot >= 0 ? formatv("<cycle: memo[{0}]>", v.memoSlot).str()
                           : "<cycle>";
  active.insert(&v);
  auto done = [&](std::string s) {
    active.erase(&v);
    return s;
  };
  const Value *saveDefining = defining;
  if (&v == defining)
    defining = nullptr; // nested references print by name

  std::string r;
  switch (v.kind) {
  case K::None:
    r = "None";
    break;
  case K::Bool:
    r = v.i ? "True" : "False";
    break;
  case K::Int:
    r = std::to_string(v.i);
    break;
  case K::BigInt:
    r = v.s;
    break;
  case K::Float: {
    PickleArg a;
    a.type = PickleArg::Type::Float;
    a.f = v.f;
    r = displayArg(a);
    break;
  }
  case K::Str:
    r = pyStrRepr(v.s, o.maxString);
    break;
  case K::Bytes:
    r = pyBytesRepr(v.s, o.maxString);
    break;
  case K::ByteArray:
    r = "bytearray(" + pyBytesRepr(v.s, o.maxString) + ")";
    break;
  case K::Tuple:
    r = "(" + list(v.items, depth) + (v.items.size() == 1 ? ",)" : ")");
    r = effects(v, r, depth);
    break;
  case K::List:
    r = effects(v, "[" + list(v.items, depth) + "]", depth);
    break;
  case K::Dict:
    r = effects(v, "{" + dictItems(v.items, depth) + "}", depth);
    break;
  case K::Set:
    r = effects(v, v.items.empty() ? "set()" : "{" + list(v.items, depth) + "}",
                depth);
    break;
  case K::FrozenSet:
    r = "frozenset({" + list(v.items, depth) + "})";
    break;
  case K::Global:
    if (v.resolved)
      r = v.module + "." + v.name;
    else
      r = "<import " +
          (v.items.size() == 2 ? expr(*v.items[0], depth + 1) + ", " +
                                     expr(*v.items[1], depth + 1)
                               : std::string("?")) +
          ">";
    r = effects(v, r, depth);
    break;
  case K::Module:
    r = v.module;
    break;
  case K::Call:
    r = callExpr(v, depth);
    break;
  case K::PersistentRef:
    r = effects(v, storageExpr(*v.pid), depth);
    break;
  case K::Ext:
    r = formatv("<extension {0}>", v.i).str();
    break;
  case K::Buffer:
    r = "<out-of-band buffer>";
    break;
  case K::Unknown:
    r = "<unknown: " + v.s + ">";
    break;
  }
  defining = saveDefining;
  spent += r.size();
  return done(r);
}

/// Like expr, but long dicts and OrderedDicts one entry per line.
std::string Printer::pretty(const Value &v0, unsigned indent) {
  const Value &v = eff(v0);
  std::string pad(indent + 4, ' ');
  std::vector<std::pair<const Value *, const Value *>> entries;
  std::string open, close;
  if (v.kind == K::Dict && v.items.size() / 2 > 2 && v.setItems.empty() &&
      v.buildStates.empty()) {
    for (size_t k = 0; k + 1 < v.items.size(); k += 2)
      entries.push_back({v.items[k].get(), v.items[k + 1].get()});
    open = "{";
    close = "}";
  } else if (v.kind == K::Call && v.setItems.size() > 2 &&
             v.buildStates.empty() && v.appended.empty() &&
             calleeGlobal(v) &&
             globalName(*calleeGlobal(v)) == "collections.OrderedDict") {
    for (const auto &[k, x] : v.setItems)
      entries.push_back({k.get(), x.get()});
    open = "collections.OrderedDict([";
    close = "])";
  } else {
    return expr(v);
  }
  if (indent > 32)
    return expr(v);
  std::string s = open + "\n";
  for (const auto &[k, x] : entries) {
    if (open == "{")
      s += pad + expr(*k) + ": " + pretty(*x, indent + 4) + ",\n";
    else
      s += pad + "(" + expr(*k) + ", " + pretty(*x, indent + 4) + "),\n";
  }
  s += std::string(indent, ' ') + close;
  return s;
}

} // namespace

ValueArena::~ValueArena() {
  // Unlink first: then releasing a value never releases another.
  for (const ValueRef &v : all) {
    v->items.clear();
    v->callee.reset();
    v->args.reset();
    v->kwargs.reset();
    v->folded.reset();
    v->via.reset();
    v->pid.reset();
    v->buildStates.clear();
    v->appended.clear();
    v->setItems.clear();
    v->addedItems.clear();
  }
}

Evaluation evaluatePickle(const DecodedPickle &p) {
  return Evaluator(p).run();
}

std::string valueExpr(const Value &v, const PrintOptions &opts) {
  Printer pr(opts);
  return pr.expr(v);
}

void printPseudoPython(const Evaluation &e, raw_ostream &os,
                       const PrintOptions &opts) {
  Printer pr(opts);
  // Statements for the calls that matter: anything not on the allowed list,
  // and calls whose result the loaded object does not use.
  struct Stmt {
    const Value *call;
    std::string name;
  };
  std::vector<Stmt> stmts;
  unsigned tmp = 0;
  for (const ValueRef &c : e.calls) {
    const Value *g = calleeGlobal(*c);
    Verdict v = Verdict::Unknown;
    if (g)
      v = classifyGlobal(g->module, g->name);
    bool tensor = false;
    if (opts.foldTensors && g) {
      std::string f = globalName(*g);
      tensor = StringRef(f).starts_with("torch._utils._rebuild_");
    }
    if (tensor || (v == Verdict::Allowed && c->reachable))
      continue;
    std::string name = c->memoSlot >= 0 ? formatv("_{0}", c->memoSlot).str()
                                        : formatv("v{0}", tmp++).str();
    stmts.push_back({c.get(), name});
  }
  // Name only calls that are not folded (folded ones print as their
  // value).
  for (const Stmt &s : stmts)
    if (!s.call->folded)
      pr.names[s.call] = s.name;

  for (const Stmt &s : stmts) {
    pr.defining = s.call;
    std::string rhs;
    {
      // Print the call itself (not its folded value) in its statement.
      Value copy = *s.call;
      copy.folded = nullptr;
      pr.defining = &copy;
      rhs = pr.expr(copy);
    }
    pr.defining = nullptr;
    const Value *g = calleeGlobal(*s.call);
    std::string comment;
    if (g) {
      std::string why;
      Verdict v = classifyGlobal(g->module, g->name, &why);
      if (v != Verdict::Allowed)
        comment = std::string(verdictName(v)) + ": " + why;
    }
    if (s.call->folded)
      comment += (comment.empty() ? "= " : "; = ") + pr.expr(*s.call->folded);
    if (!s.call->reachable)
      comment += comment.empty() ? "result unused" : "; result unused";
    os << s.name << " = " << rhs;
    if (!comment.empty())
      os << "  # " << comment;
    os << "\n";
  }
  for (uint64_t off : e.buildOnGlobal)
    os << formatv("# 0x{0:x-}: BUILD writes attributes of an imported object\n",
                  off);
  if (e.result)
    os << "result = " << pr.pretty(*e.result, 0) << "\n";
  else
    os << "# no STOP: the load fails before returning\n";
}

} // namespace kraftwerk::ml
