//===- ObjectTypes.cpp - Classes of objects in lifted code ----------------===//
//
// Kraftwerk™ © 2026 Peter Garba
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/ObjectTypes.h"

#include "kraftwerk/Service/ObjectFlow.h"
#include "kraftwerk/Service/Prototypes.h"

#include "llvm/ADT/MapVector.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"
#include "llvm/Support/JSON.h"

using namespace kraftwerk;
using namespace kraftwerk::service;

namespace {

struct SlotUnion {
  std::vector<std::vector<uint64_t>> slots;
};

/// Whether an Itanium mangling is of a function that has a `this` for sure:
/// constructors, destructors, const and volatile methods.
bool surelyMember(llvm::StringRef sym) {
  return sym.starts_with("_ZNK") || sym.starts_with("_ZNV") || isConstructor(sym);
}

/// The symbol of the function a thunk of a second base goes to
/// (`_ZThn16_N3Box3tagEl` -> `_ZN3Box3tagEl`); other names as they are.
std::string methodSymbol(llvm::StringRef sym) {
  llvm::StringRef r = sym;
  if (!r.consume_front("_ZThn"))
    return sym.str();
  r = r.drop_while(llvm::isDigit);
  return r.consume_front("_") ? ("_Z" + r).str() : sym.str();
}

/// v without no-op casts, and the constant added to it.
std::pair<llvm::Value *, int64_t> split(llvm::Value *v) {
  int64_t off = 0;
  for (unsigned k = 0; k < 16; ++k) {
    if (auto *op = llvm::dyn_cast<llvm::Operator>(v)) {
      const unsigned code = op->getOpcode();
      if (code == llvm::Instruction::IntToPtr || code == llvm::Instruction::PtrToInt ||
          code == llvm::Instruction::BitCast || code == llvm::Instruction::Freeze ||
          code == llvm::Instruction::ZExt) {
        // (i386 widens its 32-bit pointers)
        if (code == llvm::Instruction::ZExt && !op->getOperand(0)->getType()->isIntegerTy(32))
          break;
        v = op->getOperand(0);
        continue;
      }
      if (code == llvm::Instruction::Add)
        if (auto *c = llvm::dyn_cast<llvm::ConstantInt>(op->getOperand(1));
            c && c->getBitWidth() <= 64) {
          off += c->getSExtValue();
          v = op->getOperand(0);
          continue;
        }
      if (auto *g = llvm::dyn_cast<llvm::GEPOperator>(op);
          g && g->getNumIndices() == 1 && g->getSourceElementType()->isIntegerTy(8))
        if (auto *c = llvm::dyn_cast<llvm::ConstantInt>(*g->idx_begin())) {
          off += c->getSExtValue();
          v = g->getPointerOperand();
          continue;
        }
    }
    break;
  }
  return {v, off};
}

/// "ns::Foo<a::b>::read" -> "read".
llvm::StringRef lastComponent(llvm::StringRef n) {
  size_t op = n.find("::operator");
  if (op != llvm::StringRef::npos)
    return n.drop_front(op + 2);
  int depth = 0;
  size_t from = 0;
  for (size_t i = 0; i < n.size(); ++i) {
    if (n[i] == '<' || n[i] == '(')
      ++depth;
    else if (n[i] == '>' || n[i] == ')')
      --depth;
    else if (!depth && n[i] == ':')
      from = i + 1;
  }
  return n.drop_front(from);
}

/// An object: a value, or a place in the function's own stack (one
/// allocation holds all of it).
using Place = std::pair<llvm::Value *, int64_t>;

/// What is known of one object.
struct Object {
  std::vector<size_t> classes; // it is one of each
  bool made = false;           // a constructor or vftable store seen
  bool shown = false;          // passed to code of this image nothing is known of
  std::optional<size_t> cls;
  bool exact = false;
  bool likely = false; // the class is what the image's code stores there
};

} // namespace

bool service::isConstructor(llvm::StringRef sym) {
  auto p = prototypeFromMangledName(sym);
  if (!p || !p->hasThis || p->params.empty())
    return false;
  llvm::StringRef cls = llvm::StringRef(p->params[0].second.spelling).drop_back(2);
  llvm::StringRef own = llvm::StringRef(p->name).drop_front(std::min(p->name.size(), cls.size()));
  own.consume_front("::");
  // "Foo", "~Foo" in class "ns::Foo<int>"
  std::string last = cls.str();
  int depth = 0;
  size_t from = 0;
  for (size_t i = 0; i < last.size(); ++i) {
    depth += last[i] == '<' ? 1 : last[i] == '>' ? -1 : 0;
    if (!depth && last[i] == ':')
      from = i + 1;
  }
  llvm::StringRef base = llvm::StringRef(last).drop_front(from).split('<').first;
  own.consume_front("~");
  return own.split('<').first == base;
}

const std::vector<std::vector<uint64_t>> &service::virtualSlots(const BinaryImage &image) {
  return image
      .analysis<SlotUnion>([&] {
        auto u = std::make_shared<SlotUnion>();
        u->slots = image.vtableSlots();
        if (!image.isPE())
          for (const RttiClass &c : rttiInfo(image)->classes)
            for (const RttiVtable &v : c.vtables)
              for (size_t i = 0; i < v.slots.size(); ++i) {
                if (u->slots.size() <= i)
                  u->slots.resize(i + 1);
                if (v.slots[i])
                  u->slots[i].push_back(v.slots[i]);
              }
        for (auto &s : u->slots) {
          llvm::sort(s);
          s.erase(std::unique(s.begin(), s.end()), s.end());
        }
        return u;
      })
      ->slots;
}

std::optional<size_t> service::classOfType(const RttiInfo &rtti, llvm::StringRef type) {
  type = type.trim();
  for (bool more = true; more;) {
    more = type.consume_front("const ") || type.consume_front("struct ") ||
           type.consume_front("class ") || type.consume_back("const");
    type = type.trim();
  }
  if (!type.consume_back("*") && !type.consume_back("&"))
    return std::nullopt;
  type.consume_back("&");
  type = type.rtrim();
  if (type.ends_with("*"))
    return std::nullopt;
  for (bool more = true; more;) {
    more = type.consume_back(" const") || type.consume_front("const ");
    type = type.trim();
  }
  auto c = rtti.find(type);
  // The C++ runtime has type infos of `char` and the like too.
  if (c && !llvm::StringRef(rtti.classes[*c].decorated).starts_with(".?A") &&
      llvm::StringRef(rtti.classes[*c].decorated).find_first_of("0123456789NSZ") != 0)
    return std::nullopt;
  return c;
}

std::optional<size_t> service::classOfThis(const BinaryImage &image, const RttiInfo &rtti,
                                           uint64_t addr, bool sure) {
  if (auto sym = image.symbolAt(addr))
    if (auto p = prototypeFromMangledName(*sym)) {
      if (!p->hasThis || p->params.empty())
        return std::nullopt;
      auto c = classOfType(rtti, p->params[0].second.spelling);
      if (c && sure && llvm::StringRef(*sym).starts_with("_Z") && !surelyMember(*sym) &&
          !rtti.slotsOf.count(addr))
        return std::nullopt;
      return c;
    }
  return rtti.classOfMethod(addr);
}

llvm::Argument *service::thisArgument(llvm::Function &f, const BinaryImage &image) {
  for (llvm::Argument &a : f.args())
    if (a.getName() == "this")
      return &a;
  if (image.arch() == BinaryImage::Arch::X86_32) {
    for (llvm::Argument &a : f.args())
      if (a.getName() == "ecx")
        return &a;
    return nullptr;
  }
  // (Where a result that does not fit registers goes comes first.)
  if (f.arg_empty() || f.getArg(0)->getName() == "__return")
    return nullptr;
  return f.getArg(0);
}

std::string service::methodName(const BinaryImage &image, const RttiInfo &rtti, uint64_t addr,
                                const std::function<std::string(uint64_t)> &nameOf) {
  std::string n;
  auto sym = image.symbolAt(addr);
  auto placeholder = rtti.methodNames.find(addr);
  const std::string user = nameOf ? nameOf(addr) : std::string();
  if (!user.empty() && (!sym || user != *sym) &&
      (placeholder == rtti.methodNames.end() || user != rttiIdentifier(placeholder->second)))
    n = user;
  else if (auto p = sym ? prototypeFromMangledName(methodSymbol(*sym)) : std::nullopt)
    n = p->name;
  else if (placeholder != rtti.methodNames.end())
    n = placeholder->second;
  llvm::StringRef m = lastComponent(n);
  // MSVC: "`scalar deleting dtor'"
  if (m.contains("deleting") || m.starts_with("~")) {
    auto c = classOfThis(image, rtti, addr, false);
    if (!c)
      return "";
    std::string cls = rtti.classes[*c].name;
    return "~" + rttiIdentifier(lastComponent(cls).split('<').first);
  }
  if (m.starts_with("operator"))
    return m.str();
  return rttiIdentifier(m);
}

unsigned service::markObjects(llvm::Function &f, uint64_t entry, const BinaryImage &image,
                              const std::vector<std::string> &types,
                              const std::function<std::string(uint64_t)> &nameOf) {
  std::shared_ptr<const RttiInfo> info = rttiInfo(image);
  const RttiInfo &rtti = *info;
  if (rtti.classes.empty())
    return 0;
  const unsigned pb = image.pointerBytes();
  llvm::MapVector<Place, Object> objects;
  auto isA = [&](llvm::Value *v, size_t cls) -> Object * {
    auto [root, off] = split(v);
    if ((off && !llvm::isa<llvm::AllocaInst>(root)) || llvm::isa<llvm::Constant>(root))
      return nullptr;
    Object &o = objects[{root, off}];
    if (!llvm::is_contained(o.classes, cls))
      o.classes.push_back(cls);
    return &o;
  };

  // Parameters by their declared types. `this` of a function that may as well
  // be static is one if the last declared parameter is used: the assumed
  // `this` makes one too many.
  if (auto a = f.getFnAttribute("kraftwerk.this_arg"); a.isValid()) {
    unsigned k = 0;
    if (!llvm::StringRef(a.getValueAsString()).getAsInteger(10, k) && k < f.arg_size())
      if (auto c = rtti.find(f.getFnAttribute("kraftwerk.this_class").getValueAsString()))
        isA(f.getArg(k), *c);
  } else if (llvm::Argument *self = thisArgument(f, image); self) {
    if (auto c = classOfThis(image, rtti, entry, true))
      isA(self, *c);
  }
  for (unsigned k = 0; k < f.arg_size() && k < types.size(); ++k)
    if (f.getArg(k)->getName() != "this")
      if (auto c = classOfType(rtti, types[k]))
        isA(f.getArg(k), *c);

  // The function a call goes to, by its name.
  auto addressOf = [&](const llvm::Function &callee) -> std::optional<uint64_t> {
    llvm::StringRef n = callee.getName();
    uint64_t a = 0;
    if (llvm::StringRef h = n; h.consume_front("sub_") && !h.getAsInteger(16, a))
      return a;
    if (auto s = image.symbolAddress(n))
      return s;
    for (auto &[fn, name] : rtti.methodNames)
      if (rttiIdentifier(name) == n)
        return fn;
    return std::nullopt;
  };
  auto isNew = [](const llvm::Value *v) {
    auto *c = llvm::dyn_cast<llvm::CallInst>(v);
    const llvm::Function *callee = c ? c->getCalledFunction() : nullptr;
    return callee && isAllocator(callee->getName());
  };

  for (llvm::Instruction &i : llvm::instructions(f)) {
    if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&i)) {
      auto *k = llvm::dyn_cast<llvm::ConstantInt>(split(st->getValueOperand()).first);
      if (!k || k->getBitWidth() > 64)
        continue;
      auto t = rtti.tableAt.find(k->getZExtValue());
      if (t == rtti.tableAt.end() || rtti.classes[t->second.first].vtables[t->second.second].offset)
        continue;
      if (Object *o = isA(st->getPointerOperand(), t->second.first))
        o->made = true;
      continue;
    }
    auto *c = llvm::dyn_cast<llvm::CallInst>(&i);
    llvm::Function *callee = c ? c->getCalledFunction() : nullptr;
    if (!callee || callee->isIntrinsic() || c->arg_empty())
      continue;
    // Declared types of its parameters.
    std::string symbol;
    if (callee->hasFnAttribute("kraftwerk.proto")) {
      auto v = llvm::json::parse(callee->getFnAttribute("kraftwerk.proto").getValueAsString());
      if (!v) {
        llvm::consumeError(v.takeError());
      } else if (auto *o = v->getAsObject()) {
        symbol = o->getString("symbol").value_or("").str();
        const llvm::json::Array *ps = o->getArray("params");
        std::optional<uint64_t> at = image.symbolAddress(symbol);
        const bool method = ps && !ps->empty() && (*ps)[0].getAsObject() &&
                            (*ps)[0].getAsObject()->getString("name") == "this";
        const bool sure = !method || !llvm::StringRef(symbol).starts_with("_Z") ||
                          surelyMember(symbol) || (at && rtti.slotsOf.count(*at));
        if (ps && sure) {
          for (unsigned k = 0; k < ps->size() && k < c->arg_size(); ++k)
            if (const llvm::json::Object *p = (*ps)[k].getAsObject())
              if (auto cls = classOfType(rtti, p->getString("type").value_or("")))
                if (Object *ob = isA(c->getArgOperand(k), *cls); ob && k == 0 && method) {
                  auto proto = prototypeFromMangledName(symbol);
                  llvm::StringRef own = proto ? lastComponent(proto->name) : "";
                  std::string cn = rtti.classes[*cls].name;
                  ob->made |= own.split('<').first == lastComponent(cn).split('<').first;
                }
          continue;
        }
      }
      continue;
    }
    std::optional<uint64_t> at = addressOf(*callee);
    if (!at || !image.isExecutable(*at))
      continue; // (another module: it makes no object of a class of this one)
    if (auto cls = classOfThis(image, rtti, *at, true)) {
      isA(c->getArgOperand(0), *cls);
      continue;
    }
    auto [root, off] = split(c->getArgOperand(0));
    if (!llvm::isa<llvm::AllocaInst>(root) && (off || !isNew(root)))
      continue;
    Object &o = objects[{root, off}];
    if (o.made || o.shown)
      continue;
    // A function without a name that puts a vftable's address somewhere: as the
    // first to get a new object, its constructor.
    if (auto cls = constructedClass(image, rtti, *at)) {
      o.classes.push_back(*cls);
      o.made = true;
    } else {
      o.shown = true;
    }
  }

  llvm::LLVMContext &ctx = f.getContext();
  for (auto &[place, o] : objects) {
    for (size_t c : o.classes)
      if (llvm::all_of(o.classes, [&](size_t b) { return rtti.isA(c, b); }))
        o.cls = c;
    o.exact = o.cls && o.made && !o.shown &&
              (llvm::isa<llvm::AllocaInst>(place.first) || isNew(place.first));
  }

  // The object at an address, and how far in it is. In a stack allocation:
  // the last one before it that `fits`.
  auto objectAt = [&](llvm::Value *root, int64_t at,
                      llvm::function_ref<bool(const Object &, int64_t)> fits)
      -> std::pair<const Object *, int64_t> {
    if (!llvm::isa<llvm::AllocaInst>(root)) {
      auto it = objects.find({root, 0});
      return {it != objects.end() && it->second.cls ? &it->second : nullptr, at};
    }
    const Object *best = nullptr;
    int64_t start = 0;
    for (auto &[place, o] : objects)
      if (place.first == root && o.cls && place.second <= at && (!best || place.second > start) &&
          fits(o, at - place.second))
        best = &o, start = place.second;
    return {best, at - start};
  };
  // load(load(object + subobject) + slot)(object + subobject)
  struct VirtualCall {
    Object object;
    int64_t sub = 0;
    unsigned slot = 0;
    std::vector<uint64_t> fns;
  };
  auto virtualCall = [&](llvm::CallInst *c) -> std::optional<VirtualCall> {
    if (c->getCalledFunction() || c->arg_empty())
      return std::nullopt;
    auto *slotLoad = llvm::dyn_cast<llvm::LoadInst>(split(c->getCalledOperand()).first);
    if (!slotLoad)
      return std::nullopt;
    auto [table, off] = split(slotLoad->getPointerOperand());
    auto *vptr = llvm::dyn_cast<llvm::LoadInst>(table);
    if (!vptr || off < 0 || off % pb)
      return std::nullopt;
    auto [obj, at] = split(vptr->getPointerOperand());
    if (split(c->getArgOperand(0)) != std::make_pair(obj, at))
      return std::nullopt;
    auto [o, sub] = objectAt(obj, at, [&](const Object &o, int64_t k) {
      return llvm::any_of(rtti.classes[*o.cls].vtables,
                          [&](const RttiVtable &v) { return int64_t(v.offset) == k; });
    });
    if (!o || sub < 0)
      return std::nullopt;
    VirtualCall v{*o, sub, unsigned(off / pb), {}};
    v.fns = rtti.targets(*o->cls, uint32_t(sub), v.slot, o->exact);
    if (v.fns.empty())
      return std::nullopt;
    return v;
  };

  // Objects that fields point to and calls return, and what is reached
  // through those.
  ObjectFlow flow(image);
  for (unsigned round = 0; round < 8; ++round) {
    bool changed = false;
    for (llvm::Instruction &i : llvm::instructions(f)) {
      if (!i.getType()->isPointerTy() && !i.getType()->isIntegerTy(pb * 8))
        continue;
      std::optional<KnownClass> k;
      if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(&i)) {
        auto [root, off] = split(ld->getPointerOperand());
        auto [o, at] = objectAt(root, off, [](const Object &, int64_t) { return true; });
        if (o && at > 0) {
          const bool likely = o->likely;
          if ((k = flow.field(*o->cls, at)))
            k->sure &= !likely;
        }
      } else if (auto *c = llvm::dyn_cast<llvm::CallInst>(&i); c && !isNew(c)) {
        if (llvm::Function *callee = c->getCalledFunction()) {
          if (callee->isIntrinsic())
            continue;
          std::optional<uint64_t> at;
          if (callee->hasFnAttribute("kraftwerk.proto")) {
            auto v = llvm::json::parse(callee->getFnAttribute("kraftwerk.proto").getValueAsString());
            if (!v)
              llvm::consumeError(v.takeError());
            else if (auto *o = v->getAsObject())
              if (auto s = o->getString("symbol"))
                at = image.symbolAddress(*s);
          }
          if (!at)
            at = addressOf(*callee);
          if (at)
            k = flow.returned(*at);
        } else if (auto v = virtualCall(c)) {
          if ((k = flow.returned(v->fns)))
            k->sure &= !v->object.likely;
        }
      }
      if (!k)
        continue;
      Object &o = objects[{&i, 0}];
      // What the function itself shows goes first, unless this is more exact.
      if (o.cls ? (*o.cls == k->cls || !k->sure || !rtti.isA(k->cls, *o.cls)) : !o.classes.empty())
        continue;
      o.cls = k->cls;
      o.exact = k->exact && k->sure;
      o.likely = !k->sure;
      changed = true;
    }
    if (!changed)
      break;
  }

  for (auto &[place, o] : objects) {
    llvm::Value *v = place.first;
    if (!o.cls)
      continue;
    const std::string id = rttiIdentifier(rtti.classes[*o.cls].name);
    const bool poly = rtti.polymorphic(*o.cls);
    if (auto *a = llvm::dyn_cast<llvm::Argument>(v))
      f.addParamAttr(a->getArgNo(), llvm::Attribute::get(ctx, "kraftwerk.object", (poly ? "*" : "") + id));
    else if (auto *i = llvm::dyn_cast<llvm::Instruction>(v); i && !llvm::isa<llvm::AllocaInst>(i))
      i->setMetadata("kraftwerk.object",
                     llvm::MDNode::get(ctx, {llvm::MDString::get(ctx, id),
                                             llvm::MDString::get(ctx, poly ? "poly" : "")}));
  }

  unsigned marked = 0;
  for (llvm::Instruction &i : llvm::instructions(f)) {
    auto *c = llvm::dyn_cast<llvm::CallInst>(&i);
    if (!c || c->getMetadata("kraftwerk.vcall"))
      continue;
    auto call = virtualCall(c);
    if (!call)
      continue;
    const size_t cls = *call->object.cls;
    const int64_t sub = call->sub;
    const unsigned slot = call->slot;
    const std::vector<uint64_t> &fns = call->fns;
    // The class's own method names the call, unless it is pure there.
    const uint64_t shown = fns.front();
    std::string method = methodName(image, rtti, shown, nameOf);
    if (method.empty())
      method = "M" + std::to_string(slot);
    if (method.front() == '~') { // of this class, not of a base that has it
      std::string cn = rtti.classes[cls].name;
      method = "~" + rttiIdentifier(lastComponent(cn).split('<').first);
    }
    std::string label = rtti.classes[cls].name;
    if (sub) // through the table of a base further back
      for (const RttiInfo::Ancestor &a : rtti.ancestors[cls])
        if (a.offset && *a.offset == uint32_t(sub)) {
          label += " as " + rtti.classes[a.cls].name;
          break;
        }
    label += "[" + std::to_string(slot) + "]";
    std::string sym = methodSymbol(image.symbolAt(shown).value_or(""));
    if (method.front() == '~' && (llvm::StringRef(sym).contains("D0Ev") ||
                                  llvm::StringRef(sym).starts_with("??_G") ||
                                  llvm::StringRef(sym).starts_with("??_E")))
      label += ", deleting";
    if (call->object.likely)
      label += ", likely";
    // (Another class may be there: no function is named then.)
    std::string only;
    if (fns.size() == 1 && !call->object.likely) {
      if (auto p = prototypeFromMangledName(sym); p && !p->name.empty())
        only = p->name;
      else if (std::string n = nameOf ? nameOf(shown) : std::string(); !n.empty())
        only = rttiIdentifier(n);
      else
        only = "sub_" + llvm::utohexstr(shown, true);
    }
    c->setMetadata("kraftwerk.vcall",
                   llvm::MDNode::get(ctx, {llvm::MDString::get(ctx, label),
                                           llvm::MDString::get(ctx, only),
                                           llvm::MDString::get(ctx, method)}));
    ++marked;
  }
  return marked;
}
