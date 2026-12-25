//===- ArgNotes.cpp - Typed call arguments in the disassembly -------------===//

#include "kraftwerk/Service/ArgNotes.h"
#include "kraftwerk/Service/Prototypes.h"
#include "kraftwerk/Service/Session.h"
#include "kraftwerk/Service/TypeLibrary.h"
#include "kraftwerk/Support/BinaryImage.h"

#include "llvm/ADT/StringExtras.h"

#include <set>

using namespace kraftwerk;
using namespace kraftwerk::service;
namespace json = llvm::json;

std::string argnotes::family(llvm::StringRef r) {
  r = r.trim();
  static const char *gp[][5] = {
      {"rax", "eax", "ax", "al", "ah"}, {"rbx", "ebx", "bx", "bl", "bh"},
      {"rcx", "ecx", "cx", "cl", "ch"}, {"rdx", "edx", "dx", "dl", "dh"},
      {"rsi", "esi", "si", "sil", ""},  {"rdi", "edi", "di", "dil", ""},
      {"rbp", "ebp", "bp", "bpl", ""},  {"rsp", "esp", "sp", "spl", ""}};
  for (auto &f : gp)
    for (const char *n : f)
      if (*n && r == n)
        return f[0];
  // r8..r15 with d/w/b suffixes.
  if (r.size() >= 2 && r[0] == 'r' && llvm::isDigit(r[1])) {
    llvm::StringRef num = r.drop_front().take_while(llvm::isDigit);
    llvm::StringRef suf = r.drop_front(1 + num.size());
    if (suf.empty() || suf == "d" || suf == "w" || suf == "b")
      return ("r" + num).str();
  }
  // xmm/ymm/zmm N -> xmmN.
  for (const char *v : {"xmm", "ymm", "zmm"})
    if (r.starts_with(v) && r.size() > 3 && llvm::all_of(r.drop_front(3), llvm::isDigit))
      return ("xmm" + r.drop_front(3)).str();
  // AArch64: xN/wN -> xN; bN/hN/sN/dN/qN/vN -> vN.
  if (r.size() >= 2 && llvm::all_of(r.drop_front(), llvm::isDigit)) {
    if (r[0] == 'x' || r[0] == 'w')
      return ("x" + r.drop_front()).str();
    if (llvm::StringRef("bhsdqv").contains(r[0]))
      return ("v" + r.drop_front()).str();
  }
  return "";
}

std::vector<std::string> argnotes::operands(llvm::StringRef text, llvm::StringRef mnemonic) {
  llvm::StringRef rest = text.trim();
  // Prefixes ("lock", "rep") and the mnemonic.
  size_t at = rest.find(mnemonic);
  rest = at == llvm::StringRef::npos ? rest.drop_until([](char c) { return c == ' '; })
                                     : rest.drop_front(at + mnemonic.size());
  std::vector<std::string> out;
  int depth = 0;
  std::string cur;
  for (char c : rest) {
    if (c == '[' || c == '(' || c == '{')
      ++depth;
    else if (c == ']' || c == ')' || c == '}')
      --depth;
    if (c == ',' && depth == 0) {
      out.push_back(llvm::StringRef(cur).trim().str());
      cur.clear();
      continue;
    }
    cur += c;
  }
  if (!llvm::StringRef(cur).trim().empty())
    out.push_back(llvm::StringRef(cur).trim().str());
  return out;
}

unsigned argnotes::charPointer(const TypeLibrary *lib, llvm::StringRef spelling) {
  std::string c = lib ? lib->canonicalSpelling(json::Value(spelling.str())) : spelling.str();
  llvm::StringRef r = c;
  if (r.count('*') != 1)
    return 0;
  if (r.contains("wchar_t") || r.contains("char16_t") ||
      (lib && lib->platform() == "windows" && r.contains("unsigned short")))
    return 2;
  return r.contains("char") ? 1 : 0;
}

std::optional<std::string> argnotes::cString(const BinaryImage &image, uint64_t addr, unsigned unit) {
  llvm::ArrayRef<uint8_t> b = image.bytesAt(addr);
  std::string out;
  for (size_t i = 0; i + unit <= b.size() && out.size() < 200; i += unit) {
    unsigned ch = b[i] | (unit == 2 ? b[i + 1] << 8 : 0);
    if (ch == 0) {
      // Zeros in writable memory (.bss, a buffer filled at run time) are
      // no string: print the address, not "".
      if (out.empty())
        for (const auto &sg : image.segments())
          if (sg.writable && addr >= sg.addr && addr < sg.addr + sg.bytes.size())
            return std::nullopt;
      return out;
    }
    if (ch >= 0x80 || (ch < 0x20 && ch != '\n' && ch != '\t' && ch != '\r'))
      return std::nullopt;
    out += char(ch);
  }
  return std::nullopt;
}

std::optional<std::string> argnotes::autoString(const BinaryImage &image, uint64_t addr, unsigned unit) {
  if (addr < 0x100 || (unit != 1 && unit != 2))
    return std::nullopt;
  // Firmware keeps its strings in the segment of its code. AArch64 only:
  // there an address that is not a multiple of 4 cannot be an instruction,
  // and printable instructions up to a NUL are all but impossible (on x86,
  // `push esi; push 0x402040` is such bytes).
  size_t minChars = 3;
  for (const auto &sg : image.segments())
    if (addr >= sg.addr && addr < sg.addr + sg.bytes.size()) {
      if (sg.name == ".reloc" || sg.name == ".pdata")
        return std::nullopt;
      if (sg.executable) {
        if (image.arch() != BinaryImage::Arch::AArch64 ||
            llvm::binary_search(image.functions(), addr))
          return std::nullopt;
        if (addr % 4 == 0)
          minChars = 5; // more than one instruction
      }
      break;
    }
  llvm::ArrayRef<uint8_t> b = image.bytesAt(addr);
  if (b.size() < 4 * unit)
    return std::nullopt;
  std::string out;
  for (size_t i = 0; i + unit <= b.size() && out.size() < 512; i += unit) {
    unsigned ch = b[i] | (unit == 2 ? b[i + 1] << 8 : 0);
    if (ch == 0)
      return out.size() >= minChars ? std::optional<std::string>(std::move(out)) : std::nullopt;
    if (ch >= 0x80 || (ch < 0x20 && ch != '\n' && ch != '\t' && ch != '\r'))
      return std::nullopt;
    out += char(ch);
  }
  return std::nullopt;
}

namespace {

using argnotes::family;

/// Where an argument is at the call: a register family or a stack slot
/// (bytes above the stack pointer).
struct ArgLoc {
  std::string reg;
  int64_t stack = -1;
};

/// The argument locations of a prototype; stops (shorter result) where the
/// convention gets beyond this simple model (SysV small records).
std::vector<ArgLoc> locations(const Prototype &p, x86::Convention conv) {
  using C = x86::Convention;
  std::vector<ArgLoc> out;
  if (conv == C::Win64) {
    static const char *ints[] = {"rcx", "rdx", "r8", "r9"};
    for (size_t i = 0; i < p.params.size(); ++i) {
      const CType &t = p.params[i].second;
      if (i < 4)
        out.push_back({t.cls == CType::FP ? "xmm" + std::to_string(i) : ints[i]});
      else
        out.push_back({"", int64_t(0x20 + 8 * (i - 4))});
    }
    return out;
  }
  if (conv == C::SysV) {
    static const char *ints[] = {"rdi", "rsi", "rdx", "rcx", "r8", "r9"};
    unsigned ni = 0, nf = 0;
    int64_t stack = 0;
    for (auto &[n, t] : p.params) {
      if (t.cls == CType::Record && !t.pointer)
        break;
      if (t.cls == CType::FP && t.size <= 8) {
        if (nf < 8) {
          out.push_back({"xmm" + std::to_string(nf++)});
          continue;
        }
      } else if (ni < 6) {
        out.push_back({ints[ni++]});
        continue;
      }
      if (t.size > 8)
        break;
      out.push_back({"", stack});
      stack += 8;
    }
    return out;
  }
  if (conv == C::Cdecl) { // also stdcall: the same pushes
    int64_t stack = 0;
    for (auto &[n, t] : p.params) {
      out.push_back({"", stack});
      stack += t.size > 4 && !t.pointer ? int64_t((t.size + 3) & ~3u) : 4;
    }
    return out;
  }
  if (conv == C::AAPCS64) {
    unsigned ni = 0, nf = 0;
    for (auto &[n, t] : p.params) {
      if (t.cls == CType::Record && !t.pointer)
        break;
      if (t.cls == CType::FP && nf < 8)
        out.push_back({"v" + std::to_string(nf++)});
      else if (t.cls != CType::FP && ni < 8)
        out.push_back({"x" + std::to_string(ni++)});
      else
        break;
    }
    return out;
  }
  return out;
}

/// "[rsp+0x20]" / "dword ptr [esp + 8]" / "[rsp]": the offset from the stack
/// pointer; nullopt for other operands.
std::optional<int64_t> stackSlot(llvm::StringRef op) {
  size_t lb = op.find('['), rb = op.rfind(']');
  if (lb == llvm::StringRef::npos || rb == llvm::StringRef::npos || rb < lb)
    return std::nullopt;
  std::string in;
  for (char c : op.slice(lb + 1, rb))
    if (c != ' ')
      in += c;
  llvm::StringRef s = in;
  if (!s.consume_front("rsp") && !s.consume_front("esp"))
    return std::nullopt;
  if (s.empty())
    return 0;
  int64_t v;
  if (s.consume_front("+") && !s.getAsInteger(0, v))
    return v;
  return std::nullopt;
}

std::optional<int64_t> immediate(llvm::StringRef op) {
  op = op.trim();
  op.consume_front("#");
  int64_t v;
  if (op.empty() || !(llvm::isDigit(op[0]) || op[0] == '-'))
    return std::nullopt;
  if (!op.getAsInteger(0, v))
    return v;
  uint64_t u;
  if (!op.getAsInteger(0, u))
    return int64_t(u);
  return std::nullopt;
}

/// Registers an instruction changes that its first operand does not show.
std::vector<std::string> implicitWrites(llvm::StringRef m, size_t nops) {
  if (m == "cdq" || m == "cqo" || m == "cwd")
    return {"rdx"};
  if (m == "mul" || m == "div" || m == "idiv" || (m == "imul" && nops == 1) || m == "rdtsc")
    return {"rax", "rdx"};
  if (m == "cpuid")
    return {"rax", "rbx", "rcx", "rdx"};
  if (m == "syscall")
    return {"rax", "rcx", "r11"};
  if (m.starts_with("rep") || m.starts_with("movs") || m.starts_with("stos") || m.starts_with("lods") ||
      m.starts_with("cmps") || m.starts_with("scas"))
    return {"rcx", "rdi", "rsi"};
  if (m == "xchg" || m == "xadd" || m == "cmpxchg")
    return {"rax"};
  return {};
}

bool writesFirstOperand(llvm::StringRef m) {
  static const std::set<std::string, std::less<>> readOnly = {
      "cmp",     "test",    "push",    "nop",      "bt",          "ucomiss",  "ucomisd",
      "comiss",  "comisd",  "ptest",   "prefetcht0", "prefetchnta", "endbr64", "endbr32",
      "str",     "stp",     "stur",    "strb",     "strh",        "cbz",      "cbnz",
      "tbz",     "tbnz"};
  return !readOnly.count(m);
}

std::string quoted(llvm::StringRef s) {
  std::string out = "\"";
  for (char c : s.take_front(48)) {
    if (c == '\n')
      out += "\\n";
    else if (c == '\t')
      out += "\\t";
    else if (c == '"' || c == '\\')
      out += std::string("\\") + c;
    else
      out += c;
  }
  return out + (s.size() > 48 ? "...\"" : "\"");
}

struct CallInfo {
  Prototype proto;
  std::vector<std::string> consts; // per parameter, "" if none
};

std::optional<CallInfo> callPrototype(Session &s, const PrototypeDB &db, const Insn &in) {
  if (in.kind != Insn::Kind::Call && in.kind != Insn::Kind::IndirectCall &&
      in.kind != Insn::Kind::Jump && in.kind != Insn::Kind::IndirectJump)
    return std::nullopt;
  std::optional<std::string> name;
  if (in.memRef)
    name = s.image()->importAt(*in.memRef);
  if (!name && in.target) {
    auto &th = s.image()->importThunks();
    if (auto it = th.find(*in.target); it != th.end())
      name = it->second;
    else if (in.kind == Insn::Kind::Call) {
      std::string n = s.nameAt(*in.target);
      if (!n.empty())
        name = n;
    }
  }
  if (!name)
    return std::nullopt;
  auto p = db.function(*name);
  if (!p || p->params.empty())
    return std::nullopt;
  CallInfo ci{*p, std::vector<std::string>(p->params.size())};
  if (const TypeLibrary *lib = db.library())
    if (const json::Object *e = lib->entry(TypeLibrary::Func, p->name))
      if (const json::Array *ps = e->getArray("params"))
        for (size_t i = 0; i < ps->size() && i < ci.consts.size(); ++i)
          if (const json::Object *po = (*ps)[i].getAsObject())
            ci.consts[i] = po->getString("consts").value_or("").str();
  return ci;
}

/// The note for parameter `i` set by `setter`.
std::string note(Session &s, const PrototypeDB &db, const CallInfo &ci, size_t i,
                 const Insn &setter, std::optional<int64_t> value) {
  const auto &[pname, t] = ci.proto.params[i];
  std::string name = pname.empty() ? "arg" + std::to_string(i + 1) : pname;
  std::string type = t.spelling.empty() ? "" : " (" + t.spelling + ")";
  // An address: a string or a named object.
  std::optional<uint64_t> addr = setter.memRef ? setter.memRef : setter.absRef;
  if (!addr && value && t.pointer && *value > 0x10000)
    addr = uint64_t(*value);
  if (addr && (setter.mnemonic == "lea" || setter.mnemonic == "mov" || setter.mnemonic == "push" ||
               setter.mnemonic == "movabs" || setter.mnemonic == "adr" || setter.mnemonic == "add")) {
    if (unsigned unit = t.pointer ? argnotes::charPointer(db.library(), t.spelling) : 0)
      if (auto str = argnotes::cString(*s.image(), *addr, unit))
        return name + " = " + (unit == 2 ? "L" : "") + quoted(*str);
    if (auto str = s.stringAt(*addr, false)) // the listing does not wait for the index
      return name + " = " + (str->wide ? "L" : "") + quoted(str->text);
    std::string n = s.nameAt(*addr);
    if (!n.empty())
      return name + " = &" + n;
  }
  if (!value)
    return name + type;
  uint64_t mask = t.size && t.size < 8 ? (uint64_t(1) << (t.size * 8)) - 1 : ~uint64_t(0);
  uint64_t v = uint64_t(*value) & mask;
  if (!ci.consts[i].empty())
    if (const TypeLibrary *lib = db.library()) {
      std::string c = lib->constantName(ci.consts[i], int64_t(v));
      if (!c.empty())
        return name + " = " + c;
    }
  if (t.pointer)
    return v == 0 ? name + " = NULL" : name + type;
  llvm::StringRef sp = t.spelling;
  if ((sp == "BOOL" || sp == "BOOLEAN") && v <= 1)
    return name + (v ? " = TRUE" : " = FALSE");
  if ((sp == "bool" || sp == "_Bool") && v <= 1)
    return name + (v ? " = true" : " = false");
  // Small numbers read as they are; larger ones also in decimal.
  if (v > 9 && t.cls == CType::Int) {
    int64_t sv = t.size && t.size < 8 && (v >> (t.size * 8 - 1)) ? int64_t(v | ~mask) : int64_t(v);
    return name + " = " + std::to_string(sv);
  }
  return name;
}

} // namespace

std::map<uint64_t, std::string>
service::callArgumentNotes(Session &s, const std::vector<const Insn *> &insns) {
  std::map<uint64_t, std::string> out;
  if (!s.image())
    return out;
  x86::Convention conv = s.defaultConvention();
  const PrototypeDB &db = PrototypeDB::forImage(*s.image());
  bool i386 = conv == x86::Convention::Cdecl;
  // Direct branch targets: code there may be reached with other values.
  std::set<uint64_t> targets;
  for (const Insn *in : insns)
    if (in->target && in->kind != Insn::Kind::Call)
      targets.insert(*in->target);
  for (size_t c = 0; c < insns.size(); ++c) {
    auto ci = callPrototype(s, db, *insns[c]);
    if (!ci)
      continue;
    std::vector<ArgLoc> locs = locations(ci->proto, conv);
    std::vector<bool> done(locs.size());
    size_t open = locs.size();
    std::set<std::string> clobbered; // written by a later instruction: not an argument setter
    int64_t pushed = 0;              // i386: bytes pushed between here and the call
    bool stackOk = true;
    for (size_t k = c; k-- > 0 && open && c - k <= 40;) {
      const Insn &in = *insns[k];
      if (in.addr + in.length != insns[k + 1]->addr)
        break;
      // Code after `in` is a branch target: values may come from elsewhere.
      if (targets.count(insns[k + 1]->addr))
        break;
      if (in.kind != Insn::Kind::Other)
        break; // calls, branches, returns
      llvm::StringRef m = in.mnemonic;
      std::vector<std::string> ops = argnotes::operands(in.text, m);
      // The argument(s) an instruction sets: a register, or the stack slots
      // a store of `width` bytes covers (movups of two pointers).
      auto matchLoc = [&](std::optional<std::string> reg, std::optional<int64_t> slot,
                          std::optional<int64_t> value, int64_t width = 1) {
        std::string text;
        for (size_t i = 0; i < locs.size(); ++i) {
          if (done[i])
            continue;
          bool hit = reg ? locs[i].reg == *reg
                         : (slot && locs[i].reg.empty() && locs[i].stack >= *slot &&
                            locs[i].stack < *slot + width);
          if (!hit)
            continue;
          done[i] = true;
          --open;
          // A wide store's value is not one argument's.
          text += (text.empty() ? "" : ", ") +
                  note(s, db, *ci, i, in, width > 8 ? std::nullopt : value);
          if (reg)
            break;
        }
        if (!text.empty())
          out[in.addr] = text;
      };
      if (m == "push" && i386 && stackOk && ops.size() == 1) {
        std::optional<int64_t> v = immediate(ops[0]);
        matchLoc(std::nullopt, pushed, v);
        pushed += 4;
        continue;
      }
      // Instructions that change the stack pointer otherwise end slot tracking.
      if (!ops.empty() && family(ops[0]) == "rsp" && writesFirstOperand(m))
        stackOk = false;
      if (m == "pop" || m == "push" || m == "leave" || m == "enter")
        stackOk = false;
      for (const std::string &r : implicitWrites(m, ops.size()))
        clobbered.insert(r);
      if (ops.empty() || !writesFirstOperand(m))
        continue;
      std::string dest = family(ops[0]);
      std::optional<int64_t> value;
      if ((m == "mov" || m == "movabs" || m == "movz" || m == "movn") && ops.size() >= 2)
        value = immediate(ops[1]);
      if (m == "movn" && value)
        value = ~*value;
      if (m == "mov" && ops.size() == 2 && (ops[1] == "xzr" || ops[1] == "wzr"))
        value = 0;
      if ((m == "xor" || m == "sub" || m == "eor" || m == "pxor" || m == "xorps" || m == "xorpd") &&
          ops.size() == 2 && family(ops[1]) == dest && !dest.empty())
        value = 0;
      if (!dest.empty()) {
        if (dest == "rsp" || !clobbered.insert(dest).second)
          continue; // a later write to it decides
        matchLoc(dest, std::nullopt, value);
        continue;
      }
      if (auto slot = stackSlot(ops[0]); slot && stackOk) {
        llvm::StringRef d = ops[0];
        int64_t width = d.starts_with("zmmword") ? 64 : d.starts_with("ymmword") ? 32
                        : d.starts_with("xmmword")                     ? 16
                                                                       : 1;
        matchLoc(std::nullopt, *slot - pushed, value, width);
      }
    }
  }
  return out;
}
