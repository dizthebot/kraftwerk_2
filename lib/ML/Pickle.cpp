//===- Pickle.cpp - Python pickle decoder ---------------------------------===//
//
// Decodes pickle opcodes and their arguments exactly as Python's pickletools
// reads them (same offsets, same argument values), and prints listings.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/ML/Pickle.h"

#include "llvm/ADT/APInt.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/FormatVariadic.h"

#include <cmath>
#include <cstdlib>
#include <cstring>
#include <set>

using namespace llvm;

namespace kraftwerk::ml {

const char *severityName(Severity s) {
  switch (s) {
  case Severity::Info:
    return "info";
  case Severity::Warning:
    return "warning";
  case Severity::Error:
    return "error";
  }
  return "?";
}

//===----------------------------------------------------------------------===//
// Opcode table
//===----------------------------------------------------------------------===//

namespace {
constexpr OpcodeInfo kOpcodes[] = {
    // Protocol 0.
    {'(', "MARK", ArgKind::None, 0},
    {'.', "STOP", ArgKind::None, 0},
    {'0', "POP", ArgKind::None, 0},
    {'1', "POP_MARK", ArgKind::None, 1},
    {'2', "DUP", ArgKind::None, 0},
    {'F', "FLOAT", ArgKind::FloatNl, 0},
    {'I', "INT", ArgKind::DecimalShort, 0},
    {'J', "BININT", ArgKind::Int4, 1},
    {'K', "BININT1", ArgKind::UInt1, 1},
    {'M', "BININT2", ArgKind::UInt2, 1},
    {'L', "LONG", ArgKind::DecimalLong, 0},
    {'N', "NONE", ArgKind::None, 0},
    {'P', "PERSID", ArgKind::StringNlNoEscape, 0},
    {'Q', "BINPERSID", ArgKind::None, 1},
    {'R', "REDUCE", ArgKind::None, 0},
    {'S', "STRING", ArgKind::StringNl, 0},
    {'T', "BINSTRING", ArgKind::String4, 1},
    {'U', "SHORT_BINSTRING", ArgKind::String1, 1},
    {'V', "UNICODE", ArgKind::UnicodeNl, 0},
    {'X', "BINUNICODE", ArgKind::Unicode4, 1},
    {'a', "APPEND", ArgKind::None, 0},
    {'b', "BUILD", ArgKind::None, 0},
    {'c', "GLOBAL", ArgKind::StringNlNoEscapePair, 0},
    {'d', "DICT", ArgKind::None, 0},
    {'}', "EMPTY_DICT", ArgKind::None, 1},
    {'e', "APPENDS", ArgKind::None, 1},
    {'g', "GET", ArgKind::DecimalShort, 0},
    {'h', "BINGET", ArgKind::UInt1, 1},
    {'i', "INST", ArgKind::StringNlNoEscapePair, 0},
    {'j', "LONG_BINGET", ArgKind::UInt4, 1},
    {'l', "LIST", ArgKind::None, 0},
    {']', "EMPTY_LIST", ArgKind::None, 1},
    {'o', "OBJ", ArgKind::None, 1},
    {'p', "PUT", ArgKind::DecimalShort, 0},
    {'q', "BINPUT", ArgKind::UInt1, 1},
    {'r', "LONG_BINPUT", ArgKind::UInt4, 1},
    {'s', "SETITEM", ArgKind::None, 0},
    {'t', "TUPLE", ArgKind::None, 0},
    {')', "EMPTY_TUPLE", ArgKind::None, 1},
    {'u', "SETITEMS", ArgKind::None, 1},
    {'G', "BINFLOAT", ArgKind::Float8, 1},
    // Protocol 2.
    {0x80, "PROTO", ArgKind::UInt1, 2},
    {0x81, "NEWOBJ", ArgKind::None, 2},
    {0x82, "EXT1", ArgKind::UInt1, 2},
    {0x83, "EXT2", ArgKind::UInt2, 2},
    {0x84, "EXT4", ArgKind::Int4, 2},
    {0x85, "TUPLE1", ArgKind::None, 2},
    {0x86, "TUPLE2", ArgKind::None, 2},
    {0x87, "TUPLE3", ArgKind::None, 2},
    {0x88, "NEWTRUE", ArgKind::None, 2},
    {0x89, "NEWFALSE", ArgKind::None, 2},
    {0x8a, "LONG1", ArgKind::Long1, 2},
    {0x8b, "LONG4", ArgKind::Long4, 2},
    // Protocol 3.
    {'B', "BINBYTES", ArgKind::Bytes4, 3},
    {'C', "SHORT_BINBYTES", ArgKind::Bytes1, 3},
    // Protocol 4.
    {0x8c, "SHORT_BINUNICODE", ArgKind::Unicode1, 4},
    {0x8d, "BINUNICODE8", ArgKind::Unicode8, 4},
    {0x8e, "BINBYTES8", ArgKind::Bytes8, 4},
    {0x8f, "EMPTY_SET", ArgKind::None, 4},
    {0x90, "ADDITEMS", ArgKind::None, 4},
    {0x91, "FROZENSET", ArgKind::None, 4},
    {0x92, "NEWOBJ_EX", ArgKind::None, 4},
    {0x93, "STACK_GLOBAL", ArgKind::None, 4},
    {0x94, "MEMOIZE", ArgKind::None, 4},
    {0x95, "FRAME", ArgKind::UInt8, 4},
    // Protocol 5.
    {0x96, "BYTEARRAY8", ArgKind::ByteArray8, 5},
    {0x97, "NEXT_BUFFER", ArgKind::None, 5},
    {0x98, "READONLY_BUFFER", ArgKind::None, 5},
};

struct OpcodeTable {
  const OpcodeInfo *byCode[256] = {};
  OpcodeTable() {
    for (const OpcodeInfo &i : kOpcodes)
      byCode[i.code] = &i;
  }
};
const OpcodeTable &table() {
  static const OpcodeTable t;
  return t;
}
} // namespace

const OpcodeInfo *opcodeInfo(uint8_t code) { return table().byCode[code]; }

const char *opcodeName(uint8_t code) {
  const OpcodeInfo *i = opcodeInfo(code);
  return i ? i->name : "<unknown>";
}

bool isDangerousOpcode(uint8_t code) {
  switch (code) {
  case 'c': case 0x93: case 'i': case 'o': case 'R': case 'b':
  case 0x81: case 0x92: case 0x82: case 0x83: case 0x84:
  case 'P': case 'Q':
    return true;
  default:
    return false;
  }
}

//===----------------------------------------------------------------------===//
// Text helpers
//===----------------------------------------------------------------------===//

namespace {

void appendWtf8(std::string &out, uint32_t cp) {
  if (cp < 0x80) {
    out.push_back(char(cp));
  } else if (cp < 0x800) {
    out.push_back(char(0xC0 | (cp >> 6)));
    out.push_back(char(0x80 | (cp & 0x3F)));
  } else if (cp < 0x10000) {
    out.push_back(char(0xE0 | (cp >> 12)));
    out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(char(0x80 | (cp & 0x3F)));
  } else {
    out.push_back(char(0xF0 | (cp >> 18)));
    out.push_back(char(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(char(0x80 | (cp & 0x3F)));
  }
}

/// Decodes UTF-8 with surrogates allowed (Python's 'surrogatepass').
/// Returns false on invalid input; `cps` then holds U+FFFD for bad bytes.
bool decodeWtf8(StringRef s, std::vector<uint32_t> &cps) {
  bool ok = true;
  size_t i = 0, n = s.size();
  auto cont = [&](size_t k) {
    return k < n && (uint8_t(s[k]) & 0xC0) == 0x80;
  };
  while (i < n) {
    uint8_t c = s[i];
    if (c < 0x80) {
      cps.push_back(c);
      ++i;
      continue;
    }
    uint32_t cp = 0;
    unsigned len = 0;
    uint32_t min = 0;
    if ((c & 0xE0) == 0xC0) {
      len = 2, cp = c & 0x1F, min = 0x80;
    } else if ((c & 0xF0) == 0xE0) {
      len = 3, cp = c & 0x0F, min = 0x800;
    } else if ((c & 0xF8) == 0xF0) {
      len = 4, cp = c & 0x07, min = 0x10000;
    }
    bool good = len != 0;
    for (unsigned k = 1; good && k < len; ++k) {
      if (!cont(i + k))
        good = false;
      else
        cp = (cp << 6) | (uint8_t(s[i + k]) & 0x3F);
    }
    if (good && (cp < min || cp > 0x10FFFF))
      good = false;
    if (!good) {
      ok = false;
      cps.push_back(0xFFFD);
      ++i;
      continue;
    }
    cps.push_back(cp);
    i += len;
  }
  return ok;
}

std::string latin1ToWtf8(StringRef bytes) {
  std::string out;
  out.reserve(bytes.size());
  for (char c : bytes)
    appendWtf8(out, uint8_t(c));
  return out;
}

int hexVal(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

/// codecs.escape_decode: Python bytes-literal escapes.
std::string escapeDecode(StringRef s) {
  std::string out;
  for (size_t i = 0; i < s.size(); ++i) {
    char c = s[i];
    if (c != '\\' || i + 1 >= s.size()) {
      out.push_back(c);
      continue;
    }
    char e = s[++i];
    switch (e) {
    case '\n':
      break;
    case '\\': out.push_back('\\'); break;
    case '\'': out.push_back('\''); break;
    case '"': out.push_back('"'); break;
    case 'a': out.push_back('\a'); break;
    case 'b': out.push_back('\b'); break;
    case 'f': out.push_back('\f'); break;
    case 'n': out.push_back('\n'); break;
    case 'r': out.push_back('\r'); break;
    case 't': out.push_back('\t'); break;
    case 'v': out.push_back('\v'); break;
    case 'x':
      if (i + 2 < s.size() && hexVal(s[i + 1]) >= 0 &&
          hexVal(s[i + 2]) >= 0) {
        out.push_back(char(hexVal(s[i + 1]) * 16 + hexVal(s[i + 2])));
        i += 2;
      } else {
        out += "\\x";
      }
      break;
    default:
      if (e >= '0' && e <= '7') {
        unsigned v = e - '0';
        for (int k = 0; k < 2 && i + 1 < s.size() && s[i + 1] >= '0' &&
                        s[i + 1] <= '7';
             ++k)
          v = v * 8 + (s[++i] - '0');
        out.push_back(char(v & 0xFF));
      } else {
        out.push_back('\\');
        out.push_back(e);
      }
    }
  }
  return out;
}

/// raw-unicode-escape: \uXXXX and \UXXXXXXXX, every other byte latin-1.
std::string rawUnicodeEscapeDecode(StringRef s, bool &ok) {
  std::string out;
  ok = true;
  for (size_t i = 0; i < s.size(); ++i) {
    char c = s[i];
    if (c == '\\' && i + 1 < s.size() && (s[i + 1] == 'u' || s[i + 1] == 'U')) {
      unsigned digits = s[i + 1] == 'u' ? 4 : 8;
      if (i + 1 + digits < s.size()) {
        uint32_t cp = 0;
        bool good = true;
        for (unsigned k = 0; good && k < digits; ++k) {
          int h = hexVal(s[i + 2 + k]);
          if (h < 0)
            good = false;
          else
            cp = cp * 16 + h;
        }
        if (good && cp <= 0x10FFFF) {
          appendWtf8(out, cp);
          i += 1 + digits;
          continue;
        }
      }
      ok = false;
    }
    appendWtf8(out, uint8_t(c));
  }
  return out;
}

/// Parses a Python int() literal (decimal, optional sign, surrounding
/// whitespace, underscores between digits). Returns false if invalid.
bool parsePyInt(StringRef text, PickleArg &arg) {
  StringRef t = text.trim(" \t\r\v\f");
  bool neg = false;
  if (!t.empty() && (t[0] == '+' || t[0] == '-')) {
    neg = t[0] == '-';
    t = t.drop_front();
  }
  if (t.empty())
    return false;
  std::string digits;
  for (size_t i = 0; i < t.size(); ++i) {
    char c = t[i];
    if (c == '_' && i > 0 && i + 1 < t.size() && isDigit(t[i - 1]) &&
        isDigit(t[i + 1]))
      continue;
    if (!isDigit(c))
      return false;
    digits.push_back(c);
  }
  // Leading zeros are allowed only for zero itself in Python 3 source, but
  // int() accepts them.
  size_t nz = digits.find_first_not_of('0');
  digits = nz == std::string::npos ? "0" : digits.substr(nz);
  APInt v(std::max<unsigned>(64, digits.size() * 4 + 8), digits, 10);
  if (neg)
    v.negate();
  if (v.isSignedIntN(64)) {
    arg.type = PickleArg::Type::Int;
    arg.i = v.getSExtValue();
  } else {
    arg.type = PickleArg::Type::BigInt;
    arg.s = (neg ? "-" : "") + digits;
  }
  return true;
}

/// Little-endian two's complement (pickle's encode_long).
void decodeLong(ArrayRef<uint8_t> b, PickleArg &arg) {
  if (b.empty()) {
    arg.type = PickleArg::Type::Int;
    arg.i = 0;
    return;
  }
  if (b.size() <= 8) {
    uint64_t v = 0;
    for (size_t k = 0; k < b.size(); ++k)
      v |= uint64_t(b[k]) << (8 * k);
    if (b.size() < 8 && (b.back() & 0x80))
      v |= ~uint64_t(0) << (8 * b.size());
    arg.type = PickleArg::Type::Int;
    arg.i = int64_t(v);
    return;
  }
  unsigned bits = b.size() * 8;
  std::vector<uint64_t> words((b.size() + 7) / 8, 0);
  for (size_t k = 0; k < b.size(); ++k)
    words[k / 8] |= uint64_t(b[k]) << (8 * (k % 8));
  APInt v(bits, words);
  if (v.isSignedIntN(64)) {
    arg.type = PickleArg::Type::Int;
    arg.i = v.getSExtValue();
    return;
  }
  SmallString<64> str;
  v.toString(str, 10, /*Signed=*/true);
  arg.type = PickleArg::Type::BigInt;
  arg.s = std::string(str);
}

} // namespace

std::string pyStrRepr(StringRef wtf8, size_t maxLen) {
  std::vector<uint32_t> cps;
  decodeWtf8(wtf8, cps);
  bool hasSingle = false, hasDouble = false;
  for (uint32_t c : cps) {
    hasSingle |= c == '\'';
    hasDouble |= c == '"';
  }
  char q = hasSingle && !hasDouble ? '"' : '\'';
  std::string out(1, q);
  size_t shown = 0;
  for (uint32_t c : cps) {
    if (maxLen && shown >= maxLen) {
      out += "...";
      break;
    }
    ++shown;
    if (c == uint32_t(q) || c == '\\') {
      out.push_back('\\');
      out.push_back(char(c));
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else if (c == '\t') {
      out += "\\t";
    } else if (c < 0x20 || c == 0x7F) {
      out += formatv("\\x{0:x-2}", c).str();
    } else if (c < 0x7F) {
      out.push_back(char(c));
    } else if (c < 0xA0 || (c >= 0xD800 && c <= 0xDFFF) || c == 0xAD) {
      // Non-printable in Python's sense (a subset: C1 controls, surrogates).
      if (c <= 0xFF)
        out += formatv("\\x{0:x-2}", c).str();
      else
        out += formatv("\\u{0:x-4}", c).str();
    } else {
      appendWtf8(out, c);
    }
  }
  out.push_back(q);
  return out;
}

std::string pyBytesRepr(StringRef bytes, size_t maxLen, StringRef prefix) {
  bool hasSingle = bytes.contains('\''), hasDouble = bytes.contains('"');
  char q = hasSingle && !hasDouble ? '"' : '\'';
  std::string out = prefix.str();
  out.push_back(q);
  size_t shown = 0;
  for (char ch : bytes) {
    if (maxLen && shown >= maxLen) {
      out += "...";
      break;
    }
    ++shown;
    uint8_t c = ch;
    if (c == uint8_t(q) || c == '\\') {
      out.push_back('\\');
      out.push_back(char(c));
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else if (c == '\t') {
      out += "\\t";
    } else if (c < 0x20 || c >= 0x7F) {
      out += formatv("\\x{0:x-2}", unsigned(c)).str();
    } else {
      out.push_back(char(c));
    }
  }
  out.push_back(q);
  return out;
}

std::string canonicalArg(const PickleArg &a) {
  switch (a.type) {
  case PickleArg::Type::None:
    return "";
  case PickleArg::Type::Bool:
    return a.i ? "True" : "False";
  case PickleArg::Type::Int:
    return std::to_string(a.i);
  case PickleArg::Type::BigInt:
    return a.s;
  case PickleArg::Type::Float: {
    uint64_t bits;
    std::memcpy(&bits, &a.f, 8);
    return formatv("f:{0:x-16}", bits).str();
  }
  case PickleArg::Type::Bytes:
    return "b:" + toHex(a.s, /*LowerCase=*/true);
  case PickleArg::Type::Str: {
    std::vector<uint32_t> cps;
    decodeWtf8(a.s, cps);
    std::string out = "\"";
    auto u = [&](uint32_t v) { out += formatv("\\u{0:x-4}", v).str(); };
    for (uint32_t c : cps) {
      switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      default:
        if (c < 0x20 || (c >= 0x7F && c < 0x10000)) {
          u(c);
        } else if (c >= 0x10000) {
          uint32_t v = c - 0x10000;
          u(0xD800 + (v >> 10));
          u(0xDC00 + (v & 0x3FF));
        } else {
          out.push_back(char(c));
        }
      }
    }
    out += "\"";
    return out;
  }
  }
  return "";
}

std::string displayArg(const PickleArg &a, size_t maxLen) {
  switch (a.type) {
  case PickleArg::Type::None:
    return "";
  case PickleArg::Type::Bool:
    return a.i ? "True" : "False";
  case PickleArg::Type::Int:
    return std::to_string(a.i);
  case PickleArg::Type::BigInt:
    return a.s;
  case PickleArg::Type::Float: {
    if (std::isnan(a.f))
      return "nan";
    if (std::isinf(a.f))
      return a.f < 0 ? "-inf" : "inf";
    char buf[64];
    snprintf(buf, sizeof buf, "%.17g", a.f);
    // Shortest form that round-trips.
    for (int prec = 1; prec <= 17; ++prec) {
      char t[64];
      snprintf(t, sizeof t, "%.*g", prec, a.f);
      if (std::strtod(t, nullptr) == a.f) {
        std::memcpy(buf, t, sizeof t);
        break;
      }
    }
    std::string s = buf;
    if (s.find_first_of(".eni") == std::string::npos)
      s += ".0";
    return s;
  }
  case PickleArg::Type::Bytes:
    return pyBytesRepr(a.s, maxLen);
  case PickleArg::Type::Str:
    if (!a.s2.empty())
      return a.s + " " + a.s2;
    return pyStrRepr(a.s, maxLen);
  }
  return "";
}

//===----------------------------------------------------------------------===//
// Decoder
//===----------------------------------------------------------------------===//

bool looksLikePickle(ArrayRef<uint8_t> data, uint64_t start) {
  if (start >= data.size())
    return false;
  uint8_t c = data[start];
  if (c == 0x80)
    return start + 1 < data.size() && data[start + 1] <= 5;
  // Protocol 0/1 pickles start with a value-making opcode.
  switch (c) {
  case '(': case ']': case '}': case ')': case 'c': case 'N': case 'I':
  case 'J': case 'K': case 'M': case 'S': case 'U': case 'T': case 'V':
  case 'X': case 'F': case 'G': case 'L': case 'd': case 'l': case 'P':
    return true;
  default:
    return false;
  }
}

DecodedPickle decodePickle(ArrayRef<uint8_t> data, uint64_t start,
                           uint64_t fileBias, BuildHook afterBuild) {
  DecodedPickle p;
  p.begin = start + fileBias;
  uint64_t pos = start;
  const uint64_t n = data.size();
  // Current frame [frameBegin, frameEnd) when inside one.
  bool inFrame = false;
  uint64_t frameEnd = 0;
  auto finding = [&](uint64_t off, Severity sev, std::string msg) {
    p.findings.push_back({off + fileBias, sev, std::move(msg)});
  };

  while (true) {
    if (pos >= n) {
      finding(pos, Severity::Error,
              "pickle ends without STOP (truncated stream)");
      break;
    }
    uint8_t code = data[pos];
    const OpcodeInfo *info = opcodeInfo(code);
    if (!info) {
      finding(pos, Severity::Error,
              formatv("unknown opcode byte 0x{0:x-2}: decoding stops here",
                      unsigned(code))
                  .str());
      break;
    }
    PickleOp op;
    op.offset = pos + fileBias;
    op.code = code;
    uint64_t q = pos + 1;
    bool truncated = false;
    std::string bad; // argument problem (not fatal)

    auto need = [&](uint64_t k) {
      if (k > n - q) {
        truncated = true;
        return false;
      }
      return true;
    };
    auto readLE = [&](unsigned k) {
      uint64_t v = 0;
      for (unsigned b = 0; b < k; ++b)
        v |= uint64_t(data[q + b]) << (8 * b);
      q += k;
      return v;
    };
    auto readLine = [&](std::string &line) {
      uint64_t e = q;
      while (e < n && data[e] != '\n')
        ++e;
      if (e >= n) {
        truncated = true;
        return false;
      }
      line.assign(reinterpret_cast<const char *>(data.data() + q), e - q);
      q = e + 1;
      return true;
    };
    auto readCounted = [&](uint64_t len, std::string &out) {
      if (!need(len))
        return false;
      out.assign(reinterpret_cast<const char *>(data.data() + q), len);
      q += len;
      return true;
    };
    auto setUtf8 = [&](std::string raw) {
      std::vector<uint32_t> cps;
      if (!decodeWtf8(raw, cps)) {
        bad = "argument is not valid UTF-8";
        std::string fixed;
        for (uint32_t c : cps)
          appendWtf8(fixed, c);
        raw = fixed;
      }
      op.arg.type = PickleArg::Type::Str;
      op.arg.s = std::move(raw);
    };

    PickleArg &a = op.arg;
    switch (info->arg) {
    case ArgKind::None:
      break;
    case ArgKind::UInt1:
      if (need(1)) {
        a.type = PickleArg::Type::Int;
        a.i = int64_t(readLE(1));
      }
      break;
    case ArgKind::UInt2:
      if (need(2)) {
        a.type = PickleArg::Type::Int;
        a.i = int64_t(readLE(2));
      }
      break;
    case ArgKind::UInt4:
      if (need(4)) {
        a.type = PickleArg::Type::Int;
        a.i = int64_t(readLE(4));
      }
      break;
    case ArgKind::UInt8:
      if (need(8)) {
        uint64_t v = readLE(8);
        if (v > uint64_t(INT64_MAX)) {
          a.type = PickleArg::Type::BigInt;
          a.s = std::to_string(v);
        } else {
          a.type = PickleArg::Type::Int;
          a.i = int64_t(v);
        }
      }
      break;
    case ArgKind::Int4:
      if (need(4)) {
        a.type = PickleArg::Type::Int;
        a.i = int64_t(int32_t(uint32_t(readLE(4))));
      }
      break;
    case ArgKind::DecimalShort:
    case ArgKind::DecimalLong: {
      std::string line;
      if (!readLine(line))
        break;
      if (info->arg == ArgKind::DecimalShort && (line == "00" || line == "01")) {
        a.type = PickleArg::Type::Bool;
        a.i = line == "01";
        break;
      }
      StringRef t = line;
      if (info->arg == ArgKind::DecimalLong && t.ends_with("L"))
        t = t.drop_back();
      if (!parsePyInt(t, a)) {
        bad = "invalid decimal literal " + pyStrRepr(line, 40);
        a.type = PickleArg::Type::Int;
        a.i = 0;
      }
      break;
    }
    case ArgKind::FloatNl: {
      std::string line;
      if (!readLine(line))
        break;
      std::string t = StringRef(line).trim().str();
      char *end = nullptr;
      a.type = PickleArg::Type::Float;
      a.f = std::strtod(t.c_str(), &end);
      if (t.empty() || end != t.c_str() + t.size())
        bad = "invalid float literal " + pyStrRepr(line, 40);
      break;
    }
    case ArgKind::Float8:
      if (need(8)) {
        uint64_t v = 0;
        for (unsigned b = 0; b < 8; ++b)
          v = (v << 8) | data[q + b];
        q += 8;
        a.type = PickleArg::Type::Float;
        std::memcpy(&a.f, &v, 8);
      }
      break;
    case ArgKind::Long1:
    case ArgKind::Long4: {
      unsigned k = info->arg == ArgKind::Long1 ? 1 : 4;
      if (!need(k))
        break;
      uint64_t len = readLE(k);
      if (k == 4 && int32_t(uint32_t(len)) < 0) {
        bad = "negative LONG4 length";
        truncated = true;
        break;
      }
      if (!need(len))
        break;
      decodeLong(data.slice(q, len), a);
      q += len;
      break;
    }
    case ArgKind::StringNl: {
      std::string line;
      if (!readLine(line))
        break;
      StringRef t = line;
      bool quoted = false;
      for (char qc : {'"', '\''}) {
        if (t.starts_with(StringRef(&qc, 1))) {
          if (t.size() >= 2 && t.ends_with(StringRef(&qc, 1))) {
            t = t.drop_front().drop_back();
            quoted = true;
          }
          break;
        }
      }
      if (!quoted)
        bad = "STRING argument is not quoted";
      a.type = PickleArg::Type::Str;
      a.s = latin1ToWtf8(escapeDecode(t));
      break;
    }
    case ArgKind::StringNlNoEscape: {
      std::string line;
      if (readLine(line))
        setUtf8(escapeDecode(line));
      break;
    }
    case ArgKind::StringNlNoEscapePair: {
      std::string l1, l2;
      if (readLine(l1) && readLine(l2)) {
        setUtf8(escapeDecode(l1));
        std::string first = a.s;
        setUtf8(escapeDecode(l2));
        a.s2 = a.s;
        a.s = first;
      }
      break;
    }
    case ArgKind::String1:
    case ArgKind::String4:
    case ArgKind::Bytes1:
    case ArgKind::Bytes4:
    case ArgKind::Bytes8:
    case ArgKind::ByteArray8:
    case ArgKind::Unicode1:
    case ArgKind::Unicode4:
    case ArgKind::Unicode8: {
      unsigned k = 1;
      if (info->arg == ArgKind::String4 || info->arg == ArgKind::Bytes4 ||
          info->arg == ArgKind::Unicode4)
        k = 4;
      else if (info->arg == ArgKind::Bytes8 ||
               info->arg == ArgKind::ByteArray8 ||
               info->arg == ArgKind::Unicode8)
        k = 8;
      if (!need(k))
        break;
      uint64_t len = readLE(k);
      if (info->arg == ArgKind::String4 && int32_t(uint32_t(len)) < 0) {
        bad = "negative BINSTRING length";
        truncated = true;
        break;
      }
      std::string raw;
      if (!readCounted(len, raw))
        break;
      if (info->arg == ArgKind::String1 || info->arg == ArgKind::String4) {
        a.type = PickleArg::Type::Str;
        a.s = latin1ToWtf8(raw);
      } else if (info->arg == ArgKind::Unicode1 ||
                 info->arg == ArgKind::Unicode4 ||
                 info->arg == ArgKind::Unicode8) {
        setUtf8(std::move(raw));
      } else {
        a.type = PickleArg::Type::Bytes;
        a.s = std::move(raw);
      }
      break;
    }
    case ArgKind::UnicodeNl: {
      std::string line;
      if (!readLine(line))
        break;
      bool ok;
      a.type = PickleArg::Type::Str;
      a.s = rawUnicodeEscapeDecode(line, ok);
      if (!ok)
        bad = "malformed \\u escape in UNICODE argument";
      break;
    }
    }

    if (truncated) {
      finding(pos, Severity::Error,
              formatv("{0}: argument runs past the end of the data{1}",
                      info->name, bad.empty() ? "" : " (" + bad + ")")
                  .str());
      break;
    }
    if (!bad.empty())
      finding(pos, Severity::Warning, std::string(info->name) + ": " + bad);

    op.size = uint32_t(std::min<uint64_t>(q - pos, UINT32_MAX));
    p.highestProtocol = std::max<int>(p.highestProtocol, info->protocol);

    // Framing (protocol 4): FRAME announces the length of the opcodes that
    // follow; Python reads the frame into a buffer and rejects opcodes that
    // cross its end and frames that start before the current one ends.
    if (inFrame && pos >= frameEnd)
      inFrame = false;
    if (inFrame && q > frameEnd && code != 0x95)
      finding(pos, Severity::Warning,
              formatv("{0} crosses the end of its frame (at 0x{1:x-}): "
                      "readers disagree on such streams",
                      info->name, frameEnd + fileBias)
                  .str());
    if (code == 0x95) {
      if (inFrame && pos < frameEnd)
        finding(pos, Severity::Warning,
                "FRAME starts before the current frame ends");
      uint64_t len = op.arg.type == PickleArg::Type::Int ? uint64_t(op.arg.i)
                                                         : UINT64_MAX;
      if (len > n - q)
        finding(pos, Severity::Warning,
                formatv("FRAME length {0} runs past the end of the data "
                        "({1} bytes left)",
                        op.arg.type == PickleArg::Type::Int
                            ? std::to_string(op.arg.i)
                            : op.arg.s,
                        n - q)
                    .str());
      inFrame = true;
      frameEnd = len > n - q ? n : q + len;
    }
    if (code == 0x80) {
      if (!p.ops.empty())
        finding(pos, Severity::Info, "PROTO after the first opcode");
      if (op.arg.i > 5)
        finding(pos, Severity::Error,
                formatv("unsupported pickle protocol {0}", op.arg.i).str());
      if (p.declaredProtocol < 0)
        p.declaredProtocol = int(op.arg.i);
    }

    p.ops.push_back(std::move(op));
    pos = q;
    if (code == 'b' && afterBuild) {
      uint64_t next = afterBuild(p, pos);
      if (next != pos) {
        // Raw bytes inside the stream are outside any frame.
        inFrame = false;
        pos = std::min<uint64_t>(next, n);
      }
    }
    if (code == '.') {
      p.hasStop = true;
      p.complete = true;
      if (inFrame && pos < frameEnd)
        finding(pos - 1, Severity::Warning,
                formatv("STOP before the end of its frame ({0} bytes of the "
                        "frame unread)",
                        frameEnd - pos)
                    .str());
      break;
    }
  }
  p.end = pos + fileBias;
  if (p.declaredProtocol >= 0 && p.highestProtocol > p.declaredProtocol)
    p.findings.push_back(
        {p.begin, Severity::Info,
         formatv("opcodes of protocol {0} in a protocol {1} pickle",
                 p.highestProtocol, p.declaredProtocol)
             .str()});
  return p;
}

//===----------------------------------------------------------------------===//
// Listings
//===----------------------------------------------------------------------===//

void printCanonicalOps(const DecodedPickle &p, raw_ostream &os) {
  for (const PickleOp &op : p.ops) {
    os << op.offset << " " << opcodeName(op.code);
    std::string arg;
    if (!op.arg.s2.empty()) {
      PickleArg pair = op.arg;
      pair.s = op.arg.s + " " + op.arg.s2;
      pair.s2.clear();
      arg = canonicalArg(pair);
    } else {
      arg = canonicalArg(op.arg);
    }
    if (!arg.empty())
      os << " " << arg;
    os << "\n";
  }
}

void printDisassembly(const DecodedPickle &p, const Evaluation *e,
                      raw_ostream &os) {
  // Memo keys, for MEMOIZE's implicit index.
  std::set<int64_t> memoKeys;
  for (size_t k = 0; k < p.ops.size(); ++k) {
    const PickleOp &op = p.ops[k];
    os << format_hex_no_prefix(op.offset, 8) << "  ";
    if (e && k < e->depthAfter.size())
      os << format_decimal(e->depthAfter[k], 3);
    else
      os << "   ";
    os << (isDangerousOpcode(op.code) ? " ! " : "   ");
    std::string arg = displayArg(op.arg);
    if (op.code == 0x94) {
      arg = formatv("(as {0})", memoKeys.size()).str();
      memoKeys.insert(int64_t(memoKeys.size()));
    } else if ((op.code == 'p' || op.code == 'q' || op.code == 'r') &&
               op.arg.type == PickleArg::Type::Int) {
      memoKeys.insert(op.arg.i);
    }
    if (arg.empty())
      os << opcodeName(op.code) << "\n";
    else
      os << left_justify(opcodeName(op.code), 17) << arg << "\n";
  }
}

} // namespace kraftwerk::ml
