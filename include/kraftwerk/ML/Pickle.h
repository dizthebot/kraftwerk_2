//===- Pickle.h - Python pickle decoder and static evaluator ----*- C++ -*-===//
//
// Decodes Python pickles (protocols 0-5) into opcodes and evaluates them
// statically: an abstract stack machine that builds a description of what
// loading the pickle would import, call and return. Nothing is executed.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_ML_PICKLE_H
#define KRAFTWERK_ML_PICKLE_H

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/STLFunctionalExtras.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace kraftwerk::ml {

enum class Severity : uint8_t { Info, Warning, Error };
const char *severityName(Severity s);

/// A problem with the file: where (file offset), how bad and why.
struct Finding {
  uint64_t offset = 0;
  Severity severity = Severity::Warning;
  std::string message;
};

//===----------------------------------------------------------------------===//
// Decoding
//===----------------------------------------------------------------------===//

/// How an opcode's argument is encoded (pickletools' ArgumentDescriptors).
enum class ArgKind : uint8_t {
  None,
  UInt1, UInt2, UInt4, UInt8, Int4,
  DecimalShort, // "123\n" ("00"/"01" are False/True)
  DecimalLong,  // "123L\n"
  FloatNl,      // "1.5\n"
  Float8,       // big-endian double
  Long1, Long4, // little-endian two's complement
  StringNl,     // 'repr-quoted'\n, escapes undone, latin-1
  StringNlNoEscape,     // escapes undone, utf-8
  StringNlNoEscapePair, // two of them: "module name"
  String1, String4,     // latin-1
  Bytes1, Bytes4, Bytes8, ByteArray8,
  UnicodeNl,            // raw-unicode-escape
  Unicode1, Unicode4, Unicode8, // utf-8 (surrogatepass)
};

/// The decoded argument of one opcode.
struct PickleArg {
  enum class Type : uint8_t { None, Bool, Int, BigInt, Float, Str, Bytes };
  Type type = Type::None;
  int64_t i = 0;
  double f = 0;
  /// Str: WTF-8 text (lone surrogates kept); Bytes: raw bytes; BigInt:
  /// decimal digits with an optional '-'.
  std::string s;
  /// The second string of a GLOBAL/INST pair.
  std::string s2;
};

struct PickleOp {
  uint64_t offset = 0; ///< File offset of the opcode byte.
  uint32_t size = 1;   ///< Opcode plus argument bytes.
  uint8_t code = 0;
  PickleArg arg;
};

/// Static facts about an opcode.
struct OpcodeInfo {
  uint8_t code;
  const char *name;
  ArgKind arg;
  uint8_t protocol;
};
/// nullptr for a byte that is no opcode.
const OpcodeInfo *opcodeInfo(uint8_t code);
const char *opcodeName(uint8_t code);
/// GLOBAL, STACK_GLOBAL, INST, OBJ, REDUCE, BUILD, NEWOBJ(_EX), EXT*, PERSID.
bool isDangerousOpcode(uint8_t code);

/// One pickle stream (from its first opcode to STOP, or to where decoding
/// had to stop).
struct DecodedPickle {
  uint64_t begin = 0, end = 0; ///< File offsets [begin, end).
  std::vector<PickleOp> ops;
  std::vector<Finding> findings;
  bool hasStop = false;
  /// False when decoding stopped early (unknown opcode, truncated argument).
  bool complete = false;
  int declaredProtocol = -1; ///< PROTO argument; -1 without PROTO.
  int highestProtocol = 0;   ///< Highest protocol among the opcodes.
};

/// Called after each BUILD with the opcodes so far and the position of the
/// next opcode in `data`; returns where decoding continues (joblib writes
/// raw array bytes into the stream right after a NumpyArrayWrapper's BUILD).
using BuildHook = llvm::function_ref<uint64_t(const DecodedPickle &sofar,
                                              uint64_t nextPos)>;

/// Decodes one pickle starting at `data[start]`. `fileBias` is added to
/// every offset (the position of `data` in the file).
DecodedPickle decodePickle(llvm::ArrayRef<uint8_t> data, uint64_t start,
                           uint64_t fileBias = 0,
                           BuildHook afterBuild = nullptr);

/// True if `data[start]` plausibly begins a pickle (PROTO with a known
/// protocol, or a protocol 0/1 opcode that can start one).
bool looksLikePickle(llvm::ArrayRef<uint8_t> data, uint64_t start);

/// The argument in a canonical form used to cross-check against Python's
/// pickletools: ints in decimal, True/False, floats as "f:" + the 16 hex
/// digits of the IEEE double, str JSON-escaped (ensure_ascii), bytes as
/// "b:" + hex; empty for no argument.
std::string canonicalArg(const PickleArg &a);
/// The argument as Python would print it (repr), truncated to `maxLen`.
std::string displayArg(const PickleArg &a, size_t maxLen = 120);

/// Python repr of a str given as WTF-8, and of bytes.
std::string pyStrRepr(llvm::StringRef wtf8, size_t maxLen = 0);
std::string pyBytesRepr(llvm::StringRef bytes, size_t maxLen = 0,
                        llvm::StringRef prefix = "b");

//===----------------------------------------------------------------------===//
// Static evaluation
//===----------------------------------------------------------------------===//

struct Value;
using ValueRef = std::shared_ptr<Value>;

struct Value {
  enum class Kind : uint8_t {
    None, Bool, Int, BigInt, Float, Str, Bytes, ByteArray,
    Tuple, List, Dict, Set, FrozenSet,
    Global,        ///< An imported object: module.name.
    Module,        ///< A module object (from __import__/import_module).
    Call,          ///< The result of calling `callee`.
    PersistentRef, ///< persistent_load(pid).
    Ext,           ///< copyreg extension registry entry (EXT1/2/4).
    Buffer,        ///< An out-of-band buffer (NEXT_BUFFER).
    Unknown,
  };
  /// How a Call came about.
  enum class CallHow : uint8_t { Reduce, NewObj, NewObjEx, Obj, Inst };

  Kind kind = Kind::Unknown;
  int64_t i = 0;
  double f = 0;
  /// Str (WTF-8), Bytes/ByteArray (raw), BigInt (decimal), Unknown (why).
  std::string s;
  /// Tuple/List/Set/FrozenSet elements; Dict keys and values alternating.
  std::vector<ValueRef> items;

  /// Global, Module: the (normalized) names; `name` may be dotted.
  std::string module, name;
  /// A Global whose name was computed (getattr folding): the call it came
  /// from, for the reason chain.
  ValueRef via;
  /// False for a STACK_GLOBAL whose names were not constant strings.
  bool resolved = true;

  /// Call: callee, positional arguments (a Tuple, or whatever REDUCE
  /// found) and NEWOBJ_EX keyword arguments.
  ValueRef callee, args, kwargs;
  CallHow how = CallHow::Reduce;
  /// A call whose result is known statically (getattr on a module,
  /// operator.add of strings, base64 decoding, ...).
  ValueRef folded;
  /// Effects applied to a non-container object after it was made.
  std::vector<ValueRef> buildStates;                           // BUILD
  std::vector<ValueRef> appended;                              // APPEND(S)
  std::vector<std::pair<ValueRef, ValueRef>> setItems;         // SETITEM(S)
  std::vector<ValueRef> addedItems;                            // ADDITEMS

  /// PersistentRef: the persistent id; Ext: code in `i`.
  ValueRef pid;

  uint64_t offset = 0; ///< File offset of the opcode that made it.
  int memoSlot = -1;   ///< First memo slot it was stored in.
  bool reachable = false; ///< Reachable from the loaded object.
};

/// One import (GLOBAL, STACK_GLOBAL, INST, EXT or a folded getattr).
struct ImportSite {
  std::string module, name; ///< Normalized; empty if not resolved.
  uint64_t offset = 0;
  ValueRef global;          ///< The Global value.
};

/// Owns every value of an evaluation. Values point at each other with
/// shared_ptr (cycles through the memo, nesting a million deep); the arena
/// unlinks them before releasing so neither leaks nor recurses.
struct ValueArena {
  std::vector<ValueRef> all;
  ~ValueArena();
};

struct Evaluation {
  std::shared_ptr<ValueArena> arena;
  /// What the load returns (the value STOP pops); null without STOP.
  ValueRef result;
  /// Every call in the order the load makes them (REDUCE, NEWOBJ, OBJ,
  /// INST, and BUILD on an object with __setstate__ is not a separate call).
  std::vector<ValueRef> calls;
  std::vector<ImportSite> imports;
  /// Per opcode: stack depth after it (values above the topmost mark,
  /// plus everything below) and the value it pushed (or null).
  std::vector<int> depthAfter;
  std::vector<ValueRef> pushed;
  /// BUILDs applied to imported objects (attribute writes on classes or
  /// modules): offsets.
  std::vector<uint64_t> buildOnGlobal;
  /// Every BUILD: its offset and the object it applied a state to.
  std::vector<std::pair<uint64_t, ValueRef>> builds;
  std::vector<Finding> findings;
  /// Memo slots and their values at the end.
  std::vector<std::pair<uint64_t, ValueRef>> memo;
};

Evaluation evaluatePickle(const DecodedPickle &p);

/// Python 2 module names as Python 3's unpickler maps them
/// (`__builtin__` -> `builtins`, `copy_reg` -> `copyreg`, ...).
std::string normalizeModule(llvm::StringRef module);

//===----------------------------------------------------------------------===//
// Verdicts
//===----------------------------------------------------------------------===//

enum class Verdict : uint8_t { Allowed, Unknown, Dangerous };
const char *verdictName(Verdict v);

/// Classifies an imported callable (`module` normalized, `name` possibly
/// dotted). `why` gets a short reason for Dangerous/Allowed.
Verdict classifyGlobal(llvm::StringRef module, llvm::StringRef name,
                       std::string *why = nullptr);
/// Whether torch.load(weights_only=True) accepts this global (its default
/// allowed set, without torch.serialization.add_safe_globals).
bool weightsOnlyAllows(llvm::StringRef module, llvm::StringRef name);

/// One imported or called name with what the load does with it.
struct CalleeReport {
  std::string name;   ///< "os.system", "<unresolved>", "<extension 7>".
  Verdict verdict = Verdict::Unknown;
  std::string why;
  unsigned imports = 0, calls = 0;
  bool weightsOnly = false;
  /// Offsets of the calls (or of the imports, if never called).
  std::vector<uint64_t> offsets;
  /// The first calls' arguments as Python expressions.
  std::vector<std::string> argSamples;
  /// A call whose result the loaded object does not reach (a payload run
  /// for its effect).
  bool resultDiscarded = false;
  /// Computed name: how it was reached (`builtins.getattr(...)`).
  std::string via;
};

struct PickleReport {
  Verdict verdict = Verdict::Allowed;
  /// Worst first, then by first offset.
  std::vector<CalleeReport> callees;
  /// Findings that decide the verdict without a callee (BUILD on an
  /// imported object, calls of values that are no import, ...).
  std::vector<Finding> reasons;
  bool weightsOnlyLoads = true;
  std::string weightsOnlyReject; ///< The first thing it would reject.
};

PickleReport analyzePickle(const DecodedPickle &p, const Evaluation &e);

/// The fully qualified name of a Global value ("os.system"), or
/// "<unresolved>".
std::string globalName(const Value &g);
/// The callee of a call as a Global, following folding (null if the callee
/// is not a resolved global).
const Value *calleeGlobal(const Value &call);

//===----------------------------------------------------------------------===//
// Printing
//===----------------------------------------------------------------------===//

struct PrintOptions {
  size_t maxString = 200;    ///< Longer strings and bytes are cut.
  size_t maxItems = 64;      ///< Longer containers are cut.
  bool foldTensors = true;   ///< torch/numpy rebuilds as tensor(...).
  /// Output budget in characters (memo sharing can describe exponentially
  /// large trees); past it values print as "...".
  size_t maxTotal = 1 << 20;
};

/// Opcode listing: offset, opcode, argument, stack depth after it.
void printDisassembly(const DecodedPickle &p, const Evaluation *e,
                      llvm::raw_ostream &os);
/// "OFFSET NAME CANONICAL-ARG" per opcode (for pickletools cross-checks).
void printCanonicalOps(const DecodedPickle &p, llvm::raw_ostream &os);
/// Pseudo-Python: one statement per call that matters, then
/// `result = ...`.
void printPseudoPython(const Evaluation &e, llvm::raw_ostream &os,
                       const PrintOptions &opts = {});
/// One value as a Python-like expression.
std::string valueExpr(const Value &v, const PrintOptions &opts = {});

} // namespace kraftwerk::ml

#endif
