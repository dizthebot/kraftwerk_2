//===- Session.h - A loaded binary for the UI and the agent ----*- C++ -*-===//
//
// One binary opened in kraftwerk-server: the image (replaced as a whole when
// the loader emulation runs, so lift jobs keep the snapshot they started
// with), user annotations saved next to the binary, and lazily built
// indexes (function extents, cross references, strings).
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_SESSION_H
#define KRAFTWERK_SERVICE_SESSION_H

#include "kraftwerk/Service/TypeLibrary.h"
#include "kraftwerk/Service/CDecl.h"
#include "kraftwerk/Service/DebugInfo.h"
#include "kraftwerk/Emu/LoaderEmulator.h"
#include "kraftwerk/Service/CallSummary.h"
#include "kraftwerk/Service/Disassembler.h"
#include "kraftwerk/Service/FunctionDiscovery.h"
#include "kraftwerk/Service/PseudoC.h"
#include "kraftwerk/Service/Rtti.h"
#include "kraftwerk/Support/BinaryImage.h"

#include "llvm/Support/Error.h"

#include <map>
#include <set>
#include <memory>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

struct sqlite3;

namespace kraftwerk::service {

struct FunctionInfo {
  uint64_t addr = 0;
  uint64_t size = 0;          // extent from the recursive-descent walk
  unsigned instructions = 0;
  std::string name;           // user name, symbol or sub_ADDR
  std::vector<std::string> tags; // detected features (aes, sha256, rc4, vm, ...)
};

struct StringRefInfo {
  uint64_t addr = 0;
  std::string text; // UTF-8 (wide strings converted)
  bool wide = false; // UTF-16LE
  uint32_t bytes = 0; // its size in the image without the terminator (0: text's)
  uint64_t size() const { return bytes ? bytes : (wide ? 2 : 1) * text.size(); }
};

/// At most `n` bytes of UTF-8 text, not cutting a character.
inline std::string utf8Prefix(const std::string &s, size_t n) {
  if (s.size() <= n)
    return s;
  while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xc0) == 0x80)
    --n;
  return s.substr(0, n);
}

enum class XrefKind { Call, Jump, Data };
struct Xref {
  uint64_t from = 0;      // instruction address
  uint64_t function = 0;  // function containing it
  XrefKind kind = XrefKind::Call;
  bool table = false;     // the jump of a jump table, to one of its cases
  bool indirect = false;  // a resolved indirect call/jump (a candidate target)
};

/// A store to a statically-known address or into a table at one: the dual of
/// an xref, for finding what a callback / ops-pointer slot (filled at run
/// time) is written with.
struct StoreXref {
  uint64_t from = 0;      // the store instruction
  uint64_t function = 0;  // function containing it
  std::vector<uint64_t> values; // the code addresses it may write; empty: none known
  unsigned width = 0;     // bytes stored
  bool indexed = false;   // to an unknown element of the table at the address
};

/// A function an indirect call may reach (Session::indirectTargets).
struct IndirectTarget {
  uint64_t addr = 0;
  bool indexed = false; // the call or the store goes to a table's unknown element
};

/// A recognised GlobalPlatform TA entry point (Session::findGPEntries).
struct GPEntry {
  uint64_t addr = 0;
  const char *role = "";  // "TA_InvokeCommandEntryPoint", ...
  unsigned score = 0;     // recogniser confidence
  bool known = false;     // was already a discovered function
};

class Session {
public:
  static llvm::Expected<std::unique_ptr<Session>> open(const std::string &path);

  const std::string &path() const { return filePath; }
  bool isPE() const { return pe; }
  bool isAArch64() const {
    auto img = image();
    return img && img->arch() == BinaryImage::Arch::AArch64;
  }
  bool isX86_32() const {
    auto img = image();
    return img && img->arch() == BinaryImage::Arch::X86_32;
  }
  /// The type library for the binary's platform and architecture
  /// ("windows-x64", "linux-x86", "macos-arm64"; see TypeLibrary::get).
  std::string typeLibraryName() const {
    auto img = image();
    return img ? service::typeLibraryName(*img) : std::string(pe ? "windows-x64" : "linux-x64");
  }
  /// The binary's calling convention: AAPCS64 for AArch64, EBPF for eBPF,
  /// cdecl for i386, Win64 for PE, SysV otherwise; and its name.
  x86::Convention defaultConvention() const {
    auto img = image();
    if (img && img->arch() == BinaryImage::Arch::ARM)
      return img->armHardFloat() ? x86::Convention::AAPCSVFP
                                 : x86::Convention::AAPCS;
    if (img && img->arch() == BinaryImage::Arch::BPF)
      return x86::Convention::EBPF;
    if (img && img->arch() == BinaryImage::Arch::RISCV64)
      return img->riscvSoftFloat() ? x86::Convention::LP64
                                   : x86::Convention::LP64D;
    if (img && img->arch() == BinaryImage::Arch::RISCV32)
      return img->riscvSoftFloat() ? x86::Convention::ILP32
                                   : x86::Convention::ILP32D;
    return isAArch64() ? x86::Convention::AAPCS64
           : isX86_32() ? x86::Convention::Cdecl
           : pe         ? x86::Convention::Win64
                        : x86::Convention::SysV;
  }
  const char *defaultAbi() const {
    auto img = image();
    if (img && img->arch() == BinaryImage::Arch::ARM)
      return img->armHardFloat() ? "aapcs-vfp" : "aapcs";
    if (img && img->arch() == BinaryImage::Arch::BPF)
      return "ebpf";
    if (img && img->arch() == BinaryImage::Arch::RISCV64)
      return img->riscvSoftFloat() ? "lp64" : "lp64d";
    if (img && img->arch() == BinaryImage::Arch::RISCV32)
      return img->riscvSoftFloat() ? "ilp32" : "ilp32d";
    return isAArch64() ? "aapcs64" : isX86_32() ? "cdecl" : pe ? "win64" : "sysv";
  }
  /// The current image; copies of the pointer stay valid when the loader
  /// emulation replaces it.
  std::shared_ptr<const BinaryImage> image() const;
  std::optional<LoaderRun> loaderRun() const;
  /// The image as loaded from the file (before any loader emulation).
  const BinaryImage &originalImage() const { return original; }
  /// The options of a loader run as a user gives them: the program's
  /// arguments, an address or name to stop at (empty: automatic), functions
  /// to call then ("FUNCTION[:ARG,...]", empty ones are skipped), the
  /// instruction limit (0: the default). Names are those addressOf() knows.
  llvm::Expected<EmulateOptions>
  loaderOptions(const std::string &args, const std::string &stopAt,
                const std::vector<std::string> &calls,
                uint64_t maxInstructions = 0) const;
  /// Runs the loader emulation on the original image and switches to the
  /// state it hands over (if it did, or `anyway`).
  llvm::Expected<LoaderRun> runLoader(const EmulateOptions &opts, bool anyway);
  uint64_t imageBase() const;
  /// The base of the program that holds `addr`: the lowest address of an ELF
  /// file embedded in firmware, imageBase() everywhere else.
  uint64_t moduleBase(uint64_t addr) const;

  const Disassembler &disassembler() const { return disasm; }

  //===--- Project database (PATH.kraftwerk.db, SQLite) -----------------===//
  // Names, comments, function summaries, agent conversations and UI state
  // are saved as they change and loaded when the binary is opened.
  const std::string &databasePath() const { return dbPath; }

  //===--- Function summaries (per convention; see CallSummary.h) -------===//
  /// What the whole-binary analysis found (no provisional ones: a lift sees
  /// those of its own analysis, LiftSummaries in Analysis.h).
  std::optional<CallSummary> summary(x86::Convention conv, uint64_t addr) const;
  /// All of them, provisional ones too (to show).
  std::map<uint64_t, CallSummary> summaries(x86::Convention conv) const;
  /// (A provisional one does not replace one that is not.)
  void setSummaries(x86::Convention conv,
                    const std::vector<std::pair<uint64_t, CallSummary>> &s);
  void clearSummaries();
  /// Summaries computed in this process, with what each lookup of a callee
  /// said: good again where every lookup still says the same.
  struct SummaryKey {
    x86::Convention conv;
    uint64_t addr;
    unsigned options;
    bool operator<(const SummaryKey &o) const {
      return std::tie(conv, addr, options) < std::tie(o.conv, o.addr, o.options);
    }
  };
  struct SummaryTrace {
    std::map<uint64_t, std::optional<CallSummary>> seen;
    CallSummary result;
  };
  std::optional<CallSummary> rememberedSummary(const SummaryKey &key, const SummaryLookup &lookup) const;
  /// `generation`: summaryGeneration() from before it was computed.
  void rememberSummary(const SummaryKey &key, SummaryTrace trace, uint64_t generation);
  uint64_t summaryGeneration() const;

  //===--- Names and comments -----------------------------------------===//
  std::string nameAt(uint64_t addr) const; // empty if none
  /// A placeholder name for an unnamed function: a virtual method's class
  /// and slot from RTTI ("ns::Foo::M3"); empty if none. Not a name of its
  /// own (nameAt stays empty: naming still treats it as unnamed).
  std::string autoName(uint64_t addr) const;
  /// nameAt, else autoName: what listings show.
  std::string shownNameAt(uint64_t addr) const;
  /// For lifts: nameAt, else autoName as a C identifier.
  std::string liftNameAt(uint64_t addr) const;
  /// The lifted function's name: liftNameAt, else sub_ADDR.
  std::string liftName(uint64_t addr) const;
  /// Where a reference is: its function's name, or for a reference from
  /// data (function 0) the data's label or its section ("data in .rdata").
  std::string xrefPlace(const Xref &x) const;
  /// C++ classes from the image's RTTI (parsed on first use; opening a
  /// binary parses it in the background). nameAt labels their vftables and
  /// type descriptors once it is there.
  std::shared_ptr<const service::RttiInfo> rtti();
  /// A virtual call on `this` in `method` through vtable offset `offset`:
  /// the method sits in some RTTI vtables (as their slot functions); when
  /// slot offset/ptr of every one of them holds the same function, that
  /// function and "Class[slot]".
  std::optional<std::pair<uint64_t, std::string>> virtualTarget(uint64_t method, int64_t offset);
  /// The class `this` points to in `method`: the most derived class whose
  /// vftable it stores into its object (`stored`: constructors and
  /// destructors), else the most basic class whose vtables hold it (for a
  /// secondary vtable: the base it is for). {name, polymorphic}.
  std::optional<std::pair<std::string, bool>> thisClass(uint64_t method,
                                                        const std::vector<uint64_t> &stored);
  std::string displayName(uint64_t addr) const; // name or sub_ADDR
  std::optional<uint64_t> addressOf(const std::string &nameOrHex) const;
  void setName(uint64_t addr, const std::string &name);
  /// Records that the names at `addrs` were applied automatically by `source`
  /// (e.g. "oss_identify"), so they can be reverted as a batch. Persisted.
  void tagAutoNames(const std::vector<uint64_t> &addrs, const std::string &source);
  /// Addresses tagged with `source` that still carry a user name.
  std::vector<uint64_t> autoNamed(const std::string &source) const;
  /// Resets every address tagged with `source` to its default sub_ADDR name
  /// and forgets the tags. Returns how many names were cleared.
  unsigned resetAutoNames(const std::string &source);
  void setComment(uint64_t addr, const std::string &text);
  /// Names of a function's pseudo C variables, keyed by the printer's name
  /// ("rdi", "local_18", "t3"); see VarNames.h. An empty name removes one.
  std::map<std::string, std::string> varNames(uint64_t func) const;
  void setVarName(uint64_t func, const std::string &var, const std::string &name);
  /// A data item the user defined (d / a / u): 1, 2, 4 or 8 bytes
  /// shown as db/dw/dd/dq at `addr`, a string (kStringType: C string, or
  /// UTF-16 when the bytes look like it); 0 removes it. kCodeType (c): an
  /// instruction starts here, also in a data section, and the code goes on
  /// to the end of its flow. Every user item is a boundary of the listing's
  /// linear sweep (an instruction across one is shown as bytes).
  static constexpr unsigned kStringType = 0x101, kWideStringType = 0x102, kCodeType = 0x103;
  void setDataType(uint64_t addr, unsigned type);
  /// u on an instruction: its `length` bytes become db items (junk after a
  /// jump the linear sweep decoded).
  void undefineCode(uint64_t addr, unsigned length);
  /// c: code from `addr`: a code mark there; the user's byte items the
  /// instructions along its fallthrough cover go (up to a jump or return).
  void makeCode(uint64_t addr);
  /// A function the user defines at `addr` (p): kept in the project
  /// database; its extent comes from walking its code (the end analysis).
  /// Nullopt if `addr` is not code.
  std::optional<FunctionInfo> createFunction(uint64_t addr);

  /// Function discovery (FunctionDiscovery.h) over the image: seeded with
  /// the known starts (symbols, .pdata, debug info, user functions). The
  /// result replaces the previous one, is saved in the project database
  /// and joins the function list with its extents.
  std::vector<DiscoveredFunction> discoverFunctions(const DiscoveryOptions &opts,
                                                    DiscoveryProgress *progress = nullptr);
  /// The stored discovery result (empty if none ran).
  std::vector<DiscoveredFunction> discoveredFunctions();

  /// Lift results kept in the project database (table lifts), keyed by the
  /// address and the lift's options. `deps` are the addresses whose names
  /// the result contains: renaming one rewrites the stored text (whole
  /// identifiers), or drops the entry when the old name is not found.
  std::optional<std::string> cachedLift(const std::string &key) const;
  void storeLift(const std::string &key, uint64_t addr,
                 const std::set<uint64_t> &deps, const std::string &json);
  void clearLifts();
  /// The addresses with at least one stored lift (any options).
  std::set<uint64_t> liftedFunctions() const;
  /// MBA flags of a stored lift's JSON: MbaFound (SiMBA saw MBA slices or
  /// a step simplified something), MbaDeobfuscated (something simplified).
  enum { MbaFound = 1, MbaDeobfuscated = 2 };
  static int mbaFlagsOf(const std::string &liftJson);
  /// Per function, the flags of its stored lifts (or-ed); only nonzero.
  std::map<uint64_t, int> liftMbaFlags() const;
  /// The image's state, which keeps summaries and stored lifts apart: 0 as
  /// loaded, else a number for what the loader emulation left or for the
  /// attached dump, the same for the same state; +2 when opened as a memory
  /// snapshot, +4 with a dump.
  int64_t stateOfImage() const {
    std::lock_guard<std::mutex> g(mu);
    return imageState + (snapshotOpen ? 2 : 0) + (dumpPath.empty() ? 0 : 4);
  }
  /// Attaches a Windows minidump of the running program
  /// (BinaryImage::attachMemoryDump): the image's sections take the dumped
  /// bytes, other addresses read from the dump, lifts treat the memory as
  /// a snapshot. Kept in the project (extra "memoryDump": reopening
  /// attaches it again); lifts are stored apart from the plain image's.
  /// An empty path detaches. The dump must have the binary's module at its
  /// image base (else open the .dmp itself).
  llvm::Error attachMemoryDump(const std::string &path);
  /// The attached dump's path (empty: none; also when the binary opened is
  /// a .dmp itself: memoryDumpOpened()).
  std::string memoryDumpPath() const {
    std::lock_guard<std::mutex> g(mu);
    return dumpPath;
  }
  /// Sessions opened from now on treat their image as a memory snapshot
  /// (BinaryImage::setSnapshot; kraftwerk-server --snapshot).
  static void setOpenAsSnapshot(bool v);

private:
  bool snapshotOpen = false;
  void renameInLifts(uint64_t addr, const std::string &from,
                     const std::string &to);

public:
  std::optional<unsigned> dataTypeAt(uint64_t addr) const;
  std::map<uint64_t, std::string> names() const;
  std::map<uint64_t, std::string> comments() const;
  /// Agent conversations and UI state, stored as raw JSON text.
  std::string extra(const std::string &key) const;
  void setExtra(const std::string &key, const std::string &json);

  //===--- User types (docs/types-design.md, Phase 7) -------------------===//
  // The project's C declarations and the types applied to functions,
  // globals and stack variables, kept in the project database (extra
  // "user_types" and "applied_types") and served as an overlay of the
  // platform library: typeLibraryName() then names the overlay, and
  // PrototypeDB::forImage sees it (functionAt, globalAt, localsOf).
  std::string userTypes() const;
  /// Replaces the C declarations: the declarations that parse are kept,
  /// errors returned; stored lifts and summaries are dropped.
  service::CDeclResult setUserTypes(const std::string &text);
  /// Applies a type: "func:ADDR" a prototype ("int check(char *key)"; a
  /// name other than sub_ADDR also renames the function), "global:ADDR" or
  /// "local:FUNC:OFFSET" (from the stack pointer on entry, "-58") a type
  /// name and a variable name. An empty `decl` removes it. Returns the
  /// error if it does not parse (nothing changes then).
  std::string applyType(const std::string &key, const std::string &decl,
                        const std::string &var = "");
  struct AppliedType {
    std::string decl, var;
  };
  std::map<std::string, AppliedType> appliedTypes() const;
  /// Persists global function-pointer names & types discovered from
  /// GetProcAddress/dlsym stores (never overwriting existing user names,
  /// symbols, or applied global types). Returns the number of globals added.
  unsigned recordResolvedGlobals(const std::vector<service::ResolvedGlobal> &globals);

private:
  /// Builds and registers the overlay, routes the images to it.
  void rebuildUserTypes();
  std::string userLibrary; // the library the images are routed to (empty: the platform's)
  std::string debugLibrary; // registered debug overlay (empty: none)
  /// Builds and registers the debug overlay of `entries` (empty: none) and
  /// rebuilds the user types over it.
  void setDebugLibrary(const std::string &entries);
  mutable std::mutex typesMu;

public:
  //===--- Debug info (docs/debuginfo-design.md) ------------------------===//
  /// How sessions opened from now on treat debug info (kraftwerk-server
  /// --debug-info, --pdb / --debug-file, --debug-dir, --symbol-store).
  enum class DebugMode { Auto, Ask, Off };
  struct DebugOptions {
    DebugMode mode = DebugMode::Ask;
    LocateOptions locate;
    /// Downloads (opt-in: none without servers): PDB symbol servers,
    /// debuginfod servers, the directory they are stored in (searched by
    /// the locator) and the HTTP client (the server's) that fetches `url`
    /// into `path`.
    std::vector<std::string> symbolServers, debuginfodServers;
    std::string downloadDir;
    std::function<bool(const std::string &url, const std::string &path, DebugProgress *progress,
                       std::string &error)>
        fetch;
  };
  /// Microsoft's public symbol server (the default for PDB downloads).
  static constexpr const char *kMicrosoftSymbolServer =
      "https://msdl.microsoft.com/download/symbols";
  /// A download URL's server as the user knows it: "Microsoft symbol
  /// server" for kMicrosoftSymbolServer, else the URL's host.
  static std::string debugServerName(const std::string &url);
  static void setDebugOptions(const DebugOptions &o);
  static DebugOptions debugOptions();
  /// Where the binary's debug info is (looked up on open, again on
  /// relocateDebugInfo).
  DebugLocation debugLocation() const;
  /// "none" (the binary names no debug info), "off" (--debug-info=off),
  /// "available" (a matching file was found), "missing" (none found),
  /// "declined" (the user said not now; kept in the project), "loaded".
  std::string debugState() const;
  /// The user's "not now", kept in the project database (extra
  /// "debug_info"); no further prompts for this project.
  void declineDebugInfo();
  /// Looks again, with `file` as the only candidate when not empty.
  DebugLocation relocateDebugInfo(const std::string &file = "");
  /// Loads debug info from `path` (empty: the file the locator found); a
  /// file that does not belong to the binary is refused unless `force`.
  /// Its names and function starts are used from now on (user names still
  /// win); stored lifts and summaries are dropped. `remember` keeps the
  /// decision in the project (reopening loads it again). Returns the error,
  /// empty on success.
  /// `progress` (a server job) shows the phase and allows cancelling. The
  /// converted import is cached in the project database (table
  /// debug_import) while the debug file, the binary and Kraftwerk stay the
  /// same.
  /// Where the missing debug file can be downloaded from (empty: nothing
  /// to download, or no server configured).
  std::vector<DebugDownload> debugDownloads() const;
  /// Downloads the debug file from the configured servers, then loads it.
  std::string downloadDebugInfo(DebugProgress *progress = nullptr);
  std::string loadDebugInfo(const std::string &path = "", bool force = false,
                            bool remember = true, DebugProgress *progress = nullptr);
  /// Drops the debug info; `remember` keeps "not now" in the project.
  void unloadDebugInfo(bool remember = true);
  /// Why the last load failed (empty: it did not), e.g. the automatic one
  /// on open.
  std::string debugError() const;
  /// What is loaded (null: nothing).
  std::shared_ptr<const DebugImport> debugImport() const;
  /// The debug symbol starting at `addr`.
  std::optional<DebugImport::Symbol> debugSymbolAt(uint64_t addr) const;
  /// The loaded debug info's source line of `addr`: the file's path and
  /// the line.
  struct SourceLine {
    std::string path;
    uint32_t line = 0;
    /// "file.c:12" (the file name without its directory).
    std::string text() const;
  };
  std::optional<SourceLine> sourceLineAt(uint64_t addr) const;
  /// Debug info: the variables that start living in a register at `addr`
  /// ("i in edi, p in rsi"; empty if none).
  std::string registerVarsAt(uint64_t addr) const;
  /// The names of the variables whose register ranges start at `addr`.
  std::vector<std::string> registerVarNamesAt(uint64_t addr) const;

private:
  void locateDebug();
  /// On open: what the options and the project's decision say to load.
  void autoLoadDebug();
  std::string loadDebugInfoImpl(const std::string &path, bool force, bool remember,
                                DebugProgress *progress);
  /// Stored lifts and summaries were made with the debug info of `key`
  /// ("" none): clears them when that changes (extra "debug_lifts").
  void debugLiftsFor(const std::string &key);
  std::optional<std::string> cachedDebugImport(const std::string &identity,
                                               const std::string &key) const;
  void storeDebugImport(const std::string &identity, const std::string &key,
                        const std::string &json);
  /// "size:mtime" of a file (empty if it cannot be read).
  static std::string fileStamp(const std::string &path);
  struct DebugLayer {
    std::shared_ptr<const DebugImport> imp;
    std::map<uint64_t, size_t> byAddr;
    std::map<std::string, uint64_t> byName;
  };
  std::shared_ptr<const DebugLayer> debugLayer() const;
  DebugLocation debugLoc;
  std::shared_ptr<const DebugLayer> debugLay;
  std::string debugErr;
  mutable std::mutex debugMu;

public:
  //===--- Indexes ------------------------------------------------------===//
  /// Every known function with its extent (built on first use).
  std::vector<FunctionInfo> functions();
  /// The known function containing `addr` (by extent), if any.
  std::optional<uint64_t> functionContaining(uint64_t addr);
  /// The code of the function at `start`, ending where the function does:
  /// at calls that never return and at other functions, as function
  /// discovery found them (without it: at a function right behind a call).
  FunctionExtent extentOf(uint64_t start, unsigned maxInstructions = 20000);
  std::vector<Xref> xrefsTo(uint64_t addr);
  /// Stores to a statically-known address in [addr, addr+size): who writes a
  /// callback / ops-pointer slot, and the code address written when known.
  std::vector<StoreXref> writesTo(uint64_t addr, uint64_t size = 1);
  /// The function's indirect calls and jumps whose register is loaded from a
  /// constant slot or a table at a constant address (the same on every path
  /// there), each with the code addresses stored to that slot or table
  /// (writesTo of the same address). Without those that have none. AArch64
  /// only.
  std::map<uint64_t, std::vector<IndirectTarget>> indirectTargets(const FunctionExtent &ext);
  /// Recognised GlobalPlatform TA entry points (the TA_InvokeCommand /
  /// TA_OpenSession handlers), found by the shape of their body rather than a
  /// name. Scans known functions and the targets of resolved indirect
  /// dispatch (the handlers auto-discovery reaches only through the framework).
  /// Sorted by confidence, highest first. AArch64 only.
  std::vector<GPEntry> findGPEntries();
  /// All indexed xref target addresses and their xrefs.
  std::vector<std::pair<uint64_t, std::vector<Xref>>> dataXrefTargets();
  std::vector<StringRefInfo> strings(); // printable runs of >= 5 chars
  /// The string starting at `addr`, if one was detected there.
  /// The detected string at `addr`. With `wait` false it does not build
  /// the index (seconds on a dump): nullopt until prepareStrings is done
  /// (for the listing; lifts wait).
  std::optional<StringRefInfo> stringAt(uint64_t addr, bool wait = true);
  /// Builds the string index without holding the index lock while it
  /// scans (opening a binary runs it in the background).
  void prepareStrings();

private:
  std::vector<StringRefInfo> scanStrings();

public:
  /// True if some instruction references `addr` RIP-relatively.
  bool hasDataRef(uint64_t addr);

  /// Linear listing from `addr`: instructions in executable sections,
  /// data elsewhere (strings as db/du, pointers as dq, runs of zeros
  /// folded, single bytes otherwise). Strings inside code sections are
  /// shown as data where they are referenced or where the listing starts.
  /// Up to `count` items from `addr` on; items do not cross `stop`. The
  /// listing continues at the next segment across unmapped gaps.
  std::vector<Insn> listing(uint64_t addr, unsigned count,
                            uint64_t stop = ~0ull);
  /// Up to `count` items that end exactly at `addr` (scrolling up): the
  /// start is searched so that the items line up with `addr` (variable
  /// length code); at a segment start, the end of the previous segment.
  std::vector<Insn> listingBefore(uint64_t addr, unsigned count);

  ~Session();

private:
  Session() = default;
  void openDatabase();
  void importLegacyJson();
  bool dbExec(const char *sql) const;
  void buildFunctions();
  void buildXrefs();

  std::string filePath;
  bool pe = false;
  BinaryImage original;
  std::shared_ptr<const BinaryImage> current;
  std::optional<LoaderRun> loader;
  Disassembler disasm;

  mutable std::mutex mu;
  std::map<uint64_t, std::string> userNames, userComments;
  std::map<uint64_t, std::map<std::string, std::string>> userVarNames;
  void setDataTypes(const std::vector<std::pair<uint64_t, unsigned>> &items);
  void buildStrings(); // with indexMu held
  std::map<uint64_t, unsigned> userDataTypes;
  std::set<uint64_t> userFunctions;
  std::map<uint64_t, DiscoveredFunction> discovered; // function discovery
  // For extentOf, built with the function index (indexMu): with discovery its
  // walker, without it the call targets and known starts.
  struct Walks {
    std::shared_ptr<const FunctionWalker> walker;
    std::shared_ptr<const std::unordered_set<uint64_t>> callStarts;
  } walks;
  FunctionExtent walkWith(const Walks &w, uint64_t start, unsigned maxInstructions);
  std::map<std::string, std::string> extras;
  /// Summaries by (convention, imageState) -> address.
  std::map<std::pair<int, int64_t>, std::map<uint64_t, CallSummary>> sums;
  std::map<std::pair<int64_t, SummaryKey>, std::vector<SummaryTrace>> summaryTraces;
  uint64_t summaryGen = 0;
  /// stateOfImage() without what it adds: the lowest three bits are 0 (as
  /// loaded, or a dump) or 1 (after the loader emulation).
  int64_t imageState = 0;
  std::string dumpPath;
  /// The image before a dump was attached (to detach it).
  std::optional<BinaryImage> beforeDump;

  std::string dbPath;
  ::sqlite3 *db = nullptr;
  mutable std::mutex dbMu;

  std::mutex indexMu;
  bool functionsBuilt = false, xrefsBuilt = false, stringsBuilt = false;
  bool stringsScanning = false; // prepareStrings is scanning (the listing does not wait)
  mutable std::mutex rttiMu;
  mutable std::shared_ptr<const service::RttiInfo> rttiCache;
  mutable std::shared_ptr<const BinaryImage> rttiImage; // the image rttiCache is of
  /// The parse; with `wait` false nullopt while another thread builds it.
  std::shared_ptr<const service::RttiInfo> rttiFor(bool wait) const;
  std::vector<FunctionInfo> funcs;
  std::map<uint64_t, std::vector<Xref>> xrefs;
  std::map<uint64_t, std::vector<StoreXref>> stores; // slot -> stores to it
  /// writesTo / indirectTargets, assuming the index is built and the lock
  /// held (so the xref build can use them without re-entering the lock).
  std::vector<StoreXref> writesToLocked(uint64_t addr, uint64_t size);
  std::map<uint64_t, std::vector<IndirectTarget>> indirectTargetsLocked(const FunctionExtent &ext);
  /// Adds each resolved indirect call/jump as an edge (Xref::indirect) to the
  /// index, so xrefs_to and the call graph reach a dispatch target. Caller
  /// holds the lock, after xrefs and stores are built.
  void addIndirectEdges();
  void addXrefsOf(const FunctionInfo &f, const Walks &w, std::set<uint64_t> *touched,
                  std::map<uint64_t, std::vector<Xref>> *into = nullptr,
                  std::map<uint64_t, std::vector<StoreXref>> *storesInto = nullptr);
  /// The cross references of `fs`, computed in parallel without locks.
  /// Also pointers in data to `strings` (sorted: start, end) and to the
  /// functions' starts: kind Data, `function` 0 (string tables, vtables,
  /// callback tables). On AArch64 also from code outside of known functions.
  /// Fills `storesOut` (slot -> stores) when given.
  std::map<uint64_t, std::vector<Xref>> computeXrefs(const std::vector<FunctionInfo> &fs, const Walks &w,
                                                     const std::vector<std::pair<uint64_t, uint64_t>> &strings,
                                                     std::map<uint64_t, std::vector<StoreXref>> *storesOut = nullptr);

public:
  /// Builds the cross-reference index; the function walks run without the
  /// index lock (opening a binary runs it in the background).
  void prepareXrefs();

private:
  static void sortXrefs(std::vector<Xref> &v);
  std::vector<StringRefInfo> strs;
  std::map<uint64_t, size_t> strIndex; // addr -> index in strs
};

} // namespace kraftwerk::service

#endif
