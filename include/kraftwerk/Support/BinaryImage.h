//===- BinaryImage.h - Loaded executable image -----------------*- C++ -*-===//

#ifndef KRAFTWERK_SUPPORT_BINARYIMAGE_H
#define KRAFTWERK_SUPPORT_BINARYIMAGE_H

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/Support/Error.h"

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

namespace llvm::object {
class COFFObjectFile;
class MachOObjectFile;
}

namespace llvm {
class MemoryBuffer;
}

namespace kraftwerk {

class MiniDump;


/// A flat view of an executable's mapped segments and symbols. Works for
/// ELF, PE/COFF and Mach-O through llvm::object.
class BinaryImage {
public:
  enum class Arch { X86_64, AArch64, Unknown, X86_32, ARM, BPF, RISCV64, RISCV32 };

  /// Bytes of an address of `a` (4 on i386, ARMv7 and RV32).
  static unsigned pointerBytes(Arch a) {
    return a == Arch::X86_32 || a == Arch::ARM || a == Arch::RISCV32 ? 4 : 8;
  }
  /// RV64 or RV32.
  static bool isRiscv(Arch a) { return a == Arch::RISCV64 || a == Arch::RISCV32; }

  struct Segment {
    uint64_t addr = 0;
    std::vector<uint8_t> bytes; // size == mapped size (zero-filled bss)
    bool executable = false;
    bool writable = false;
    bool readable = true;
    std::string name; // section name (".text"), empty if unknown
    /// Where the section's bytes are in the file (0/0: none, e.g. .bss).
    uint64_t fileOffset = 0, fileSize = 0;
  };

  static llvm::Expected<BinaryImage> load(llvm::StringRef path);
  /// A module's image from a minidump, in memory layout at its run-time
  /// base (ImageBase patched, sections' raw data at their RVAs): a PE file
  /// load() reads as a memory-layout dump.
  static llvm::Expected<std::vector<uint8_t>> moduleImageFromDump(const MiniDump &dump,
                                                                  llvm::StringRef module);
  /// A single executable segment of raw x86-64 code (tests, shellcode).
  static BinaryImage fromBytes(uint64_t addr, std::vector<uint8_t> bytes,
                               Arch arch = Arch::X86_64);

  Arch arch() const { return archKind; }
  unsigned pointerBytes() const { return pointerBytes(archKind); }
  /// BPF: big-endian (`bpfeb`) vs little-endian (`bpfel`).
  bool isBigEndian() const { return bpfBigEndian; }
  /// Raw `.BTF` / `.BTF.ext` section bytes (eBPF ELF objects, when present).
  llvm::ArrayRef<uint8_t> btfSection() const { return btfBytes; }
  llvm::ArrayRef<uint8_t> btfExtSection() const { return btfExtBytes; }
  /// External kfunc or unresolved BPF symbol referenced at instruction `addr`.
  std::optional<std::string> bpfExternAt(uint64_t addr) const {
    auto it = bpfExterns.find(addr);
    return it == bpfExterns.end() ? std::nullopt
                                  : std::optional<std::string>(it->second);
  }
  /// PE/COFF (else ELF or Mach-O).
  bool isPE() const { return peFormat; }
  /// Mach-O (macOS, iOS).
  bool isMachO() const { return machoFormat; }
  /// Which slice of a universal (fat) Mach-O file load() takes: an arch
  /// name as lipo prints it ("arm64", "arm64e", "x86_64"); empty picks
  /// arm64, then arm64e, then x86_64, then the first slice. Process-wide
  /// (set once by the tools' --slice option).
  static void setPreferredSlice(llvm::StringRef arch);
  /// Which module of a Windows minidump load() takes when it is given a
  /// .dmp: a module file name ("game.exe", "engine.dll", any case); empty
  /// takes the main executable. The module is lifted at its run-time
  /// address with the dump attached (attachMemoryDump). Process-wide (the
  /// tools' --dump-module option).
  static void setPreferredDumpModule(llvm::StringRef name);
  /// What the loader wants the user to know: the slice it took from a fat
  /// file, encrypted text (App Store binaries), ... One line each.
  const std::vector<std::string> &loadNotes() const { return notes; }
  void addNote(std::string n) { notes.push_back(std::move(n)); }
  /// A PE written out from memory by a dumper: every section at its
  /// virtual address in the file, with all its bytes (also the ones a
  /// linker leaves zero-filled), and the file as large as SizeOfImage.
  /// Its writable data is the state of the running program, so sessions
  /// treat it as a memory snapshot by default.
  bool isMemoryLayoutDump() const { return memoryLayoutDump; }
  /// ARM: code at `addr` is Thumb (T32); else A32. From the function
  /// symbols (bit 0 / mapping symbols $t) and code pointers seen.
  bool isThumb(uint64_t addr) const;
  /// ARM: the ELF header says hard-float (EF_ARM_ABI_FLOAT_HARD).
  bool armHardFloat() const { return hardFloat; }
  /// RISC-V soft-float ABI (LP64, ILP32) from e_flags.
  bool riscvSoftFloat() const {
    return isRiscv(archKind) && !hardFloat;
  }
  /// RISC-V: the value of gp (x3) that linker relaxation assumed, from the
  /// `__global_pointer$` symbol or else from the `la gp` that glibc's
  /// `_start` runs (load_gp); none if neither is found (shared objects do
  /// not use gp-relative addressing).
  std::optional<uint64_t> riscvGlobalPointer() const { return rvGp; }
  void markThumb(uint64_t addr) { thumbStarts.insert(addr); }
  /// ARM: the instruction set a direct branch or call implies for its
  /// target (bl keeps it, blx switches), noted while code is decoded; used
  /// by isThumb when no symbol says otherwise (stripped libraries).
  void noteCodeMode(uint64_t addr, bool thumb) const {
    codeModes.try_emplace(addr, thumb);
  }
  /// ARM mapping symbols in address order: 't' (Thumb), 'a' (ARM), 'd'
  /// (data) from each address on.
  const std::map<uint64_t, char> &armMapping() const { return mapping; }
  /// Windows x64 Control Flow Guard / indirect-call dispatch pointer slot
  /// (`__guard_dispatch_icall_fptr` in PE Load Config, or a 64-bit pointer slot
  /// targeting a `jmp rax` (`ff e0`) dispatch thunk).
  bool isGuardDispatchSlot(uint64_t slot) const;
  /// Windows Control Flow Guard check pointer slot (`__guard_check_icall_fptr`).
  bool isGuardCheckSlot(uint64_t slot) const;
  /// Stripped or named MSVC `/GS` `__security_check_cookie` helper (preserves
  /// `rax`/`xmm0` across the epilogue canary check).
  bool isSecurityCheckCookie(uint64_t addr) const;
  /// Stripped or named MSVC stack probe (`__chkstk` / `_alloca_probe`) helper.
  bool isChkstkHelper(uint64_t addr) const;
  /// Any compiler runtime helper that preserves return registers (`rax`/`xmm0`).
  bool isReturnPreservingHelper(uint64_t addr) const;

  const std::vector<Segment> &segments() const { return segs; }
  /// The segment that maps `addr`, or null.
  const Segment *segmentFor(uint64_t addr) const;

  /// Bytes from `addr` to the end of its segment, or empty if unmapped.
  llvm::ArrayRef<uint8_t> bytesAt(uint64_t addr) const;
  bool isExecutable(uint64_t addr) const;
  /// Name of the imported function whose pointer slot is at `addr` (PE
  /// import address table: "dll!name"; ELF GOT/PLT relocations: "name").
  std::optional<std::string> importAt(uint64_t addr) const;
  /// `size` bytes at `addr` if they lie in one segment that is not
  /// writable (constant data the program cannot change) and do not overlap
  /// an import slot (filled at load time), else empty.
  llvm::ArrayRef<uint8_t> readOnlyBytes(uint64_t addr, size_t size) const;

  //===--- Changes from running the program (see Emu/LoaderEmulator.h) ---===//
  /// Overwrites mapped bytes (a memory snapshot); bytes outside the mapped
  /// segments are ignored.
  void writeBytes(uint64_t addr, llvm::ArrayRef<uint8_t> bytes);
  /// Maps an additional non-overlapping segment (e.g. loader-allocated heap).
  void addSegment(uint64_t addr, llvm::ArrayRef<uint8_t> bytes,
                  std::string name, bool writable = true,
                  bool executable = false);
  /// Marks the segments overlapping [addr, addr + size) writable (the
  /// program changes them at run time, e.g. after VirtualProtect).
  void markWritable(uint64_t addr, uint64_t size);
  void addImport(uint64_t slot, std::string name) {
    imports[slot] = std::move(name);
  }
  /// Registers an external API thunk address (outside the image, e.g. from
  /// loader emulation) so devirtualization and C printing can resolve direct
  /// jumps/calls to it without polluting the function list.
  void addExternalThunk(uint64_t addr, std::string imp);
  /// Records the concrete CPUID leaf result (eax, ebx, ecx, edx) observed
  /// during loader emulation so devirtualization stays consistent with the
  /// loader's memory snapshot.
  void addCpuid(uint32_t leaf, std::array<uint32_t, 4> regs) {
    cpuidMap[leaf] = regs;
  }
  /// Records what a TLS / FLS slot held when loader emulation stopped.
  void addTlsValue(uint64_t index, uint64_t value) { tlsMap[index] = value; }
  std::optional<uint64_t> tlsValue(uint64_t index) const {
    auto it = tlsMap.find(index);
    if (it == tlsMap.end())
      return std::nullopt;
    return it->second;
  }
  /// The id of the thread the emulated loader ran on.
  void setThreadId(uint32_t id) { loaderThread = id; }
  std::optional<uint32_t> threadId() const { return loaderThread; }
  std::optional<std::array<uint32_t, 4>> cpuidFor(uint32_t leaf) const {
    auto it = cpuidMap.find(leaf);
    if (it == cpuidMap.end())
      return std::nullopt;
    return it->second;
  }
  const std::map<uint64_t, std::string> &importSlots() const {
    return imports;
  }
  /// ELF: data that holds the address of an imported symbol (relocations
  /// against symbols of other modules outside the import table): type infos,
  /// vtable slots of inherited or pure virtual functions. The data itself
  /// reads as zero.
  const std::map<uint64_t, std::string> &dataImports() const { return dataImps; }
  /// Whether `addr` holds an imported function's address (not that of a C++
  /// vtable, type info or its name): a vtable slot filled at load time.
  bool importedSlotAt(uint64_t addr) const {
    auto it = dataImps.find(addr);
    if (it == dataImps.end())
      return false;
    llvm::StringRef n(it->second);
    return !(n.starts_with("_ZTV") || n.starts_with("_ZTI") || n.starts_with("_ZTS") ||
             n.starts_with("_ZTT"));
  }
  /// Import thunks: code that is only `jmp [slot]` for an
  /// import slot (MinGW and non-dllimport calls go through one), at a known
  /// function start or the target of a direct call/jmp, becomes a function
  /// with the import's name as its symbol ("CreateFileW"; a second thunk
  /// of the same import "CreateFileW_1"). Names, prototypes and typed calls
  /// then follow from the symbol. Done at load and again after a loader run
  /// adds slots; returns the number of new thunks.
  unsigned addImportThunks();
  /// ELF entry stub: the entry point becomes a function (`_start` if it has
  /// no symbol), and the arguments its `__libc_start_main` call passes
  /// become functions: main (rdi), the init (rcx) and fini (r8) routines
  /// of older glibc. The call is recognized by its target's name (symbol or
  /// GOT slot) or, when stripped, by the `hlt` glibc's _start puts after it.
  /// Names are only given to addresses without a symbol. Returns the number
  /// of new function starts.
  unsigned addEntryStubFunctions();
  /// PLT entries that jump through a slot holding a function the image
  /// defines (exported, preemptible symbols): entry -> that function.
  const std::map<uint64_t, uint64_t> &pltAliasMap() const {
    return pltAliases;
  }
  /// The function of the image a GOT slot holds: that of a PLT entry (see
  /// pltAliasMap), or one code calls through directly (-fno-plt, x86-64 and
  /// AArch64).
  std::optional<uint64_t> pltSlotTarget(uint64_t slot) const {
    auto it = pltSlots.find(slot);
    if (it == pltSlots.end())
      return std::nullopt;
    return it->second;
  }
  /// Thunk address -> import ("dll!name").
  const std::map<uint64_t, std::string> &importThunks() const {
    return thunks;
  }
  /// What the image exports: PE export table entries (forwarders with
  /// their target and no address), ELF dynamic symbols it defines.
  struct Export {
    std::string name;      // empty: by ordinal only
    uint64_t addr = 0;     // 0 for forwarders
    uint32_t ordinal = 0;  // PE
    std::string forwarder; // PE: "OTHER.dll.Name"
  };
  const std::vector<Export> &exports() const { return exportList; }
  /// True if the program can change page protections (it imports
  /// VirtualProtect & co.), so no section can be taken as constant. A loader
  /// run (applyLoaderRun) clears it: its writable ranges say what changed.
  bool protectionsMayChange() const { return mayProtect; }
  void setProtectionsMayChange(bool v) { mayProtect = v; }

  /// A memory snapshot (a dump of the running program, or an image whose
  /// data the code is known not to change): memory a function does not
  /// write itself keeps the bytes the image has, writable or not. Protected
  /// code keeps its keys and jump bases in such data. An assumption the
  /// user makes (kraftwerk-lift --snapshot or UI snapshot toggle);
  /// FoldImageLoads then folds a load whose memory chain has no store that
  /// may write it.
  bool isSnapshot() const { return snapshotOverride().value_or(snapshot); }
  void setSnapshot(bool v) { snapshot = v; }
  /// Thread-local RAII override for `isSnapshot()`, allowing concurrent lifts
  /// over a shared BinaryImage to toggle snapshot mode independently.
  struct ScopedSnapshot {
    std::optional<bool> prev;
    explicit ScopedSnapshot(std::optional<bool> v) : prev(snapshotOverride()) {
      if (v.has_value())
        snapshotOverride() = v;
    }
    ~ScopedSnapshot() { snapshotOverride() = prev; }
    ScopedSnapshot(const ScopedSnapshot &) = delete;
    ScopedSnapshot &operator=(const ScopedSnapshot &) = delete;
  };
  static std::optional<bool> &snapshotOverride() {
    static thread_local std::optional<bool> ov;
    return ov;
  }
  /// `size` mapped bytes at `addr` in one segment, outside import slots,
  /// whatever the protection (for snapshots).
  llvm::ArrayRef<uint8_t> mappedBytes(uint64_t addr, size_t size) const;

  /// The memory of a running process behind the image (a Windows minidump,
  /// see MiniDump.h): the image's sections take the dumped bytes, and
  /// addresses outside them (heap, stacks, other modules, KUSER_SHARED_DATA)
  /// read from the dump: bytesAt, mappedBytes (snapshots), isExecutable;
  /// readOnlyBytes for read-only pages of loaded images (other modules'
  /// code and constants). The image must be loaded where the dump has its
  /// module (same base and size), else an error.
  llvm::Error attachMemoryDump(std::shared_ptr<const MiniDump> dump);
  const MiniDump *memoryDump() const { return dumpMem.get(); }

  /// C++ virtual function tables found in the image (MSVC: through the
  /// RTTI complete object locator before each table and ??_7 symbols;
  /// Itanium: _ZTV symbols): slot i -> the functions some table has there
  /// (sorted, unique). Computed on first use.
  const std::vector<std::vector<uint64_t>> &vtableSlots() const;
  /// The number of tables vtableSlots() found.
  unsigned vtableCount() const;
  /// PE: the image base (RVAs are relative to it); else 0.
  uint64_t imageBase() const { return peBase; }
  /// Any format: imageBase(), or where the first segment lies (to 64 KB).
  uint64_t loadBase() const;
  /// The base of the program that holds `addr`: the lowest address of an ELF
  /// file embedded in firmware, loadBase() everywhere else.
  uint64_t programBase(uint64_t addr) const;
  /// PE: a user-mode program (not a DLL, driver or object archive), the
  /// image whose base the loader puts in PEB.ImageBaseAddress.
  bool isMainProgram() const { return peProgram; }
  /// Code that runs in kernel mode (a PE with the native subsystem: a
  /// driver), where stack addresses are in the upper half.
  bool isKernelMode() const { return peNative; }
  /// PE: raw header bytes mapped at imageBase() (SizeOfHeaders), else empty.
  llvm::ArrayRef<uint8_t> headerBytes() const { return peHeaders; }
  /// The file this image was loaded from (load()), else empty.
  const std::string &sourcePath() const { return source; }

  std::optional<uint64_t> symbolAddress(llvm::StringRef name) const;
  std::optional<std::string> symbolAt(uint64_t addr) const;
  /// The nearest symbol at or below `addr` that lies in the same segment,
  /// with the offset from it, for rendering a data reference as `sym+0xNN`.
  /// nullopt if there is no such symbol (e.g. a different segment).
  std::optional<std::pair<std::string, uint64_t>>
  symbolContaining(uint64_t addr) const;
  /// Every symbol (address, name), sorted by address.
  const std::vector<std::pair<uint64_t, std::string>> &symbolList() const { return byAddr; }
  uint64_t entryPoint() const { return entry; }
  /// Known function starts in executable sections, sorted and unique: ELF
  /// static and dynamic function symbols; PE exports, non-chained .pdata
  /// entries and the entry point.
  const std::vector<uint64_t> &functions() const { return funcs; }
  /// Adds a function start (and a name if the address has no symbol);
  /// true if the start is new.
  bool addFunctionStart(uint64_t addr, llvm::StringRef name);
  /// Re-parses the PE x64 exception directory (.pdata) from current memory
  /// (useful after a loader stub unpacks .pdata).
  void addExceptionTableFunctions();
  /// PE x64: the address of the UNWIND_INFO of the .pdata entry that
  /// starts at `func`, if there is one.
  std::optional<uint64_t> unwindInfoFor(uint64_t func) const;
  /// PE: the Control Flow Guard function table of the load configuration
  /// (every function whose address the program takes, /guard:cf).
  std::vector<uint64_t> guardFunctions() const;

private:
  static llvm::Expected<BinaryImage> loadFile(llvm::StringRef path);
  std::string source;
  static llvm::Expected<BinaryImage> loadBuffer(std::unique_ptr<llvm::MemoryBuffer> data,
                                                llvm::StringRef path);
  static llvm::Expected<BinaryImage> loadCoffArchive(const llvm::MemoryBuffer &data,
                                                     llvm::StringRef path);
  std::shared_ptr<const MiniDump> dumpMem;
  Arch archKind = Arch::Unknown;
  bool bpfBigEndian = false;
  std::vector<uint8_t> btfBytes;
  std::vector<uint8_t> btfExtBytes;
  std::map<uint64_t, std::string> bpfExterns;
  bool peFormat = false;
  bool machoFormat = false;
  std::vector<std::string> notes;
  std::set<uint64_t> thumbStarts;
  bool hardFloat = false;
  std::optional<uint64_t> rvGp;
  uint64_t peBase = 0;
  bool peProgram = false;
  bool peNative = false;
  std::vector<uint8_t> peHeaders;
  uint32_t peExceptionRVA = 0;
  uint32_t peExceptionSize = 0;
  uint64_t peSecurityCookie = 0;               // load config: SecurityCookie (VA)
  uint64_t peGuardCheck = 0, peGuardDispatch = 0; // load config: GuardCFCheckFunction/Dispatch (VA)
  uint64_t peGuardTable = 0, peGuardCount = 0; // load config: GuardCFFunctionTable (VA), count
  unsigned peGuardStride = 4;                  // RVA + the metadata bytes GuardFlags names
  struct VtableCache {
    std::once_flag once;
    std::vector<std::vector<uint64_t>> slots;
    unsigned tables = 0;
  };
  mutable std::shared_ptr<VtableCache> vtables =
      std::make_shared<VtableCache>();
  mutable std::map<uint64_t, bool> codeModes;

public:
  /// Facts about functions of the image that lifts of their callers reuse
  /// (x86::markSavedChanges): by address and calling convention.
  struct CalleeFacts {
    /// Where a function does not keep to its calling convention.
    struct Breaks {
      std::vector<unsigned> changed; // callee-saved, not as at entry (sorted)
      std::vector<unsigned> reads;   // passes no argument, but used (sorted)
      /// Volatile registers after it, and what of the entry they come from.
      std::vector<std::pair<unsigned, unsigned>> carries;
      bool operator==(const Breaks &o) const {
        return changed == o.changed && reads == o.reads && carries == o.carries;
      }
    };
    /// A result, and what it took its own callees to do: the same wherever
    /// they do the same.
    struct Analysis {
      std::map<uint64_t, Breaks> callees;
      Breaks result;
    };
    std::mutex mu;
    /// By address, convention and how many levels of calls were followed: what
    /// is known of a function must not depend on who asked first.
    std::map<std::tuple<uint64_t, int, unsigned>, Breaks> breaks;
    std::map<std::pair<uint64_t, int>, std::vector<Analysis>> analyses;
  };
  CalleeFacts &calleeFacts() const { return *facts; }

  /// What an analysis of the image keeps for its next use (calls by target,
  /// C++ classes): made by `make` once per type. A copy of the image, which
  /// may be changed, starts without.
  template <typename T> std::shared_ptr<T> analysis(const std::function<std::shared_ptr<T>()> &make) const {
    static char key;
    std::shared_ptr<AnalysisSlot> slot;
    {
      std::lock_guard<std::mutex> g(analyses.mu);
      auto &s = analyses.slots[&key];
      if (!s)
        s = std::make_shared<AnalysisSlot>();
      slot = s;
    }
    std::call_once(slot->once, [&] { slot->value = make(); });
    return std::static_pointer_cast<T>(slot->value);
  }

private:
  struct AnalysisSlot {
    std::once_flag once;
    std::shared_ptr<void> value;
  };
  struct Analyses {
    std::mutex mu;
    std::map<const void *, std::shared_ptr<AnalysisSlot>> slots;
    Analyses() = default;
    Analyses(const Analyses &) {}
    Analyses(Analyses &&) noexcept {}
    Analyses &operator=(const Analyses &) { slots.clear(); return *this; }
    Analyses &operator=(Analyses &&) noexcept { slots.clear(); return *this; }
  };
  mutable Analyses analyses;
  mutable std::shared_ptr<CalleeFacts> facts = std::make_shared<CalleeFacts>();
  std::map<uint64_t, char> mapping;
  /// Writable sections the dynamic linker fills once and protects (RELRO:
  /// .got, .data.rel.ro); read-only for folding.
  std::vector<std::pair<uint64_t, uint64_t>> relro;
  std::vector<Segment> segs;
  llvm::StringMap<uint64_t> symbols;
  std::vector<std::pair<uint64_t, std::string>> byAddr;
  std::vector<uint64_t> funcs;
  std::map<uint64_t, std::string> imports; // pointer slot -> name
  std::map<uint64_t, std::string> dataImps;
  std::map<uint64_t, std::string> thunks;  // jmp [slot] -> import name
  void addPltAlias(uint64_t entry, uint64_t target, uint64_t slot);
  std::map<uint64_t, uint64_t> pltSlots;  // GOT slot -> the function it holds
  std::map<uint64_t, uint64_t> pltAliases; // PLT entry -> local function
  std::map<uint32_t, std::array<uint32_t, 4>> cpuidMap;
  std::map<uint64_t, uint64_t> tlsMap;
  std::optional<uint32_t> loaderThread;
  unsigned addImportThunksA64();
  unsigned addImportThunksARM();
  unsigned addEntryStubFunctionsA64();
  unsigned addImportThunksRV();
  unsigned addEntryStubFunctionsRV();
  /// Names a thunk at `a` after import `imp` and makes it a
  /// function start.
  void nameThunk(uint64_t a, const std::string &imp);
  std::vector<Export> exportList;
  bool mayProtect = false;
  bool snapshot = false;
  bool memoryLayoutDump = false;
  uint64_t entry = 0;

  static void addPEFunctions(BinaryImage &img,
                             const llvm::object::COFFObjectFile &coff);
  /// Mach-O: function starts, entry point, imports (indirect symbols,
  /// chained fixups, bind opcodes), exports, encryption.
  static void addMachO(BinaryImage &img,
                       const llvm::object::MachOObjectFile &mo);
};

} // namespace kraftwerk

#endif
