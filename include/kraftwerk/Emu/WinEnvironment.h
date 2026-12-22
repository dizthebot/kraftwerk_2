//===- WinEnvironment.h - Minimal Windows user mode on Unicorn -*- C++ -*-===//
//
// Enough of Windows for loader stubs and for running protected functions in
// the difftest: a TEB/PEB through the gs base, and API functions as
// one-byte `ret` thunks whose behaviour a code hook supplies (see
// WinEnvironment.cpp for the list). Used by the loader emulator and by
// kraftwerk-difftest --emulate-loader.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_EMU_WINENVIRONMENT_H
#define KRAFTWERK_EMU_WINENVIRONMENT_H

#include "llvm/Support/Error.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

struct uc_struct;

namespace kraftwerk {

class WinEnvironment {
public:
  static constexpr uint64_t kPage = 0x1000;
  static constexpr uint64_t kTeb = 0x0000700000200000ull;
  // The TEB is 0x1838 bytes (TLS slots at +0x1480): two pages, then the PEB.
  static constexpr uint64_t kPeb = kTeb + 2 * kPage;
  static constexpr uint64_t kTebRegion = 3 * kPage; // TEB + PEB
  static constexpr uint64_t kThunkBase = 0x0000710000000000ull;
  static constexpr uint64_t kThunkSize = 0x100000;
  /// Return address of the entry point: reaching it means "returned".
  static constexpr uint64_t kExitThunk = kThunkBase + kThunkSize - 16;
  static constexpr uint64_t kHeapBase = 0x0000720000000000ull;
  static constexpr uint64_t kModuleBase = 0x0000730000000000ull;
  static constexpr uint64_t kModuleStride = 0x100000;
  static constexpr uint64_t kModuleThunkOff = 0x40000;

  /// Maps [addr, addr + size) readable, writable and executable in the
  /// engine (the difftest backs it with memory of its own process).
  using MapFn = std::function<bool(uint64_t addr, uint64_t size)>;

  WinEnvironment(uc_struct *uc, uint64_t imageBase, MapFn map);

  /// Maps and fills the TEB/PEB and the thunks and installs the API hook.
  llvm::Error setup();

  /// The thunk for "dll!name" (allocated on first use).
  uint64_t thunkFor(const std::string &name);
  /// Takes over thunk assignments (e.g. from a loader run whose memory
  /// snapshot already contains thunk addresses).
  void adoptThunks(const std::map<uint64_t, std::string> &thunks);
  const std::map<uint64_t, std::string> &thunks() const { return names; }
  /// What GetCurrentThreadId returns.
  static constexpr uint32_t kThreadId = 0x1004;
  /// TLS and FLS slot values (TlsSetValue / FlsSetValue), by index.
  const std::map<uint64_t, uint64_t> &tlsValues() const { return tls; }
  /// Takes the slots of an earlier run (a loader snapshot continued here).
  void adoptTls(const std::map<uint64_t, uint64_t> &values) {
    tls = values;
    for (const auto &[index, value] : values)
      nextTls = std::max(nextTls, index + 1);
  }

  /// Called when an API cannot be emulated, the program exits or the entry
  /// point returns; emulation has been stopped.
  std::function<void(const std::string &reason)> onStop;

  /// Called before an API ("dll!name") is emulated: the registers and the
  /// stack are the caller's, rsp at the return address.
  std::function<void(const std::string &name)> onCall;

  /// New heap allocations start above `end` (memory restored from a
  /// snapshot already occupies the heap range below it).
  void reserveHeapUpTo(uint64_t end) {
    heapTop = std::max(heapTop, (end + 2 * kPage) & ~(kPage - 1));
    heapChunkLeft = 0;
  }

  /// Runs that start alike (the difftest's two sides): mark() notes the heap,
  /// the TLS slots and the page protections, rewind() goes back to them and
  /// clears what was allocated since.
  void mark();
  void rewind();
  /// What the heap has been given since mark(): address and size.
  std::vector<std::pair<uint64_t, uint64_t>> heapSinceMark() const;

  /// What GetCommandLine returns.
  std::string commandLine = "prog.exe";
  /// The program's own path, as GetModuleFileName gives it.
  std::string modulePath = "C:\\prog.exe";
  /// The file on this machine the image came from: opening `modulePath`
  /// (a loader that checks or reads its own file) reads it. Empty: no file
  /// can be opened.
  std::string imageFile;

  std::vector<std::string> apiLog;
  unsigned apiCalls = 0;
  /// Start addresses of threads the program created (CreateThread); they
  /// are not run.
  std::vector<uint64_t> threadsNotRun;
  /// Protection set by VirtualProtect, per page.
  std::map<uint64_t, uint32_t> pageProtection;

private:
  /// A file the program opened: its bytes and the position.
  struct OpenFile {
    std::shared_ptr<const std::vector<uint8_t>> bytes;
    uint64_t pos = 0;
  };
  /// A handle for the Windows path `path` (DOS or NT form) opened for
  /// reading, or nothing (not found).
  std::optional<uint64_t> openFile(const std::string &path);
  /// The text of the UNICODE_STRING at `a`.
  std::string readUnicodeString(uint64_t a);
  std::map<uint64_t, OpenFile> files;
  uint64_t nextFile = 0x300;
  std::shared_ptr<const std::vector<uint8_t>> imageFileBytes;
  uint32_t lastError = 0;
  /// The time GetTickCount and QueryPerformanceCounter tell, in
  /// microseconds since start-up (GetTickCount began at 0x100000 ms).
  uint64_t clockUs = 0x100000ull * 1000 - 1;

  void api(uint64_t addr);
  uint64_t moduleHandle(std::string name);
  uint64_t ensureSyntheticModule(const std::string &dllLower);
  uint64_t heapAlloc(uint64_t size);
  /// `size` more bytes at the top of the heap (0: none), mapped before or now.
  uint64_t heapGrow(uint64_t size);
  /// A NUL-terminated copy of `text` (two NULs at the end) on the heap.
  uint64_t staticString(const std::string &text, bool wide);
  std::string readString(uint64_t a, bool wide);
  uint64_t reg(int r);
  void setReg(int r, uint64_t v);
  void write64(uint64_t a, uint64_t v);
  void stop(const std::string &why);
  static void onThunk(uc_struct *uc, uint64_t addr, uint32_t size, void *self);

  uc_struct *uc;
  uint64_t imageBase;
  MapFn map;
  std::map<uint64_t, std::string> names;   // thunk -> "dll!name"
  std::map<std::string, uint64_t> byName;
  std::map<std::string, uint64_t> modules; // lower-case name -> handle
  std::map<uint64_t, std::string> moduleNames;
  std::map<uint64_t, uint64_t> moduleNextThunk; // module base -> next thunk VA
  uint64_t nextThunk = kThunkBase;
  uint64_t heapTop = kHeapBase;
  uint64_t heapNext = 0, heapChunkLeft = 0;
  std::map<uint64_t, uint64_t> heapSizes;
  std::map<uint64_t, uint64_t> heapMapped; // address -> size
  std::map<uint64_t, uint64_t> tls;
  uint64_t nextTls = 1;
  struct Mark {
    uint64_t heapTop = kHeapBase;
    std::map<uint64_t, uint64_t> heapSizes, tls;
    uint64_t nextTls = 1;
    std::map<uint64_t, uint32_t> pageProtection;
    uint64_t clockUs = 0;
    uint32_t lastError = 0;
    std::map<uint64_t, OpenFile> files;
    uint64_t nextFile = 0;
  } marked;
};

} // namespace kraftwerk

#endif
