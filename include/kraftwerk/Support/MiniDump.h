//===- MiniDump.h - Windows minidump (.dmp) memory reader -------*- C++ -*-===//
//
// Reads a Windows user-mode minidump (MDMP: what procdump, Task Manager,
// WinDbg's .dump and MiniDumpWriteDump write): the process's memory ranges,
// their protections, the loaded modules and the threads. The file is
// mapped, not read: ranges are views into the mapping, sorted with
// adjacent ones merged, found by binary search. Opening a multi-gigabyte
// full dump costs the directory walk only.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SUPPORT_MINIDUMP_H
#define KRAFTWERK_SUPPORT_MINIDUMP_H

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/MemoryBuffer.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace kraftwerk {

class MiniDump {
public:
  /// Memory states and types (MEMORY_BASIC_INFORMATION).
  static constexpr uint32_t kMemCommit = 0x1000, kMemImage = 0x1000000;

  /// A range of the process's address space with its bytes in the dump.
  struct Range {
    uint64_t addr = 0, size = 0;
    uint64_t fileOffset = 0; // the bytes in the file
  };
  /// A region of the memory info list (VirtualQuery's view): protection
  /// (PAGE_*), state (MEM_COMMIT ...) and type (MEM_IMAGE, MEM_MAPPED,
  /// MEM_PRIVATE). Dumps without the list have none.
  struct Region {
    uint64_t addr = 0, size = 0, allocationBase = 0;
    uint32_t protect = 0, state = 0, type = 0;
    bool readable() const;
    bool writable() const;
    bool executable() const;
  };
  struct Module {
    std::string path; // as the process loaded it ("C:\...\game.exe")
    uint64_t base = 0;
    uint32_t size = 0, checksum = 0, timeDateStamp = 0;
    /// The file name ("game.exe").
    llvm::StringRef name() const;
  };
  struct Thread {
    uint32_t id = 0;
    uint64_t teb = 0;
    uint64_t rip = 0, rsp = 0; // x64 context (0 if none)
  };
  enum class Arch { Unknown, X86, X86_64, ARM64 };

  /// Maps and indexes `path`; an error if it is no minidump.
  static llvm::Expected<std::unique_ptr<MiniDump>> open(llvm::StringRef path);
  /// Whether `bytes` start like a minidump ("MDMP").
  static bool isMiniDump(llvm::ArrayRef<uint8_t> bytes);

  const std::string &path() const { return filePath; }
  Arch arch() const { return archKind; }
  /// Ranges with bytes, sorted by address, adjacent ones merged.
  const std::vector<Range> &ranges() const { return rangeList; }
  /// The memory info list, sorted (may be empty).
  const std::vector<Region> &regions() const { return regionList; }
  const std::vector<Module> &modules() const { return moduleList; }
  const std::vector<Thread> &threads() const { return threadList; }
  /// The bytes the dump has from `addr` to the end of its range (adjacent
  /// ranges are one), or empty if it has none there.
  llvm::ArrayRef<uint8_t> bytesAt(uint64_t addr) const;
  /// `size` bytes at `addr` if the dump has all of them, else empty.
  llvm::ArrayRef<uint8_t> bytes(uint64_t addr, size_t size) const;
  /// The memory info region holding `addr`, if the dump lists one.
  const Region *regionFor(uint64_t addr) const;
  /// The module whose image holds `addr`.
  const Module *moduleFor(uint64_t addr) const;
  /// The main executable: the first module whose name ends in ".exe",
  /// else the first module.
  const Module *mainModule() const;
  /// Total bytes of memory in the dump.
  uint64_t memoryBytes() const;

private:
  std::string filePath;
  std::unique_ptr<llvm::MemoryBuffer> file;
  Arch archKind = Arch::Unknown;
  std::vector<Range> rangeList;
  std::vector<Region> regionList;
  std::vector<Module> moduleList;
  std::vector<Thread> threadList;
};

} // namespace kraftwerk

#endif
