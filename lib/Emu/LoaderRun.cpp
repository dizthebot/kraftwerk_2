//===- LoaderRun.cpp - Apply a loader run to an image ---------------------===//
//
// Built with and without Unicorn: a stored loader run (project database)
// can be applied either way.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Emu/LoaderEmulator.h"
#include "kraftwerk/Emu/WinEnvironment.h"
#include "kraftwerk/Support/BinaryImage.h"

using namespace kraftwerk;

void kraftwerk::applyLoaderRun(BinaryImage &image, const LoaderRun &run) {
  for (const auto &[addr, bytes] : run.memory)
    image.writeBytes(addr, bytes);
  // Expose loader-allocated heap buffers (e.g. VMProtect's runtime tables
  // allocated via ExAllocatePool/VirtualAlloc) as writable, non-executable
  // segments so devirtualization can read them (under image assumptions).
  // Pages the run made executable are code (in pieces of the same kind).
  auto executable = [&](uint64_t a) {
    for (auto [lo, size] : run.executable)
      if (a >= lo && a - lo < size)
        return true;
    return false;
  };
  for (const auto &[addr, bytes] : run.otherMemory) {
    if (addr < WinEnvironment::kHeapBase || addr >= WinEnvironment::kModuleBase)
      continue;
    constexpr uint64_t kPage = WinEnvironment::kPage;
    for (uint64_t off = 0; off < bytes.size();) {
      const bool code = executable(addr + off);
      uint64_t end = off;
      while (end < bytes.size() && executable(addr + end) == code)
        end = std::min<uint64_t>(bytes.size(), (end + kPage) & ~(kPage - 1));
      image.addSegment(addr + off,
                       llvm::ArrayRef<uint8_t>(bytes).slice(off, end - off),
                       ".loader_heap", /*writable=*/true, code);
      off = end;
    }
  }
  image.addExceptionTableFunctions();
  for (const auto &[slot, name] : run.resolvedSlots)
    image.addImport(slot, name);
  for (const auto &[addr, name] : run.thunks)
    image.addExternalThunk(addr, name);
  for (const auto &[leaf, regs] : run.cpuid)
    image.addCpuid(leaf, regs);
  for (const auto &[index, value] : run.tls)
    image.addTlsValue(index, value);
  if (run.threadId)
    image.setThreadId(run.threadId);
  image.addImportThunks(); // thunks through the slots just resolved
  for (const auto &[addr, size] : run.writable)
    image.markWritable(addr, size);
  // What the loader changed is known now; later protection changes by the
  // program itself are not modelled.
  image.setProtectionsMayChange(false);
}
