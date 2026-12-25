//===- LoaderEmulator.h - Run a PE's loader stub ---------------*- C++ -*-===//
//
// Protected executables often run a stub before the program proper: it
// resolves imports into its own pointer table (LoadLibrary/GetProcAddress),
// decrypts data, changes page protections. emulateLoader runs the image from
// its entry point in Unicorn with a minimal Windows environment until that
// stub hands over, and reports what it did, so static lifting can start from
// the state the program actually runs in.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_EMU_LOADEREMULATOR_H
#define KRAFTWERK_EMU_LOADEREMULATOR_H

#include "llvm/ADT/STLFunctionalExtras.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/Error.h"

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace kraftwerk {
class BinaryImage;

struct EmulateOptions {
  /// Stop when execution reaches this address (0: automatic).
  uint64_t stopAt = 0;
  /// Automatic stop: the first time execution enters a section it has not
  /// run in before, after at least one API call (the stub handing over).
  bool stopOnNewSection = true;
  uint64_t maxInstructions = 50'000'000;
  /// The program's command line (GetCommandLine).
  std::string commandLine = "prog.exe";
  /// Functions to call, in this order, where the program was stopped, before
  /// its state is taken. Protected code that makes its handlers when it first
  /// needs them has them all once every path has run.
  struct Call {
    uint64_t function = 0;
    /// Win64 integer arguments: a number, or a string whose address is
    /// passed.
    std::vector<std::variant<uint64_t, std::string>> args;
  };
  std::vector<Call> calls;
};

/// "FUNCTION[:ARG,ARG...]", its address or name, with an argument a number, or a string (quoted if it
/// looks like a number or has a comma).
llvm::Expected<EmulateOptions::Call> parseEmulateCall(const BinaryImage &image,
                                                      llvm::StringRef text);
/// The same with other names than the image's (`addressOf`: also numbers).
llvm::Expected<EmulateOptions::Call> parseEmulateCall(
    llvm::StringRef text,
    llvm::function_ref<std::optional<uint64_t>(llvm::StringRef)> addressOf);

struct LoaderRun {
  /// Why emulation stopped, and where. (Also that EmulateOptions::calls were
  /// not made: without a hand-over they are not.)
  std::string stopReason;
  uint64_t stoppedAt = 0;
  /// True if it stopped at the requested or automatic hand-over point
  /// (not at an unknown API, a fault or the instruction limit).
  bool handedOver = false;
  /// How many of EmulateOptions::calls ran (all, or none).
  unsigned callsMade = 0;
  /// API calls in order, e.g. "kernel32.dll!LoadLibraryA(user32.dll)".
  std::vector<std::string> apiLog;
  /// Pointer slots in the image that hold an API address afterwards (not
  /// counting the import address table), as "dll!name".
  std::map<uint64_t, std::string> resolvedSlots;
  /// Ranges made writable by VirtualProtect.
  std::vector<std::pair<uint64_t, uint64_t>> writable;
  /// Ranges outside the image that VirtualAlloc or VirtualProtect made
  /// executable (code the loader put on its heap).
  std::vector<std::pair<uint64_t, uint64_t>> executable;
  /// API thunk assignments (thunk address -> "dll!name"); the memory
  /// snapshot contains these addresses (see WinEnvironment::adoptThunks).
  std::map<uint64_t, std::string> thunks;
  /// The image's mapped bytes when emulation stopped.
  std::vector<std::pair<uint64_t, std::vector<uint8_t>>> memory;
  /// Everything else that was mapped (stack, TEB/PEB, heap), except the API
  /// thunks.
  std::vector<std::pair<uint64_t, std::vector<uint8_t>>> otherMemory;
  /// TLS / FLS slot values (index -> value) when emulation stopped.
  std::map<uint64_t, uint64_t> tls;
  /// The id of the thread it ran on.
  uint32_t threadId = 0;
  /// CPUID leaf results (eax -> {eax, ebx, ecx, edx}) of the emulated CPU.
  std::map<uint32_t, std::array<uint32_t, 4>> cpuid;
  /// Registers when emulation stopped.
  struct Registers {
    uint64_t gpr[16] = {};  // rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15
    uint64_t rflags = 0;
    uint8_t xmm[16][16] = {};
    uint64_t fsBase = 0, gsBase = 0;
  } registers;
};

/// Whether this build has an emulator (without Unicorn emulateLoader and
/// service::emulateFunction only return an error).
bool haveEmulator();

llvm::Expected<LoaderRun> emulateLoader(const BinaryImage &image,
                                        const EmulateOptions &options = {});

/// A number for the state a run left (memory, imports, TLS, ...): two runs
/// with the same one give the same image.
uint64_t fingerprint(const LoaderRun &run);

/// Applies a run to the image: the memory snapshot, the resolved slots as
/// imports, the writable ranges.
void applyLoaderRun(BinaryImage &image, const LoaderRun &run);

} // namespace kraftwerk

#endif
