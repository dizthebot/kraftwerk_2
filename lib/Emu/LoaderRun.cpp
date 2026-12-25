//===- LoaderRun.cpp - Apply a loader run to an image ---------------------===//
//
// Built with and without Unicorn: a stored loader run (project database)
// can be applied either way.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Emu/LoaderEmulator.h"
#include "kraftwerk/Emu/WinEnvironment.h"
#include "kraftwerk/Support/BinaryImage.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/xxhash.h"

using namespace llvm;
using namespace kraftwerk;

Expected<EmulateOptions::Call>
kraftwerk::parseEmulateCall(const BinaryImage &image, StringRef text) {
  return parseEmulateCall(text, [&](StringRef function) -> std::optional<uint64_t> {
    uint64_t at = 0;
    if (!function.getAsInteger(0, at))
      return at;
    return image.symbolAddress(function);
  });
}

Expected<EmulateOptions::Call> kraftwerk::parseEmulateCall(
    StringRef text,
    function_ref<std::optional<uint64_t>(StringRef)> addressOf) {
  EmulateOptions::Call call;
  // The first colon that is not part of a "::".
  size_t colon = 0;
  while (colon < text.size() &&
         (text[colon] != ':' || text.substr(colon).starts_with("::")))
    colon += text.substr(colon).starts_with("::") ? 2 : 1;
  const StringRef function = text.take_front(colon).trim();
  StringRef args = text.drop_front(std::min(colon + 1, text.size()));
  auto at = addressOf(function);
  if (!at)
    return createStringError("no function '" + function + "'");
  call.function = *at;
  while (!args.empty()) {
    if (args.consume_front("\"")) {
      const size_t end = args.find('"');
      if (end == StringRef::npos)
        return createStringError("a string without its end: '" + args + "'");
      call.args.emplace_back(args.take_front(end).str());
      args = args.drop_front(end + 1);
      if (!args.empty() && !args.consume_front(","))
        return createStringError("no comma after a string: '" + args + "'");
      continue;
    }
    auto [arg, rest] = args.split(',');
    uint64_t number = 0;
    int64_t negative = 0;
    if (!arg.getAsInteger(0, number))
      call.args.emplace_back(number);
    else if (!arg.getAsInteger(0, negative))
      call.args.emplace_back(uint64_t(negative));
    else
      call.args.emplace_back(arg.str());
    args = rest;
  }
  return call;
}

uint64_t kraftwerk::fingerprint(const LoaderRun &run) {
  std::string all;
  raw_string_ostream os(all);
  auto memory = [&](const auto &list) {
    for (const auto &[addr, bytes] : list)
      os << addr << ':' << bytes.size() << ':' << xxh3_64bits(bytes) << ',';
    os << ';';
  };
  auto pairs = [&](const auto &list) {
    for (const auto &[a, b] : list)
      os << a << ':' << b << ',';
    os << ';';
  };
  memory(run.memory);
  memory(run.otherMemory);
  pairs(run.resolvedSlots);
  pairs(run.thunks);
  pairs(run.writable);
  pairs(run.executable);
  pairs(run.tls);
  for (const auto &[leaf, regs] : run.cpuid)
    for (uint32_t r : regs)
      os << leaf << ':' << r << ',';
  os << ';' << run.threadId;
  return xxh3_64bits(os.str());
}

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
