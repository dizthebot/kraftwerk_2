//===- CallSites.h - Arguments seen at the calls of a function -*- C++ -*-===//
//
// Kraftwerk™ © 2026 Peter Garba
//
// How many arguments the calls of a function in an image pass, from the
// machine code before each direct call: a value written to an argument
// register that nothing reads before the call can only be an argument
// (the call destroys the register). For a function nothing else is known
// about, its other callers tell what a caller that leaves registers as they
// came in (`return f(p, n)`: a bare jump) passes on.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_CALLSITES_H
#define KRAFTWERK_SERVICE_CALLSITES_H

#include "kraftwerk/Support/BinaryImage.h"
#include "kraftwerk/Target/X86/Passes.h"

#include <string>

namespace kraftwerk::service {

struct SiteArguments {
  unsigned sites = 0;   // calls that set an argument register
  unsigned calls = 0;   // calls looked at, with those that set none
  unsigned intArgs = 0; // integer argument registers, as a prefix
  unsigned fpArgs = 0;  // vector argument registers, as a prefix
  bool known() const { return sites != 0; }
};

/// The arguments the direct calls (and tail jumps) to the function at `addr`
/// pass. For the PLT entry of an import: the calls of every entry of that
/// import. None for variadic callees (al set before the call), other
/// architectures than x86-64 and AArch64, and conventions other than SysV
/// and AAPCS64.
SiteArguments callSiteArguments(const BinaryImage &image, uint64_t addr, x86::Convention conv);

/// What the one call (or tail jump) at `site` sets, direct or not.
SiteArguments argumentsSetAt(const BinaryImage &image, uint64_t site, x86::Convention conv);

/// The same for an import by name, or by the slot its address is loaded from.
SiteArguments importSiteArguments(const BinaryImage &image, const std::string &import,
                                  x86::Convention conv);

/// Whether code after a direct call of the function at `addr` reads rax before
/// anything sets it: the function returns something there, not only in xmm0.
/// x86-64 only (elsewhere false).
bool callersReadRax(const BinaryImage &image, uint64_t addr, x86::Convention conv);

} // namespace kraftwerk::service

#endif
