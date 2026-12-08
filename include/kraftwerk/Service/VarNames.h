//===- VarNames.h - User names for pseudo C variables -------------*- C++ -*-===//
//
// Names the user or the agent gives a function's parameters and local
// variables in the pseudo C view. They are stored per function in the
// project database, keyed by the name the printer gives the variable (a
// parameter's register "rdi", a stack slot "local_18", a temporary "t3"),
// and applied to the printed text whenever it is shown, so a stored lift
// never has to be redone for a rename. The printer is deterministic, so the
// same lift prints the same keys.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_VARNAMES_H
#define KRAFTWERK_SERVICE_VARNAMES_H

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringRef.h"

#include <map>
#include <string>
#include <vector>

namespace kraftwerk::service {

/// The variables of the (last, main) function in a pseudo C text: its
/// parameters, the locals declared at the top of its body, and stack slots
/// (local_X, arg_X). In order of appearance.
std::vector<std::string> pseudoVariables(llvm::StringRef text);

/// `text` with the main function's variables renamed: whole identifiers
/// only, not inside string or character literals or comments, not after
/// `.` or `->` (fields), and not in helper functions printed before it.
std::string applyVarNames(llvm::StringRef text, const std::map<std::string, std::string> &names);
/// The same renames in LLVM IR text: local values `%FROM` (the lift gives
/// the pseudo C's variables their C names in the optimized IR).
std::string applyVarNamesIR(llvm::StringRef text, const std::map<std::string, std::string> &names);

/// Checks renames against a function's pseudo C as the printer names it
/// (`raw`). `current`: the names given so far (printer name -> name);
/// `request`: shown name (a printer name or a name given before) -> new
/// name, empty restoring the printer's. Returns the new map and fills
/// `done` ("from -> to" lines) and `errors` (one line per rejected entry):
/// not a variable, not a C identifier or reserved, used by another
/// identifier of the function.
std::map<std::string, std::string>
planVarRenames(llvm::StringRef raw, const std::map<std::string, std::string> &current,
               const std::vector<std::pair<std::string, std::string>> &request, std::string &done,
               std::string &errors);

/// Stable keys for the body's temporaries (not parameters or stack slots,
/// whose printer names are stable): "@<address>.<k>", the address of the
/// line that first sets the variable and k its place among the variables
/// first set at that address. The printer's tN, ret_2, ... change with lift
/// options; the instruction that sets a variable does not. `raw`: the
/// printer's text, `lineAddrs` one per line. Printer name -> key.
std::map<std::string, std::string> stableVarKeys(llvm::StringRef raw,
                                                 llvm::ArrayRef<uint64_t> lineAddrs);
/// Stored names (keyed by stable keys or printer names) as names keyed by
/// this text's printer names (`keys` from stableVarKeys); stored keys this
/// text does not have are left out.
std::map<std::string, std::string> resolveVarNames(const std::map<std::string, std::string> &stored,
                                                   const std::map<std::string, std::string> &keys);
/// The key to store a printer name's name under.
std::string storedVarKey(const std::string &printerName,
                         const std::map<std::string, std::string> &keys);
/// The lift tool's text carries the keys in a last line "; var keys: t1=@..
/// t2=@.."; parseVarKeys reads and removes it.
std::string varKeysLine(const std::map<std::string, std::string> &keys);
std::map<std::string, std::string> parseVarKeys(std::string &text);

bool isCIdentifier(llvm::StringRef s);
bool isCReserved(llvm::StringRef s); // keywords and the type names the printer uses

} // namespace kraftwerk::service

#endif
