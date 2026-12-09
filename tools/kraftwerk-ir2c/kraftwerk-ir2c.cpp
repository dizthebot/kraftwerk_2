//===- kraftwerk-ir2c.cpp - LLVM IR to Kraftwerk's pseudo C ------------===//
//
// Kraftwerk™ © 2026 Peter Garba
//
// Prints the pseudo C of every defined function of an LLVM IR file, as the
// C view prints a lifted function: for tests of the printer on hand-written
// IR (every instruction form), without a binary.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/PseudoC.h"

#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"

using namespace llvm;

static cl::opt<std::string> input(cl::Positional, cl::desc("<input .ll>"), cl::init("-"));
static cl::opt<bool> countOnly("count-unsupported",
                               cl::desc("print only each function's number of UNSUPPORTED constructs"));

int main(int argc, char **argv) {
  InitLLVM init(argc, argv);
  cl::ParseCommandLineOptions(argc, argv, "LLVM IR to Kraftwerk pseudo C\n");
  LLVMContext ctx;
  SMDiagnostic err;
  std::unique_ptr<Module> m = parseIRFile(input, err, ctx);
  if (!m) {
    err.print(argv[0], errs());
    return 1;
  }
  for (Function &f : *m) {
    if (f.isDeclaration())
      continue;
    auto pc = kraftwerk::service::printPseudoC(f, 0);
    if (countOnly)
      outs() << f.getName() << ": " << pc.unsupported << "\n";
    else
      outs() << pc.text << "\n";
  }
  return 0;
}
