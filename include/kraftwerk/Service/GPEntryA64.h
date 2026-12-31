//===- GPEntryA64.h - GlobalPlatform TA entry recogniser (AArch64) -*- C++ -*-===//
//
// Recognises a GlobalPlatform / QSEE trusted-application entry point by the
// shape of its body, not by a name (these binaries are stripped). The GP
// Internal Core API hands a command to the TA through
//
//   TEE_Result TA_InvokeCommandEntryPoint(void *ctx, uint32_t commandID,
//                                          uint32_t paramTypes,
//                                          TEE_Param params[4]);
//   TEE_Result TA_OpenSessionEntryPoint(uint32_t paramTypes,
//                                        TEE_Param params[4], void **ctx);
//
// Both decode `paramTypes` as four 4-bit fields (one TEE_PARAM_TYPE per slot)
// and walk `params`, an array of four 16-byte {ptr,size}/{a,b} unions. That
// pair of idioms -- nibble extraction from the types word plus 16-byte-strided
// access through the params pointer -- is distinctive enough to find the
// handler that auto-discovery reaches only through the framework's indirect
// dispatch. The invoke handler additionally switches on `commandID`.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_GPENTRYA64_H
#define KRAFTWERK_SERVICE_GPENTRYA64_H

#include "kraftwerk/Service/Disassembler.h"

#include <vector>

namespace kraftwerk::service {

class GPEntryA64 {
public:
  enum class Role { None, InvokeCommand, OpenSession };

  struct Match {
    Role role = Role::None;
    unsigned score = 0;       // confidence weight; 0 when role is None
    unsigned nibbles = 0;     // distinct paramTypes 4-bit field extractions
    unsigned paramFields = 0; // distinct TEE_Param[4] field offsets accessed
    bool cmdSwitch = false;   // commandID used as a selector (invoke only)
  };

  static const char *roleName(Role r) {
    switch (r) {
    case Role::InvokeCommand: return "TA_InvokeCommandEntryPoint";
    case Role::OpenSession:   return "TA_OpenSessionEntryPoint";
    case Role::None:          return "";
    }
    return "";
  }

  /// Scores one AArch64 function (its decoded instructions, in address order,
  /// and extent) against the two GP entry-point idioms and returns the better
  /// match, or Role::None when neither is convincing.
  static Match classify(const std::vector<Insn> &insns, const FunctionExtent &ext);
};

} // namespace kraftwerk::service

#endif
