set(LLVM_TARGET_DEFINITIONS AArch64Semantics.td)
tablegen(KRAFTWERK AArch64Semantics.inc -gen-a64-semantics
  -I ${KRAFTWERK_SOURCE_DIR}/include)
add_public_tablegen_target(KraftwerkAArch64SemanticsIncGen)

set(LLVM_LINK_COMPONENTS
  AArch64Desc
  AArch64Disassembler
  AArch64Info
  MC
  MCDisassembler
  Support
  TargetParser
  )

add_mlir_library(KraftwerkAArch64
  AArch64Semantics.cpp
  CallSlot.cpp
  Decoder.cpp
  Lifter.cpp
  MachineState.cpp
  SemBuilder.cpp

  DEPENDS
  KraftwerkAArch64SemanticsIncGen

  LINK_LIBS PUBLIC
  KraftwerkMach
  KraftwerkSupport
  KraftwerkTargetCommon
  MLIRArithDialect
  MLIRControlFlowDialect
  MLIRFuncDialect
  MLIRLLVMDialect
  )
target_include_directories(obj.KraftwerkAArch64 PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
