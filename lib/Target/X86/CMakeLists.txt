set(LLVM_TARGET_DEFINITIONS X86Semantics.td)
tablegen(KRAFTWERK X86Semantics.inc -gen-x86-semantics
  -I ${KRAFTWERK_SOURCE_DIR}/include)
add_public_tablegen_target(KraftwerkX86SemanticsIncGen)

add_mlir_library(KraftwerkX86
  FoldImageLoads.cpp
  ImageMemory.cpp
  Lifter.cpp
  MachineState.cpp
  PromoteStack.cpp
  SavedChanges.cpp
  PruneState.cpp
  Resolve.cpp
  SemBuilder.cpp
  Unflatten.cpp
  X87.cpp
  X86Semantics.cpp

  DEPENDS
  KraftwerkX86SemanticsIncGen

  LINK_LIBS PUBLIC
  KraftwerkMach
  KraftwerkMachToLLVM
  KraftwerkTargetCommon
  KraftwerkAArch64
  KraftwerkBPF
  ${KRAFTWERK_ARM_LIB}
  ${KRAFTWERK_RISCV_LIB}
  KraftwerkSupport
  MLIRArithDialect
  MLIRControlFlowDialect
  MLIRFuncDialect
  MLIRLLVMDialect
  MLIRMathDialect
  MLIRPass
  MLIRTransforms
  Zydis::Zydis
  )
target_include_directories(obj.KraftwerkX86 PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
