add_mlir_dialect(DexOps dex)
add_mlir_doc(DexOps DexOps Dex/ -gen-op-doc)

set(LLVM_TARGET_DEFINITIONS DexOps.td)
tablegen(KRAFTWERK DexOpcodes.inc -gen-dex-opcodes
  -I ${KRAFTWERK_SOURCE_DIR}/include -I ${MLIR_INCLUDE_DIRS})
add_public_tablegen_target(KraftwerkDexOpcodesIncGen)
# (Empty in cross builds, which CMake before 4 does not accept here.)
if(KRAFTWERK_TABLEGEN_TARGET)
  add_dependencies(KraftwerkDexOpcodesIncGen ${KRAFTWERK_TABLEGEN_TARGET})
endif()
