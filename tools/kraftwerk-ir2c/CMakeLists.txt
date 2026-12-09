add_llvm_executable(kraftwerk-ir2c
  kraftwerk-ir2c.cpp
  )
llvm_update_compile_flags(kraftwerk-ir2c)

target_link_libraries(kraftwerk-ir2c PRIVATE
  KraftwerkService
  KraftwerkSupport
  LLVMIRReader
  LLVMCore
  LLVMSupport
  )
