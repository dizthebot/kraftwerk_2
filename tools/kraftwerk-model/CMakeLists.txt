add_llvm_executable(kraftwerk-model
  kraftwerk-model.cpp
  )
llvm_update_compile_flags(kraftwerk-model)

target_link_libraries(kraftwerk-model PRIVATE
  KraftwerkML
  LLVMSupport
  )
