set(LLVM_LINK_COMPONENTS Object Support)
add_mlir_library(KraftwerkSupport
  BinaryImage.cpp
  MiniDump.cpp

  LINK_LIBS PUBLIC
  Zydis::Zydis
  )
