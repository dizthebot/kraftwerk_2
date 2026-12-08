set(LLVM_LINK_COMPONENTS Object Support)
add_mlir_library(KraftwerkSupport
  BinaryImage.cpp
  Lean.cpp
  MiniDump.cpp

  LINK_LIBS PUBLIC
  Zydis::Zydis
  )
