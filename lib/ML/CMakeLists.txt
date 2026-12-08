find_package(ZLIB REQUIRED)
set(LLVM_LINK_COMPONENTS Support)
add_llvm_library(KraftwerkML
  Gguf.cpp
  Jinja.cpp
  ModelFile.cpp
  Pickle.cpp
  PickleEval.cpp
  PickleVerdict.cpp

  LINK_LIBS
  ZLIB::ZLIB
  )
