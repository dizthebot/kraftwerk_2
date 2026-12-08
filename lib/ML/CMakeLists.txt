find_package(ZLIB REQUIRED)
set(LLVM_LINK_COMPONENTS Support)
add_llvm_library(KraftwerkML
  Gguf.cpp
  Tensors.cpp
  TorchScript.cpp
  Jinja.cpp
  Keras.cpp
  ModelFile.cpp
  Onnx.cpp
  Pickle.cpp
  PickleEval.cpp
  PickleVerdict.cpp
  PyCode.cpp

  LINK_LIBS
  ZLIB::ZLIB
  )
