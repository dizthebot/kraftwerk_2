add_mlir_library(KraftwerkMBA
  LeanExport.cpp
  ProveCondition.cpp
  SimplifyMBA.cpp

  LINK_LIBS PUBLIC
  MLIRArithDialect
  MLIRFuncDialect
  MLIRPass
  SiMBA::Core
  KraftwerkSupport
  )
# The pre-trained proof cache in the source tree (data/proofs-v1.tsv), used
# when no installed share/kraftwerk/proofs-v1.tsv is next to the executable.
# Not on Android: it has no source tree, and the app brings the file along.
if(NOT ANDROID)
  target_compile_definitions(obj.KraftwerkMBA PRIVATE
    KRAFTWERK_DATA_DIR="${KRAFTWERK_SOURCE_DIR}/data")
endif()
