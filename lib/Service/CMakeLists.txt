set(LLVM_LINK_COMPONENTS Core Support Demangle Passes AsmParser TransformUtils Target Object DebugInfoDWARF
  DebugInfoPDB DebugInfoCodeView DebugInfoMSF
  X86CodeGen X86Desc X86Info X86AsmParser)

set(KRAFTWERK_SERVICE_MBA)
if(KRAFTWERK_HAVE_SIMBA)
  set(KRAFTWERK_SERVICE_MBA KraftwerkMBA SiMBA::Core)
endif()

# The type libraries (data/types/*.types, text; scripts/types/generate.py)
# are compressed at build time and embedded with .incbin.
file(GLOB KRAFTWERK_TYPELIBS CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/data/types/*.types)
set(KRAFTWERK_TYPELIB_EMBEDS "")
set(KRAFTWERK_TYPELIB_ENTRIES "")
set(KRAFTWERK_TYPELIB_GZ "")
foreach(lib ${KRAFTWERK_TYPELIBS})
  get_filename_component(name ${lib} NAME_WE)
  string(MAKE_C_IDENTIFIER "kraftwerk_types_${name}" sym)
  set(gz ${CMAKE_CURRENT_BINARY_DIR}/types/${name}.types.gz)
  add_custom_command(OUTPUT ${gz}
    COMMAND ${CMAKE_COMMAND} -DIN=${lib} -DOUT=${gz} -P ${PROJECT_SOURCE_DIR}/cmake/GzipFile.cmake
    DEPENDS ${lib} ${PROJECT_SOURCE_DIR}/cmake/GzipFile.cmake
    COMMENT "Compressing type library ${name}")
  list(APPEND KRAFTWERK_TYPELIB_GZ ${gz})
  string(APPEND KRAFTWERK_TYPELIB_EMBEDS "KW_EMBED(${sym}, \"${gz}\")\n")
  string(APPEND KRAFTWERK_TYPELIB_ENTRIES "  {\"${name}\", ${sym}, ${sym}_end},\n")
endforeach()
file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/types)
configure_file(TypeLibraryData.c.in ${CMAKE_CURRENT_BINARY_DIR}/TypeLibraryData.c @ONLY)
add_custom_target(KraftwerkTypeLibraries DEPENDS ${KRAFTWERK_TYPELIB_GZ})
set_source_files_properties(${CMAKE_CURRENT_BINARY_DIR}/TypeLibraryData.c PROPERTIES
  OBJECT_DEPENDS "${KRAFTWERK_TYPELIB_GZ}")
find_package(ZLIB REQUIRED)
# Without Unicorn, lib/Emu/NoUnicorn.cpp provides emulateFunction.
set(KRAFTWERK_FUNCTION_EMULATOR)
set(LLVM_OPTIONAL_SOURCES FunctionEmulator.cpp)
if(KRAFTWERK_HAVE_UNICORN)
  set(KRAFTWERK_FUNCTION_EMULATOR FunctionEmulator.cpp)
endif()

add_mlir_library(KraftwerkService
  Analysis.cpp
  ArgNotes.cpp
  CryptoTables.cpp
  Guids.cpp
  DexSession.cpp
  DexTools.cpp
  JsSession.cpp
  JsTools.cpp
  WasmSession.cpp
  WasmTools.cpp
  AssemblySession.cpp
  ClrTools.cpp
  ModelSession.cpp
  ModelTools.cpp
  Disassembler.cpp
  FunctionDiscovery.cpp
  ${KRAFTWERK_FUNCTION_EMULATOR}
  FunctionFuzzer.cpp
  LiftPipeline.cpp
  VMHandlers.cpp
  IREvaluator.cpp
  LLVMMBA.cpp
  Patcher.cpp
  JNI.cpp
  Prototypes.cpp
  ReturnPair.cpp
  CallSites.cpp
  ConstRegsA64.cpp
  GPEntryA64.cpp
  PseudoC.cpp
  SelfContainedC.cpp
  CDecl.cpp
  SessionTypes.cpp
  SessionDebug.cpp
  DebugInfo/Locate.cpp
  DebugInfo/Import.cpp
  DebugInfo/PdbImport.cpp
  DebugInfo/DwarfImport.cpp
  DebugInfo/Cab.cpp
  TypeLibrary.cpp
  ${CMAKE_CURRENT_BINARY_DIR}/TypeLibraryData.c
  ProjectPaths.cpp
  Session.cpp
  ObjectFlow.cpp
  ObjectTypes.cpp
  Rtti.cpp
  LoopEvaluation.cpp
  StackFrame.cpp
  CVE.cpp
  OssIndex.cpp
  UserSignatures.cpp
  DebugTypes.cpp
  SourceLayout.cpp
  VarNames.cpp
  Tools.cpp

  LINK_LIBS PUBLIC
  KraftwerkX86
  KraftwerkVM
  KraftwerkAArch64
  KraftwerkBPF
  ${KRAFTWERK_ARM_LIB}
  ${KRAFTWERK_RISCV_LIB}
  KraftwerkDalvik
  KraftwerkJvm
  KraftwerkJvmTarget
  KraftwerkJIRToC
  KraftwerkJS
  KraftwerkJSDeobfuscate
  KraftwerkWasm
  KraftwerkTargetWasm
  KraftwerkWasmToLLVM
  KraftwerkClr
  KraftwerkClrDialect
  KraftwerkCil
  KraftwerkClrToC
  KraftwerkML
  KraftwerkEmu
  KraftwerkMachToLLVM
  KraftwerkSupport
  MLIRBuiltinToLLVMIRTranslation
  MLIRLLVMToLLVMIRTranslation
  MLIRLLVMIRTransforms
  MLIRTargetLLVMIRExport
  MLIRTransforms
  ${KRAFTWERK_SERVICE_MBA}
  PkgConfig::SQLITE3
  ZLIB::ZLIB
  )
# Tool handlers report argument errors with exceptions.
if(MSVC)
  target_compile_options(obj.KraftwerkService PRIVATE /EHsc)
else()
  target_compile_options(obj.KraftwerkService PRIVATE -fexceptions)
endif()
add_dependencies(KraftwerkService KraftwerkTypeLibraries)
