cmake_minimum_required(VERSION 3.20.0)
project(kraftwerk VERSION 0.5.1 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 17 CACHE STRING "C++ standard to conform to")
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(WIN32)
  # Keep windows.h (pulled in by unicorn.h and the Windows-environment code)
  # from defining the min()/max() macros, which otherwise clobber std::min /
  # std::max in those translation units.
  add_compile_definitions(NOMINMAX)
endif()

find_package(MLIR REQUIRED CONFIG)
message(STATUS "Using MLIRConfig.cmake in: ${MLIR_DIR}")
message(STATUS "Using LLVMConfig.cmake in: ${LLVM_DIR} (LLVM ${LLVM_PACKAGE_VERSION})")

# Cross builds (Android): the LLVM packages name tblgen tools that run on the
# target; use the ones of a native build.
set(KRAFTWERK_NATIVE_LLVM_BIN "" CACHE PATH "bin/ of an LLVM/MLIR build for the build machine (cross builds)")
if(KRAFTWERK_NATIVE_LLVM_BIN)
  set(MLIR_TABLEGEN_EXE ${KRAFTWERK_NATIVE_LLVM_BIN}/mlir-tblgen)
  set(MLIR_TABLEGEN_TARGET "")
  set(LLVM_TABLEGEN_EXE ${KRAFTWERK_NATIVE_LLVM_BIN}/llvm-tblgen)
  set(LLVM_TABLEGEN_TARGET "")
endif()

set(LLVM_LIT_ARGS "-sv" CACHE STRING "Default options for lit")
set(LLVM_RUNTIME_OUTPUT_INTDIR ${CMAKE_BINARY_DIR}/bin)
set(LLVM_LIBRARY_OUTPUT_INTDIR ${CMAKE_BINARY_DIR}/lib)
set(MLIR_BINARY_DIR ${CMAKE_BINARY_DIR})

list(APPEND CMAKE_MODULE_PATH "${MLIR_CMAKE_DIR}")
list(APPEND CMAKE_MODULE_PATH "${LLVM_CMAKE_DIR}")
include(TableGen)
include(AddLLVM)
include(AddMLIR)
include(HandleLLVMOptions)

set(KRAFTWERK_SOURCE_DIR ${PROJECT_SOURCE_DIR})
set(KRAFTWERK_BINARY_DIR ${PROJECT_BINARY_DIR})
include_directories(${LLVM_INCLUDE_DIRS})
include_directories(${MLIR_INCLUDE_DIRS})
include_directories(${KRAFTWERK_SOURCE_DIR}/include)
include_directories(${KRAFTWERK_BINARY_DIR}/include)
link_directories(${LLVM_BUILD_LIBRARY_DIR})
add_definitions(${LLVM_DEFINITIONS})
add_compile_definitions(KRAFTWERK_VERSION="${PROJECT_VERSION}")
# Installed binaries find bundled shared libraries in ../lib.
if(APPLE)
  set(CMAKE_INSTALL_RPATH "@executable_path/../lib")
elseif(UNIX)
  set(CMAKE_INSTALL_RPATH "\$ORIGIN/../lib")
endif()

include(cmake/Dependencies.cmake)

# The service always generates x86-64 code and decodes AArch64 itself, on
# any host: both backends are required.
foreach(target X86 AArch64)
  if (NOT "${target}" IN_LIST LLVM_TARGETS_TO_BUILD)
    message(FATAL_ERROR "Kraftwerk needs an LLVM built with the ${target} target "
      "(LLVM_TARGETS_TO_BUILD=${LLVM_TARGETS_TO_BUILD}); rebuild LLVM with "
      "-DLLVM_TARGETS_TO_BUILD=\"X86;AArch64;ARM\"")
  endif()
endforeach()

# ARMv7 needs an LLVM built with the ARM target.
if ("ARM" IN_LIST LLVM_TARGETS_TO_BUILD)
  set(KRAFTWERK_HAVE_ARM ON)
  set(KRAFTWERK_ARM_LIB KraftwerkARM)
  add_compile_definitions(KRAFTWERK_HAVE_ARM)
else()
  set(KRAFTWERK_HAVE_ARM OFF)
endif()
# RISC-V needs an LLVM built with the RISCV target (docs/riscv-plan.md).
if ("RISCV" IN_LIST LLVM_TARGETS_TO_BUILD)
  set(KRAFTWERK_HAVE_RISCV ON)
  set(KRAFTWERK_RISCV_LIB KraftwerkRISCV)
  add_compile_definitions(KRAFTWERK_HAVE_RISCV)
else()
  set(KRAFTWERK_HAVE_RISCV OFF)
endif()
add_subdirectory(utils/kraftwerk-tblgen)
add_subdirectory(include)
add_subdirectory(lib)
add_subdirectory(tools)
add_subdirectory(test)

# Release layout (cmake --install): bin/ with the user-facing tools,
# share/kraftwerk/web with the Studio frontend (build it first: npm run build
# in web/). The server finds the frontend there relative to its executable.
install(TARGETS kraftwerk-server kraftwerk-lift kraftwerk-dex kraftwerk-java kraftwerk-js kraftwerk-wasm kraftwerk-clr kraftwerk-model
        RUNTIME DESTINATION bin COMPONENT kraftwerk)
install(DIRECTORY ${KRAFTWERK_SOURCE_DIR}/web/dist/
        DESTINATION share/kraftwerk/web COMPONENT kraftwerk OPTIONAL)
# The pre-trained proof cache (scripts/train-proof-cache.sh).
if(EXISTS ${KRAFTWERK_SOURCE_DIR}/data/proofs-v1.tsv)
  install(FILES ${KRAFTWERK_SOURCE_DIR}/data/proofs-v1.tsv
          DESTINATION share/kraftwerk COMPONENT kraftwerk)
endif()
