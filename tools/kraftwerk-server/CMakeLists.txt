set(LLVM_OPTIONAL_SOURCES AndroidEngine.cpp)
add_llvm_executable(kraftwerk-server kraftwerk-server.cpp ModelManager.cpp)
llvm_update_compile_flags(kraftwerk-server)
# cpp-httplib needs exceptions and threads.
if(MSVC)
  target_compile_options(kraftwerk-server PRIVATE /EHsc)
else()
  target_compile_options(kraftwerk-server PRIVATE -fexceptions)
endif()
target_include_directories(kraftwerk-server PRIVATE
  ${KRAFTWERK_SOURCE_DIR}/third_party/httplib)
target_compile_definitions(kraftwerk-server PRIVATE
  KRAFTWERK_WEB_DIST="${KRAFTWERK_SOURCE_DIR}/web/dist")
find_package(Threads REQUIRED)
target_link_libraries(kraftwerk-server PRIVATE
  KraftwerkService
  Threads::Threads
  )
# Enable native HTTPS in cpp-httplib when OpenSSL is available (otherwise
# kraftwerk-server falls back to curl for https:// LLM endpoints).
if(APPLE AND NOT DEFINED OPENSSL_ROOT_DIR)
  foreach(_ossl_hint /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3)
    if(EXISTS "${_ossl_hint}")
      set(OPENSSL_ROOT_DIR "${_ossl_hint}")
      break()
    endif()
  endforeach()
endif()
find_package(OpenSSL QUIET)
if(OpenSSL_FOUND)
  target_compile_definitions(kraftwerk-server PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
  target_link_libraries(kraftwerk-server PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  if(APPLE)
    target_compile_definitions(kraftwerk-server PRIVATE CPPHTTPLIB_USE_CERTS_FROM_MACOSX_KEYCHAIN)
    target_link_libraries(kraftwerk-server PRIVATE "-framework CoreFoundation" "-framework Security")
  endif()
endif()

# The engine of the Android app: the server as a shared library that
# android/ loads through JNI (scripts/build-android.sh).
if(ANDROID)
  add_library(kraftwerk-android SHARED AndroidEngine.cpp kraftwerk-server.cpp ModelManager.cpp)
  llvm_update_compile_flags(kraftwerk-android)
  set_target_properties(kraftwerk-android PROPERTIES OUTPUT_NAME kraftwerk)
  target_compile_options(kraftwerk-android PRIVATE -fexceptions)
  target_include_directories(kraftwerk-android PRIVATE
    ${KRAFTWERK_SOURCE_DIR}/third_party/httplib)
  target_compile_definitions(kraftwerk-android PRIVATE
    KRAFTWERK_SERVER_LIBRARY KRAFTWERK_WEB_DIST="")
  target_link_libraries(kraftwerk-android PRIVATE KraftwerkService Threads::Threads log)
  # Only the JNI entry points are exported. pthread_create goes through
  # AndroidEngine.cpp, which gives threads the stack they have on Linux.
  target_link_options(kraftwerk-android PRIVATE
    -Wl,--exclude-libs,ALL -Wl,--gc-sections -Wl,--wrap=pthread_create
    -Wl,-z,max-page-size=16384)
endif()
