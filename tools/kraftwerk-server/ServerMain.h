//===- ServerMain.h - The Studio server as a function -----------*- C++ -*-===//
//
// kraftwerk-server's main without the process set-up (signal handlers), so
// that the Android app can run it on a thread of its engine process
// (android/, tools/kraftwerk-server/AndroidEngine.cpp).
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVER_SERVERMAIN_H
#define KRAFTWERK_SERVER_SERVERMAIN_H

#include <functional>
#include <string>

/// Runs the server with the options of the command line; returns the exit
/// code. `ready`, if set, is called once the port is bound, with the port.
/// At most once per process: the options are global.
int kraftwerkServerMain(int argc, const char *const *argv,
                        const std::function<void(unsigned)> &ready);

/// The work that runs in the background: "" for none, else a short text
/// ("Lifting all functions") and how far it is (-1: not known).
struct ServerActivity {
  std::string what;
  int percent = -1;
};
/// From any thread, once the server is ready.
ServerActivity kraftwerkServerActivity();

#endif
