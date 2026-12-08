//===- ProjectPaths.h - Where project databases live ------------*- C++ -*-===//
//
// Kraftwerk keeps a project database (names, comments, types, stored
// lifts) per opened file. It lives in a per-user directory, not next to
// the file, so opening something in a read-only or shared folder leaves
// nothing there:
//
//   Linux    $XDG_DATA_HOME/kraftwerk/projects (~/.local/share/...)
//   macOS    ~/Library/Application Support/kraftwerk/projects
//   Windows  %LOCALAPPDATA%\kraftwerk\projects
//
// named NAME-HASH.kraftwerk.db (HASH: of the file's absolute path). A
// FILE.kraftwerk.db that already exists next to the file (earlier
// versions) keeps being used. --project-dir / $KRAFTWERK_PROJECT_DIR
// choose another directory, or "beside" for next to the file.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_PROJECTPATHS_H
#define KRAFTWERK_SERVICE_PROJECTPATHS_H

#include "llvm/ADT/StringRef.h"

#include <string>

namespace kraftwerk::service {

/// A directory, "beside", or "" (the environment, then the default).
void setProjectDir(llvm::StringRef dir);

/// The directory project databases go to; "" in "beside" mode.
std::string projectDirectory();

/// The project database of `filePath`.
std::string projectDatabasePath(llvm::StringRef filePath);

/// A directory for files derived from `filePath` (`what`: "libs", ...),
/// next to its database.
std::string projectDataPath(llvm::StringRef filePath, llvm::StringRef what);

} // namespace kraftwerk::service

#endif
