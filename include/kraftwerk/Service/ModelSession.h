//===- ModelSession.h - An open ML model file in Studio ---------*- C++ -*-===//
//
// Pickles, PyTorch checkpoints, NumPy, joblib and GGUF files: the file is
// mapped, analyzed once (kraftwerk/ML/ModelFile.h) and served as JSON views.
// Nothing in the file is executed. Agent conversations and other UI state
// live in a SQLite sidecar (FILE.kraftwerk.db) like the other sessions.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_MODELSESSION_H
#define KRAFTWERK_SERVICE_MODELSESSION_H

#include "kraftwerk/ML/ModelFile.h"

#include "llvm/Support/Error.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"

#include <memory>
#include <mutex>
#include <string>

struct sqlite3;

namespace kraftwerk::service {

class ModelSession {
public:
  /// Model file extensions whose content looks like a model, or any file
  /// starting with the GGUF magic.
  static bool looksLikeModel(llvm::StringRef path);
  static llvm::Expected<std::unique_ptr<ModelSession>>
  open(const std::string &path);
  ~ModelSession();

  const std::string &path() const { return filePath; }
  std::string name() const;
  const ml::ModelFile &file() const { return model; }
  llvm::ArrayRef<uint8_t> bytes() const;

  /// The summary for the session bar and the Overview pane: format,
  /// verdict, container entries, pickles, templates and every finding with
  /// a navigation target ({kind: hex|pickle|tensor|metadata|template, ...}).
  llvm::json::Value overview() const;
  /// One pickle (by index): disassembly with the file offset of each line,
  /// pseudo-Python, calls, verdict and its findings.
  llvm::json::Value pickle(size_t unit) const;
  /// GGUF views.
  llvm::json::Value ggufMetadata(size_t maxItems, size_t maxString) const;
  llvm::json::Value ggufTensors() const;
  llvm::json::Value ggufText(llvm::StringRef view) const; ///< structure | tokenizer
  /// One chat template by name: text, lint report and the syntax tree.
  llvm::json::Value chatTemplate(llvm::StringRef name) const;
  /// Bytes [offset, offset + len) as hex (len at most 64 KiB).
  llvm::json::Value hex(uint64_t offset, uint64_t len) const;

  /// The index of the pickle named or numbered (1-based) `which`, or the
  /// first one when empty; -1 if none matches.
  int findPickle(llvm::StringRef which) const;

  std::string extra(const std::string &key) const;
  void setExtra(const std::string &key, const std::string &json);

private:
  std::string filePath;
  std::unique_ptr<llvm::MemoryBuffer> buffer;
  ml::ModelFile model;
  mutable std::mutex mu;
  sqlite3 *db = nullptr;

  void openDatabase();
};

} // namespace kraftwerk::service

#endif
