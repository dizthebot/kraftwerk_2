//===- DexSession.h - a loaded DEX/APK for Kraftwerk Studio ----*- C++ -*-===//
//
// The DEX counterpart of Session: classes and methods, per-method views
// (structured Java-like pseudocode, smali, jir, JNI C, the dex dialect),
// optionally after deobfuscation, cross references and string literals.
// Requests are serialized (one MLIRContext); views are cached.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_DEXSESSION_H
#define KRAFTWERK_SERVICE_DEXSESSION_H

#include "llvm/Support/Error.h"

#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

struct sqlite3;

namespace mlir {
class MLIRContext;
}

namespace kraftwerk {
namespace dex {
class DexProgram;
}
namespace jvm {
class JvmProgram;
}

class DexSession {
public:
  struct MethodInfo {
    std::string name, proto;
    uint32_t access = 0;
    bool hasCode = false;
  };
  struct ClassInfo {
    std::string descriptor, super, source;
    uint32_t access = 0;
    std::vector<MethodInfo> methods;
    std::vector<std::pair<std::string, std::string>> fields; ///< name, type
  };
  struct View {
    std::string text, error;
    std::string stats; ///< deobfuscation summary
    /// Strings the deobfuscator decrypted: where they are in `text`
    /// (1-based line, byte column and length) and the decryptor method.
    struct Mark {
      unsigned line = 0, col = 0, len = 0;
      std::string method, literal;
    };
    std::vector<Mark> marks;
  };
  struct Ref {
    std::string method; ///< "Lcls;->m(..)R"
    int64_t pc;
    std::string kind; ///< invoke, field, string, type
    std::string text; ///< the referenced string (strings) or ref
  };

  /// True for a DEX file or a zip/APK with classes.dex.
  static bool looksLikeDex(const std::string &path);
  static llvm::Expected<std::unique_ptr<DexSession>> open(const std::string &path);
  ~DexSession();

  const std::string &path() const { return filePath; }
  std::string format() const; ///< "DEX" or "APK"
  unsigned dexFiles() const;
  const std::vector<ClassInfo> &classes() const { return classList; }
  unsigned methodCount() const;

  /// `kind`: java, smali, jir, jni, dex.
  static void markDecrypted(View &v, const std::string &kind);
  /// The user's names of the method's locals in its java view.
  void applyLocalNames(View &v, const std::string &sym, const std::string &kind);
  View view(const std::string &sym, const std::string &kind, bool deobfuscate);
  /// Places that reference `ref` (a method, field or type descriptor).
  std::vector<Ref> xrefs(const std::string &ref);
  /// Methods called from a method.
  std::vector<std::string> callees(const std::string &sym);
  /// String literals with where they are used.
  std::vector<Ref> strings();

  //===--- Project database (PATH.kraftwerk.db, SQLite) -----------------===//
  // User names for classes ("Lcls;"), methods ("Lcls;->m(..)R") and fields
  // ("Lcls;->f:T"), comments on any of them, and UI state (agent chat).
  // Names show in the pseudo-Java view and the class list.

  const std::string &databasePath() const { return dbPath; }
  std::map<std::string, std::string> names();
  std::map<std::string, std::string> comments();
  /// The user name of a symbol, or "".
  std::string userName(const std::string &sym);
  /// Sets (empty: removes) a name; false with `error` for an unknown symbol
  /// or a name that is not a Java identifier. "METHOD#local" names a local
  /// variable (or parameter) of the method's java view, as shown.
  bool rename(const std::string &sym, const std::string &name, std::string &error);
  bool setComment(const std::string &sym, const std::string &text, std::string &error);
  std::string extra(const std::string &key);
  void setExtra(const std::string &key, const std::string &json);
  /// Whether `sym` names a class, method or field of the app.
  bool knownSymbol(const std::string &sym);

private:
  DexSession() = default;
  void buildIndex();
  std::mutex mu;
  std::string filePath;
  std::unique_ptr<mlir::MLIRContext> ctx;
  std::unique_ptr<dex::DexProgram> prog;
  std::unique_ptr<jvm::JvmProgram> jvmProg;
  std::vector<ClassInfo> classList;
  std::map<std::string, View> cache;
  bool indexed = false;
  std::multimap<std::string, Ref> refIndex;
  std::vector<Ref> stringList;

  void openDatabase();
  void dropJavaViews();
  void dbPut(const char *table, const std::string &key, const std::string &value);
  std::string dbPath;
  ::sqlite3 *db = nullptr;
  std::mutex annMu; ///< the maps below and the database
  std::map<std::string, std::string> userNames, userComments, extras;
};

} // namespace kraftwerk

#endif
