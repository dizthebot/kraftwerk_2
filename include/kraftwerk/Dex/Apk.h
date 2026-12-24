//===- Apk.h - APK/zip reading and DEX loading ------------------*- C++ -*-===//

#ifndef KRAFTWERK_DEX_APK_H
#define KRAFTWERK_DEX_APK_H

#include "kraftwerk/Dex/DexFile.h"

#include "llvm/ADT/STLFunctionalExtras.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/Error.h"

#include <memory>
#include <string>
#include <vector>

namespace kraftwerk::dex {

/// A minimal zip reader (stored and deflated entries, central directory
/// sizes trusted over local headers, no zip64, no encryption).
class ZipArchive {
public:
  struct Entry {
    std::string name;
    uint16_t method = 0, flags = 0;
    uint32_t compressedSize = 0, size = 0, localOffset = 0;
  };

  static llvm::Expected<ZipArchive> open(std::vector<uint8_t> data);
  static bool hasZipMagic(llvm::ArrayRef<uint8_t> data);

  const std::vector<Entry> &entries() const { return list; }
  const Entry *find(llvm::StringRef name) const;
  llvm::Expected<std::vector<uint8_t>> extract(const Entry &e) const;

private:
  std::vector<uint8_t> data;
  std::vector<Entry> list;
};

/// Calls `fn` for each APK in an archive: the archive itself (prefix ""), or
/// the APKs in a bundle of split APKs (.apks, .xapk, .apkm: a zip of a base
/// APK and its splits; prefix "split_config.arm64_v8a.apk!/"), base.apk
/// first. An APK in a bundle that does not open is an error.
llvm::Error forEachApk(const ZipArchive &zip,
                       llvm::function_ref<llvm::Error(llvm::StringRef prefix,
                                                      const ZipArchive &apk)> fn);

/// Whether the archive holds app code: classes.dex or lib/<abi>/*.so, in
/// itself or in the APKs of a bundle.
bool hasAppCode(const ZipArchive &zip);

/// One DEX file of a loaded input with its name inside the archive
/// ("classes2.dex", "base.apk!/classes.dex"; empty for a plain .dex file).
struct LoadedDex {
  std::string entryName;
  std::unique_ptr<DexFile> file;
};

/// Loads a .dex file, or the DEX files of an APK/zip/jar in multidex order
/// (classes.dex, classes2.dex, ...), of every APK in a bundle of split APKs.
/// None, without an error, for an app of native libraries only.
llvm::Expected<std::vector<LoadedDex>> loadDexFiles(llvm::StringRef path);

} // namespace kraftwerk::dex

#endif
