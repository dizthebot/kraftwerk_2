//===- Apk.cpp - APK/zip reading and DEX loading --------------------------===//

#include "kraftwerk/Dex/Apk.h"

#include "llvm/ADT/STLExtras.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/MemoryBuffer.h"

#include <cstring>
#include <zlib.h>

using namespace kraftwerk::dex;
using llvm::Error;
using llvm::Expected;

namespace {
Error fail(const llvm::Twine &msg) {
  return llvm::createStringError(llvm::inconvertibleErrorCode(), msg);
}
uint16_t rd16(const uint8_t *p) { return uint16_t(p[0] | (p[1] << 8)); }
uint32_t rd32(const uint8_t *p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
} // namespace

bool ZipArchive::hasZipMagic(llvm::ArrayRef<uint8_t> d) {
  return d.size() >= 4 && rd32(d.data()) == 0x04034b50;
}

Expected<ZipArchive> ZipArchive::open(std::vector<uint8_t> bytes) {
  ZipArchive z;
  z.data = std::move(bytes);
  const std::vector<uint8_t> &d = z.data;
  if (d.size() < 22)
    return fail("not a zip archive");
  // End of central directory: the last signature within the comment window.
  size_t eocd = std::string::npos;
  size_t lowest = d.size() > 22 + 0xffff ? d.size() - 22 - 0xffff : 0;
  for (size_t p = d.size() - 22 + 1; p-- > lowest;)
    if (rd32(&d[p]) == 0x06054b50) {
      eocd = p;
      break;
    }
  if (eocd == std::string::npos)
    return fail("zip: no end of central directory");
  uint32_t count = rd16(&d[eocd + 10]);
  uint32_t cdOff = rd32(&d[eocd + 16]);
  size_t p = cdOff;
  for (uint32_t i = 0; i < count; ++i) {
    if (p + 46 > d.size() || rd32(&d[p]) != 0x02014b50)
      return fail(llvm::formatv("zip: bad central directory entry {0}", i));
    Entry e;
    e.flags = rd16(&d[p + 8]);
    e.method = rd16(&d[p + 10]);
    e.compressedSize = rd32(&d[p + 20]);
    e.size = rd32(&d[p + 24]);
    uint16_t nameLen = rd16(&d[p + 28]), extraLen = rd16(&d[p + 30]),
             commentLen = rd16(&d[p + 32]);
    e.localOffset = rd32(&d[p + 42]);
    if (p + 46 + nameLen > d.size())
      return fail("zip: truncated central directory");
    e.name.assign(reinterpret_cast<const char *>(&d[p + 46]), nameLen);
    z.list.push_back(std::move(e));
    p += 46 + size_t(nameLen) + extraLen + commentLen;
  }
  return std::move(z);
}

const ZipArchive::Entry *ZipArchive::find(llvm::StringRef name) const {
  for (const Entry &e : list)
    if (e.name == name)
      return &e;
  return nullptr;
}

Expected<std::vector<uint8_t>> ZipArchive::extract(const Entry &e) const {
  size_t p = e.localOffset;
  if (p + 30 > data.size() || rd32(&data[p]) != 0x04034b50)
    return fail("zip: bad local header for " + e.name);
  size_t start = p + 30 + rd16(&data[p + 26]) + rd16(&data[p + 28]);
  if (start > data.size() || e.compressedSize > data.size() - start)
    return fail("zip: entry out of bounds: " + e.name);
  const uint8_t *src = data.data() + start;
  if (e.method == 0) // stored
    return std::vector<uint8_t>(src, src + e.compressedSize);
  if (e.method != 8)
    return fail(llvm::formatv("zip: unsupported compression method {0} for {1}", e.method, e.name));
  std::vector<uint8_t> out(e.size);
  z_stream zs{};
  if (inflateInit2(&zs, -MAX_WBITS) != Z_OK)
    return fail("zip: inflateInit failed");
  zs.next_in = const_cast<uint8_t *>(src);
  zs.avail_in = e.compressedSize;
  zs.next_out = out.data();
  zs.avail_out = uInt(out.size());
  int rc = inflate(&zs, Z_FINISH);
  size_t produced = out.size() - zs.avail_out;
  inflateEnd(&zs);
  if (rc != Z_STREAM_END || produced != e.size)
    return fail("zip: inflate failed for " + e.name);
  return std::move(out);
}

/// lib/<abi>/<name>.so
static bool isNativeLib(llvm::StringRef name) {
  return name.starts_with("lib/") && name.ends_with(".so") && name.count('/') == 2;
}

/// The APKs of a bundle, base.apk first; none for an APK (which may carry
/// other APKs among its assets).
static std::vector<const ZipArchive::Entry *> bundledApks(const ZipArchive &zip) {
  std::vector<const ZipArchive::Entry *> out;
  if (zip.find("classes.dex") || zip.find("AndroidManifest.xml"))
    return out;
  for (const ZipArchive::Entry &e : zip.entries())
    if (llvm::StringRef(e.name).ends_with_insensitive(".apk"))
      out.push_back(&e);
  llvm::stable_sort(out, [](const ZipArchive::Entry *a, const ZipArchive::Entry *b) {
    auto isBase = [](const ZipArchive::Entry *e) {
      return e->name == "base.apk" || llvm::StringRef(e->name).ends_with("/base.apk") ||
             llvm::StringRef(e->name).ends_with("/base-master.apk");
    };
    return isBase(a) > isBase(b);
  });
  return out;
}

llvm::Error kraftwerk::dex::forEachApk(
    const ZipArchive &zip,
    llvm::function_ref<llvm::Error(llvm::StringRef, const ZipArchive &)> fn) {
  std::vector<const ZipArchive::Entry *> apks = bundledApks(zip);
  if (apks.empty())
    return fn("", zip);
  for (const ZipArchive::Entry *e : apks) {
    auto bytes = zip.extract(*e);
    if (!bytes)
      return bytes.takeError();
    auto apk = ZipArchive::open(std::move(*bytes));
    if (!apk)
      return llvm::joinErrors(fail("in " + e->name), apk.takeError());
    if (llvm::Error err = fn(e->name + "!/", *apk))
      return err;
  }
  return llvm::Error::success();
}

bool kraftwerk::dex::hasAppCode(const ZipArchive &zip) {
  bool found = false;
  llvm::consumeError(forEachApk(zip, [&](llvm::StringRef, const ZipArchive &apk) {
    found |= apk.find("classes.dex") != nullptr ||
             llvm::any_of(apk.entries(), [](const ZipArchive::Entry &e) { return isNativeLib(e.name); });
    return llvm::Error::success();
  }));
  return found;
}

Expected<std::vector<LoadedDex>> kraftwerk::dex::loadDexFiles(llvm::StringRef path) {
  auto buf = llvm::MemoryBuffer::getFile(path, /*IsText=*/false, /*RequiresNullTerminator=*/false);
  if (!buf)
    return fail(path + ": " + buf.getError().message());
  std::vector<uint8_t> bytes((*buf)->getBufferStart(), (*buf)->getBufferEnd());
  std::vector<LoadedDex> out;
  if (DexFile::hasDexMagic(bytes)) {
    auto f = DexFile::create(std::move(bytes), path.str());
    if (!f)
      return f.takeError();
    out.push_back({"", std::move(*f)});
    return std::move(out);
  }
  if (!ZipArchive::hasZipMagic(bytes))
    return fail(path + ": neither a DEX file nor a zip archive");
  auto zip = ZipArchive::open(std::move(bytes));
  if (!zip)
    return zip.takeError();
  llvm::Error err = forEachApk(*zip, [&](llvm::StringRef prefix, const ZipArchive &apk) -> llvm::Error {
    for (unsigned i = 1;; ++i) {
      std::string name = i == 1 ? "classes.dex" : llvm::formatv("classes{0}.dex", i).str();
      const ZipArchive::Entry *e = apk.find(name);
      if (!e)
        return llvm::Error::success();
      auto data = apk.extract(*e);
      if (!data)
        return data.takeError();
      auto f = DexFile::create(std::move(*data), (path + "!" + prefix + name).str());
      if (!f)
        return f.takeError();
      out.push_back({(prefix + name).str(), std::move(*f)});
    }
  });
  if (err)
    return std::move(err);
  if (out.empty() && !hasAppCode(*zip))
    return fail(path + ": no classes.dex in archive");
  return std::move(out);
}
