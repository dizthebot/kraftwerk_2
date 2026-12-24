//===- Https.h - HTTPS requests done by the host ----------------*- C++ -*-===//
//
// HTTPS needs OpenSSL or the curl program. Where neither is there (the
// Android app), the host does the requests with what the system has.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_HTTPS_H
#define KRAFTWERK_SERVICE_HTTPS_H

#include <cstddef>
#include <functional>
#include <string>

namespace kraftwerk::service {

struct HttpsRequest {
  std::string url, method = "GET";
  std::string bearer; // "Authorization: Bearer", if not empty
  std::string accept, userAgent;
  const std::string *json = nullptr; // the body
  int connectSeconds = 10, totalSeconds = 600;
  bool followRedirects = false; // to https only; never with `bearer`
  /// The body as it arrives, of any status; false stops the request.
  std::function<bool(const char *, size_t)> onData;
  /// Asked from another thread while the request waits; may be empty.
  std::function<bool()> isCancelled;
};

/// Returns the HTTP status, or 0 with `error`. Any thread.
using HttpsHandler = std::function<int(const HttpsRequest &, std::string &error)>;

/// The host's handler, or an empty function. Set it before the server runs.
HttpsHandler &hostHttps();

} // namespace kraftwerk::service

#endif
