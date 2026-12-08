//===- ModelTools.h - Agent tools for ML model sessions ---------*- C++ -*-===//

#ifndef KRAFTWERK_SERVICE_MODELTOOLS_H
#define KRAFTWERK_SERVICE_MODELTOOLS_H

#include "kraftwerk/Service/ModelSession.h"
#include "kraftwerk/Service/Tools.h"

#include "llvm/Support/JSON.h"

#include <functional>
#include <string>

namespace kraftwerk::service {

struct ModelToolContext {
  ModelSession &session;
  ResultStore &store;
  std::function<void(const std::string &type, llvm::json::Value data)> emit;
};

llvm::json::Array modelToolSchemas();
std::string runModelTool(ModelToolContext &ctx, llvm::StringRef name,
                         llvm::StringRef argumentsJson);
std::string modelAgentSystemPrompt(ModelSession &session);

} // namespace kraftwerk::service

#endif
