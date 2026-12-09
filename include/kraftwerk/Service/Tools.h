//===- Tools.h - Tools the agent can call on a session ---------*- C++ -*-===//
//
// Each tool has a name, a description and a JSON schema for its arguments
// (OpenAI function-calling format) and returns plain text for the model.
// The registry is independent of the agent loop, so it can also be served
// over MCP.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_TOOLS_H
#define KRAFTWERK_SERVICE_TOOLS_H

#include "kraftwerk/Service/Session.h"

#include "llvm/Support/JSON.h"

#include <atomic>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace kraftwerk::service {

/// Large tool results kept on the server for `read_result`.
struct ResultStore {
  std::map<unsigned, std::string> results;
  unsigned next = 1;
};

struct ToolContext {
  Session &session;
  ResultStore &store;
  const std::atomic<bool> *cancel = nullptr;
  /// UI events: "navigate" {addr}, "annotate" {addr, name|comment}.
  std::function<void(const std::string &type, llvm::json::Value data)> emit;
  /// Lift defaults from the UI (abi).
  std::string defaultAbi;
  /// The UI's lift options (resolve, mba, snapshot, devirtualize,
  /// eval_loops): used by `lift` and `rename_variables` when not given.
  llvm::json::Object defaultLift;
  /// Per function, the options of the last pseudo C (`lift` view c) read
  /// in this run: `rename_variables` resolves names in that same text.
  std::map<uint64_t, llvm::json::Object> cLifts;
};

struct Tool {
  std::string name;
  std::string description;
  llvm::json::Value parameters; // JSON schema of the arguments object
  std::function<std::string(ToolContext &, const llvm::json::Object &)> run;
};

const std::vector<Tool> &tools();

/// Runs a tool by name with its arguments as JSON text; errors come back as
/// text starting with "error:".
std::string runTool(ToolContext &ctx, llvm::StringRef name,
                    llvm::StringRef argumentsJson);

/// The tool list in the OpenAI `tools` format.
llvm::json::Array toolSchemas();

/// The agent's system prompt (Kraftwerk, the mach dialect, how to work).
std::string agentSystemPrompt(Session &session);

/// Simplifies an MBA expression given as text (variables are identifiers;
/// + - * & | ^ ~, parentheses, decimal or 0x constants) at `bits`.
std::string simplifyMBAText(const std::string &expr, unsigned bits);

} // namespace kraftwerk::service

#endif
