#pragma once

// Modular C++17 Model Context Protocol (MCP) JSON-RPC 2.0 engine.
// Implements MCP protocolVersion "2024-11-05" over stdio (newline-delimited JSON)
// with Tools, Resources (portable Skills & Worker playbooks), and Prompts using
// samurai_core's dependency-free JSON parser/serializer.

#include <functional>
#include <istream>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

#include "json.hpp"

namespace samurai::mcp {

inline constexpr const char* kServerName = "samurai-mcp";
inline constexpr const char* kServerVersion = "3.5.1";
inline constexpr const char* kProtocolVersion = "2024-11-05";

struct ToolResult {
  samurai::core::json::Value payload;
  bool is_error = false;
};

using ToolHandler = std::function<ToolResult(const samurai::core::json::Value& args)>;

struct ToolAnnotations {
  bool has_annotations = false;
  bool read_only_hint = false;
  bool destructive_hint = false;
  bool idempotent_hint = false;
  bool open_world_hint = false;
};

struct ToolSpec {
  std::string name;
  std::string description;
  samurai::core::json::Value input_schema;
  ToolHandler handler;
  ToolAnnotations annotations{};
};

struct ResourceSpec {
  std::string uri;
  std::string name;
  std::string description;
  std::string mime_type = "text/markdown";
  std::function<std::string()> reader;
};

struct ResourceTemplateSpec {
  std::string uri_template;
  std::string name;
  std::string description;
  std::string mime_type = "application/json";
  std::function<std::optional<std::string>(const std::string& uri)> matcher_reader;
};

struct PromptArgument {
  std::string name;
  std::string description;
  bool required = false;
};

struct PromptSpec {
  std::string name;
  std::string description;
  std::vector<PromptArgument> arguments;
  std::function<std::string(const samurai::core::json::Value& args)> renderer;
};

// Convenience builders for tool handlers.
ToolResult MakeToolSuccess(samurai::core::json::Value payload);
ToolResult MakeToolError(const std::string& message);

class McpServer {
 public:
  McpServer(std::string name = kServerName, std::string version = kServerVersion);

  void RegisterTool(ToolSpec spec);
  void RegisterResource(ResourceSpec spec);
  void RegisterResourceTemplate(ResourceTemplateSpec spec);
  void RegisterPrompt(PromptSpec spec);
  void SetToolAnnotations(const std::string& tool_name, const ToolAnnotations& annotations);

  // Dispatches a single JSON-RPC 2.0 request object. Returns std::nullopt for
  // notifications that require no response.
  std::optional<samurai::core::json::Value> HandleRequest(const samurai::core::json::Value& req) const;

  // Parses and dispatches a single raw JSON line.
  std::optional<std::string> HandleLine(const std::string& line) const;

  // Runs the newline-delimited JSON-RPC 2.0 loop over `in`/`out` until EOF.
  int RunStream(std::istream& in, std::ostream& out) const;

  std::size_t ToolCount() const { return tools_.size(); }
  std::size_t ResourceCount() const { return resources_.size(); }
  std::size_t ResourceTemplateCount() const { return resource_templates_.size(); }
  std::size_t PromptCount() const { return prompts_.size(); }

 private:
  std::string name_;
  std::string version_;
  std::vector<ToolSpec> tools_;
  std::vector<ResourceSpec> resources_;
  std::vector<ResourceTemplateSpec> resource_templates_;
  std::vector<PromptSpec> prompts_;
};

}  // namespace samurai::mcp
