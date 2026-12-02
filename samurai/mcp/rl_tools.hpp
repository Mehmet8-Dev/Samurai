#pragma once

// Native C++17 Mahoraga RL policy catalog, dry-run inference, and continual
// memory inspection tools for Samurai MCP.

#include <optional>
#include <string>

#include "json.hpp"
#include "protocol.hpp"

namespace samurai::mcp {

ToolResult HandleRlListPolicies(const samurai::core::json::Value& args);
ToolResult HandleRlMemoryInspect(const samurai::core::json::Value& args);
ToolResult HandleRlPolicyEval(const samurai::core::json::Value& args);

// Dynamic resource helper for `samurai://rl-policies/{name}`.
std::optional<std::string> ReadRlPolicyResourceJson(const std::string& name);

}  // namespace samurai::mcp
