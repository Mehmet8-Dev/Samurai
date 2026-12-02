#pragma once

// Native C++17 Configuration Inspection & Tuning Generator (`samurai.conf`)
// tools for Samurai MCP.

#include "protocol.hpp"
#include "safety.hpp"

namespace samurai::mcp {

ToolResult HandleConfigInspect(const samurai::core::json::Value& args);
ToolResult HandleConfigGenerate(const samurai::core::json::Value& args, const SafetyConfig& safety);

}  // namespace samurai::mcp
