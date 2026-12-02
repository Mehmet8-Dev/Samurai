#pragma once

// Native C++17 Host Capabilities, Doctor Diagnostics & Network Preflight tools:
//   - samurai_host_capabilities (NICs, queues, HugePages, GPU/DOCA, CapEff, RLIMIT_NOFILE)
//   - samurai_doctor            (BuildDoctorReport MCP diagnostics)
//   - samurai_net_preflight     (Dry-run target safety + ResolveCustomTcpEnv + TCP reachability)

#include "protocol.hpp"
#include "safety.hpp"

namespace samurai::mcp {

ToolResult HandleHostCapabilities(const samurai::core::json::Value& args);
ToolResult HandleDoctor(const samurai::core::json::Value& args);
ToolResult HandleNetPreflight(const samurai::core::json::Value& args, const SafetyConfig& safety);
ToolResult HandleGpuInspect(const samurai::core::json::Value& args);
ToolResult HandleXdpInspect(const samurai::core::json::Value& args, const SafetyConfig& safety);

}  // namespace samurai::mcp
