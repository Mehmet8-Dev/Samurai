#pragma once

// Native C++17 Extended MCP Tools:
//   - samurai_k8s_scale          (Kubernetes Deployment/StatefulSet scale GET/PATCH)
//   - samurai_telco_bench        (Typed 4G/5G Telco GTP-U/PFCP/SCTP/Diameter/SIP-RTP runner)
//   - samurai_scenario_templates (Ready-to-compile Scenario JSON template synthesizer)

#include "protocol.hpp"
#include "safety.hpp"

namespace samurai::mcp {

ToolResult HandleK8sScale(const samurai::core::json::Value& args, const SafetyConfig& safety);
ToolResult HandleTelcoBench(const samurai::core::json::Value& args, const SafetyConfig& safety);
ToolResult HandleScenarioTemplates(const samurai::core::json::Value& args);

}  // namespace samurai::mcp
