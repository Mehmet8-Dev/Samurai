#pragma once

// Native C++17 Control-Plane Security, Auth & HA tools for Samurai MCP:
//   - samurai_auth_jwt          (HS256 JWT mint & verify via samurai_control)
//   - samurai_curve_keygen      (ZeroMQ CURVE Z85 keypair generation/derivation)
//   - samurai_audit_query       (RbacAuditLog verify + filter/query entries)
//   - samurai_cluster_ha_status (Static / FileLease / Redis HA leader inspection)

#include "protocol.hpp"
#include "safety.hpp"

namespace samurai::mcp {

ToolResult HandleAuthJwt(const samurai::core::json::Value& args);
ToolResult HandleCurveKeygen(const samurai::core::json::Value& args);
ToolResult HandleAuditQuery(const samurai::core::json::Value& args);
ToolResult HandleClusterHaStatus(const samurai::core::json::Value& args, const SafetyConfig& safety);

}  // namespace samurai::mcp
