#pragma once

// Native C++17 SUT Observability, KPI Gate, Run Comparison, IPFIX Telemetry,
// and Tamper-Evident Audit / Safety Policy MCP tools:
//   - samurai_sut_probe       (Prometheus /api/v1/query instant correlation)
//   - samurai_sut_wait_healthy (HTTP + optional PromQL readiness waiter)
//   - samurai_evaluate_kpi    (EvaluateKpiGate over RunStats + KpiThresholds)
//   - samurai_compare_runs    (Baseline vs candidate delta & regression analysis)
//   - samurai_ipfix_probe     (IPFIX v10 / NetFlow v9 template & flow export check)
//   - samurai_audit_verify    (RbacAuditLog::Verify SHA-256 chain check)
//   - samurai_safety_policy   (Active fail-closed SafetyConfig inspection)

#include "protocol.hpp"
#include "safety.hpp"

namespace samurai::mcp {

ToolResult HandleSutProbe(const samurai::core::json::Value& args, const SafetyConfig& safety);
ToolResult HandleSutWaitHealthy(const samurai::core::json::Value& args, const SafetyConfig& safety);
ToolResult HandleEvaluateKpi(const samurai::core::json::Value& args);
ToolResult HandleCompareRuns(const samurai::core::json::Value& args);
ToolResult HandleIpfixProbe(const samurai::core::json::Value& args, const SafetyConfig& safety);
ToolResult HandleAuditVerify(const samurai::core::json::Value& args);
ToolResult HandleSafetyPolicy(const samurai::core::json::Value& args, const SafetyConfig& safety);
ToolResult HandleTelemetryMetrics(const samurai::core::json::Value& args, const SafetyConfig& safety);
ToolResult HandleReportGenerate(const samurai::core::json::Value& args);

}  // namespace samurai::mcp
