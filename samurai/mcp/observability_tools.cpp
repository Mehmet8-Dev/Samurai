#include "observability_tools.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <cmath>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "../cli/kpi_gate.hpp"
#include "../control/audit_log.hpp"
#include "../control/sut_probe.hpp"
#include "../core/http_client.hpp"
#include "../telemetry/ipfix_exporter.hpp"

namespace samurai::mcp {

namespace {

using samurai::core::json::Value;

// Extract host and port from http(s)://host[:port]/path.
bool ParseUrlHostPort(const std::string& url,
                      std::string& scheme_out,
                      std::string& host_out,
                      int& port_out) {
  std::size_t pos = url.find("://");
  if (pos == std::string::npos) return false;
  scheme_out = url.substr(0, pos);
  std::size_t auth_start = pos + 3;
  std::size_t path_start = url.find('/', auth_start);
  std::string auth = (path_start == std::string::npos)
                         ? url.substr(auth_start)
                         : url.substr(auth_start, path_start - auth_start);
  if (auth.empty()) return false;
  if (auth.front() == '[') {
    // IPv6 literal not supported for IPv4 target safety
    return false;
  }
  std::size_t colon = auth.rfind(':');
  if (colon != std::string::npos) {
    host_out = auth.substr(0, colon);
    try {
      port_out = std::stoi(auth.substr(colon + 1));
    } catch (...) {
      return false;
    }
  } else {
    host_out = auth;
    port_out = (scheme_out == "https") ? 443 : 80;
  }
  return !host_out.empty() && port_out > 0 && port_out <= 65535;
}

double ExtractNumber(const Value& obj, const std::vector<std::string>& keys, double def = 0.0) {
  if (!obj.is_object()) return def;
  for (const auto& k : keys) {
    if (const Value* v = obj.find(k); v && v->is_number()) {
      return v->as_double(def);
    }
  }
  // Also check nested "summary" or "stats" or "telemetry"
  for (const char* nested : {"summary", "stats", "telemetry", "result"}) {
    if (const Value* sub = obj.find(nested); sub && sub->is_object()) {
      for (const auto& k : keys) {
        if (const Value* v = sub->find(k); v && v->is_number()) {
          return v->as_double(def);
        }
      }
    }
  }
  return def;
}

std::uint64_t ExtractU64(const Value& obj, const std::vector<std::string>& keys, std::uint64_t def = 0) {
  double d = ExtractNumber(obj, keys, static_cast<double>(def));
  return d >= 0.0 ? static_cast<std::uint64_t>(d) : def;
}

Value DeltaMetricJson(double base, double cand, bool lower_is_better) {
  Value m = Value::Object();
  m.set("baseline", Value::Double(base));
  m.set("candidate", Value::Double(cand));
  double diff = cand - base;
  m.set("delta", Value::Double(diff));
  double pct = (std::fabs(base) > 1e-9) ? (diff / base) * 100.0 : 0.0;
  m.set("delta_pct", Value::Double(pct));
  bool regressed = lower_is_better ? (diff > 0.0 && pct > 5.0) : (diff < 0.0 && pct < -5.0);
  m.set("regressed", Value::Bool(regressed));
  return m;
}

}  // namespace

ToolResult HandleSutProbe(const Value& args, const SafetyConfig& safety) {
  std::string err;
  SafetyConfig eff = EffectiveSafetyConfig(args, safety, &err);
  if (!err.empty()) return MakeToolError(err);

  const Value* prom_v = args.find("prometheus_url");
  if (!prom_v || !prom_v->is_string() || prom_v->as_string().empty()) {
    return MakeToolError("prometheus_url is required (e.g. http://127.0.0.1:9090)");
  }
  const std::string prom_url = prom_v->as_string();

  std::string scheme, host;
  int port = 0;
  if (!ParseUrlHostPort(prom_url, scheme, host, port)) {
    return MakeToolError("Invalid prometheus_url format; expected http(s)://host[:port]");
  }
  std::string resolved_ip;
  auto gate = ResolveMcpTarget(host, eff, resolved_ip);
  if (!gate.ok) {
    return MakeToolError(std::string("Target safety gate rejected prometheus_url host: ") + gate.reason);
  }

  samurai::control::SutProbeConfig cfg;
  cfg.enabled = true;
  cfg.prometheus_url = prom_url;
  if (const Value* v = args.find("latency_p99_query"); v && v->is_string()) {
    cfg.latency_p99_query = v->as_string();
  }
  if (const Value* v = args.find("insecure"); v && v->is_bool()) {
    cfg.insecure = v->as_bool(false);
  }
  if (const Value* v = args.find("timeout_s"); v && v->is_number()) {
    int t = static_cast<int>(v->as_int(5));
    if (t >= 1 && t <= 60) cfg.timeout_s = t;
  }
  if (const Value* qv = args.find("queries"); qv && qv->is_array()) {
    for (const auto& item : qv->elements()) {
      if (!item.is_object()) continue;
      const Value* name = item.find("name");
      const Value* promql = item.find("promql");
      if (name && name->is_string() && promql && promql->is_string() &&
          !name->as_string().empty() && !promql->as_string().empty()) {
        cfg.extra.push_back(samurai::control::SutQuery{name->as_string(), promql->as_string()});
      }
    }
  }

  if (cfg.latency_p99_query.empty() && cfg.extra.empty()) {
    return MakeToolError("At least one of latency_p99_query or queries[{name, promql}] must be provided");
  }

  samurai::control::SutProbe probe(cfg);
  auto sample = probe.Scrape();

  Value out = Value::Object();
  out.set("prometheus_url", Value::Str(prom_url));
  out.set("resolved_ip", Value::Str(resolved_ip));
  out.set("sample", samurai::control::SutProbe::SampleJson(sample));
  out.set("ok", Value::Bool(sample.ok));
  return MakeToolSuccess(std::move(out));
}

ToolResult HandleSutWaitHealthy(const Value& args, const SafetyConfig& safety) {
  std::string err;
  SafetyConfig eff = EffectiveSafetyConfig(args, safety, &err);
  if (!err.empty()) return MakeToolError(err);

  std::string health_url;
  if (const Value* v = args.find("health_url"); v && v->is_string()) {
    health_url = v->as_string();
  }
  std::string prom_url;
  if (const Value* v = args.find("prometheus_url"); v && v->is_string()) {
    prom_url = v->as_string();
  }
  if (health_url.empty() && prom_url.empty()) {
    return MakeToolError("Provide health_url and/or prometheus_url");
  }

  std::string resolved_health_ip;
  if (!health_url.empty()) {
    std::string scheme, host;
    int port = 0;
    if (!ParseUrlHostPort(health_url, scheme, host, port)) {
      return MakeToolError("Invalid health_url format; expected http(s)://host[:port]/path");
    }
    auto gate = ResolveMcpTarget(host, eff, resolved_health_ip);
    if (!gate.ok) {
      return MakeToolError(std::string("Target safety gate rejected health_url: ") + gate.reason);
    }
  }

  std::string promql;
  if (const Value* v = args.find("promql"); v && v->is_string()) {
    promql = v->as_string();
  }
  double max_value = 1e18;
  bool has_max = false;
  if (const Value* v = args.find("max_value"); v && v->is_number()) {
    max_value = v->as_double();
    has_max = true;
  }
  double min_value = -1e18;
  bool has_min = false;
  if (const Value* v = args.find("min_value"); v && v->is_number()) {
    min_value = v->as_double();
    has_min = true;
  }

  if (!prom_url.empty()) {
    std::string scheme, host;
    int port = 0;
    if (!ParseUrlHostPort(prom_url, scheme, host, port)) {
      return MakeToolError("Invalid prometheus_url format");
    }
    std::string resolved_prom_ip;
    auto gate = ResolveMcpTarget(host, eff, resolved_prom_ip);
    if (!gate.ok) {
      return MakeToolError(std::string("Target safety gate rejected prometheus_url: ") + gate.reason);
    }
  }

  int timeout_s = 30;
  if (const Value* v = args.find("timeout_s"); v && v->is_number()) {
    timeout_s = static_cast<int>(v->as_int(30));
    if (timeout_s < 1) timeout_s = 1;
    if (timeout_s > 300) timeout_s = 300;
  }
  int interval_ms = 500;
  if (const Value* v = args.find("interval_ms"); v && v->is_number()) {
    interval_ms = static_cast<int>(v->as_int(500));
    if (interval_ms < 100) interval_ms = 100;
    if (interval_ms > 10000) interval_ms = 10000;
  }
  int expected_status = 200;
  if (const Value* v = args.find("expected_status"); v && v->is_number()) {
    expected_status = static_cast<int>(v->as_int(200));
  }
  bool insecure = args.find("insecure") && args.find("insecure")->as_bool(false);

  const auto start = std::chrono::steady_clock::now();
  const auto deadline = start + std::chrono::seconds(timeout_s);
  int attempts = 0;
  bool healthy = false;
  int last_status = 0;
  std::string last_error;
  double last_prom_val = 0.0;
  bool has_prom_val = false;

  while (true) {
    ++attempts;
    bool http_ok = true;
    if (!health_url.empty()) {
      samurai::core::http::HttpOptions opts;
      opts.method = "GET";
      opts.insecure = insecure;
      opts.timeout_s = 3;
      auto resp = samurai::core::http::Request(health_url, opts);
      last_status = resp.status;
      if (!resp.ok || resp.status != expected_status) {
        http_ok = false;
        last_error = resp.ok ? ("unexpected HTTP status " + std::to_string(resp.status)) : resp.error;
      }
    }

    bool prom_ok = true;
    if (http_ok && !prom_url.empty() && !promql.empty()) {
      samurai::control::SutProbeConfig pcfg;
      pcfg.enabled = true;
      pcfg.prometheus_url = prom_url;
      pcfg.insecure = insecure;
      pcfg.timeout_s = 3;
      pcfg.extra.push_back(samurai::control::SutQuery{"check", promql});
      samurai::control::SutProbe probe(pcfg);
      auto sample = probe.Scrape();
      auto it = sample.metrics.find("check");
      if (!sample.ok || it == sample.metrics.end()) {
        prom_ok = false;
        last_error = sample.error.empty() ? "promql returned no value" : sample.error;
      } else {
        last_prom_val = it->second;
        has_prom_val = true;
        if (has_max && last_prom_val > max_value) {
          prom_ok = false;
          last_error = "promql value above max_value";
        }
        if (has_min && last_prom_val < min_value) {
          prom_ok = false;
          last_error = "promql value below min_value";
        }
      }
    }

    if (http_ok && prom_ok) {
      healthy = true;
      last_error.clear();
      break;
    }

    if (std::chrono::steady_clock::now() >= deadline) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(interval_ms));
  }

  auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - start).count();

  Value out = Value::Object();
  out.set("healthy", Value::Bool(healthy));
  out.set("attempts", Value::Int(attempts));
  out.set("elapsed_ms", Value::Int(elapsed_ms));
  if (!health_url.empty()) {
    out.set("health_url", Value::Str(health_url));
    out.set("last_http_status", Value::Int(last_status));
  }
  if (has_prom_val) {
    out.set("last_prom_value", Value::Double(last_prom_val));
  }
  if (!last_error.empty()) {
    out.set("last_error", Value::Str(last_error));
  }
  return MakeToolSuccess(std::move(out));
}

ToolResult HandleEvaluateKpi(const Value& args) {
  const Value* stats_v = args.find("stats");
  if (!stats_v || !stats_v->is_object()) {
    return MakeToolError("stats object is required");
  }
  const Value* thresh_v = args.find("thresholds");
  if (!thresh_v || !thresh_v->is_object()) {
    return MakeToolError("thresholds object is required");
  }

  samurai::orchestrator::RunStats s;
  s.rate_accuracy_pct = ExtractNumber(*stats_v, {"rate_accuracy_pct"});
  s.wire_loss_est_pct = ExtractNumber(*stats_v, {"wire_loss_est_pct", "wire_loss_pct"});
  s.errors = ExtractU64(*stats_v, {"errors", "error_count"});
  s.sent = ExtractU64(*stats_v, {"sent", "packets_sent", "requests_sent"});
  s.tls_handshakes_completed = ExtractU64(*stats_v, {"tls_handshakes_completed", "tls_handshakes"});
  s.dns_queries_sent = ExtractU64(*stats_v, {"dns_queries_sent", "dns_queries"});
  s.dhcp_leases_active = ExtractU64(*stats_v, {"dhcp_leases_active", "dhcp_leases"});
  s.hot_path_zero_copy_tx_bytes = ExtractU64(*stats_v, {"hot_path_zero_copy_tx_bytes", "zc_tx_bytes"});
  s.tcp_timer_wheel_overflows = ExtractU64(*stats_v, {"tcp_timer_wheel_overflows", "tcp_timer_overflows"});

  samurai::cli::KpiThresholds t;
  if (const Value* v = thresh_v->find("min_rate_accuracy_pct"); v && v->is_number())
    t.min_rate_accuracy_pct = v->as_double();
  if (const Value* v = thresh_v->find("max_wire_loss_pct"); v && v->is_number())
    t.max_wire_loss_pct = v->as_double();
  if (const Value* v = thresh_v->find("max_errors"); v && v->is_number())
    t.max_errors = v->as_double();
  if (const Value* v = thresh_v->find("min_sent"); v && v->is_number())
    t.min_sent = v->as_double();
  if (const Value* v = thresh_v->find("min_tls_handshakes"); v && v->is_number())
    t.min_tls_handshakes = v->as_double();
  if (const Value* v = thresh_v->find("min_dns_queries"); v && v->is_number())
    t.min_dns_queries = v->as_double();
  if (const Value* v = thresh_v->find("min_dhcp_leases"); v && v->is_number())
    t.min_dhcp_leases = v->as_double();
  if (const Value* v = thresh_v->find("min_zc_tx_bytes"); v && v->is_number())
    t.min_zc_tx_bytes = v->as_double();
  if (const Value* v = thresh_v->find("max_tcp_overflows"); v && v->is_number())
    t.max_tcp_overflows = v->as_double();

  auto res = samurai::cli::EvaluateKpiGate(t, s);
  auto parsed = samurai::core::json::Parse(samurai::cli::KpiGateJson(res));
  if (!parsed.ok) {
    return MakeToolError("Failed to serialize KPI gate result");
  }
  return MakeToolSuccess(std::move(parsed.value));
}

ToolResult HandleCompareRuns(const Value& args) {
  const Value* base_v = args.find("baseline");
  const Value* cand_v = args.find("candidate");
  if (!base_v || !base_v->is_object() || !cand_v || !cand_v->is_object()) {
    return MakeToolError("Both baseline and candidate JSON objects are required");
  }

  struct MetricSpec {
    const char* name;
    std::vector<std::string> keys;
    bool lower_is_better;
  };
  const std::vector<MetricSpec> specs = {
      {"actual_rps", {"actual_rps", "rps", "achieved_rps"}, false},
      {"sent", {"sent", "packets_sent", "requests_sent"}, false},
      {"errors", {"errors", "error_count"}, true},
      {"wire_loss_est_pct", {"wire_loss_est_pct", "wire_loss_pct"}, true},
      {"latency_p50_ms", {"latency_p50_ms", "p50_ms"}, true},
      {"latency_p95_ms", {"latency_p95_ms", "p95_ms"}, true},
      {"latency_p99_ms", {"latency_p99_ms", "p99_ms", "l7_request_latency_p99_ms"}, true},
      {"rate_accuracy_pct", {"rate_accuracy_pct"}, false},
  };

  Value deltas = Value::Object();
  Value regressions = Value::Array();
  for (const auto& spec : specs) {
    double b = ExtractNumber(*base_v, spec.keys, -1.0);
    double c = ExtractNumber(*cand_v, spec.keys, -1.0);
    if (b < 0.0 && c < 0.0) continue;
    double b_val = b < 0.0 ? 0.0 : b;
    double c_val = c < 0.0 ? 0.0 : c;
    Value dm = DeltaMetricJson(b_val, c_val, spec.lower_is_better);
    if (dm.find("regressed") && dm.find("regressed")->as_bool(false)) {
      regressions.push_back(Value::Str(spec.name));
    }
    deltas.set(spec.name, std::move(dm));
  }

  Value out = Value::Object();
  out.set("metrics", std::move(deltas));
  out.set("regression_count", Value::Int(static_cast<std::int64_t>(regressions.elements().size())));
  out.set("regressions", std::move(regressions));
  out.set("overall_status",
          Value::Str(out.find("regression_count")->as_int(0) == 0 ? "pass_or_improved" : "regression_detected"));
  return MakeToolSuccess(std::move(out));
}

ToolResult HandleIpfixProbe(const Value& args, const SafetyConfig& safety) {
  std::string err;
  SafetyConfig eff = EffectiveSafetyConfig(args, safety, &err);
  if (!err.empty()) return MakeToolError(err);

  samurai::telemetry::ExporterConfig cfg;
  if (const Value* v = args.find("collector_ip"); v && v->is_string() && !v->as_string().empty()) {
    cfg.collector_ip = v->as_string();
  }
  if (const Value* v = args.find("collector_port"); v && v->is_number()) {
    int p = static_cast<int>(v->as_int(4739));
    if (p < 1 || p > 65535) return MakeToolError("collector_port must be 1..65535");
    cfg.collector_port = static_cast<std::uint16_t>(p);
  }
  if (const Value* v = args.find("observation_domain_id"); v && v->is_number()) {
    cfg.observation_domain_id = static_cast<std::uint32_t>(v->as_int(1));
  }
  if (const Value* v = args.find("netflow_v9"); v && v->is_bool()) {
    cfg.enable_netflow_v9 = v->as_bool(false);
  }
  bool send_udp = args.find("send_udp") && args.find("send_udp")->as_bool(false);

  if (send_udp) {
    std::string resolved_ip;
    auto gate = ResolveMcpTarget(cfg.collector_ip, eff, resolved_ip);
    if (!gate.ok) {
      return MakeToolError(std::string("Target safety gate rejected collector_ip: ") + gate.reason);
    }
    cfg.collector_ip = resolved_ip;
  }

  samurai::telemetry::IpfixExporter exporter(cfg);
  samurai::telemetry::SamuraiFlowRecord rec{};
  inet_pton(AF_INET, "10.0.0.1", &rec.key.src_ip);
  inet_pton(AF_INET, "10.0.0.2", &rec.key.dst_ip);
  rec.key.src_port = htons(51500);
  rec.key.dst_port = htons(443);
  rec.key.protocol = 6;
  rec.packet_count = 100;
  rec.byte_count = 64000;
  rec.tcp_flags_or = 0x18;

  const auto now_s = static_cast<std::uint32_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
  auto pkt = exporter.BuildExportPacket(&rec, 1, now_s, 1000, true);

  bool udp_sent = false;
  std::string udp_error;
  if (send_udp) {
    if (!exporter.InitSocket()) {
      udp_error = "Failed to initialize UDP socket for collector";
    } else {
      udp_sent = exporter.ExportRecords(&rec, 1, now_s, 1000);
      if (!udp_sent) udp_error = "ExportRecords failed";
      exporter.CloseSocket();
    }
  }

  Value out = Value::Object();
  out.set("format", Value::Str(cfg.enable_netflow_v9 ? "netflow_v9" : "ipfix_v10"));
  out.set("collector_ip", Value::Str(cfg.collector_ip));
  out.set("collector_port", Value::Int(cfg.collector_port));
  out.set("observation_domain_id", Value::Int(cfg.observation_domain_id));
  out.set("template_id", Value::Int(cfg.template_id));
  out.set("packet_bytes", Value::Int(static_cast<std::int64_t>(pkt.size())));
  out.set("send_udp", Value::Bool(send_udp));
  out.set("udp_sent", Value::Bool(udp_sent));
  if (!udp_error.empty()) out.set("udp_error", Value::Str(udp_error));
  out.set("exported_packets", Value::Int(exporter.exported_packets()));
  out.set("exported_records", Value::Int(static_cast<std::int64_t>(exporter.exported_records())));
  return MakeToolSuccess(std::move(out));
}

ToolResult HandleAuditVerify(const Value& args) {
  const Value* path_v = args.find("path");
  if (!path_v || !path_v->is_string() || path_v->as_string().empty()) {
    return MakeToolError("path to RBAC audit log JSONL file is required");
  }
  const std::string path = path_v->as_string();
  auto res = samurai::control::RbacAuditLog::Verify(path);

  std::size_t line_count = 0;
  std::ifstream in(path);
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty()) ++line_count;
  }

  Value out = Value::Object();
  out.set("path", Value::Str(path));
  out.set("ok", Value::Bool(res.ok));
  out.set("entries", Value::Int(static_cast<std::int64_t>(line_count)));
  if (!res.error.empty()) out.set("error", Value::Str(res.error));
  return MakeToolSuccess(std::move(out));
}

ToolResult HandleSafetyPolicy(const Value& args, const SafetyConfig& safety) {
  std::string err;
  SafetyConfig eff = EffectiveSafetyConfig(args, safety, &err);
  if (!err.empty()) return MakeToolError(err);

  Value allow_arr = Value::Array();
  for (const auto& t : eff.allow_targets) allow_arr.push_back(Value::Str(t));
  Value deny_arr = Value::Array();
  for (const auto& t : eff.deny_targets) deny_arr.push_back(Value::Str(t));
  Value workers_arr = Value::Array();
  for (const auto& w : AllowedWorkers()) workers_arr.push_back(Value::Str(w));
  Value protos_arr = Value::Array();
  for (const auto& p : AllowedProtocols()) protos_arr.push_back(Value::Str(p));

  Value out = Value::Object();
  out.set("fail_closed_public_ip_blocked", Value::Bool(true));
  out.set("allow_public_target_flag_exposed", Value::Bool(false));
  out.set("allow_targets", std::move(allow_arr));
  out.set("deny_targets", std::move(deny_arr));
  out.set("max_packet_count", Value::Int(static_cast<std::int64_t>(eff.max_packet_count)));
  out.set("max_timeout_s", Value::Int(eff.max_timeout_s));
  out.set("allowed_workers", std::move(workers_arr));
  out.set("allowed_protocols", std::move(protos_arr));
  return MakeToolSuccess(std::move(out));
}

}  // namespace samurai::mcp
