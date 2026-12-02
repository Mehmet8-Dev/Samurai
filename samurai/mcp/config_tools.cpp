#include "config_tools.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "../cli/config_loader.hpp"

namespace samurai::mcp {

namespace {

namespace fs = std::filesystem;
using samurai::core::json::Value;

std::string LowerCopy(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::string OptStr(const Value& obj, const char* key, const std::string& def = "") {
  if (const Value* v = obj.find(key); v && v->is_string()) return v->as_string(def);
  return def;
}

std::int64_t OptInt(const Value& obj, const char* key, std::int64_t def) {
  if (const Value* v = obj.find(key); v && v->is_number()) return v->as_int(def);
  return def;
}

bool OptBool(const Value& obj, const char* key, bool def) {
  if (const Value* v = obj.find(key); v && v->is_bool()) return v->as_bool(def);
  return def;
}

bool IsSensitiveKey(const std::string& env_name) {
  return env_name.find("SECRET") != std::string::npos ||
         env_name.find("TOKEN") != std::string::npos ||
         env_name.find("PASSWORD") != std::string::npos ||
         env_name.find("PRIVATE_KEY") != std::string::npos;
}

std::string MaskIfSensitive(const std::string& env_name, const std::string& val) {
  if (!IsSensitiveKey(env_name) || val.empty()) return val;
  if (val.size() <= 4) return "****";
  return val.substr(0, 2) + "***" + val.substr(val.size() - 2);
}

std::string ResolveConfigFilePath(const std::string& explicit_path, std::string& source_out) {
  std::error_code ec;
  if (!explicit_path.empty()) {
    source_out = "explicit";
    return explicit_path;
  }
  if (const char* env_cfg = std::getenv("SAMURAI_CONFIG"); env_cfg && env_cfg[0] != '\0') {
    source_out = "SAMURAI_CONFIG";
    return env_cfg;
  }
  std::string home_cfg;
  if (const char* home = std::getenv("HOME"); home && home[0] != '\0') {
    home_cfg = std::string(home) + "/.config/samurai/samurai.conf";
  }
  const char* candidates[] = {
      "./samurai.conf",
      home_cfg.empty() ? nullptr : home_cfg.c_str(),
      "/etc/samurai/samurai.conf",
      "./config/samurai.conf.example",
  };
  const char* labels[] = {"cwd", "home", "system", "example"};
  for (int i = 0; i < 4; ++i) {
    if (candidates[i] && fs::is_regular_file(candidates[i], ec)) {
      source_out = labels[i];
      return candidates[i];
    }
  }
  source_out = "none";
  return "";
}

bool IsSafeWritePath(const std::string& path) {
  if (path.empty() || path.find("..") != std::string::npos) return false;
  if (path.front() == '/' && path.rfind("/tmp/", 0) != 0) return false;
  return true;
}

}  // namespace

ToolResult HandleConfigInspect(const Value& args) {
  const std::string explicit_path = OptStr(args, "path", "");
  std::string source;
  const std::string chosen = ResolveConfigFilePath(explicit_path, source);

  std::error_code ec;
  Value out = Value::Object();
  out.set("source", Value::Str(source));
  out.set("path", chosen.empty() ? Value::Null() : Value::Str(chosen));

  if (chosen.empty()) {
    out.set("exists", Value::Bool(false));
    out.set("entries", Value::Array());
    return MakeToolSuccess(std::move(out));
  }
  if (!fs::is_regular_file(chosen, ec)) {
    return MakeToolError("Config file not found: " + chosen);
  }
  out.set("exists", Value::Bool(true));

  std::ifstream in(chosen);
  if (!in.is_open()) {
    return MakeToolError("Unable to open config file: " + chosen);
  }

  Value entries = Value::Array();
  Value sections = Value::Object();
  std::string section;
  std::string line;
  while (std::getline(in, line)) {
    line = samurai::cli::detail::Trim(samurai::cli::detail::StripInlineComment(line));
    if (line.empty()) continue;
    if (line.front() == '[' && line.back() == ']') {
      section = samurai::cli::detail::Trim(line.substr(1, line.size() - 2));
      if (!sections.find(section)) sections.set(section, Value::Object());
      continue;
    }
    const std::size_t eq = line.find('=');
    if (eq == std::string::npos) continue;
    const std::string key = samurai::cli::detail::Trim(line.substr(0, eq));
    const std::string val = samurai::cli::detail::Unquote(line.substr(eq + 1));
    if (key.empty()) continue;

    const std::string env_name = samurai::cli::detail::MapConfigKeyToEnv(section, key);
    const char* env_val = std::getenv(env_name.c_str());
    const bool env_overrides = (env_val != nullptr && env_val[0] != '\0');
    const std::string effective = env_overrides ? std::string(env_val) : val;

    Value e = Value::Object();
    e.set("section", Value::Str(section));
    e.set("key", Value::Str(key));
    e.set("env_var", Value::Str(env_name));
    e.set("file_value", Value::Str(MaskIfSensitive(env_name, val)));
    e.set("env_overrides", Value::Bool(env_overrides));
    e.set("effective_value", Value::Str(MaskIfSensitive(env_name, effective)));
    entries.push_back(std::move(e));
  }

  out.set("entry_count", Value::Int(static_cast<std::int64_t>(entries.elements().size())));
  out.set("entries", std::move(entries));
  return MakeToolSuccess(std::move(out));
}

ToolResult HandleConfigGenerate(const Value& args, const SafetyConfig& safety) {
  std::string err;
  const SafetyConfig eff = EffectiveSafetyConfig(args, safety, &err);
  if (!err.empty()) return MakeToolError(err);

  const std::string profile = LowerCopy(OptStr(args, "profile", "balanced"));
  const std::string iface = OptStr(args, "iface", "");
  const std::string log_level = LowerCopy(OptStr(args, "log_level", "info"));
  const bool warm_workers = OptBool(args, "warm_workers", true);
  const std::string wire_abi = LowerCopy(OptStr(args, "wire_abi", "v1"));
  const bool use_tsc = OptBool(args, "use_tsc", true);
  const int dpdk_port = static_cast<int>(std::max<std::int64_t>(0, OptInt(args, "dpdk_port", 0)));
  const int dpdk_tx_queues = static_cast<int>(std::clamp<std::int64_t>(OptInt(args, "dpdk_tx_queues", 1), 1, 32));
  const int dpdk_base_core = static_cast<int>(std::max<std::int64_t>(0, OptInt(args, "dpdk_base_core", 2)));
  const bool ipfix_enabled = OptBool(args, "ipfix_enabled", false);
  std::string ipfix_collector = OptStr(args, "ipfix_collector", "127.0.0.1");
  const int ipfix_port = static_cast<int>(std::clamp<std::int64_t>(OptInt(args, "ipfix_port", 4739), 1, 65535));
  const int ipfix_sample_rate = static_cast<int>(std::clamp<std::int64_t>(OptInt(args, "ipfix_sample_rate", 1000), 1, 1000000));
  const std::string rl_policy = OptStr(args, "rl_policy", "mahoraga");

  if (ipfix_enabled) {
    std::string resolved;
    auto chk = ResolveMcpTarget(ipfix_collector, eff, resolved);
    if (!chk.ok) {
      return MakeToolError("ipfix_collector blocked by fail-closed MCP safety gate: " + chk.reason);
    }
    ipfix_collector = resolved;
  }

  std::ostringstream ini;
  ini << "# Generated by samurai_mcp (profile=" << profile << ")\n\n"
      << "[general]\n"
      << "log_level = " << log_level << "\n"
      << "warm_workers = " << (warm_workers ? 1 : 0) << "\n"
      << "wire_abi = " << wire_abi << "\n\n"
      << "[pacing]\n"
      << "use_tsc = " << (use_tsc ? 1 : 0) << "\n\n";

  // [af_packet]
  const int ring_mb = (profile == "af_packet" || profile == "telco") ? 128 : 64;
  const int busy_poll_us = (profile == "af_packet" || profile == "l7") ? 50 : 25;
  ini << "[af_packet]\n";
  if (!iface.empty()) ini << "iface = " << iface << "\n";
  ini << "block_size_kb = 1024\n"
      << "frames_per_block = 256\n"
      << "frame_size = 2048\n"
      << "ring_target_mb = " << ring_mb << "\n"
      << "mlock_ring = 1\n"
      << "prefault_ring = 1\n"
      << "qdisc_bypass = 1\n"
      << "hugepage_mode = " << (profile == "dpdk" || profile == "af_packet" ? "always" : "auto") << "\n"
      << "hugepage_size_kb = 2048\n"
      << "busy_poll_us = " << busy_poll_us << "\n"
      << "poll_timeout_ms = 1\n"
      << "spin_limit = 64\n"
      << "txring_adaptive = 1\n"
      << "txring_flush_mode = adaptive\n\n";

  if (profile == "af_xdp" && !iface.empty()) {
    ini << "[af_xdp]\n"
        << "iface = " << iface << "\n\n";
  }

  ini << "[dpdk]\n"
      << "port_id = " << dpdk_port << "\n"
      << "queue_id = 0\n"
      << "tx_queues = " << dpdk_tx_queues << "\n"
      << "base_core = " << dpdk_base_core << "\n"
      << "gpu_p2p = " << (profile == "gpu_p2p" ? 1 : 0) << "\n\n";

  ini << "[custom_tcp]\n"
      << "mode = " << (profile == "af_xdp" ? "custom_tcp" : (profile == "dpdk" ? "dpdk" : "auto")) << "\n"
      << "connect_timeout_ms = 2000\n"
      << "idle_timeout_ms = 5000\n"
      << "initial_rto_ms = 250\n"
      << "max_retransmits = 3\n"
      << "busy_poll = 1\n"
      << "drain_ms = 50\n\n";

  if (profile == "telco") {
    ini << "[telco]\n";
    if (!iface.empty()) ini << "iface = " << iface << "\n";
    ini << "transport = af_packet\n\n";
  }

  ini << "[gpu_p2p]\n"
      << "bar1_p2p = " << (profile == "gpu_p2p" ? 1 : 0) << "\n"
      << "geforce_p2p = " << (profile == "gpu_p2p" ? 1 : 0) << "\n"
      << "dpdk_port = " << dpdk_port << "\n\n";

  ini << "[doca]\n"
      << "enable = " << (profile == "doca" ? 1 : 0) << "\n"
      << "task_slots = 4096\n"
      << "progress_loops = 64\n\n";

  ini << "[telemetry]\n"
      << "ipfix_enabled = " << (ipfix_enabled ? 1 : 0) << "\n"
      << "ipfix_collector = " << ipfix_collector << "\n"
      << "ipfix_port = " << ipfix_port << "\n"
      << "ipfix_sample_rate = " << ipfix_sample_rate << "\n"
      << "ipfix_domain_id = 1\n"
      << "ipfix_export_interval_ms = 1000\n"
      << "ipfix_flow_capacity = 65536\n"
      << "ipfix_netflow_v9 = 0\n\n";

  ini << "[cluster]\n"
      << "rl_policy = " << rl_policy << "\n";

  const std::string content = ini.str();
  const bool do_write = OptBool(args, "write", false);
  const std::string output_path = OptStr(args, "output_path", "");

  Value out = Value::Object();
  out.set("profile", Value::Str(profile));
  out.set("content", Value::Str(content));
  out.set("written", Value::Bool(false));

  if (do_write) {
    if (!IsSafeWritePath(output_path)) {
      return MakeToolError("output_path must be a relative workspace path or /tmp/... without '..'");
    }
    std::error_code ec;
    const fs::path p(output_path);
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    if (!f.is_open()) {
      return MakeToolError("Failed to write generated config to: " + output_path);
    }
    f << content;
    if (!f.good()) {
      return MakeToolError("I/O error writing config to: " + output_path);
    }
    out.set("written", Value::Bool(true));
    out.set("output_path", Value::Str(output_path));
  }

  return MakeToolSuccess(std::move(out));
}

}  // namespace samurai::mcp
