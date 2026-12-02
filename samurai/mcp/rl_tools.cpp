#include "rl_tools.hpp"

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "../control/ban_memory.hpp"
#include "../control/novelty_detector.hpp"
#include "../control/online_adapter.hpp"
#include "../control/rl_policy.hpp"
#include "../control/variant_memory.hpp"

namespace samurai::mcp {

namespace {

namespace fs = std::filesystem;
using samurai::control::kActionFields;
using samurai::control::RlPolicy;
using samurai::control::RlStateInputs;
using samurai::core::json::Parse;
using samurai::core::json::Value;

constexpr std::size_t kActionFieldCount = sizeof(kActionFields) / sizeof(kActionFields[0]);

std::string LowerCopy(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::string OptStr(const Value& obj, const char* key, const std::string& def = "") {
  if (const Value* v = obj.find(key); v && v->is_string()) return v->as_string(def);
  return def;
}

double OptDouble(const Value& obj, const char* key, double def) {
  if (const Value* v = obj.find(key); v && v->is_number()) return v->as_double(def);
  return def;
}

int OptInt(const Value& obj, const char* key, int def) {
  if (const Value* v = obj.find(key); v && v->is_number()) return static_cast<int>(v->as_int(def));
  return def;
}

bool OptBool(const Value& obj, const char* key, bool def) {
  if (const Value* v = obj.find(key); v && v->is_bool()) return v->as_bool(def);
  return def;
}

std::string SelfExeDir() {
  char buf[4096] = {0};
  const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n <= 0) return "";
  std::string p(buf, static_cast<std::size_t>(n));
  const auto slash = p.find_last_of('/');
  return slash == std::string::npos ? "" : p.substr(0, slash);
}

std::vector<std::string> RlPolicySearchDirs(const std::string& extra_dir) {
  std::vector<std::string> raw;
  if (!extra_dir.empty()) raw.push_back(extra_dir);
  if (const char* env_dir = std::getenv("SAMURAI_RL_POLICY_DIR"); env_dir && env_dir[0] != '\0') {
    raw.emplace_back(env_dir);
  }
  raw.emplace_back("./artifacts/rl");
  const std::string exe_dir = SelfExeDir();
  if (!exe_dir.empty()) {
    raw.push_back(exe_dir + "/../../artifacts/rl");
    raw.push_back(exe_dir + "/../../../artifacts/rl");
    raw.push_back(exe_dir + "/rl");
  }
  raw.emplace_back("/usr/local/share/samurai/rl");

  std::vector<std::string> out;
  std::set<std::string> seen;
  std::error_code ec;
  for (const auto& d : raw) {
    if (d.empty() || !fs::is_directory(d, ec)) continue;
    const std::string canon = fs::weakly_canonical(d, ec).string();
    const std::string key = canon.empty() ? d : canon;
    if (seen.insert(key).second) out.push_back(key);
  }
  return out;
}

Value InspectSrlpFile(const fs::path& p) {
  Value entry = Value::Object();
  entry.set("name", Value::Str(p.filename().string()));
  entry.set("path", Value::Str(p.string()));
  std::error_code ec;
  const auto sz = fs::file_size(p, ec);
  entry.set("size_bytes", Value::Int(ec ? 0 : static_cast<std::int64_t>(sz)));

  RlPolicy pol;
  std::string err;
  const bool ok = pol.Load(p.string(), &err);
  entry.set("valid", Value::Bool(ok));
  if (!ok) {
    entry.set("error", Value::Str(err));
    return entry;
  }
  entry.set("architecture", Value::Str(pol.recurrent() ? "rl2_gru" : "mlp"));
  entry.set("recurrent", Value::Bool(pol.recurrent()));
  entry.set("state_dim", Value::Int(pol.state_dim()));
  entry.set("hidden_dim", Value::Int(pol.hidden_dim()));
  entry.set("input_dim", Value::Int(pol.input_dim()));
  entry.set("action_dim", Value::Int(pol.action_dim()));

  Value fields = Value::Array();
  for (int i = 0; i < pol.action_dim() && i < static_cast<int>(kActionFieldCount); ++i) {
    fields.push_back(Value::Str(kActionFields[i]));
  }
  entry.set("action_fields", std::move(fields));
  return entry;
}

Value ReadJsonStoreObject(const std::string& path,
                          const std::string& target_key,
                          bool delete_key,
                          bool& mutated_out,
                          std::string& err_out) {
  mutated_out = false;
  Value info = Value::Object();
  info.set("path", Value::Str(path));
  std::error_code ec;
  if (!fs::exists(path, ec)) {
    info.set("exists", Value::Bool(false));
    info.set("entries", Value::Object());
    info.set("entry_count", Value::Int(0));
    return info;
  }
  info.set("exists", Value::Bool(true));

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    err_out = "Unable to open memory file: " + path;
    info.set("error", Value::Str(err_out));
    return info;
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  const auto parsed = Parse(ss.str());
  if (!parsed.ok || !parsed.value.is_object()) {
    err_out = "Invalid JSON object in memory file: " + path;
    info.set("error", Value::Str(err_out));
    return info;
  }

  Value doc = parsed.value;
  if (delete_key && !target_key.empty()) {
    Value updated = Value::Object();
    for (const auto& [k, v] : doc.members()) {
      if (k == target_key) {
        mutated_out = true;
        continue;
      }
      updated.set(k, v);
    }
    if (mutated_out) {
      const std::string tmp = path + ".tmp";
      {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
          err_out = "Unable to write temp file: " + tmp;
          info.set("error", Value::Str(err_out));
          return info;
        }
        out << updated.dump(/*sort_keys=*/true);
        if (!out.good()) {
          err_out = "Failed writing temp file: " + tmp;
          info.set("error", Value::Str(err_out));
          return info;
        }
      }
      if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        err_out = "Failed atomic rename for: " + path;
        info.set("error", Value::Str(err_out));
        return info;
      }
      doc = std::move(updated);
    }
    info.set("deleted", Value::Bool(mutated_out));
  }

  Value filtered = Value::Object();
  std::int64_t count = 0;
  for (const auto& [k, v] : doc.members()) {
    if (!target_key.empty() && k != target_key) continue;
    filtered.set(k, v);
    ++count;
  }
  info.set("entry_count", Value::Int(count));
  info.set("total_keys", Value::Int(static_cast<std::int64_t>(doc.members().size())));
  info.set("entries", std::move(filtered));
  return info;
}

RlStateInputs StateFromJson(const Value& w, int win_idx, const RlPolicy& pol) {
  RlStateInputs in;
  in.rps = OptDouble(w, "rps", 100.0);
  in.error_pct = OptDouble(w, "error_pct", -1.0);
  in.loss_pct = OptDouble(w, "loss_pct", -1.0);
  in.rate_accuracy_pct = OptDouble(w, "rate_accuracy_pct", -1.0);
  in.p99_ms = OptDouble(w, "latency_p99_ms", OptDouble(w, "p99_ms", -1.0));
  in.win = OptInt(w, "win", win_idx);
  in.rate_limited_ratio = OptDouble(w, "rate_limited_ratio", -1.0);
  in.overload_ratio = OptDouble(w, "overload_ratio", -1.0);
  in.conn_drop_ratio = OptDouble(w, "conn_drop_ratio", -1.0);
  in.reset_pressure = OptDouble(w, "reset_pressure", -1.0);
  in.challenge_rate = OptDouble(w, "challenge_rate", -1.0);
  in.max_rps = std::max(1.0, OptDouble(w, "max_rps", 100000.0));
  in.step_horizon = std::max(1.0, OptDouble(w, "step_horizon", 32.0));

  if (const Value* vb = w.find("variant_block_success"); vb && vb->is_array()) {
    for (const auto& el : vb->elements()) {
      in.variant_block_success.push_back(el.as_double(-1.0));
    }
  } else if (pol.state_dim() > 20) {
    in.variant_block_success.assign(5, -1.0);
  }

  const int base_with_blocks = static_cast<int>(20 + 2 * in.variant_block_success.size());
  if (w.find("ban_pressure") != nullptr || OptBool(w, "ban_features", false) ||
      pol.state_dim() > base_with_blocks) {
    in.ban_features = true;
    in.ban_pressure = OptDouble(w, "ban_pressure", -1.0);
  }
  const int base_with_ban = base_with_blocks + (in.ban_features ? 2 : 0);
  if (OptBool(w, "flow_features", false) || pol.state_dim() > base_with_ban) {
    in.flow_features = true;
    in.flow_capable = OptBool(w, "flow_capable", false);
    in.rst_rate = OptDouble(w, "rst_rate", -1.0);
    in.connect_timeout_rate = OptDouble(w, "connect_timeout_rate", -1.0);
    in.retransmit_rate = OptDouble(w, "retransmit_rate", -1.0);
    in.timeout_close_rate = OptDouble(w, "timeout_close_rate", -1.0);
  }
  return in;
}

}  // namespace

ToolResult HandleRlListPolicies(const Value& args) {
  const std::string extra_dir = OptStr(args, "dir", "");
  const std::string filter = LowerCopy(OptStr(args, "filter", ""));
  const bool include_backups = OptBool(args, "include_backups", false);

  const auto dirs = RlPolicySearchDirs(extra_dir);
  Value dirs_arr = Value::Array();
  for (const auto& d : dirs) dirs_arr.push_back(Value::Str(d));

  std::vector<fs::path> files;
  std::set<std::string> seen_names;
  std::error_code ec;
  for (const auto& d : dirs) {
    for (const auto& ent : fs::directory_iterator(d, ec)) {
      if (!ent.is_regular_file(ec)) continue;
      const fs::path p = ent.path();
      if (p.extension() != ".srlp") continue;
      const std::string fname = p.filename().string();
      if (!include_backups && fname.find(".bak.") != std::string::npos) continue;
      if (!filter.empty() && LowerCopy(fname).find(filter) == std::string::npos) continue;
      if (seen_names.insert(fname).second) {
        files.push_back(p);
      }
    }
  }
  std::sort(files.begin(), files.end(), [](const fs::path& a, const fs::path& b) {
    return a.filename().string() < b.filename().string();
  });

  Value arr = Value::Array();
  for (const auto& f : files) {
    arr.push_back(InspectSrlpFile(f));
  }

  Value out = Value::Object();
  out.set("search_dirs", std::move(dirs_arr));
  out.set("count", Value::Int(static_cast<std::int64_t>(arr.elements().size())));
  out.set("policies", std::move(arr));
  return MakeToolSuccess(std::move(out));
}

ToolResult HandleRlMemoryInspect(const Value& args) {
  const std::string action = LowerCopy(OptStr(args, "action", "inspect"));
  if (action != "inspect" && action != "delete_key") {
    return MakeToolError("action must be 'inspect' or 'delete_key'");
  }
  const std::string target_key = OptStr(args, "target_key", "");
  if (action == "delete_key" && target_key.empty()) {
    return MakeToolError("target_key is required when action='delete_key'");
  }

  const std::string variant_path = OptStr(args, "variant_memory_path", "");
  const std::string ban_path = OptStr(args, "ban_memory_path", "");
  const std::string novelty_path = OptStr(args, "novelty_memory_path", "");
  const std::string adapter_path = OptStr(args, "adapter_memory_path", "");

  if (variant_path.empty() && ban_path.empty() && novelty_path.empty() && adapter_path.empty()) {
    return MakeToolError(
        "Provide at least one memory path: variant_memory_path, ban_memory_path, novelty_memory_path, or adapter_memory_path");
  }

  const bool do_delete = (action == "delete_key");
  Value stores = Value::Object();
  std::string err;
  bool any_mutated = false;

  auto run_store = [&](const char* name, const std::string& p) {
    if (p.empty()) return;
    bool mut = false;
    std::string serr;
    Value res = ReadJsonStoreObject(p, target_key, do_delete, mut, serr);
    if (mut) any_mutated = true;
    if (!serr.empty() && err.empty()) err = serr;
    stores.set(name, std::move(res));
  };

  run_store("variant_memory", variant_path);
  run_store("ban_memory", ban_path);
  run_store("novelty_memory", novelty_path);
  run_store("adapter_memory", adapter_path);

  if (!err.empty()) return MakeToolError(err);

  Value out = Value::Object();
  out.set("action", Value::Str(action));
  if (!target_key.empty()) out.set("target_key", Value::Str(target_key));
  if (do_delete) out.set("mutated", Value::Bool(any_mutated));
  out.set("stores", std::move(stores));
  return MakeToolSuccess(std::move(out));
}

ToolResult HandleRlPolicyEval(const Value& args) {
  const std::string req_path = OptStr(args, "policy_path", "mahoraga-rl2.srlp");
  const std::string resolved = samurai::control::ResolveRlPolicyPath(req_path);

  RlPolicy pol;
  std::string err;
  if (!pol.Load(resolved, &err)) {
    return MakeToolError("Failed to load SRLP policy '" + req_path + "': " + err);
  }
  pol.ResetContext();

  std::vector<Value> window_inputs;
  if (const Value* wins = args.find("windows"); wins && wins->is_array() && !wins->elements().empty()) {
    window_inputs = wins->elements();
  } else if (const Value* st = args.find("state"); st && st->is_object()) {
    window_inputs.push_back(*st);
  } else {
    window_inputs.push_back(args);
  }

  Value results = Value::Array();
  for (std::size_t i = 0; i < window_inputs.size(); ++i) {
    const Value& w = window_inputs[i];
    if (!w.is_object()) continue;
    const RlStateInputs in = StateFromJson(w, static_cast<int>(i), pol);
    const std::vector<double> act = pol.ProposeFor(in);

    Value action_map = Value::Object();
    for (std::size_t k = 0; k < act.size() && k < kActionFieldCount; ++k) {
      action_map.set(kActionFields[k], Value::Double(act[k]));
    }
    Value step = Value::Object();
    step.set("window", Value::Int(in.win));
    step.set("input_rps", Value::Double(in.rps));
    step.set("proposed_action", std::move(action_map));
    results.push_back(std::move(step));
  }

  Value out = Value::Object();
  out.set("policy_path", Value::Str(resolved));
  out.set("architecture", Value::Str(pol.recurrent() ? "rl2_gru" : "mlp"));
  out.set("recurrent", Value::Bool(pol.recurrent()));
  out.set("state_dim", Value::Int(pol.state_dim()));
  out.set("hidden_dim", Value::Int(pol.hidden_dim()));
  out.set("action_dim", Value::Int(pol.action_dim()));
  out.set("evaluations", std::move(results));
  return MakeToolSuccess(std::move(out));
}

std::optional<std::string> ReadRlPolicyResourceJson(const std::string& name) {
  if (name.empty() || name.find("..") != std::string::npos || name.find('/') != std::string::npos) {
    return std::nullopt;
  }
  const std::string candidate = (name.size() >= 5 && name.substr(name.size() - 5) == ".srlp")
                                    ? name
                                    : (name + ".srlp");
  const std::string resolved = samurai::control::ResolveRlPolicyPath(candidate);
  std::error_code ec;
  if (resolved.empty() || !fs::is_regular_file(resolved, ec)) {
    return std::nullopt;
  }
  return InspectSrlpFile(fs::path(resolved)).dump();
}

}  // namespace samurai::mcp
