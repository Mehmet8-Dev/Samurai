#include "scenario_tools.hpp"

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "compiler.hpp"
#include "runtime_tools.hpp"
#include "scheduler.hpp"
#include "sla.hpp"

namespace samurai::mcp {

namespace {

using samurai::core::json::Parse;
using samurai::core::json::Value;

std::string ReadFileToString(const std::string& path, bool* ok = nullptr) {
  std::ifstream in(path);
  if (!in.is_open()) {
    if (ok) *ok = false;
    return "";
  }
  std::ostringstream oss;
  oss << in.rdbuf();
  if (ok) *ok = true;
  return oss.str();
}

// Loads a scenario JSON Value from either `args.scenario` (object/JSON string)
// or `args.scenario_file` (path). Returns error string on failure.
std::string LoadScenarioDoc(const Value& args, Value& out_doc, std::string* out_raw_json = nullptr) {
  if (const Value* sc = args.find("scenario"); sc && sc->is_object()) {
    out_doc = *sc;
    if (out_raw_json) *out_raw_json = sc->dump();
    return "";
  }
  if (const Value* sc_str = args.find("scenario"); sc_str && sc_str->is_string()) {
    const auto parsed = Parse(sc_str->as_string());
    if (!parsed.ok || !parsed.value.is_object()) {
      return "Invalid inline scenario JSON string: " + parsed.error;
    }
    out_doc = parsed.value;
    if (out_raw_json) *out_raw_json = sc_str->as_string();
    return "";
  }
  if (const Value* sf = args.find("scenario_file") ? args.find("scenario_file") : args.find("l7_profile_file");
      sf && sf->is_string() && !sf->as_string().empty()) {
    bool ok = false;
    const std::string raw = ReadFileToString(sf->as_string(), &ok);
    if (!ok) {
      return "Unable to read scenario_file: " + sf->as_string();
    }
    const auto parsed = Parse(raw);
    if (!parsed.ok || !parsed.value.is_object()) {
      return "Invalid JSON in scenario_file '" + sf->as_string() + "': " + parsed.error;
    }
    out_doc = parsed.value;
    if (out_raw_json) *out_raw_json = raw;
    return "";
  }
  return "Either 'scenario' (JSON object) or 'scenario_file' (path) is required.";
}

Value SummarizeSpec(const samurai::scenario_native::ScenarioSpecNative& spec) {
  Value personas = Value::Array();
  for (const auto& kv : spec.personas) {
    Value p = Value::Object();
    p.set("name", Value::Str(kv.first));
    p.set("device_profile", Value::Str(kv.second.device_profile));
    p.set("weight", Value::Double(kv.second.weight));
    p.set("request_timeout_ms", Value::Int(kv.second.request_timeout_ms));
    p.set("max_retries", Value::Int(kv.second.max_retries));
    personas.push_back(std::move(p));
  }

  Value flows = Value::Array();
  std::size_t total_steps = 0;
  for (const auto& f : spec.flows) {
    Value fo = Value::Object();
    fo.set("name", Value::Str(f.name));
    fo.set("persona", Value::Str(f.persona));
    fo.set("step_count", Value::Int(static_cast<std::int64_t>(f.steps.size())));
    total_steps += f.steps.size();
    flows.push_back(std::move(fo));
  }

  Value lm = Value::Object();
  lm.set("backend", Value::Str(spec.load_model.backend));
  lm.set("concurrent_vus", Value::Int(spec.load_model.concurrent_vus));
  lm.set("ramp_seconds", Value::Int(spec.load_model.ramp_seconds));
  lm.set("duration_s", Value::Double(spec.load_model.duration_s));

  Value summary = Value::Object();
  summary.set("persona_count", Value::Int(static_cast<std::int64_t>(spec.personas.size())));
  summary.set("flow_count", Value::Int(static_cast<std::int64_t>(spec.flows.size())));
  summary.set("total_steps", Value::Int(static_cast<std::int64_t>(total_steps)));
  summary.set("load_model", std::move(lm));
  summary.set("personas", std::move(personas));
  summary.set("flows", std::move(flows));
  return summary;
}

Value ExtractJobDoneDetail(const std::string& stdout_text) {
  std::istringstream iss(stdout_text);
  std::string line;
  while (std::getline(iss, line)) {
    if (line.empty()) continue;
    const auto parsed = Parse(line);
    if (!parsed.ok || !parsed.value.is_object()) continue;
    const Value* ev = parsed.value.find("event");
    if (ev && ev->is_string() && ev->as_string() == "job_done") {
      if (const Value* detail = parsed.value.find("detail"); detail && detail->is_object()) {
        return *detail;
      }
    }
  }
  return Value::Null();
}

}  // namespace

ToolResult HandleScenarioCompile(const Value& args) {
  Value doc;
  const std::string load_err = LoadScenarioDoc(args, doc);
  if (!load_err.empty()) {
    return MakeToolError(load_err);
  }

  try {
    const auto spec = samurai::scenario_native::parse_spec(doc);
    if (spec.flows.empty()) {
      return MakeToolError("Scenario spec parsed with 0 flows. Provide a non-empty 'flows' map.");
    }

    const int workers = std::clamp(
        static_cast<int>(args.find("workers") ? args.find("workers")->as_int(1) : 1), 1, 64);
    const int sessions_per_worker = std::clamp(
        static_cast<int>(args.find("sessions_per_worker") ? args.find("sessions_per_worker")->as_int(2) : 2),
        1, 256);
    const std::uint64_t seed = static_cast<std::uint64_t>(
        args.find("seed") ? args.find("seed")->as_int(42) : 42);
    const bool include_plans = args.find("include_plans") ? args.find("include_plans")->as_bool(false) : false;

    std::vector<int> counts(static_cast<std::size_t>(workers), sessions_per_worker);
    const Value compiled = samurai::scenario_native::build_worker_session_plans_native(spec, counts, seed);

    Value out = Value::Object();
    out.set("valid", Value::Bool(true));
    out.set("summary", SummarizeSpec(spec));
    out.set("workers", Value::Int(workers));
    out.set("sessions_per_worker", Value::Int(sessions_per_worker));
    out.set("seed", Value::Int(static_cast<std::int64_t>(seed)));
    if (const Value* m = compiled.find("metrics")) {
      out.set("compiler_metrics", *m);
    }
    if (include_plans) {
      if (const Value* plans = compiled.find("plans_by_worker")) {
        out.set("plans_by_worker", *plans);
      }
    }
    return MakeToolSuccess(std::move(out));
  } catch (const std::exception& ex) {
    return MakeToolError(std::string("Scenario compilation failed: ") + ex.what());
  }
}

std::string LoadAndValidateScenarioJson(const Value& args,
                                        std::string& out_raw_json,
                                        std::string& out_source_path,
                                        Value* out_summary) {
  Value doc;
  const std::string load_err = LoadScenarioDoc(args, doc, &out_raw_json);
  if (!load_err.empty()) return load_err;

  try {
    const auto spec = samurai::scenario_native::parse_spec(doc);
    if (spec.flows.empty()) {
      return "Scenario spec has 0 flows.";
    }
    if (out_summary) *out_summary = SummarizeSpec(spec);
  } catch (const std::exception& ex) {
    return std::string("Scenario validation failed: ") + ex.what();
  }

  out_source_path.clear();
  if (!args.find("scenario")) {
    if (const Value* sf = args.find("scenario_file") ? args.find("scenario_file") : args.find("l7_profile_file");
        sf && sf->is_string() && !sf->as_string().empty()) {
      out_source_path = sf->as_string();
    }
  }
  return "";
}

std::string WriteTempScenarioFile(const std::string& raw_json) {
  char stm[] = "/tmp/samurai_mcp_scenario_XXXXXX";
  const int sfd = ::mkstemp(stm);
  if (sfd < 0) return "";
  ::close(sfd);
  std::ofstream out_f(stm, std::ios::binary | std::ios::trunc);
  if (!out_f.is_open()) {
    ::unlink(stm);
    return "";
  }
  out_f.write(raw_json.data(), static_cast<std::streamsize>(raw_json.size()));
  out_f.close();
  return std::string(stm);
}

ToolResult HandleScenarioRun(const Value& args, const SafetyConfig& safety) {
  std::string safety_err;
  const SafetyConfig eff_safety = EffectiveSafetyConfig(args, safety, &safety_err);
  if (!safety_err.empty()) {
    return MakeToolError("Invalid target authorization parameter: " + safety_err);
  }

  const std::string bin = FindNativeBinary({"samurai"});
  if (bin.empty()) {
    return MakeToolError("samurai CLI binary not found. Build via CMake first.");
  }

  const std::string raw_target = args.find("target") ? args.find("target")->as_string("127.0.0.1") : "127.0.0.1";
  std::string target;
  const auto chk = ResolveMcpTarget(raw_target, eff_safety, target);
  if (!chk.ok) {
    return MakeToolError("Target blocked by fail-closed MCP safety gate: " + chk.reason);
  }

  const std::int64_t port = args.find("port") ? args.find("port")->as_int(8080) : 8080;
  if (port < 1 || port > 65535) {
    return MakeToolError("port must be between 1 and 65535");
  }

  const std::int64_t count = args.find("count") ? args.find("count")->as_int(100) : 100;
  std::string count_err;
  if (!ValidateMcpPacketCount(count, eff_safety, &count_err)) {
    return MakeToolError(count_err);
  }

  Value doc;
  std::string raw_json;
  const std::string load_err = LoadScenarioDoc(args, doc, &raw_json);
  if (!load_err.empty()) {
    return MakeToolError(load_err);
  }

  // Validate spec in-process via native compiler before launching dataplane worker.
  Value spec_summary;
  double spec_duration_s = 0.0;
  try {
    const auto spec = samurai::scenario_native::parse_spec(doc);
    if (spec.flows.empty()) {
      return MakeToolError("Scenario spec has 0 flows.");
    }
    spec_duration_s = spec.load_model.duration_s;
    spec_summary = SummarizeSpec(spec);
  } catch (const std::exception& ex) {
    return MakeToolError(std::string("Scenario validation failed before run: ") + ex.what());
  }

  const double arg_duration_s =
      (args.find("duration_s") && args.find("duration_s")->is_number())
          ? std::max(0.0, args.find("duration_s")->as_double(0.0))
          : 0.0;
  const double effective_duration_s = arg_duration_s > 0.0 ? arg_duration_s : spec_duration_s;
  const int default_timeout_s = effective_duration_s > 0.0
      ? std::max(30, static_cast<int>(effective_duration_s + 30.5))
      : 30;
  const int timeout_s = std::clamp(
      static_cast<int>((args.find("timeout_s") && args.find("timeout_s")->is_number())
                           ? args.find("timeout_s")->as_int(default_timeout_s)
                           : default_timeout_s),
      5, eff_safety.max_timeout_s);
  const bool run_async = args.find("async") && args.find("async")->as_bool(false);

  auto lower_str = [](std::string s) {
    for (char& c : s) {
      if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
  };
  bool wants_custom_tcp = false;
  if (const Value* lm = doc.find("load_model"); lm && lm->is_object()) {
    if (const Value* t = lm->find("transport"); t && t->is_string()) {
      const std::string tr = lower_str(t->as_string());
      wants_custom_tcp = (tr == "custom_tcp" || tr == "dpdk" || tr == "dpdk_direct");
    }
  }
  if (!wants_custom_tcp) {
    if (const Value* tb = doc.find("transport_backend"); tb && tb->is_string()) {
      const std::string tr = lower_str(tb->as_string());
      wants_custom_tcp = (tr == "custom_tcp" || tr == "dpdk" || tr == "dpdk_direct");
    }
  }

  const CustomTcpEnvResolution tcp_env =
      ResolveCustomTcpEnv(args, target, static_cast<int>(port), wants_custom_tcp);
  if (!tcp_env.error.empty()) {
    return MakeToolError(tcp_env.error);
  }

  std::string scenario_path;
  bool remove_temp_scenario = false;
  if (const Value* sf = args.find("scenario_file");
      sf && sf->is_string() && !sf->as_string().empty() && !args.find("scenario")) {
    scenario_path = sf->as_string();
  } else {
    char stm[] = "/tmp/samurai_mcp_scenario_XXXXXX";
    const int sfd = ::mkstemp(stm);
    if (sfd < 0) return MakeToolError("Failed to create temporary scenario file");
    ::close(sfd);
    scenario_path = stm;
    remove_temp_scenario = true;
    std::ofstream out_f(scenario_path, std::ios::binary);
    out_f << raw_json;
    out_f.close();
  }

  char rtm[] = "/tmp/samurai_mcp_scn_report_XXXXXX";
  const int rfd = ::mkstemp(rtm);
  if (rfd < 0) {
    if (remove_temp_scenario) ::unlink(scenario_path.c_str());
    return MakeToolError("Failed to create temporary report file");
  }
  ::close(rfd);
  const std::string report_path(rtm);

  std::vector<std::string> cmd = {
      bin,
      "--worker", "scenario",
      "--target", target,
      "--port", std::to_string(port),
      "--count", std::to_string(count),
      "--l7-profile-file", scenario_path,
      "--report-json", report_path,
      "--confirm",
  };
  AppendSafetyCliArgs(eff_safety, cmd, target);
  if (raw_target != target) {
    cmd.push_back("--host-header");
    cmd.push_back(raw_target);
  }

  if (const Value* rps = args.find("rps"); rps && rps->is_number() && rps->as_double(0.0) > 0.0) {
    cmd.push_back("--rps");
    cmd.push_back(std::to_string(rps->as_double(0.0)));
  }
  if (const Value* conc = args.find("concurrency"); conc && conc->is_number() && conc->as_int(0) > 0) {
    cmd.push_back("--concurrency");
    cmd.push_back(std::to_string(conc->as_int(1)));
  }
  for (const auto& pair : std::vector<std::pair<const char*, const char*>>{
           {"iface", "--iface"}, {"transport", "--transport"}, {"config", "--config"}}) {
    if (const Value* v = args.find(pair.first); v && v->is_string() && !v->as_string().empty()) {
      cmd.push_back(pair.second);
      cmd.push_back(v->as_string());
    }
  }

  EnvVarList env_overrides = tcp_env.env_overrides;
  if (arg_duration_s > 0.0) {
    env_overrides.emplace_back("SAMURAI_SCENARIO_DURATION_S", std::to_string(arg_duration_s));
  }

  auto build_scn_result = [spec_summary = std::move(spec_summary),
                           tcp_summary = tcp_env.summary_json,
                           tcp_active = tcp_env.active,
                           report_path, scenario_path, remove_temp_scenario](
                              const SubprocessResult& res) -> Value {
    const std::string report_raw = ReadFileToString(report_path);
    ::unlink(report_path.c_str());
    if (remove_temp_scenario) ::unlink(scenario_path.c_str());

    Value out = Value::Object();
    out.set("host", HostMetadataJson());
    out.set("scenario_summary", spec_summary);
    if (tcp_active) {
      out.set("custom_tcp_env", tcp_summary);
    }
    out.set("exit_code", Value::Int(res.exit_code));
    out.set("timed_out", Value::Bool(res.timed_out));
    if (!report_raw.empty()) {
      const auto parsed = Parse(report_raw);
      out.set("report", parsed.ok ? parsed.value : Value::Str(report_raw));
    } else {
      out.set("report", Value::Null());
    }
    const Value job_done = ExtractJobDoneDetail(res.stdout_text);
    if (job_done.is_object()) {
      Value st = Value::Object();
      for (const char* k : {
               "scenario_backend", "scenario_dataplane", "scenario_sessions",
               "sessions_started", "sessions_completed",
               "soak_rounds", "elapsed_s",
               "step_attempted", "step_succeeded", "step_failed",
               "expectation_failures", "status_2xx", "status_3xx",
               "status_4xx", "status_5xx", "status_codes",
               "scenario_latency_p95_ms", "scenario_sla_passed",
               "tcp_connect_attempts", "tcp_connect_established",
               "tcp_timeout_close_count", "step_results"}) {
        if (const Value* v = job_done.find(k)) {
          st.set(k, *v);
        }
      }
      if (!st.members().empty()) {
        out.set("scenario_telemetry", std::move(st));
      }
    }
    out.set("stdout", Value::Str(res.stdout_text));
    out.set("stderr", Value::Str(res.stderr_text));
    return out;
  };

  if (run_async) {
    return StartAsyncMcpJob(
        "samurai_scenario_run",
        target,
        static_cast<int>(port),
        timeout_s,
        [cmd = std::move(cmd), env_overrides = std::move(env_overrides),
         timeout_s, build_scn_result = std::move(build_scn_result)](
            const std::atomic<bool>& cancel,
            std::atomic<pid_t>& active_pid,
            std::string& final_status_out) {
          const SubprocessResult res =
              RunSubprocessCancellable(cmd, timeout_s, env_overrides, &cancel, &active_pid);
          if (cancel.load()) final_status_out = "stopped";
          else if (res.timed_out) final_status_out = "timed_out";
          else if (res.exit_code != 0) final_status_out = "failed";
          else final_status_out = "completed";
          return build_scn_result(res);
        });
  }

  const auto res = RunSubprocessCancellable(cmd, timeout_s, env_overrides, nullptr, nullptr);
  return MakeToolSuccess(build_scn_result(res));
}

ToolResult HandleScenarioEvaluateSla(const Value& args) {
  const Value* sla = args.find("sla");
  if (!sla || !sla->is_object()) {
    return MakeToolError("'sla' JSON object is required (e.g. min_completion_rate, max_step_fail_ratio, max_latency_p95_ms).");
  }

  const int sessions_started = static_cast<int>(args.find("sessions_started") ? args.find("sessions_started")->as_int(0) : 0);
  const int sessions_completed = static_cast<int>(args.find("sessions_completed") ? args.find("sessions_completed")->as_int(0) : 0);
  const int step_attempted = static_cast<int>(args.find("step_attempted") ? args.find("step_attempted")->as_int(0) : 0);
  const int step_failed = static_cast<int>(args.find("step_failed") ? args.find("step_failed")->as_int(0) : 0);

  const Value* p95_val = args.find("latency_p95_ms");
  const bool has_latency = (p95_val && p95_val->is_number() && p95_val->as_double(-1.0) >= 0.0);
  const double latency_p95_ms = has_latency ? p95_val->as_double(0.0) : 0.0;

  const int tcp_connect_attempts = static_cast<int>(args.find("tcp_connect_attempts") ? args.find("tcp_connect_attempts")->as_int(0) : 0);
  const int tcp_connect_established = static_cast<int>(args.find("tcp_connect_established") ? args.find("tcp_connect_established")->as_int(0) : 0);
  const int tcp_retransmit_count = static_cast<int>(args.find("tcp_retransmit_count") ? args.find("tcp_retransmit_count")->as_int(0) : 0);
  const int tcp_timeout_close_count = static_cast<int>(args.find("tcp_timeout_close_count") ? args.find("tcp_timeout_close_count")->as_int(0) : 0);

  const Value eval = samurai::scenario_native::evaluate_sla_native(
      *sla,
      sessions_started,
      sessions_completed,
      step_attempted,
      step_failed,
      latency_p95_ms,
      has_latency,
      tcp_connect_attempts,
      tcp_connect_established,
      tcp_retransmit_count,
      tcp_timeout_close_count);

  return MakeToolSuccess(eval);
}

ToolResult HandleScenarioValidateSave(const Value& args) {
  namespace fs = std::filesystem;
  std::string action = "save";
  if (const Value* v = args.find("action"); v && v->is_string() && !v->as_string().empty()) {
    action = v->as_string();
    for (char& c : action) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }

  if (action == "diff") {
    Value doc_a, doc_b;
    auto load_side = [](const Value& parent, const char* obj_key, const char* file_key, Value& out_doc) -> std::string {
      Value tmp = Value::Object();
      if (const Value* o = parent.find(obj_key); o && o->is_object()) {
        tmp.set("scenario", *o);
      } else if (const Value* f = parent.find(file_key); f && f->is_string() && !f->as_string().empty()) {
        tmp.set("scenario_file", *f);
      } else {
        return std::string("Missing ") + obj_key + " or " + file_key;
      }
      std::string raw, src;
      Value summary;
      const std::string err = LoadAndValidateScenarioJson(tmp, raw, src, &summary);
      if (!err.empty()) return err;
      out_doc = Parse(raw).value;
      return "";
    };

    const std::string err_a = load_side(args, "scenario_a", "scenario_a_file", doc_a);
    if (!err_a.empty()) return MakeToolError("scenario_a invalid: " + err_a);
    const std::string err_b = load_side(args, "scenario_b", "scenario_b_file", doc_b);
    if (!err_b.empty()) return MakeToolError("scenario_b invalid: " + err_b);

    const auto spec_a = samurai::scenario_native::parse_spec(doc_a);
    const auto spec_b = samurai::scenario_native::parse_spec(doc_b);

    std::map<std::string, std::size_t> flows_a, flows_b;
    for (const auto& f : spec_a.flows) flows_a[f.name] = f.steps.size();
    for (const auto& f : spec_b.flows) flows_b[f.name] = f.steps.size();

    Value added = Value::Array();
    Value removed = Value::Array();
    Value changed = Value::Array();
    for (const auto& [name, cnt] : flows_b) {
      auto it = flows_a.find(name);
      if (it == flows_a.end()) {
        added.push_back(Value::Str(name));
      } else if (it->second != cnt) {
        Value ch = Value::Object();
        ch.set("flow", Value::Str(name));
        ch.set("steps_a", Value::Int(static_cast<std::int64_t>(it->second)));
        ch.set("steps_b", Value::Int(static_cast<std::int64_t>(cnt)));
        changed.push_back(std::move(ch));
      }
    }
    for (const auto& [name, _] : flows_a) {
      if (flows_b.find(name) == flows_b.end()) removed.push_back(Value::Str(name));
    }

    Value lm_diff = Value::Object();
    lm_diff.set("backend_changed", Value::Bool(spec_a.load_model.backend != spec_b.load_model.backend));
    lm_diff.set("backend_a", Value::Str(spec_a.load_model.backend));
    lm_diff.set("backend_b", Value::Str(spec_b.load_model.backend));
    lm_diff.set("vus_a", Value::Int(spec_a.load_model.concurrent_vus));
    lm_diff.set("vus_b", Value::Int(spec_b.load_model.concurrent_vus));
    lm_diff.set("duration_s_a", Value::Double(spec_a.load_model.duration_s));
    lm_diff.set("duration_s_b", Value::Double(spec_b.load_model.duration_s));

    Value out = Value::Object();
    out.set("action", Value::Str("diff"));
    out.set("flows_added", std::move(added));
    out.set("flows_removed", std::move(removed));
    out.set("flows_changed", std::move(changed));
    out.set("load_model", std::move(lm_diff));
    out.set("summary_a", SummarizeSpec(spec_a));
    out.set("summary_b", SummarizeSpec(spec_b));
    return MakeToolSuccess(std::move(out));
  }

  if (action != "save" && action != "validate") {
    return MakeToolError("action must be 'save', 'validate', or 'diff'");
  }

  std::string raw_json, src_path;
  Value summary;
  const std::string err = LoadAndValidateScenarioJson(args, raw_json, src_path, &summary);
  if (!err.empty()) return MakeToolError(err);

  Value out = Value::Object();
  out.set("action", Value::Str(action));
  out.set("valid", Value::Bool(true));
  out.set("summary", std::move(summary));
  out.set("saved", Value::Bool(false));

  if (action == "save") {
    std::string output_path;
    if (const Value* v = args.find("output_path"); v && v->is_string()) {
      output_path = v->as_string();
    }
    if (output_path.empty()) {
      return MakeToolError("output_path is required when action='save'");
    }
    if (output_path.find("..") != std::string::npos ||
        (output_path.front() == '/' && output_path.rfind("/tmp/", 0) != 0)) {
      return MakeToolError("output_path must be a relative workspace path or /tmp/... without '..'");
    }
    if (output_path.size() < 5 || output_path.substr(output_path.size() - 5) != ".json") {
      return MakeToolError("output_path must end with .json");
    }
    std::error_code ec;
    const fs::path p(output_path);
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    const std::string tmp = output_path + ".tmp";
    {
      std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
      if (!f.is_open()) return MakeToolError("Failed to write temp scenario file: " + tmp);
      f << raw_json << "\n";
      if (!f.good()) return MakeToolError("I/O error writing scenario file: " + tmp);
    }
    if (std::rename(tmp.c_str(), output_path.c_str()) != 0) {
      return MakeToolError("Failed atomic rename for scenario file: " + output_path);
    }
    out.set("saved", Value::Bool(true));
    out.set("output_path", Value::Str(output_path));
    out.set("bytes_written", Value::Int(static_cast<std::int64_t>(raw_json.size() + 1)));
  }

  return MakeToolSuccess(std::move(out));
}

}  // namespace samurai::mcp
