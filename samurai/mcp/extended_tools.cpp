#include "extended_tools.hpp"

#include <algorithm>
#include <cctype>
#include <string>
#include <vector>

#include "../control/k8s_client.hpp"
#include "../scenario_engine_native/compiler.hpp"
#include "runtime_tools.hpp"

namespace samurai::mcp {

namespace {

using samurai::core::json::Value;

bool ParseUrlHost(const std::string& url, std::string& host_out) {
  std::size_t pos = url.find("://");
  if (pos == std::string::npos) return false;
  std::size_t auth_start = pos + 3;
  std::size_t path_start = url.find('/', auth_start);
  std::string auth = (path_start == std::string::npos)
                         ? url.substr(auth_start)
                         : url.substr(auth_start, path_start - auth_start);
  if (auth.empty() || auth.front() == '[') return false;
  std::size_t colon = auth.rfind(':');
  host_out = (colon != std::string::npos) ? auth.substr(0, colon) : auth;
  return !host_out.empty();
}

std::string ToLower(std::string s) {
  for (char& c : s) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return s;
}

}  // namespace

ToolResult HandleK8sScale(const Value& args, const SafetyConfig& safety) {
  std::string err;
  SafetyConfig eff = EffectiveSafetyConfig(args, safety, &err);
  if (!err.empty()) return MakeToolError(err);

  std::string action = "get";
  if (const Value* v = args.find("action"); v && v->is_string() && !v->as_string().empty()) {
    action = ToLower(v->as_string());
  }
  if (action != "get" && action != "scale" && action != "patch") {
    return MakeToolError("action must be 'get' or 'scale'");
  }

  std::string kind = "deployment";
  if (const Value* v = args.find("kind"); v && v->is_string() && !v->as_string().empty()) {
    kind = ToLower(v->as_string());
  }
  if (kind != "deployment" && kind != "statefulset") {
    return MakeToolError("kind must be 'deployment' or 'statefulset'");
  }

  std::string ns = "default";
  if (const Value* v = args.find("namespace"); v && v->is_string() && !v->as_string().empty()) {
    ns = v->as_string();
  }
  const Value* name_v = args.find("name");
  if (!name_v || !name_v->is_string() || name_v->as_string().empty()) {
    return MakeToolError("name (Deployment or StatefulSet name) is required");
  }
  const std::string name = name_v->as_string();

  std::string api_override;
  if (const Value* v = args.find("api_override"); v && v->is_string()) {
    api_override = v->as_string();
  }
  if (!api_override.empty()) {
    std::string host;
    if (!ParseUrlHost(api_override, host)) {
      return MakeToolError("Invalid api_override URL; expected http(s)://host[:port]");
    }
    std::string resolved_ip;
    auto gate = ResolveMcpTarget(host, eff, resolved_ip);
    if (!gate.ok) {
      return MakeToolError(std::string("Target safety gate rejected api_override host: ") + gate.reason);
    }
  }

  bool insecure = args.find("insecure") && args.find("insecure")->as_bool(false);
  auto cfg = samurai::control::ResolveK8sConfig(api_override, insecure);
  if (!cfg.active) {
    return MakeToolError(
        "Kubernetes client is inactive (neither in-cluster serviceaccount nor api_override was found)");
  }

  samurai::control::ScaleResult res;
  if (action == "get") {
    res = samurai::control::GetScale(cfg, kind, ns, name);
  } else {
    const Value* rep_v = args.find("replicas");
    if (!rep_v || !rep_v->is_number()) {
      return MakeToolError("replicas (integer >= 0) is required for scale/patch action");
    }
    int replicas = static_cast<int>(rep_v->as_int(-1));
    if (replicas < 0 || replicas > 500) {
      return MakeToolError("replicas must be between 0 and 500");
    }
    res = samurai::control::PatchScale(cfg, kind, ns, name, replicas);
  }

  Value out = Value::Object();
  out.set("ok", Value::Bool(res.ok));
  out.set("source", Value::Str(cfg.source));
  out.set("kind", Value::Str(kind));
  out.set("namespace", Value::Str(ns));
  out.set("name", Value::Str(name));
  out.set("replicas", Value::Int(res.replicas));
  out.set("http_status", Value::Int(res.status));
  if (!res.error.empty()) out.set("error", Value::Str(res.error));
  return res.ok ? MakeToolSuccess(std::move(out)) : MakeToolError(res.error.empty() ? "k8s scale failed" : res.error);
}

ToolResult HandleTelcoBench(const Value& args, const SafetyConfig& safety) {
  std::string err;
  SafetyConfig eff = EffectiveSafetyConfig(args, safety, &err);
  if (!err.empty()) return MakeToolError(err);

  const Value* target_v = args.find("target");
  if (!target_v || !target_v->is_string() || target_v->as_string().empty()) {
    return MakeToolError("target is required");
  }
  const std::string target = target_v->as_string();
  std::string resolved_ip;
  auto gate = ResolveMcpTarget(target, eff, resolved_ip);
  if (!gate.ok) {
    return MakeToolError(std::string("Target safety gate rejected target: ") + gate.reason);
  }

  std::string proto = "gtpu";
  if (const Value* v = args.find("protocol"); v && v->is_string() && !v->as_string().empty()) {
    proto = ToLower(v->as_string());
  }
  if (proto != "gtpu" && proto != "pfcp" && proto != "sctp" &&
      proto != "diameter" && proto != "sip-rtp") {
    return MakeToolError("protocol must be one of: gtpu, pfcp, sctp, diameter, sip-rtp");
  }

  int port = 2152;
  if (proto == "pfcp") port = 8805;
  else if (proto == "sctp") port = 38412;
  else if (proto == "diameter") port = 3868;
  else if (proto == "sip-rtp") port = 5060;
  if (const Value* v = args.find("port"); v && v->is_number()) {
    port = static_cast<int>(v->as_int(port));
    if (port < 1 || port > 65535) return MakeToolError("port must be 1..65535");
  }

  std::int64_t count = 1000;
  if (const Value* v = args.find("count"); v && v->is_number()) {
    count = v->as_int(1000);
  }
  if (!ValidateMcpPacketCount(count, eff, &err)) {
    return MakeToolError(err);
  }

  int timeout_s = 60;
  if (const Value* v = args.find("timeout_s"); v && v->is_number()) {
    timeout_s = static_cast<int>(v->as_int(60));
    if (timeout_s < 1 || timeout_s > eff.max_timeout_s) {
      return MakeToolError("timeout_s out of allowed range");
    }
  }

  const std::string cli_bin = FindNativeBinary({"samurai"});
  if (cli_bin.empty()) {
    return MakeToolError("Native 'samurai' CLI binary not found");
  }

  std::vector<std::string> cmd = {
      cli_bin,
      "--worker", "telco",
      "--protocol", proto,
      "--target", resolved_ip,
      "--port", std::to_string(port),
      "--count", std::to_string(count),
      "--json"
  };

  auto add_int_flag = [&](const char* arg_key, const char* cli_flag, std::int64_t min_v, std::int64_t max_v) {
    if (const Value* v = args.find(arg_key); v && v->is_number()) {
      std::int64_t val = v->as_int(0);
      if (val >= min_v && val <= max_v) {
        cmd.push_back(cli_flag);
        cmd.push_back(std::to_string(val));
      }
    }
  };
  auto add_str_flag = [&](const char* arg_key, const char* cli_flag) {
    if (const Value* v = args.find(arg_key); v && v->is_string() && !v->as_string().empty()) {
      cmd.push_back(cli_flag);
      cmd.push_back(v->as_string());
    }
  };

  add_int_flag("rate", "--rate", 1, 100000000);
  add_int_flag("telco_subscribers", "--telco-subscribers", 1, 10000000);
  add_int_flag("telco_subscriber_start", "--telco-subscriber-start", 0, 10000000);
  add_int_flag("telco_cps", "--telco-cps", 1, 1000000);
  add_int_flag("telco_duration_ms", "--telco-duration-ms", 100, 86400000);
  add_int_flag("sctp_rate", "--sctp-rate", 1, 10000000);
  add_int_flag("diameter_rate", "--diameter-rate", 1, 10000000);
  add_int_flag("sip_rate", "--sip-rate", 1, 10000000);
  add_int_flag("teid_start", "--teid-start", 0, 0xFFFFFFFFLL);
  add_int_flag("teid_count", "--teid-count", 1, 10000000);
  add_str_flag("telco_base_ip", "--telco-base-ip");
  add_str_flag("telco_gateway_ip", "--telco-gateway-ip");
  add_str_flag("gtpu_vlan", "--gtpu-vlan");
  add_str_flag("gtpu_inner_proto", "--gtpu-inner-proto");

  AppendSafetyCliArgs(eff, cmd, resolved_ip);

  bool is_async = args.find("async") && args.find("async")->as_bool(false);
  if (is_async) {
    return StartAsyncMcpJob(
        "samurai_telco_bench", resolved_ip, port, timeout_s,
        [cmd, timeout_s, proto](const std::atomic<bool>& cancel_flag,
                                std::atomic<pid_t>& active_pid,
                                std::string& final_status_out) {
          auto res = RunSubprocessCancellable(cmd, timeout_s, {}, &cancel_flag, &active_pid);
          final_status_out = cancel_flag.load() ? "stopped"
                             : (res.timed_out ? "timed_out"
                                              : (res.exit_code == 0 ? "completed" : "failed"));
          Value out = Value::Object();
          out.set("protocol", Value::Str(proto));
          out.set("exit_code", Value::Int(res.exit_code));
          out.set("timed_out", Value::Bool(res.timed_out));
          out.set("stdout", Value::Str(res.stdout_text));
          if (!res.stderr_text.empty()) out.set("stderr", Value::Str(res.stderr_text));
          return out;
        });
  }

  auto res = RunSubprocess(cmd, timeout_s);
  Value out = Value::Object();
  out.set("protocol", Value::Str(proto));
  out.set("target", Value::Str(resolved_ip));
  out.set("port", Value::Int(port));
  out.set("exit_code", Value::Int(res.exit_code));
  out.set("timed_out", Value::Bool(res.timed_out));
  auto parsed = samurai::core::json::Parse(res.stdout_text);
  if (parsed.ok) {
    out.set("result", std::move(parsed.value));
  } else {
    out.set("stdout", Value::Str(res.stdout_text));
  }
  if (!res.stderr_text.empty()) out.set("stderr", Value::Str(res.stderr_text));
  if (!res.error.empty()) return MakeToolError(res.error);
  return MakeToolSuccess(std::move(out));
}

ToolResult HandleScenarioTemplates(const Value& args) {
  std::string tpl = "auth_jwt_crud";
  if (const Value* v = args.find("template"); v && v->is_string() && !v->as_string().empty()) {
    tpl = ToLower(v->as_string());
  }
  std::string base_url = "http://127.0.0.1:8080";
  if (const Value* v = args.find("base_url"); v && v->is_string() && !v->as_string().empty()) {
    base_url = v->as_string();
  }
  int vus = 16;
  if (const Value* v = args.find("vus"); v && v->is_number()) {
    vus = static_cast<int>(v->as_int(16));
    if (vus < 1) vus = 1;
  }
  int duration_s = 15;
  if (const Value* v = args.find("duration_s"); v && v->is_number()) {
    duration_s = static_cast<int>(v->as_int(15));
    if (duration_s < 1) duration_s = 1;
  }

  Value spec = Value::Object();
  spec.set("name", Value::Str(tpl));
  spec.set("base_url", Value::Str(base_url));
  spec.set("vus", Value::Int(vus));
  spec.set("duration_s", Value::Int(duration_s));

  Value steps = Value::Array();
  auto make_step = [](const std::string& id, const std::string& method, const std::string& path, int status) {
    Value st = Value::Object();
    st.set("id", Value::Str(id));
    st.set("method", Value::Str(method));
    st.set("path", Value::Str(path));
    st.set("expected_status", Value::Int(status));
    return st;
  };

  if (tpl == "auth_jwt_crud") {
    Value login = make_step("login", "POST", "/api/v1/auth/login", 200);
    login.set("body", Value::Str("{\"username\":\"loadtest\",\"password\":\"secret\"}"));
    Value ext = Value::Object();
    ext.set("auth_token", Value::Str("json:$.token"));
    login.set("extract", std::move(ext));
    steps.push_back(std::move(login));

    Value list_items = make_step("list_items", "GET", "/api/v1/items", 200);
    Value hdrs = Value::Object();
    hdrs.set("Authorization", Value::Str("Bearer {{auth_token}}"));
    list_items.set("headers", hdrs);
    steps.push_back(std::move(list_items));

    Value create_item = make_step("create_item", "POST", "/api/v1/items", 201);
    create_item.set("headers", hdrs);
    create_item.set("body", Value::Str("{\"name\":\"item-{{vu_id}}\"}"));
    steps.push_back(std::move(create_item));
  } else if (tpl == "cookie_session_flow") {
    steps.push_back(make_step("home", "GET", "/", 200));
    Value signin = make_step("signin", "POST", "/login", 200);
    signin.set("body", Value::Str("{\"user\":\"demo\",\"pass\":\"demo\"}"));
    steps.push_back(std::move(signin));
    steps.push_back(make_step("profile", "GET", "/account/profile", 200));
  } else if (tpl == "pagination_search") {
    steps.push_back(make_step("search_p1", "GET", "/api/search?q=samurai&page=1&limit=25", 200));
    steps.push_back(make_step("search_p2", "GET", "/api/search?q=samurai&page=2&limit=25", 200));
  } else if (tpl == "checkout_saga") {
    steps.push_back(make_step("catalog", "GET", "/api/products", 200));
    Value cart = make_step("add_cart", "POST", "/api/cart", 200);
    cart.set("body", Value::Str("{\"sku\":\"SKU-001\",\"qty\":1}"));
    steps.push_back(std::move(cart));
    Value pay = make_step("checkout", "POST", "/api/checkout", 200);
    pay.set("body", Value::Str("{\"payment_method\":\"test_card\"}"));
    steps.push_back(std::move(pay));
  } else if (tpl == "health_soak") {
    steps.push_back(make_step("healthz", "GET", "/healthz", 200));
    steps.push_back(make_step("readyz", "GET", "/readyz", 200));
  } else {
    return MakeToolError(
        "Unknown template. Available: auth_jwt_crud, cookie_session_flow, pagination_search, checkout_saga, health_soak");
  }

  spec.set("steps", std::move(steps));
  Value sla = Value::Object();
  sla.set("max_error_rate", Value::Double(0.01));
  sla.set("max_p99_ms", Value::Double(250.0));
  spec.set("sla", std::move(sla));

  Value out = Value::Object();
  out.set("template", Value::Str(tpl));
  out.set("scenario", spec);

  // Verify it compiles cleanly with samurai_scenario_native
  bool compiles = false;
  std::string comp_err;
  try {
    (void)samurai::scenario_native::parse_spec(spec);
    compiles = true;
  } catch (const std::exception& ex) {
    comp_err = ex.what();
  }
  out.set("compiles_cleanly", Value::Bool(compiles));
  if (!comp_err.empty()) out.set("compile_error", Value::Str(comp_err));

  return MakeToolSuccess(std::move(out));
}

}  // namespace samurai::mcp
