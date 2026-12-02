#include "security_tools.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "../control/audit_log.hpp"
#include "../control/ha.hpp"
#include "../control/jwt.hpp"
#include "../control/redis_kvstore.hpp"
#ifdef SAMURAI_CONTROL_HAVE_ZMQ
#include "../control/curve.hpp"
#endif

namespace samurai::mcp {

namespace {

namespace fs = std::filesystem;
using samurai::core::json::Parse;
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

std::string ResolveJwtSecret(const Value& args) {
  std::string s = OptStr(args, "secret", "");
  if (!s.empty()) return s;
  if (const char* env = std::getenv("SAMURAI_MANAGEMENT_API_JWT_SECRET"); env && env[0] != '\0') {
    return env;
  }
  return "";
}

}  // namespace

ToolResult HandleAuthJwt(const Value& args) {
  const std::string action = LowerCopy(OptStr(args, "action", "encode"));
  const std::string secret = ResolveJwtSecret(args);
  if (secret.empty()) {
    return MakeToolError("secret is required (or set SAMURAI_MANAGEMENT_API_JWT_SECRET)");
  }

  if (action == "encode" || action == "mint") {
    const std::string role = LowerCopy(OptStr(args, "role", "viewer"));
    if (role != "admin" && role != "operator" && role != "viewer" &&
        !OptBool(args, "allow_custom_role", false)) {
      return MakeToolError("role must be 'admin', 'operator', or 'viewer'");
    }
    const std::string sub = OptStr(args, "sub", "samurai-mcp");
    const std::string tenant = OptStr(args, "tenant_namespace", "");
    const std::int64_t ttl_s = std::clamp<std::int64_t>(OptInt(args, "ttl_s", 3600), 10, 86400 * 30);

    const auto now_s = std::chrono::duration_cast<std::chrono::seconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();

    Value payload = Value::Object();
    payload.set("sub", Value::Str(sub));
    payload.set("role", Value::Str(role));
    if (!tenant.empty()) payload.set("tenant_namespace", Value::Str(tenant));
    payload.set("iat", Value::Int(now_s));
    payload.set("exp", Value::Int(now_s + ttl_s));

    if (const Value* extra = args.find("claims"); extra && extra->is_object()) {
      for (const auto& [k, v] : extra->members()) {
        payload.set(k, v);
      }
    }

    const std::string token = samurai::control::EncodeJwtHs256(payload, secret);
    Value out = Value::Object();
    out.set("action", Value::Str("encode"));
    out.set("alg", Value::Str("HS256"));
    out.set("token", Value::Str(token));
    out.set("payload", std::move(payload));
    return MakeToolSuccess(std::move(out));
  }

  if (action == "decode" || action == "verify") {
    const std::string token = OptStr(args, "token", "");
    if (token.empty()) return MakeToolError("token is required for decode/verify");
    const bool verify_exp = OptBool(args, "verify_exp", true);
    const auto res = samurai::control::DecodeJwtHs256(token, secret, verify_exp);

    Value out = Value::Object();
    out.set("action", Value::Str("verify"));
    out.set("valid", Value::Bool(res.ok));
    if (res.ok) {
      out.set("payload", res.payload);
    } else {
      out.set("error", Value::Str(res.error));
    }
    return MakeToolSuccess(std::move(out));
  }

  return MakeToolError("action must be 'encode' or 'verify'");
}

ToolResult HandleCurveKeygen(const Value& args) {
#ifdef SAMURAI_CONTROL_HAVE_ZMQ
  const std::string action = LowerCopy(OptStr(args, "action", "generate"));
  if (action == "generate") {
    const auto kp = samurai::control::GenerateCurveKeypair();
    if (!kp.ok) {
      return MakeToolError("Failed to generate ZMQ CURVE keypair (libzmq/libsodium CURVE disabled?)");
    }
    Value out = Value::Object();
    out.set("action", Value::Str("generate"));
    out.set("encoding", Value::Str("z85"));
    out.set("public_key", Value::Str(kp.public_key));
    out.set("secret_key", Value::Str(kp.secret_key));
    return MakeToolSuccess(std::move(out));
  }
  if (action == "derive_public") {
    const std::string sec = OptStr(args, "secret_key", "");
    if (sec.size() != 40) {
      return MakeToolError("secret_key must be a 40-character Z85 CURVE secret key");
    }
    const std::string pub = samurai::control::CurvePublicFromSecret(sec);
    if (pub.empty()) {
      return MakeToolError("Failed to derive CURVE public key from secret_key");
    }
    Value out = Value::Object();
    out.set("action", Value::Str("derive_public"));
    out.set("encoding", Value::Str("z85"));
    out.set("public_key", Value::Str(pub));
    return MakeToolSuccess(std::move(out));
  }
  return MakeToolError("action must be 'generate' or 'derive_public'");
#else
  (void)args;
  return MakeToolError("libzmq CURVE support is not enabled in this build");
#endif
}

ToolResult HandleAuditQuery(const Value& args) {
  const std::string path = OptStr(args, "path", "");
  if (path.empty()) return MakeToolError("path to RBAC audit JSONL file is required");

  std::error_code ec;
  if (!fs::is_regular_file(path, ec)) {
    return MakeToolError("Audit log file not found: " + path);
  }

  const auto verify_res = samurai::control::RbacAuditLog::Verify(path);
  const std::string filter_role = LowerCopy(OptStr(args, "role", ""));
  const std::string filter_action = LowerCopy(OptStr(args, "action", ""));
  const std::string filter_tenant = OptStr(args, "tenant", "");
  const bool has_allowed_filter = (args.find("allowed") != nullptr && args.find("allowed")->is_bool());
  const bool filter_allowed = OptBool(args, "allowed", true);
  const std::size_t limit = static_cast<std::size_t>(
      std::clamp<std::int64_t>(OptInt(args, "limit", 50), 1, 500));

  std::ifstream in(path);
  if (!in.is_open()) return MakeToolError("Unable to open audit log file: " + path);

  std::size_t total_entries = 0;
  std::map<std::string, std::int64_t> role_counts;
  std::vector<Value> matched;

  std::string line;
  while (std::getline(in, line)) {
    if (line.empty()) continue;
    ++total_entries;
    const auto parsed = Parse(line);
    if (!parsed.ok || !parsed.value.is_object()) continue;
    const Value& obj = parsed.value;

    const std::string role = LowerCopy(OptStr(obj, "role", ""));
    const std::string act = LowerCopy(OptStr(obj, "action", ""));
    const std::string tenant = OptStr(obj, "tenant", OptStr(obj, "tenant_namespace", ""));
    if (!role.empty()) ++role_counts[role];

    if (!filter_role.empty() && role != filter_role) continue;
    if (!filter_action.empty() && act.find(filter_action) == std::string::npos) continue;
    if (!filter_tenant.empty() && tenant != filter_tenant) continue;
    if (has_allowed_filter) {
      const Value* av = obj.find("allowed");
      if (!av || !av->is_bool() || av->as_bool(!filter_allowed) != filter_allowed) continue;
    }
    matched.push_back(obj);
  }

  const std::size_t start_idx = matched.size() > limit ? (matched.size() - limit) : 0;
  Value entries = Value::Array();
  for (std::size_t i = start_idx; i < matched.size(); ++i) {
    entries.push_back(std::move(matched[i]));
  }

  Value rc = Value::Object();
  for (const auto& [k, v] : role_counts) rc.set(k, Value::Int(v));

  Value out = Value::Object();
  out.set("path", Value::Str(path));
  out.set("chain_valid", Value::Bool(verify_res.ok));
  if (!verify_res.error.empty()) out.set("chain_error", Value::Str(verify_res.error));
  out.set("total_entries", Value::Int(static_cast<std::int64_t>(total_entries)));
  out.set("matched_entries", Value::Int(static_cast<std::int64_t>(matched.size())));
  out.set("returned_entries", Value::Int(static_cast<std::int64_t>(entries.elements().size())));
  out.set("role_counts", std::move(rc));
  out.set("entries", std::move(entries));
  return MakeToolSuccess(std::move(out));
}

ToolResult HandleClusterHaStatus(const Value& args, const SafetyConfig& safety) {
  std::string err;
  const SafetyConfig eff = EffectiveSafetyConfig(args, safety, &err);
  if (!err.empty()) return MakeToolError(err);

  const std::string backend = LowerCopy(OptStr(args, "backend", "file"));
  Value out = Value::Object();
  out.set("backend", Value::Str(backend));

  if (backend == "static") {
    const std::string node_id = OptStr(args, "node_id", "master-1");
    const std::string peers_csv = OptStr(args, "peers", "");
    samurai::control::StaticLeaderElector el(node_id, peers_csv);
    out.set("snapshot", el.Snapshot());
    out.set("is_leader", Value::Bool(el.IsLeader()));
    return MakeToolSuccess(std::move(out));
  }

  if (backend == "file") {
    const std::string lease_path = OptStr(args, "lease_path", "/tmp/samurai_master.lease");
    out.set("lease_path", Value::Str(lease_path));
    std::error_code ec;
    if (!fs::is_regular_file(lease_path, ec)) {
      out.set("lease_exists", Value::Bool(false));
      out.set("status", Value::Str("no_active_lease_file"));
      return MakeToolSuccess(std::move(out));
    }
    out.set("lease_exists", Value::Bool(true));
    std::ifstream in(lease_path);
    std::ostringstream ss;
    ss << in.rdbuf();
    const auto parsed = Parse(ss.str());
    if (!parsed.ok || !parsed.value.is_object()) {
      return MakeToolError("Invalid JSON in lease_path: " + lease_path);
    }
    const double now_s = std::chrono::duration<double>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
    const std::string owner = OptStr(parsed.value, "owner", "");
    const double expires_at = parsed.value.find("expires_at")
                                  ? parsed.value.find("expires_at")->as_double(0.0)
                                  : 0.0;
    out.set("owner", Value::Str(owner));
    out.set("expires_at", Value::Double(expires_at));
    out.set("ttl_remaining_s", Value::Double(std::max(0.0, expires_at - now_s)));
    out.set("expired", Value::Bool(expires_at <= now_s));
    return MakeToolSuccess(std::move(out));
  }

  if (backend == "redis") {
    const std::string redis_url = OptStr(args, "redis_url", "redis://127.0.0.1:6379/0");
    const auto parsed_url = samurai::control::ParseRedisUrl(redis_url);
    if (!parsed_url.ok) {
      return MakeToolError("Invalid redis_url: " + parsed_url.error);
    }
    std::string resolved_ip;
    const auto chk = ResolveMcpTarget(parsed_url.host, eff, resolved_ip);
    if (!chk.ok) {
      return MakeToolError("Redis host blocked by fail-closed MCP safety gate: " + chk.reason);
    }
    std::string kv_err;
    auto kv = samurai::control::MakeKvStore(redis_url, kv_err);
    if (!kv) {
      out.set("connected", Value::Bool(false));
      out.set("error", Value::Str(kv_err.empty() ? "Redis KvStore unavailable" : kv_err));
      return MakeToolSuccess(std::move(out));
    }
    const std::string lease_key = OptStr(args, "lease_key", "samurai:ha:leader");
    std::string owner_token;
    std::string epoch_str;
    const bool has_owner = kv->Get(lease_key, owner_token);
    (void)kv->Get(lease_key + ":epoch", epoch_str);
    const long long pttl_ms = kv->Pttl(lease_key);

    out.set("connected", Value::Bool(true));
    out.set("lease_key", Value::Str(lease_key));
    out.set("has_leader", Value::Bool(has_owner));
    if (has_owner) out.set("owner_token", Value::Str(owner_token));
    if (!epoch_str.empty()) out.set("leader_epoch", Value::Str(epoch_str));
    out.set("pttl_ms", Value::Int(pttl_ms));
    return MakeToolSuccess(std::move(out));
  }

  return MakeToolError("backend must be 'file', 'redis', or 'static'");
}

}  // namespace samurai::mcp
