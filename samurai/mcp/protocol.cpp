#include "protocol.hpp"

#include <cctype>
#include <utility>

namespace samurai::mcp {

namespace {

using samurai::core::json::Value;

std::string TrimWhitespace(const std::string& s) {
  std::size_t start = 0;
  while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
  std::size_t end = s.size();
  while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
  return s.substr(start, end - start);
}

Value MakeRpcResult(const Value* id, Value result) {
  Value resp = Value::Object();
  resp.set("jsonrpc", Value::Str("2.0"));
  resp.set("id", id ? *id : Value::Null());
  resp.set("result", std::move(result));
  return resp;
}

Value MakeRpcError(const Value* id, int code, const std::string& message) {
  Value err = Value::Object();
  err.set("code", Value::Int(code));
  err.set("message", Value::Str(message));

  Value resp = Value::Object();
  resp.set("jsonrpc", Value::Str("2.0"));
  resp.set("id", id ? *id : Value::Null());
  resp.set("error", std::move(err));
  return resp;
}

}  // namespace

ToolResult MakeToolSuccess(Value payload) {
  return ToolResult{std::move(payload), false};
}

ToolResult MakeToolError(const std::string& message) {
  Value obj = Value::Object();
  obj.set("error", Value::Str(message));
  return ToolResult{std::move(obj), true};
}

McpServer::McpServer(std::string name, std::string version)
    : name_(std::move(name)), version_(std::move(version)) {}

void McpServer::RegisterTool(ToolSpec spec) {
  tools_.push_back(std::move(spec));
}

void McpServer::RegisterResource(ResourceSpec spec) {
  resources_.push_back(std::move(spec));
}

void McpServer::RegisterResourceTemplate(ResourceTemplateSpec spec) {
  resource_templates_.push_back(std::move(spec));
}

void McpServer::RegisterPrompt(PromptSpec spec) {
  prompts_.push_back(std::move(spec));
}

void McpServer::SetToolAnnotations(const std::string& tool_name, const ToolAnnotations& annotations) {
  for (auto& t : tools_) {
    if (t.name == tool_name) {
      t.annotations = annotations;
      return;
    }
  }
}

std::optional<Value> McpServer::HandleRequest(const Value& req) const {
  if (!req.is_object()) {
    return MakeRpcError(nullptr, -32600, "Invalid Request: expected JSON object");
  }

  const Value* id = req.find("id");
  const Value* method_val = req.find("method");
  if (!method_val || !method_val->is_string()) {
    return MakeRpcError(id, -32600, "Invalid Request: missing string 'method'");
  }
  const std::string method = method_val->as_string();

  if (method.rfind("notifications/", 0) == 0) {
    return std::nullopt;
  }

  if (method == "initialize") {
    Value caps = Value::Object();
    caps.set("tools", Value::Object());
    if (!resources_.empty() || !resource_templates_.empty()) caps.set("resources", Value::Object());
    if (!prompts_.empty()) caps.set("prompts", Value::Object());

    Value server_info = Value::Object();
    server_info.set("name", Value::Str(name_));
    server_info.set("version", Value::Str(version_));

    Value result = Value::Object();
    result.set("protocolVersion", Value::Str(kProtocolVersion));
    result.set("capabilities", std::move(caps));
    result.set("serverInfo", std::move(server_info));
    return MakeRpcResult(id, std::move(result));
  }

  if (method == "ping") {
    return MakeRpcResult(id, Value::Object());
  }

  if (method == "tools/list") {
    Value arr = Value::Array();
    for (const auto& t : tools_) {
      Value entry = Value::Object();
      entry.set("name", Value::Str(t.name));
      entry.set("description", Value::Str(t.description));
      entry.set("inputSchema", t.input_schema);
      if (t.annotations.has_annotations) {
        Value ann = Value::Object();
        ann.set("readOnlyHint", Value::Bool(t.annotations.read_only_hint));
        ann.set("destructiveHint", Value::Bool(t.annotations.destructive_hint));
        ann.set("idempotentHint", Value::Bool(t.annotations.idempotent_hint));
        ann.set("openWorldHint", Value::Bool(t.annotations.open_world_hint));
        entry.set("annotations", std::move(ann));
      }
      arr.push_back(std::move(entry));
    }
    Value result = Value::Object();
    result.set("tools", std::move(arr));
    return MakeRpcResult(id, std::move(result));
  }

  if (method == "tools/call") {
    const Value* params = req.find("params");
    if (!params || !params->is_object()) {
      return MakeRpcError(id, -32602, "Invalid params: expected object");
    }
    const Value* name_val = params->find("name");
    if (!name_val || !name_val->is_string()) {
      return MakeRpcError(id, -32602, "Invalid params: missing tool 'name'");
    }
    const std::string tool_name = name_val->as_string();

    const Value empty_args = Value::Object();
    const Value* args_val = params->find("arguments");
    const Value& args = (args_val && args_val->is_object()) ? *args_val : empty_args;

    for (const auto& t : tools_) {
      if (t.name == tool_name) {
        const ToolResult tr = t.handler(args);
        Value content_item = Value::Object();
        content_item.set("type", Value::Str("text"));
        content_item.set("text", Value::Str(tr.payload.dump()));

        Value content = Value::Array();
        content.push_back(std::move(content_item));

        Value result = Value::Object();
        result.set("content", std::move(content));
        result.set("isError", Value::Bool(tr.is_error));
        return MakeRpcResult(id, std::move(result));
      }
    }
    return MakeRpcError(id, -32601, "Unknown tool: " + tool_name);
  }

  if (method == "resources/list") {
    Value arr = Value::Array();
    for (const auto& r : resources_) {
      Value entry = Value::Object();
      entry.set("uri", Value::Str(r.uri));
      entry.set("name", Value::Str(r.name));
      entry.set("description", Value::Str(r.description));
      entry.set("mimeType", Value::Str(r.mime_type));
      arr.push_back(std::move(entry));
    }
    Value result = Value::Object();
    result.set("resources", std::move(arr));
    return MakeRpcResult(id, std::move(result));
  }

  if (method == "resources/templates/list") {
    Value arr = Value::Array();
    for (const auto& rt : resource_templates_) {
      Value entry = Value::Object();
      entry.set("uriTemplate", Value::Str(rt.uri_template));
      entry.set("name", Value::Str(rt.name));
      entry.set("description", Value::Str(rt.description));
      entry.set("mimeType", Value::Str(rt.mime_type));
      arr.push_back(std::move(entry));
    }
    Value result = Value::Object();
    result.set("resourceTemplates", std::move(arr));
    return MakeRpcResult(id, std::move(result));
  }

  if (method == "resources/read") {
    const Value* params = req.find("params");
    if (!params || !params->is_object()) {
      return MakeRpcError(id, -32602, "Invalid params: expected object");
    }
    const Value* uri_val = params->find("uri");
    if (!uri_val || !uri_val->is_string()) {
      return MakeRpcError(id, -32602, "Invalid params: missing string 'uri'");
    }
    const std::string uri = uri_val->as_string();
    for (const auto& r : resources_) {
      if (r.uri == uri) {
        Value item = Value::Object();
        item.set("uri", Value::Str(r.uri));
        item.set("mimeType", Value::Str(r.mime_type));
        item.set("text", Value::Str(r.reader ? r.reader() : ""));

        Value contents = Value::Array();
        contents.push_back(std::move(item));

        Value result = Value::Object();
        result.set("contents", std::move(contents));
        return MakeRpcResult(id, std::move(result));
      }
    }
    for (const auto& rt : resource_templates_) {
      if (!rt.matcher_reader) continue;
      const auto maybe_text = rt.matcher_reader(uri);
      if (maybe_text.has_value()) {
        Value item = Value::Object();
        item.set("uri", Value::Str(uri));
        item.set("mimeType", Value::Str(rt.mime_type));
        item.set("text", Value::Str(*maybe_text));

        Value contents = Value::Array();
        contents.push_back(std::move(item));

        Value result = Value::Object();
        result.set("contents", std::move(contents));
        return MakeRpcResult(id, std::move(result));
      }
    }
    return MakeRpcError(id, -32602, "Resource not found: " + uri);
  }

  if (method == "prompts/list") {
    Value arr = Value::Array();
    for (const auto& p : prompts_) {
      Value entry = Value::Object();
      entry.set("name", Value::Str(p.name));
      entry.set("description", Value::Str(p.description));
      Value args_arr = Value::Array();
      for (const auto& arg : p.arguments) {
        Value aobj = Value::Object();
        aobj.set("name", Value::Str(arg.name));
        aobj.set("description", Value::Str(arg.description));
        aobj.set("required", Value::Bool(arg.required));
        args_arr.push_back(std::move(aobj));
      }
      entry.set("arguments", std::move(args_arr));
      arr.push_back(std::move(entry));
    }
    Value result = Value::Object();
    result.set("prompts", std::move(arr));
    return MakeRpcResult(id, std::move(result));
  }

  if (method == "prompts/get") {
    const Value* params = req.find("params");
    if (!params || !params->is_object()) {
      return MakeRpcError(id, -32602, "Invalid params: expected object");
    }
    const Value* name_val = params->find("name");
    if (!name_val || !name_val->is_string()) {
      return MakeRpcError(id, -32602, "Invalid params: missing string 'name'");
    }
    const std::string name = name_val->as_string();
    const Value empty_args = Value::Object();
    const Value* args_val = params->find("arguments");
    const Value& args = (args_val && args_val->is_object()) ? *args_val : empty_args;

    for (const auto& p : prompts_) {
      if (p.name == name) {
        Value content = Value::Object();
        content.set("type", Value::Str("text"));
        content.set("text", Value::Str(p.renderer ? p.renderer(args) : ""));

        Value msg = Value::Object();
        msg.set("role", Value::Str("user"));
        msg.set("content", std::move(content));

        Value msgs = Value::Array();
        msgs.push_back(std::move(msg));

        Value result = Value::Object();
        result.set("description", Value::Str(p.description));
        result.set("messages", std::move(msgs));
        return MakeRpcResult(id, std::move(result));
      }
    }
    return MakeRpcError(id, -32602, "Prompt not found: " + name);
  }

  return MakeRpcError(id, -32601, "Method not found: " + method);
}

std::optional<std::string> McpServer::HandleLine(const std::string& line) const {
  const std::string trimmed = TrimWhitespace(line);
  if (trimmed.empty()) return std::nullopt;

  const auto parsed = samurai::core::json::Parse(trimmed);
  if (!parsed.ok) {
    return MakeRpcError(nullptr, -32700, "Parse error: " + parsed.error).dump();
  }
  const auto resp = HandleRequest(parsed.value);
  if (!resp.has_value()) return std::nullopt;
  return resp->dump();
}

int McpServer::RunStream(std::istream& in, std::ostream& out) const {
  std::string line;
  while (std::getline(in, line)) {
    const auto resp = HandleLine(line);
    if (resp.has_value()) {
      out << *resp << '\n';
      out.flush();
    }
  }
  return 0;
}

}  // namespace samurai::mcp
