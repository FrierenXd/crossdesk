#include "account_client.h"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <cstdlib>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "rd_log.h"

namespace crossdesk::account {

namespace {

struct ParsedBaseUrl {
  std::string origin;
  std::string base_path;
  bool valid = false;
};

ParsedBaseUrl ParseApiBaseUrl(std::string url) {
  ParsedBaseUrl out;
  while (!url.empty() && url.back() == '/') {
    url.pop_back();
  }
  std::size_t scheme_len = 0;
  if (url.rfind("https://", 0) == 0) {
    scheme_len = 8;
  } else if (url.rfind("http://", 0) == 0) {
    scheme_len = 7;
  } else {
    return out;
  }
  if (url.size() <= scheme_len) {
    return out;
  }
  const auto slash = url.find('/', scheme_len);
  if (slash == std::string::npos) {
    out.origin = url;
    out.base_path = "";
  } else {
    if (slash == scheme_len) {
      return out;
    }
    out.origin = url.substr(0, slash);
    out.base_path = url.substr(slash);
  }
  out.valid = true;
  return out;
}

#if defined(CPPHTTPLIB_OPENSSL_SUPPORT) && defined(__linux__)
bool PathExists(const std::string& path) {
  if (path.empty()) return false;
  std::error_code ec;
  return std::filesystem::exists(path, ec);
}

std::string EnvPathIfExists(const char* key) {
  const char* value = std::getenv(key);
  if (!value) return "";
  const std::string path = value;
  return PathExists(path) ? path : "";
}

std::string FirstExistingPath(const std::vector<std::string>& candidates) {
  for (const auto& candidate : candidates) {
    if (PathExists(candidate)) return candidate;
  }
  return "";
}

void ConfigureLinuxCaCerts(httplib::Client* cli) {
  std::string ca_file = EnvPathIfExists("SSL_CERT_FILE");
  if (ca_file.empty()) {
    ca_file = FirstExistingPath({
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    });
  }
  std::string ca_dir = EnvPathIfExists("SSL_CERT_DIR");
  if (ca_dir.empty()) {
    ca_dir = FirstExistingPath({
        "/etc/ssl/certs",
        "/etc/pki/tls/certs",
        "/etc/openssl/certs",
    });
  }
  if (!ca_file.empty() || !ca_dir.empty()) {
    cli->set_ca_cert_path(ca_file, ca_dir);
  }
}
#endif

struct RawHttpResponse {
  bool transport_ok = false;
  int status = 0;
  std::string body;
  std::string transport_error;
};

RawHttpResponse SendJsonRequest(const std::string& api_base,
                                const std::string& method,
                                const std::string& endpoint,
                                const std::string& bearer_token,
                                const nlohmann::json* payload) {
  RawHttpResponse resp;
  const auto parsed = ParseApiBaseUrl(api_base);
  if (!parsed.valid) {
    resp.transport_error = "Invalid account server URL";
    return resp;
  }

  httplib::Client cli(parsed.origin);
  cli.set_connection_timeout(6);
  cli.set_read_timeout(12);
  cli.set_write_timeout(12);
  cli.set_follow_location(false);
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
  cli.enable_server_certificate_verification(true);
#ifdef __linux__
  ConfigureLinuxCaCerts(&cli);
#endif
#endif

  httplib::Headers headers = {
      {"Accept", "application/json"},
      {"User-Agent", "CrossDesk-Desktop-Account/1.0"},
  };
  if (!bearer_token.empty()) {
    headers.emplace("Authorization", "Bearer " + bearer_token);
  }

  const std::string full_path = parsed.base_path + endpoint;
  const std::string body = payload ? payload->dump() : "";
  std::optional<httplib::Result> maybe_res;
  if (method == "GET") {
    maybe_res = cli.Get(full_path, headers);
  } else if (method == "POST") {
    maybe_res = cli.Post(full_path, headers, body, "application/json");
  } else if (method == "PATCH") {
    maybe_res = cli.Patch(full_path, headers, body, "application/json");
  } else if (method == "DELETE") {
    maybe_res = cli.Delete(full_path, headers);
  } else {
    resp.transport_error = "Unsupported HTTP method";
    return resp;
  }

  auto& res = *maybe_res;
  if (!res) {
    resp.transport_error = httplib::to_string(res.error());
    LOG_WARN("Account API {} {} transport error: {}", method, full_path,
             resp.transport_error);
    return resp;
  }
  resp.transport_ok = true;
  resp.status = res->status;
  resp.body = res->body;
  return resp;
}

void ExtractError(const RawHttpResponse& raw, int& status_code,
                  std::string& error_code, std::string& error_message) {
  status_code = raw.status;
  if (!raw.transport_ok) {
    error_code = "network_error";
    error_message = raw.transport_error.empty() ? "Network connection failed"
                                                : raw.transport_error;
    return;
  }
  try {
    const auto j = nlohmann::json::parse(raw.body);
    if (j.is_object()) {
      error_code = j.value("error", "");
      error_message = j.value("message", "");
    }
  } catch (...) {
  }
  if (error_message.empty()) {
    error_message = "HTTP " + std::to_string(raw.status);
  }
}

UserInfo ParseUser(const nlohmann::json& j) {
  UserInfo u;
  if (!j.is_object()) return u;
  u.id = j.value("id", static_cast<int64_t>(0));
  u.username = j.value("username", "");
  u.display_name = j.value("display_name", "");
  u.role = j.value("role", "user");
  return u;
}

DeviceRecord ParseDevice(const nlohmann::json& j) {
  DeviceRecord d;
  if (!j.is_object()) return d;
  d.id = j.value("id", static_cast<int64_t>(0));
  d.device_id = j.value("device_id", "");
  d.relation = j.value("relation", "saved");
  d.alias = j.value("alias", "");
  d.hostname = j.value("hostname", "");
  d.os = j.value("os", "");
  d.group_name = j.value("group_name", "");
  d.has_password = j.value("has_password", false);
  d.last_seen_at = j.value("last_seen_at", static_cast<int64_t>(0));
  d.online_recent = j.value("online_recent", false);
  d.in_control = j.value("in_control", false);
  d.controlled_by = j.value("controlled_by", "");
  return d;
}

ApiResult<AuthTokenPair> ParseAuthResponse(const RawHttpResponse& raw) {
  ApiResult<AuthTokenPair> out;
  out.status_code = raw.status;
  if (!raw.transport_ok || raw.status < 200 || raw.status >= 300) {
    ExtractError(raw, out.status_code, out.error_code, out.error_message);
    return out;
  }
  try {
    const auto j = nlohmann::json::parse(raw.body);
    out.value.access_token = j.value("access_token", "");
    out.value.refresh_token = j.value("refresh_token", "");
    out.value.expires_in = j.value("expires_in", 0);
    if (j.contains("user")) {
      out.value.user = ParseUser(j["user"]);
    }
    out.ok = !out.value.access_token.empty();
    if (!out.ok) {
      out.error_code = "invalid_response";
      out.error_message = "Server returned empty access token";
    }
  } catch (const std::exception& e) {
    out.error_code = "parse_error";
    out.error_message = e.what();
  }
  return out;
}

ApiResult<DeviceRecord> ParseDeviceResponse(const RawHttpResponse& raw) {
  ApiResult<DeviceRecord> out;
  out.status_code = raw.status;
  if (!raw.transport_ok || raw.status < 200 || raw.status >= 300) {
    ExtractError(raw, out.status_code, out.error_code, out.error_message);
    return out;
  }
  try {
    const auto j = nlohmann::json::parse(raw.body);
    if (j.contains("device") && j["device"].is_object()) {
      out.value = ParseDevice(j["device"]);
      out.ok = true;
    } else {
      out.error_code = "invalid_response";
      out.error_message = "Missing device payload";
    }
  } catch (const std::exception& e) {
    out.error_code = "parse_error";
    out.error_message = e.what();
  }
  return out;
}

}  // namespace

ApiResult<AuthTokenPair> AccountClient::Login(const std::string& api_base,
                                              const std::string& username,
                                              const std::string& password,
                                              const std::string& device_label) {
  nlohmann::json body = {
      {"username", username},
      {"password", password},
      {"device_label", device_label},
  };
  return ParseAuthResponse(
      SendJsonRequest(api_base, "POST", "/auth/login", "", &body));
}

ApiResult<AuthTokenPair> AccountClient::RegisterWithInvite(
    const std::string& api_base, const std::string& username,
    const std::string& password, const std::string& display_name,
    const std::string& invite_code, const std::string& device_label) {
  nlohmann::json body = {
      {"username", username},
      {"password", password},
      {"display_name", display_name},
      {"invite_code", invite_code},
      {"device_label", device_label},
  };
  return ParseAuthResponse(
      SendJsonRequest(api_base, "POST", "/auth/register", "", &body));
}

ApiResult<AuthTokenPair> AccountClient::Refresh(
    const std::string& api_base, const std::string& refresh_token,
    const std::string& device_label) {
  nlohmann::json body = {
      {"refresh_token", refresh_token},
      {"device_label", device_label},
  };
  return ParseAuthResponse(
      SendJsonRequest(api_base, "POST", "/auth/refresh", "", &body));
}

VoidResult AccountClient::Logout(const std::string& api_base,
                                 const std::string& refresh_token) {
  nlohmann::json body = {{"refresh_token", refresh_token}};
  const auto raw =
      SendJsonRequest(api_base, "POST", "/auth/logout", "", &body);
  VoidResult out;
  out.status_code = raw.status;
  if (!raw.transport_ok || raw.status < 200 || raw.status >= 300) {
    ExtractError(raw, out.status_code, out.error_code, out.error_message);
    return out;
  }
  out.ok = true;
  return out;
}

ApiResult<UserInfo> AccountClient::GetMe(const std::string& api_base,
                                         const std::string& access_token) {
  const auto raw =
      SendJsonRequest(api_base, "GET", "/auth/me", access_token, nullptr);
  ApiResult<UserInfo> out;
  out.status_code = raw.status;
  if (!raw.transport_ok || raw.status < 200 || raw.status >= 300) {
    ExtractError(raw, out.status_code, out.error_code, out.error_message);
    return out;
  }
  try {
    const auto j = nlohmann::json::parse(raw.body);
    if (j.contains("user")) {
      out.value = ParseUser(j["user"]);
      out.ok = !out.value.username.empty();
    }
  } catch (const std::exception& e) {
    out.error_code = "parse_error";
    out.error_message = e.what();
  }
  return out;
}

ApiResult<std::vector<DeviceRecord>> AccountClient::ListDevices(
    const std::string& api_base, const std::string& access_token) {
  const auto raw =
      SendJsonRequest(api_base, "GET", "/devices", access_token, nullptr);
  ApiResult<std::vector<DeviceRecord>> out;
  out.status_code = raw.status;
  if (!raw.transport_ok || raw.status < 200 || raw.status >= 300) {
    ExtractError(raw, out.status_code, out.error_code, out.error_message);
    return out;
  }
  try {
    const auto j = nlohmann::json::parse(raw.body);
    if (j.contains("devices") && j["devices"].is_array()) {
      for (const auto& item : j["devices"]) {
        out.value.push_back(ParseDevice(item));
      }
    }
    out.ok = true;
  } catch (const std::exception& e) {
    out.error_code = "parse_error";
    out.error_message = e.what();
  }
  return out;
}

ApiResult<DeviceRecord> AccountClient::BindLocalDevice(
    const std::string& api_base, const std::string& access_token,
    const std::string& device_id, const std::string& alias,
    const std::string& hostname, const std::string& os_name,
    const std::string& group_name, const std::string& access_password,
    bool force, bool in_control, const std::string& controlled_by) {
  nlohmann::json body = {
      {"device_id", device_id},
      {"alias", alias},
      {"hostname", hostname},
      {"os", os_name},
      {"group_name", group_name},
      {"access_password", access_password},
      {"force", force},
      {"in_control", in_control},
      {"controlled_by", in_control ? controlled_by : std::string()},
  };
  return ParseDeviceResponse(
      SendJsonRequest(api_base, "POST", "/devices/bind", access_token, &body));
}

ApiResult<DeviceRecord> AccountClient::AddSavedDevice(
    const std::string& api_base, const std::string& access_token,
    const std::string& device_id, const std::string& alias,
    const std::string& group_name, const std::string& os_name,
    const std::string& access_password) {
  nlohmann::json body = {
      {"device_id", device_id},
      {"alias", alias},
      {"group_name", group_name},
      {"os", os_name},
      {"access_password", access_password},
  };
  return ParseDeviceResponse(
      SendJsonRequest(api_base, "POST", "/devices", access_token, &body));
}

ApiResult<DeviceRecord> AccountClient::UpdateDevice(
    const std::string& api_base, const std::string& access_token,
    const std::string& device_id, const std::string& alias,
    const std::string& group_name, const std::string& access_password,
    bool clear_password) {
  nlohmann::json body = {
      {"alias", alias},
      {"group_name", group_name},
      {"clear_password", clear_password},
  };
  if (!access_password.empty()) {
    body["access_password"] = access_password;
  }
  return ParseDeviceResponse(SendJsonRequest(
      api_base, "PATCH", "/devices/" + device_id, access_token, &body));
}

VoidResult AccountClient::DeleteDevice(const std::string& api_base,
                                       const std::string& access_token,
                                       const std::string& device_id) {
  const auto raw = SendJsonRequest(api_base, "DELETE", "/devices/" + device_id,
                                   access_token, nullptr);
  VoidResult out;
  out.status_code = raw.status;
  if (!raw.transport_ok || raw.status < 200 || raw.status >= 300) {
    ExtractError(raw, out.status_code, out.error_code, out.error_message);
    return out;
  }
  out.ok = true;
  return out;
}

ApiResult<ConnectCredential> AccountClient::GetConnectCredential(
    const std::string& api_base, const std::string& access_token,
    const std::string& device_id) {
  nlohmann::json body = nlohmann::json::object();
  const auto raw = SendJsonRequest(
      api_base, "POST", "/devices/" + device_id + "/connect-credential",
      access_token, &body);
  ApiResult<ConnectCredential> out;
  out.status_code = raw.status;
  if (!raw.transport_ok || raw.status < 200 || raw.status >= 300) {
    ExtractError(raw, out.status_code, out.error_code, out.error_message);
    return out;
  }
  try {
    const auto j = nlohmann::json::parse(raw.body);
    out.value.device_id = j.value("device_id", device_id);
    out.value.alias = j.value("alias", "");
    out.value.relation = j.value("relation", "");
    out.value.has_password = j.value("has_password", false);
    out.value.access_password = j.value("access_password", "");
    out.ok = true;
  } catch (const std::exception& e) {
    out.error_code = "parse_error";
    out.error_message = e.what();
  }
  return out;
}

ApiResult<DeviceRecord> AccountClient::Heartbeat(
    const std::string& api_base, const std::string& access_token,
    const std::string& device_id, const std::string& hostname,
    const std::string& os_name, const std::string& access_password,
    bool in_control, const std::string& controlled_by) {
  nlohmann::json body = {
      {"hostname", hostname},
      {"os", os_name},
      {"in_control", in_control},
      {"controlled_by", in_control ? controlled_by : std::string()},
  };
  if (!access_password.empty()) {
    body["access_password"] = access_password;
  }
  return ParseDeviceResponse(SendJsonRequest(
      api_base, "POST", "/devices/" + device_id + "/heartbeat", access_token,
      &body));
}

}  // namespace crossdesk::account
