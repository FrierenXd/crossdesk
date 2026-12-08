#include "account_client.h"

#include <httplib.h>
#include "common/windows_tls_verify.h"
#include <nlohmann/json.hpp>

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <mutex>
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

void ConfigureHttpClient(httplib::Client* cli, const std::string& origin,
                         int connect_sec, int read_sec, int write_sec) {
  cli->set_connection_timeout(connect_sec);
  cli->set_read_timeout(read_sec);
  cli->set_write_timeout(write_sec);
  cli->set_keep_alive(true);
  cli->set_follow_location(false);
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
  cli->enable_server_certificate_verification(true);
  crossdesk::ConfigureWindowsTlsVerification(cli, origin);
#ifdef __linux__
  ConfigureLinuxCaCerts(cli);
#endif
#endif
}

struct KeepAlivePool {
  std::mutex mutex;
  std::string origin;
  int timeout_sec = 0;
  std::unique_ptr<httplib::Client> client;

  httplib::Client& Acquire(const std::string& target_origin, int read_sec,
                           bool force_reset) {
    if (force_reset || !client || origin != target_origin ||
        timeout_sec != read_sec) {
      client = std::make_unique<httplib::Client>(target_origin);
      const int connect_sec = read_sec < 4 ? read_sec : 4;
      ConfigureHttpClient(client.get(), target_origin, connect_sec, read_sec,
                          read_sec);
      origin = target_origin;
      timeout_sec = read_sec;
    }
    return *client;
  }
};

KeepAlivePool& SharedPool() {
  static KeepAlivePool pool;
  return pool;
}

RawHttpResponse SendJsonRequest(const std::string& api_base,
                                const std::string& method,
                                const std::string& endpoint,
                                const std::string& bearer_token,
                                const nlohmann::json* payload,
                                int timeout_sec = 10,
                                const std::string& client_key = "") {
  RawHttpResponse resp;
  const auto parsed = ParseApiBaseUrl(api_base);
  if (!parsed.valid) {
    resp.transport_error = "Invalid account server URL";
    return resp;
  }

  httplib::Headers headers = {
      {"Accept", "application/json"},
      {"User-Agent", "CrossDesk-Desktop-Account/1.0"},
  };
  if (!bearer_token.empty()) {
    headers.emplace("Authorization", "Bearer " + bearer_token);
  }
  if (!client_key.empty()) {
    headers.emplace("X-CrossDesk-Client-Key", client_key);
  }

  const std::string full_path = parsed.base_path + endpoint;
  const std::string body = payload ? payload->dump() : "";

  auto& pool = SharedPool();
  std::lock_guard lock(pool.mutex);
  for (int attempt = 0; attempt < 2; ++attempt) {
    auto& cli = pool.Acquire(parsed.origin, timeout_sec, attempt > 0);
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
    if (res) {
      resp.transport_ok = true;
      resp.status = res->status;
      resp.body = res->body;
      return resp;
    }
    resp.transport_error = httplib::to_string(res.error());
    if (attempt == 0 && (res.error() == httplib::Error::Read ||
                         res.error() == httplib::Error::Write ||
                         res.error() == httplib::Error::Connection ||
                         res.error() == httplib::Error::SSLConnection)) {
      continue;
    }
    LOG_WARN("Account API {} {} transport error: {}", method, full_path,
             resp.transport_error);
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
    if (res.ssl_error() != 0 || res.ssl_openssl_error() != 0) {
      LOG_WARN("Account API {} {} SSL error={}, OpenSSL error={}", method,
               full_path, res.ssl_error(), res.ssl_openssl_error());
    }
#endif
    return resp;
  }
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
  u.max_bitrate_bps = NormalizeUserMaxBitrateBps(
      j.value("max_bitrate_bps", kDefaultUserMaxBitrateBps));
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
    out.value.relay_token = j.value("relay_token", "");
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

ApiResult<MeInfo> AccountClient::GetMe(const std::string& api_base,
                                       const std::string& access_token) {
  const auto raw =
      SendJsonRequest(api_base, "GET", "/auth/me", access_token, nullptr);
  ApiResult<MeInfo> out;
  out.status_code = raw.status;
  if (!raw.transport_ok || raw.status < 200 || raw.status >= 300) {
    ExtractError(raw, out.status_code, out.error_code, out.error_message);
    return out;
  }
  try {
    const auto j = nlohmann::json::parse(raw.body);
    out.value.relay_token = j.value("relay_token", "");
    if (j.contains("user")) {
      out.value.user = ParseUser(j["user"]);
      out.ok = !out.value.user.username.empty();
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

VoidResult AccountClient::MarkDeviceOffline(const std::string& api_base,
                                            const std::string& access_token,
                                            const std::string& device_id) {
  nlohmann::json body = nlohmann::json::object();
  const auto raw =
      SendJsonRequest(api_base, "POST", "/devices/" + device_id + "/offline",
                      access_token, &body, 2);
  VoidResult out;
  out.status_code = raw.status;
  if (!raw.transport_ok || raw.status < 200 || raw.status >= 300) {
    ExtractError(raw, out.status_code, out.error_code, out.error_message);
    return out;
  }
  out.ok = true;
  return out;
}

ApiResult<RelayNodeList> AccountClient::ListRelayNodes(
    const std::string& api_base, const std::string& access_token,
    const std::string& client_key) {
  const auto raw = SendJsonRequest(api_base, "GET", "/relay-nodes",
                                   access_token, nullptr, 5, client_key);
  ApiResult<RelayNodeList> out;
  out.status_code = raw.status;
  if (!raw.transport_ok || raw.status < 200 || raw.status >= 300) {
    ExtractError(raw, out.status_code, out.error_code, out.error_message);
    return out;
  }
  auto j = nlohmann::json::parse(raw.body, nullptr, false);
  if (j.is_discarded() || !j.is_object()) {
    out.error_code = "invalid_response";
    out.error_message = "Invalid relay node list response";
    return out;
  }
  out.value.probe_interval_sec = j.value("probe_interval_sec", 180);
  if (j.contains("nodes") && j["nodes"].is_array()) {
    for (const auto& item : j["nodes"]) {
      if (!item.is_object()) continue;
      RelayNodeInfo info;
      info.id = item.value("id", static_cast<int64_t>(0));
      info.name = item.value("name", std::string());
      info.region = item.value("region", std::string("global"));
      info.host = item.value("host", std::string());
      info.port = item.value("port", 3478);
      info.supports_udp = item.value("supports_udp", true);
      info.supports_tcp = item.value("supports_tcp", true);
      if (info.id > 0 && !info.host.empty() && info.port > 0) {
        out.value.nodes.push_back(std::move(info));
      }
    }
  }
  out.ok = true;
  return out;
}

VoidResult AccountClient::ReportRelayProbes(
    const std::string& api_base, const std::string& access_token,
    const std::string& client_key, const std::string& device_id,
    const std::vector<RelayProbeSample>& probes) {
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& sample : probes) {
    arr.push_back({
        {"node_id", sample.node_id},
        {"rtt_ms", sample.rtt_ms},
        {"loss_pct", sample.loss_pct},
        {"ok", sample.ok},
    });
  }
  nlohmann::json body = {
      {"device_id", device_id},
      {"probes", std::move(arr)},
  };
  const auto raw = SendJsonRequest(api_base, "POST", "/relay-probes",
                                   access_token, &body, 5, client_key);
  VoidResult out;
  out.status_code = raw.status;
  if (!raw.transport_ok || raw.status < 200 || raw.status >= 300) {
    ExtractError(raw, out.status_code, out.error_code, out.error_message);
    return out;
  }
  out.ok = true;
  return out;
}

SseStreamResult AccountClient::StreamDeviceEvents(
    const std::string& api_base, const std::string& access_token,
    const SseConnectedCallback& on_connected,
    const SseDevicesCallback& on_devices,
    const SseCancelRegistrar& register_cancel,
    const SseProfileCallback& on_profile) {
  SseStreamResult out;
  const auto parsed = ParseApiBaseUrl(api_base);
  if (!parsed.valid || access_token.empty()) {
    out.error_message = "Invalid account server URL or token";
    return out;
  }

  httplib::Client cli(parsed.origin);
  ConfigureHttpClient(&cli, parsed.origin, 5, 35, 5);

  std::atomic<bool> cancelled{false};
  struct CancelCleanup {
    const SseCancelRegistrar& registrar;
    ~CancelCleanup() {
      if (registrar) registrar({});
    }
  } cleanup{register_cancel};
  if (register_cancel) {
    register_cancel([&cli, &cancelled]() {
      cancelled.store(true, std::memory_order_release);
      cli.stop();
    });
  }
  if (cancelled.load(std::memory_order_acquire)) {
    return out;
  }

  httplib::Headers headers = {
      {"Accept", "text/event-stream"},
      {"Cache-Control", "no-cache"},
      {"User-Agent", "CrossDesk-Desktop-Account/1.0"},
      {"Authorization", "Bearer " + access_token},
  };

  const std::string full_path = parsed.base_path + "/events";
  std::string line_buffer;

  auto res = cli.Get(
      full_path, headers,
      [&](const httplib::Response& response) {
        out.status_code = response.status;
        if (cancelled.load(std::memory_order_acquire)) {
          return false;
        }
        if (response.status == 200) {
          out.connected = true;
          if (on_connected) on_connected();
          return true;
        }
        return false;
      },
      [&](const char* data, std::size_t length) {
        if (cancelled.load(std::memory_order_acquire)) {
          return false;
        }
        if (length == 0) return true;
        line_buffer.append(data, length);
        std::size_t nl = std::string::npos;
        while ((nl = line_buffer.find('\n')) != std::string::npos) {
          std::string line = line_buffer.substr(0, nl);
          line_buffer.erase(0, nl + 1);
          if (!line.empty() && line.back() == '\r') {
            line.pop_back();
          }
          if (line.rfind("data:", 0) != 0) {
            continue;
          }
          std::size_t pos = 5;
          while (pos < line.size() && line[pos] == ' ') ++pos;
          const std::string payload = line.substr(pos);
          if (payload.empty()) continue;
          try {
            const auto j = nlohmann::json::parse(payload);
            if (j.is_object() && j.contains("devices") &&
                j["devices"].is_array()) {
              std::vector<DeviceRecord> rows;
              rows.reserve(j["devices"].size());
              for (const auto& item : j["devices"]) {
                rows.push_back(ParseDevice(item));
              }
              if (on_devices) on_devices(std::move(rows));
            } else if (j.is_object() && j.contains("user") &&
                       j["user"].is_object()) {
              if (on_profile) on_profile(ParseUser(j["user"]));
            }
          } catch (const std::exception& e) {
            LOG_WARN("SSE devices payload parse failed: {}", e.what());
          }
        }
        return !cancelled.load(std::memory_order_acquire);
      });

  if (!res && out.status_code == 0 &&
      !cancelled.load(std::memory_order_acquire)) {
    out.error_message = httplib::to_string(res.error());
  }
  return out;
}

}  // namespace crossdesk::account
