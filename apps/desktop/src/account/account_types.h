#ifndef CROSSDESK_ACCOUNT_TYPES_H_
#define CROSSDESK_ACCOUNT_TYPES_H_

#include <cstdint>
#include <string>
#include <vector>

#include "user_bitrate_policy.h"

namespace crossdesk::account {

inline constexpr const char* kDefaultAccountApiBase =
    "https://uu.chengyifei.top:8443/account/api/v1";

struct UserInfo {
  int64_t id = 0;
  std::string username;
  std::string display_name;
  std::string role;
  int max_bitrate_bps = kDefaultUserMaxBitrateBps;
};

struct DeviceRecord {
  int64_t id = 0;
  std::string device_id;
  std::string relation;  // "owned" or "saved"
  std::string alias;
  std::string hostname;
  std::string os;
  std::string group_name;
  bool has_password = false;
  int64_t last_seen_at = 0;
  bool online_recent = false;
  bool in_control = false;
  std::string controlled_by;
};

struct SessionData {
  std::string api_base_url = kDefaultAccountApiBase;
  std::string access_token;
  std::string refresh_token;
  std::string relay_token;
  UserInfo user;
  bool auto_bind_local = true;
  std::string local_alias;
  std::string local_group;
  std::vector<std::string> known_device_ids;

  bool LoggedIn() const {
    return !refresh_token.empty() && !user.username.empty();
  }
};

struct AuthTokenPair {
  std::string access_token;
  std::string refresh_token;
  std::string relay_token;
  int expires_in = 0;
  UserInfo user;
};

struct MeInfo {
  UserInfo user;
  std::string relay_token;
};

struct ConnectCredential {
  std::string device_id;
  std::string alias;
  std::string relation;
  bool has_password = false;
  std::string access_password;
};

struct RelayNodeInfo {
  int64_t id = 0;
  std::string name;
  std::string region;
  std::string host;
  int port = 3478;
  bool supports_udp = true;
  bool supports_tcp = true;
};

struct RelayNodeList {
  std::vector<RelayNodeInfo> nodes;
  int probe_interval_sec = 180;
};

struct RelayProbeSample {
  int64_t node_id = 0;
  double rtt_ms = 0.0;
  double loss_pct = 100.0;
  bool ok = false;
};

template <typename T>
struct ApiResult {
  bool ok = false;
  int status_code = 0;
  std::string error_code;
  std::string error_message;
  T value{};
};

struct VoidResult {
  bool ok = false;
  int status_code = 0;
  std::string error_code;
  std::string error_message;
};

}  // namespace crossdesk::account

#endif  // CROSSDESK_ACCOUNT_TYPES_H_
