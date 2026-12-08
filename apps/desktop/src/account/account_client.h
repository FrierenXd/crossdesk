#ifndef CROSSDESK_ACCOUNT_CLIENT_H_
#define CROSSDESK_ACCOUNT_CLIENT_H_

#include <functional>
#include <string>
#include <vector>

#include "account_types.h"

namespace crossdesk::account {

struct SseStreamResult {
  int status_code = 0;
  bool connected = false;
  std::string error_message;
};

class AccountClient {
 public:
  using SseCancelRegistrar = std::function<void(std::function<void()>)>;
  using SseDevicesCallback = std::function<void(std::vector<DeviceRecord>)>;
  using SseProfileCallback = std::function<void(UserInfo)>;
  using SseConnectedCallback = std::function<void()>;

  static ApiResult<AuthTokenPair> Login(const std::string& api_base,
                                        const std::string& username,
                                        const std::string& password,
                                        const std::string& device_label);

  static ApiResult<AuthTokenPair> RegisterWithInvite(
      const std::string& api_base, const std::string& username,
      const std::string& password, const std::string& display_name,
      const std::string& invite_code, const std::string& device_label);

  static ApiResult<AuthTokenPair> Refresh(const std::string& api_base,
                                          const std::string& refresh_token,
                                          const std::string& device_label);

  static VoidResult Logout(const std::string& api_base,
                           const std::string& refresh_token);

  static ApiResult<MeInfo> GetMe(const std::string& api_base,
                                 const std::string& access_token);

  static ApiResult<std::vector<DeviceRecord>> ListDevices(
      const std::string& api_base, const std::string& access_token);

  static ApiResult<DeviceRecord> BindLocalDevice(
      const std::string& api_base, const std::string& access_token,
      const std::string& device_id, const std::string& alias,
      const std::string& hostname, const std::string& os_name,
      const std::string& group_name, const std::string& access_password,
      bool force, bool in_control = false,
      const std::string& controlled_by = "");

  static ApiResult<DeviceRecord> AddSavedDevice(
      const std::string& api_base, const std::string& access_token,
      const std::string& device_id, const std::string& alias,
      const std::string& group_name, const std::string& os_name,
      const std::string& access_password);

  static ApiResult<DeviceRecord> UpdateDevice(
      const std::string& api_base, const std::string& access_token,
      const std::string& device_id, const std::string& alias,
      const std::string& group_name, const std::string& access_password,
      bool clear_password);

  static VoidResult DeleteDevice(const std::string& api_base,
                                 const std::string& access_token,
                                 const std::string& device_id);

  static ApiResult<ConnectCredential> GetConnectCredential(
      const std::string& api_base, const std::string& access_token,
      const std::string& device_id);

  static ApiResult<DeviceRecord> Heartbeat(const std::string& api_base,
                                           const std::string& access_token,
                                           const std::string& device_id,
                                           const std::string& hostname,
                                           const std::string& os_name,
                                           const std::string& access_password,
                                           bool in_control = false,
                                           const std::string& controlled_by = "");

  static VoidResult MarkDeviceOffline(const std::string& api_base,
                                      const std::string& access_token,
                                      const std::string& device_id);

  static ApiResult<RelayNodeList> ListRelayNodes(
      const std::string& api_base, const std::string& access_token,
      const std::string& client_key);

  static VoidResult ReportRelayProbes(
      const std::string& api_base, const std::string& access_token,
      const std::string& client_key, const std::string& device_id,
      const std::vector<RelayProbeSample>& probes);

  static SseStreamResult StreamDeviceEvents(
      const std::string& api_base, const std::string& access_token,
      const SseConnectedCallback& on_connected,
      const SseDevicesCallback& on_devices,
      const SseCancelRegistrar& register_cancel,
      const SseProfileCallback& on_profile = {});
};

}  // namespace crossdesk::account

#endif  // CROSSDESK_ACCOUNT_CLIENT_H_
