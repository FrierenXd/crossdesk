#ifndef CROSSDESK_ACCOUNT_MANAGER_H_
#define CROSSDESK_ACCOUNT_MANAGER_H_

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "account_store.h"
#include "account_types.h"

namespace crossdesk::account {

struct AccountSnapshot {
  uint64_t revision = 0;
  bool logged_in = false;
  bool busy = false;
  bool auto_bind_local = true;
  bool local_bound = false;
  std::string api_base_url = kDefaultAccountApiBase;
  std::string relay_token;
  UserInfo user;
  std::vector<DeviceRecord> devices;
  std::vector<std::string> known_device_ids;
  std::string status_message;
  std::string error_message;
};

class AccountManager {
 public:
  AccountManager();
  ~AccountManager();

  AccountManager(const AccountManager&) = delete;
  AccountManager& operator=(const AccountManager&) = delete;

  void Start(const std::filesystem::path& config_dir);
  void Stop();
  void SetRelayClientKey(const std::string& client_key);

  void UpdateLocalHostInfo(const std::string& device_id,
                           const std::string& hostname,
                           const std::string& os_name,
                           const std::string& access_password,
                           bool in_control = false,
                           const std::string& controlled_by = "");

  void RequestLogin(const std::string& username, const std::string& password,
                    const std::string& api_base);
  void RequestRegister(const std::string& username, const std::string& password,
                       const std::string& display_name,
                       const std::string& invite_code,
                       const std::string& api_base);
  void RequestLogout();
  void RequestRefreshDevices();
  void RequestSetAutoBind(bool enabled, bool force_rebind = false);
  void RequestAddDevice(const std::string& device_id, const std::string& alias,
                        const std::string& group_name,
                        const std::string& access_password);
  void RequestUpdateDevice(const std::string& device_id,
                           const std::string& alias,
                           const std::string& group_name,
                           const std::string& access_password);
  void RequestDeleteDevice(const std::string& device_id);
  void RequestConnectDevice(const std::string& device_id);
  void ClearMessages();
  void ClearConnectingStatus(const std::string& device_id = {});
  void NotifySystemWake();

  AccountSnapshot Snapshot() const;
  std::optional<ConnectCredential> TakePendingConnect();

 private:
  struct WorkerTask {
    std::function<void()> fn;
    bool show_busy = true;
  };

  void Enqueue(std::function<void()> task, bool show_busy = true);
  bool HasBusyTaskLocked() const;
  void WorkerLoop();
  void SseLoop();
  void NotifySseSessionChangedLocked();
  void AbortSseStream();
  void ApplyDevicesSnapshot(std::vector<DeviceRecord> next_devices,
                            bool silent);
  void ApplyUserProfileSnapshot(UserInfo next_user);
  bool TryRefreshSession(std::unique_lock<std::mutex>& lock);
  void SyncProfileOnWorker();
  void FetchDevicesOnWorker(bool silent = false);
  bool SyncLocalBindOnWorker(bool force_bind, bool refresh_devices = true);
  void MaybeScheduleRelayProbeLocked(std::chrono::steady_clock::time_point now);
  void ProbeRelaysOnWorker();
  void SetMessages(const std::string& status, const std::string& error);
  void BumpRevisionLocked();

  mutable std::mutex mutex_;
  std::condition_variable cv_;
  std::condition_variable sse_cv_;
  std::deque<WorkerTask> tasks_;
  std::thread worker_;
  std::thread sse_thread_;
  bool running_ = false;
  bool sse_connected_ = false;
  uint64_t sse_session_epoch_ = 0;
  std::mutex sse_cancel_mutex_;
  std::function<void()> sse_cancel_fn_;

  std::unique_ptr<AccountStore> store_;
  SessionData session_;
  std::vector<DeviceRecord> devices_;
  std::deque<ConnectCredential> pending_connects_;
  bool busy_ = false;
  uint64_t revision_ = 1;
  std::string status_message_;
  std::string error_message_;
  bool status_is_connecting_ = false;
  std::string connecting_device_id_;

  std::string local_device_id_;
  std::string local_hostname_;
  std::string local_os_;
  std::string local_password_;
  bool local_in_control_ = false;
  std::string local_controlled_by_;
  std::string last_synced_device_id_;
  std::string last_synced_password_;
  bool last_synced_in_control_ = false;
  std::string last_synced_controlled_by_;
  bool local_sync_queued_ = false;
  bool local_sync_dirty_ = false;
  bool devices_refresh_queued_ = false;
  bool relay_probe_queued_ = false;
  std::string relay_client_key_;
  std::chrono::seconds relay_probe_interval_{180};
  std::chrono::steady_clock::time_point last_heartbeat_at_{};
  std::chrono::steady_clock::time_point last_devices_refresh_at_{};
  std::chrono::steady_clock::time_point local_sync_backoff_until_{};
  std::chrono::steady_clock::time_point last_relay_probe_at_{};
};

}  // namespace crossdesk::account

#endif  // CROSSDESK_ACCOUNT_MANAGER_H_
