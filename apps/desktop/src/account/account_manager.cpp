#include "account_manager.h"

#include <algorithm>
#include <utility>

#include "account_client.h"
#include "relay_prober.h"
#include "rd_log.h"

namespace crossdesk::account {

namespace {

constexpr auto kHeartbeatInterval = std::chrono::seconds(20);
constexpr auto kBackgroundDevicesRefreshIntervalWithSse =
    std::chrono::seconds(45);
constexpr auto kBackgroundDevicesRefreshIntervalFallback =
    std::chrono::seconds(4);

bool DeviceRecordsEqual(const std::vector<DeviceRecord>& a,
                        const std::vector<DeviceRecord>& b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (a[i].id != b[i].id || a[i].device_id != b[i].device_id ||
        a[i].relation != b[i].relation || a[i].alias != b[i].alias ||
        a[i].hostname != b[i].hostname || a[i].os != b[i].os ||
        a[i].group_name != b[i].group_name ||
        a[i].has_password != b[i].has_password ||
        a[i].online_recent != b[i].online_recent ||
        a[i].in_control != b[i].in_control ||
        a[i].controlled_by != b[i].controlled_by) {
      return false;
    }
  }
  return true;
}

std::string Trim(std::string s) {
  const auto first = s.find_first_not_of(" \t\r\n");
  if (first == std::string::npos) return "";
  const auto last = s.find_last_not_of(" \t\r\n");
  return s.substr(first, last - first + 1);
}

std::string NormalizeApiBase(std::string) {
  return kDefaultAccountApiBase;
}

std::string NormalizeDeviceId(const std::string& raw) {
  std::string out;
  out.reserve(raw.size());
  for (unsigned char ch : raw) {
    if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') ||
        (ch >= 'A' && ch <= 'Z')) {
      out.push_back(static_cast<char>(ch));
    }
  }
  return out;
}

}  // namespace

AccountManager::AccountManager() = default;

AccountManager::~AccountManager() { Stop(); }

void AccountManager::Start(const std::filesystem::path& config_dir) {
  std::lock_guard lock(mutex_);
  if (running_) return;
  store_ = std::make_unique<AccountStore>(config_dir);
  session_ = store_->Load();
  running_ = true;
  worker_ = std::thread(&AccountManager::WorkerLoop, this);
  sse_thread_ = std::thread(&AccountManager::SseLoop, this);

  if (session_.LoggedIn()) {
    busy_ = true;
    tasks_.push_back(WorkerTask{
        [this] {
          SyncProfileOnWorker();
          bool should_bind = false;
          {
            std::lock_guard lock(mutex_);
            should_bind = session_.LoggedIn() && session_.auto_bind_local &&
                          local_device_id_.size() >= 6;
            if (should_bind) {
              local_sync_queued_ = true;
              last_heartbeat_at_ = std::chrono::steady_clock::now();
            }
          }
          if (should_bind) {
            if (!SyncLocalBindOnWorker(false, true)) {
              FetchDevicesOnWorker();
            }
          } else {
            FetchDevicesOnWorker();
          }
        },
        true});
    cv_.notify_one();
    sse_cv_.notify_one();
  }
}

void AccountManager::SetRelayClientKey(const std::string& client_key) {
  std::lock_guard lock(mutex_);
  relay_client_key_ = Trim(client_key);
  if (running_) {
    MaybeScheduleRelayProbeLocked(std::chrono::steady_clock::now());
  }
}

void AccountManager::Stop() {
  std::string api_base;
  std::string access_token;
  std::string synced_device_id;
  {
    std::lock_guard lock(mutex_);
    if (!running_) return;
    if (session_.LoggedIn() && session_.auto_bind_local &&
        !last_synced_device_id_.empty()) {
      api_base = session_.api_base_url;
      access_token = session_.access_token;
      synced_device_id = last_synced_device_id_;
    }
    running_ = false;
    ++sse_session_epoch_;
    tasks_.clear();
    busy_ = false;
    local_sync_queued_ = false;
    local_sync_dirty_ = false;
    devices_refresh_queued_ = false;
  }
  AbortSseStream();
  cv_.notify_all();
  sse_cv_.notify_all();
  if (!synced_device_id.empty() && !access_token.empty()) {
    AccountClient::MarkDeviceOffline(api_base, access_token, synced_device_id);
  }
  if (worker_.joinable()) {
    worker_.join();
  }
  if (sse_thread_.joinable()) {
    sse_thread_.join();
  }
}

void AccountManager::UpdateLocalHostInfo(const std::string& device_id,
                                         const std::string& hostname,
                                         const std::string& os_name,
                                         const std::string& access_password,
                                         bool in_control,
                                         const std::string& controlled_by) {
  const std::string normalized_id = NormalizeDeviceId(device_id);
  const std::string clean_controller = in_control ? Trim(controlled_by) : "";
  {
    std::lock_guard lock(mutex_);
    if (!running_) return;
    local_device_id_ = normalized_id;
    if (!hostname.empty()) local_hostname_ = hostname;
    if (!os_name.empty()) local_os_ = os_name;
    local_password_ = access_password;
    local_in_control_ = in_control;
    local_controlled_by_ = clean_controller;

    const auto probe_now = std::chrono::steady_clock::now();
    if (session_.LoggedIn()) {
      const auto now = probe_now;
      if (session_.auto_bind_local && normalized_id.size() >= 6) {
        const bool control_changed =
            in_control != last_synced_in_control_ ||
            (in_control && clean_controller != last_synced_controlled_by_);
        const bool changed =
            normalized_id != last_synced_device_id_ ||
            access_password != last_synced_password_ ||
            control_changed;
        const bool due = last_heartbeat_at_.time_since_epoch().count() == 0 ||
                         (now - last_heartbeat_at_) >= kHeartbeatInterval;
        if (changed || due) {
          if (local_sync_queued_) {
            if (changed) {
              local_sync_dirty_ = true;
            }
          } else if (control_changed || now >= local_sync_backoff_until_) {
            local_sync_queued_ = true;
            local_sync_dirty_ = false;
            last_heartbeat_at_ = now;
            tasks_.push_back(
                WorkerTask{[this] { SyncLocalBindOnWorker(false, true); }, false});
            cv_.notify_one();
          }
        }
      }
      const auto refresh_interval =
          sse_connected_ ? kBackgroundDevicesRefreshIntervalWithSse
                         : kBackgroundDevicesRefreshIntervalFallback;
      if (!devices_refresh_queued_ &&
          last_devices_refresh_at_.time_since_epoch().count() != 0 &&
          (now - last_devices_refresh_at_) >= refresh_interval) {
        devices_refresh_queued_ = true;
        last_devices_refresh_at_ = now;
        tasks_.push_back(
            WorkerTask{[this] { FetchDevicesOnWorker(true); }, false});
        cv_.notify_one();
      }
    }
    MaybeScheduleRelayProbeLocked(probe_now);
  }
}

void AccountManager::RequestLogin(const std::string& username,
                                  const std::string& password,
                                  const std::string& api_base) {
  const std::string user = Trim(username);
  const std::string base = NormalizeApiBase(api_base);
  Enqueue([this, user, password, base] {
    std::string label;
    {
      std::lock_guard lock(mutex_);
      label = local_hostname_.empty() ? "ufreedesk" : local_hostname_;
    }
    const auto res = AccountClient::Login(base, user, password, label);
    if (!res.ok) {
      SetMessages("", res.error_message);
      return;
    }
    bool should_bind = false;
    {
      std::lock_guard lock(mutex_);
      session_.api_base_url = base;
      session_.access_token = res.value.access_token;
      session_.refresh_token = res.value.refresh_token;
      session_.relay_token = res.value.relay_token;
      session_.user = res.value.user;
      last_synced_device_id_.clear();
      last_synced_password_.clear();
      last_synced_in_control_ = false;
      last_synced_controlled_by_.clear();
      local_sync_backoff_until_ = {};
      should_bind = session_.auto_bind_local && local_device_id_.size() >= 6;
      if (should_bind) {
        local_sync_queued_ = true;
        last_heartbeat_at_ = std::chrono::steady_clock::now();
      } else {
        local_sync_queued_ = false;
      }
      if (store_) store_->Save(session_);
      status_message_ = "已登录：" + (session_.user.display_name.empty()
                                           ? session_.user.username
                                           : session_.user.display_name);
      error_message_.clear();
      status_is_connecting_ = false;
      connecting_device_id_.clear();
      BumpRevisionLocked();
      NotifySseSessionChangedLocked();
    }
    AbortSseStream();
    if (should_bind) {
      if (!SyncLocalBindOnWorker(false, true)) {
        FetchDevicesOnWorker();
      }
    } else {
      FetchDevicesOnWorker();
    }
  });
}

void AccountManager::RequestRegister(const std::string& username,
                                     const std::string& password,
                                     const std::string& display_name,
                                     const std::string& invite_code,
                                     const std::string& api_base) {
  const std::string user = Trim(username);
  const std::string disp = Trim(display_name);
  const std::string inv = Trim(invite_code);
  const std::string base = NormalizeApiBase(api_base);
  Enqueue([this, user, password, disp, inv, base] {
    std::string label;
    {
      std::lock_guard lock(mutex_);
      label = local_hostname_.empty() ? "ufreedesk" : local_hostname_;
    }
    const auto res = AccountClient::RegisterWithInvite(
        base, user, password, disp, inv, label);
    if (!res.ok) {
      SetMessages("", res.error_message);
      return;
    }
    bool should_bind = false;
    {
      std::lock_guard lock(mutex_);
      session_.api_base_url = base;
      session_.access_token = res.value.access_token;
      session_.refresh_token = res.value.refresh_token;
      session_.relay_token = res.value.relay_token;
      session_.user = res.value.user;
      last_synced_device_id_.clear();
      last_synced_password_.clear();
      last_synced_in_control_ = false;
      last_synced_controlled_by_.clear();
      local_sync_backoff_until_ = {};
      should_bind = session_.auto_bind_local && local_device_id_.size() >= 6;
      if (should_bind) {
        local_sync_queued_ = true;
        last_heartbeat_at_ = std::chrono::steady_clock::now();
      } else {
        local_sync_queued_ = false;
      }
      if (store_) store_->Save(session_);
      status_message_ = "注册并登录成功";
      error_message_.clear();
      status_is_connecting_ = false;
      connecting_device_id_.clear();
      BumpRevisionLocked();
      NotifySseSessionChangedLocked();
    }
    AbortSseStream();
    if (should_bind) {
      if (!SyncLocalBindOnWorker(false, true)) {
        FetchDevicesOnWorker();
      }
    } else {
      FetchDevicesOnWorker();
    }
  });
}

void AccountManager::RequestLogout() {
  Enqueue([this] {
    std::string api_base;
    std::string access_token;
    std::string refresh_token;
    std::string synced_device_id;
    {
      std::lock_guard lock(mutex_);
      api_base = session_.api_base_url;
      access_token = session_.access_token;
      refresh_token = session_.refresh_token;
      if (session_.auto_bind_local && !last_synced_device_id_.empty()) {
        synced_device_id = last_synced_device_id_;
      }
      session_.access_token.clear();
      session_.refresh_token.clear();
      session_.relay_token.clear();
      session_.user = UserInfo{};
      devices_.clear();
      session_.known_device_ids.clear();
      last_synced_device_id_.clear();
      last_synced_password_.clear();
      last_synced_in_control_ = false;
      last_synced_controlled_by_.clear();
      local_sync_queued_ = false;
      local_sync_dirty_ = false;
      devices_refresh_queued_ = false;
      last_heartbeat_at_ = {};
      last_devices_refresh_at_ = {};
      local_sync_backoff_until_ = {};
      if (store_) store_->Save(session_);
      status_message_ = "已退出登录";
      error_message_.clear();
      status_is_connecting_ = false;
      connecting_device_id_.clear();
      BumpRevisionLocked();
      NotifySseSessionChangedLocked();
    }
    AbortSseStream();
    if (!synced_device_id.empty() && !access_token.empty()) {
      AccountClient::MarkDeviceOffline(api_base, access_token,
                                       synced_device_id);
    }
    if (!refresh_token.empty()) {
      AccountClient::Logout(api_base, refresh_token);
    }
  });
}

void AccountManager::RequestRefreshDevices() {
  Enqueue([this] { FetchDevicesOnWorker(); });
}

void AccountManager::RequestSetAutoBind(bool enabled, bool force_rebind) {
  Enqueue([this, enabled, force_rebind] {
    std::string api_base;
    std::string access_token;
    std::string local_id;
    bool logged_in = false;
    {
      std::lock_guard lock(mutex_);
      session_.auto_bind_local = enabled;
      if (store_) store_->Save(session_);
      api_base = session_.api_base_url;
      access_token = session_.access_token;
      local_id = local_device_id_;
      logged_in = session_.LoggedIn();
      local_sync_backoff_until_ = {};
      if (!enabled) {
        last_synced_device_id_.clear();
        last_synced_password_.clear();
        local_sync_queued_ = false;
      } else if (logged_in && local_id.size() >= 6) {
        local_sync_queued_ = true;
        last_heartbeat_at_ = std::chrono::steady_clock::now();
      }
      BumpRevisionLocked();
    }
    if (!logged_in) return;
    if (enabled) {
      SyncLocalBindOnWorker(force_rebind, true);
    } else if (!local_id.empty()) {
      auto res = AccountClient::DeleteDevice(api_base, access_token, local_id);
      if (!res.ok && res.status_code == 401) {
        std::string new_token;
        {
          std::unique_lock lock(mutex_);
          if (TryRefreshSession(lock)) new_token = session_.access_token;
        }
        if (!new_token.empty()) {
          res = AccountClient::DeleteDevice(api_base, new_token, local_id);
        }
      }
      SetMessages("已取消绑定本机", "");
      FetchDevicesOnWorker();
    }
  });
}

void AccountManager::RequestAddDevice(const std::string& device_id,
                                      const std::string& alias,
                                      const std::string& group_name,
                                      const std::string& access_password) {
  const std::string norm_id = NormalizeDeviceId(device_id);
  const std::string clean_alias = Trim(alias);
  const std::string clean_group = Trim(group_name);
  Enqueue([this, norm_id, clean_alias, clean_group, access_password] {
    if (norm_id.size() < 6) {
      SetMessages("", "请输入有效的设备 ID");
      return;
    }
    std::string api_base;
    std::string token;
    {
      std::lock_guard lock(mutex_);
      if (!session_.LoggedIn()) {
        error_message_ = "请先登录账号";
        BumpRevisionLocked();
        return;
      }
      api_base = session_.api_base_url;
      token = session_.access_token;
    }
    auto res = AccountClient::AddSavedDevice(api_base, token, norm_id,
                                             clean_alias, clean_group, "",
                                             access_password);
    if (!res.ok && res.status_code == 401) {
      std::string new_token;
      {
        std::unique_lock lock(mutex_);
        if (TryRefreshSession(lock)) new_token = session_.access_token;
      }
      if (!new_token.empty()) {
        res = AccountClient::AddSavedDevice(api_base, new_token, norm_id,
                                            clean_alias, clean_group, "",
                                            access_password);
      }
    }
    if (!res.ok) {
      SetMessages("", res.error_message);
      return;
    }
    SetMessages("已添加主机 " + norm_id, "");
    FetchDevicesOnWorker();
  });
}

void AccountManager::RequestUpdateDevice(const std::string& device_id,
                                         const std::string& alias,
                                         const std::string& group_name,
                                         const std::string& access_password) {
  const std::string norm_id = NormalizeDeviceId(device_id);
  const std::string clean_alias = Trim(alias);
  const std::string clean_group = Trim(group_name);
  Enqueue([this, norm_id, clean_alias, clean_group, access_password] {
    std::string api_base;
    std::string token;
    {
      std::lock_guard lock(mutex_);
      if (!session_.LoggedIn()) return;
      api_base = session_.api_base_url;
      token = session_.access_token;
    }
    auto res = AccountClient::UpdateDevice(api_base, token, norm_id,
                                           clean_alias, clean_group,
                                           access_password, false);
    if (!res.ok && res.status_code == 401) {
      std::string new_token;
      {
        std::unique_lock lock(mutex_);
        if (TryRefreshSession(lock)) new_token = session_.access_token;
      }
      if (!new_token.empty()) {
        res = AccountClient::UpdateDevice(api_base, new_token, norm_id,
                                          clean_alias, clean_group,
                                          access_password, false);
      }
    }
    if (!res.ok) {
      SetMessages("", res.error_message);
      return;
    }
    SetMessages("已更新设备信息", "");
    FetchDevicesOnWorker();
  });
}

void AccountManager::RequestDeleteDevice(const std::string& device_id) {
  const std::string norm_id = NormalizeDeviceId(device_id);
  Enqueue([this, norm_id] {
    std::string api_base;
    std::string token;
    {
      std::lock_guard lock(mutex_);
      if (!session_.LoggedIn()) return;
      api_base = session_.api_base_url;
      token = session_.access_token;
    }
    auto res = AccountClient::DeleteDevice(api_base, token, norm_id);
    if (!res.ok && res.status_code == 401) {
      std::string new_token;
      {
        std::unique_lock lock(mutex_);
        if (TryRefreshSession(lock)) new_token = session_.access_token;
      }
      if (!new_token.empty()) {
        res = AccountClient::DeleteDevice(api_base, new_token, norm_id);
      }
    }
    if (!res.ok) {
      SetMessages("", res.error_message);
      return;
    }
    {
      std::lock_guard lock(mutex_);
      if (norm_id == local_device_id_) {
        session_.auto_bind_local = false;
        last_synced_device_id_.clear();
        last_synced_password_.clear();
        if (store_) store_->Save(session_);
      }
    }
    SetMessages("已移除设备 " + norm_id, "");
    FetchDevicesOnWorker();
  });
}

void AccountManager::RequestConnectDevice(const std::string& device_id) {
  const std::string norm_id = NormalizeDeviceId(device_id);
  Enqueue([this, norm_id] {
    std::string api_base;
    std::string token;
    {
      std::lock_guard lock(mutex_);
      if (!session_.LoggedIn()) {
        error_message_ = "请先登录账号";
        BumpRevisionLocked();
        return;
      }
      api_base = session_.api_base_url;
      token = session_.access_token;
    }
    auto res = AccountClient::GetConnectCredential(api_base, token, norm_id);
    if (!res.ok && res.status_code == 401) {
      std::string new_token;
      {
        std::unique_lock lock(mutex_);
        if (TryRefreshSession(lock)) new_token = session_.access_token;
      }
      if (!new_token.empty()) {
        res = AccountClient::GetConnectCredential(api_base, new_token, norm_id);
      }
    }
    if (!res.ok) {
      SetMessages("", "获取免密凭据失败：" + res.error_message);
      return;
    }
    {
      std::lock_guard lock(mutex_);
      pending_connects_.push_back(res.value);
      status_message_ = "正在连接 " + (res.value.alias.empty() ? norm_id
                                                               : res.value.alias);
      error_message_.clear();
      status_is_connecting_ = true;
      connecting_device_id_ = norm_id;
      BumpRevisionLocked();
    }
  });
}

void AccountManager::ClearMessages() {
  std::lock_guard lock(mutex_);
  if (!status_message_.empty() || !error_message_.empty()) {
    status_message_.clear();
    error_message_.clear();
    status_is_connecting_ = false;
    connecting_device_id_.clear();
    BumpRevisionLocked();
  }
}

void AccountManager::ClearConnectingStatus(const std::string& device_id) {
  const std::string norm_id = NormalizeDeviceId(device_id);
  std::lock_guard lock(mutex_);
  if (!status_is_connecting_) return;
  if (!norm_id.empty() && !connecting_device_id_.empty() &&
      connecting_device_id_ != norm_id) {
    return;
  }
  status_is_connecting_ = false;
  connecting_device_id_.clear();
  if (!status_message_.empty()) {
    status_message_.clear();
    BumpRevisionLocked();
  }
}

void AccountManager::NotifySystemWake() {
  bool should_abort_sse = false;
  {
    std::lock_guard lock(mutex_);
    if (!running_) return;
    last_relay_probe_at_ = {};
    MaybeScheduleRelayProbeLocked(std::chrono::steady_clock::now());
    if (!session_.LoggedIn()) return;
    local_sync_backoff_until_ = {};
    last_heartbeat_at_ = {};
    last_devices_refresh_at_ = {};
    const auto now = std::chrono::steady_clock::now();
    if (session_.auto_bind_local && local_device_id_.size() >= 6) {
      if (local_sync_queued_) {
        local_sync_dirty_ = true;
      } else {
        local_sync_queued_ = true;
        local_sync_dirty_ = false;
        last_heartbeat_at_ = now;
        tasks_.push_back(
            WorkerTask{[this] { SyncLocalBindOnWorker(false, true); }, false});
        cv_.notify_one();
      }
    } else if (!devices_refresh_queued_) {
      devices_refresh_queued_ = true;
      last_devices_refresh_at_ = now;
      tasks_.push_back(
          WorkerTask{[this] { FetchDevicesOnWorker(true); }, false});
      cv_.notify_one();
    }
    NotifySseSessionChangedLocked();
    should_abort_sse = true;
  }
  if (should_abort_sse) {
    AbortSseStream();
  }
}

AccountSnapshot AccountManager::Snapshot() const {
  std::lock_guard lock(mutex_);
  AccountSnapshot snap;
  snap.revision = revision_;
  snap.logged_in = session_.LoggedIn();
  snap.busy = busy_;
  snap.auto_bind_local = session_.auto_bind_local;
  snap.api_base_url = session_.api_base_url;
  snap.relay_token = session_.relay_token;
  snap.user = session_.user;
  snap.devices = devices_;
  snap.known_device_ids = session_.known_device_ids;
  snap.status_message = status_message_;
  snap.error_message = error_message_;
  if (!local_device_id_.empty()) {
    for (const auto& d : devices_) {
      if (d.device_id == local_device_id_ && d.relation == "owned") {
        snap.local_bound = true;
        break;
      }
    }
  }
  return snap;
}

std::optional<ConnectCredential> AccountManager::TakePendingConnect() {
  std::lock_guard lock(mutex_);
  if (pending_connects_.empty()) return std::nullopt;
  auto item = std::move(pending_connects_.front());
  pending_connects_.pop_front();
  return item;
}

void AccountManager::Enqueue(std::function<void()> task, bool show_busy) {
  std::lock_guard lock(mutex_);
  if (!running_) return;
  tasks_.push_back(WorkerTask{std::move(task), show_busy});
  if (show_busy && !busy_) {
    busy_ = true;
    BumpRevisionLocked();
  }
  cv_.notify_one();
}

bool AccountManager::HasBusyTaskLocked() const {
  for (const auto& item : tasks_) {
    if (item.show_busy) return true;
  }
  return false;
}

void AccountManager::WorkerLoop() {
  while (true) {
    WorkerTask task;
    {
      std::unique_lock lock(mutex_);
      cv_.wait(lock, [this] { return !running_ || !tasks_.empty(); });
      if (!running_) break;
      task = std::move(tasks_.front());
      tasks_.pop_front();
      const bool next_busy = task.show_busy || HasBusyTaskLocked();
      if (busy_ != next_busy) {
        busy_ = next_busy;
        BumpRevisionLocked();
      }
    }
    try {
      task.fn();
    } catch (const std::exception& e) {
      LOG_WARN("Account worker exception: {}", e.what());
      SetMessages("", e.what());
    }
    {
      std::lock_guard lock(mutex_);
      const bool next_busy = HasBusyTaskLocked();
      if (busy_ != next_busy) {
        busy_ = next_busy;
        BumpRevisionLocked();
      }
    }
  }
}

bool AccountManager::TryRefreshSession(std::unique_lock<std::mutex>& lock) {
  if (session_.refresh_token.empty()) return false;
  const std::string api_base = session_.api_base_url;
  const std::string refresh_token = session_.refresh_token;
  const std::string label =
      local_hostname_.empty() ? "ufreedesk" : local_hostname_;
  lock.unlock();
  const auto res = AccountClient::Refresh(api_base, refresh_token, label);
  lock.lock();
  if (session_.refresh_token != refresh_token) {
    return session_.LoggedIn();
  }
  if (!res.ok) {
    if (res.status_code == 401 || res.status_code == 403) {
      session_.access_token.clear();
      session_.refresh_token.clear();
      session_.relay_token.clear();
      session_.user = UserInfo{};
      devices_.clear();
      if (store_) store_->Save(session_);
      error_message_ = "登录已过期，请重新登录";
      BumpRevisionLocked();
    }
    return false;
  }
  session_.access_token = res.value.access_token;
  session_.refresh_token = res.value.refresh_token;
  if (!res.value.relay_token.empty()) {
    session_.relay_token = res.value.relay_token;
  }
  session_.user = res.value.user;
  if (store_) store_->Save(session_);
  BumpRevisionLocked();
  NotifySseSessionChangedLocked();
  return true;
}

void AccountManager::SyncProfileOnWorker() {
  std::string api_base;
  std::string token;
  {
    std::lock_guard lock(mutex_);
    if (!session_.LoggedIn()) return;
    api_base = session_.api_base_url;
    token = session_.access_token;
  }
  auto res = AccountClient::GetMe(api_base, token);
  if (!res.ok && res.status_code == 401) {
    {
      std::unique_lock lock(mutex_);
      if (TryRefreshSession(lock)) {
        token = session_.access_token;
      } else {
        return;
      }
    }
    res = AccountClient::GetMe(api_base, token);
  }
  if (!res.ok) return;
  std::lock_guard lock(mutex_);
  if (!session_.LoggedIn()) return;
  bool changed = false;
  if (!res.value.relay_token.empty() &&
      session_.relay_token != res.value.relay_token) {
    session_.relay_token = res.value.relay_token;
    changed = true;
  }
  if (!res.value.user.username.empty() &&
      (session_.user.display_name != res.value.user.display_name ||
       session_.user.role != res.value.user.role ||
       session_.user.max_bitrate_bps != res.value.user.max_bitrate_bps)) {
    session_.user = res.value.user;
    changed = true;
  }
  if (changed) {
    if (store_) store_->Save(session_);
    BumpRevisionLocked();
  }
}

void AccountManager::ApplyUserProfileSnapshot(UserInfo next_user) {
  std::lock_guard lock(mutex_);
  if (!session_.LoggedIn()) return;
  if (next_user.username.empty()) return;
  if (session_.user.id > 0 && next_user.id > 0 &&
      session_.user.id != next_user.id) {
    return;
  }
  next_user.max_bitrate_bps =
      NormalizeUserMaxBitrateBps(next_user.max_bitrate_bps);
  if (session_.user.display_name == next_user.display_name &&
      session_.user.role == next_user.role &&
      session_.user.max_bitrate_bps == next_user.max_bitrate_bps) {
    return;
  }
  session_.user = std::move(next_user);
  if (store_) store_->Save(session_);
  BumpRevisionLocked();
}

void AccountManager::NotifySseSessionChangedLocked() {
  ++sse_session_epoch_;
  sse_cv_.notify_all();
}

void AccountManager::AbortSseStream() {
  std::lock_guard lock(sse_cancel_mutex_);
  if (sse_cancel_fn_) {
    sse_cancel_fn_();
  }
}

void AccountManager::ApplyDevicesSnapshot(std::vector<DeviceRecord> next_devices,
                                          bool silent) {
  std::lock_guard lock(mutex_);
  if (!session_.LoggedIn()) return;
  const bool changed = !DeviceRecordsEqual(devices_, next_devices);
  devices_ = std::move(next_devices);
  last_devices_refresh_at_ = std::chrono::steady_clock::now();
  std::vector<std::string> next_known = session_.known_device_ids;
  bool known_changed = false;
  for (const auto& d : devices_) {
    if (!d.device_id.empty() &&
        std::find(next_known.begin(), next_known.end(), d.device_id) ==
            next_known.end()) {
      next_known.push_back(d.device_id);
      known_changed = true;
    }
  }
  if (known_changed) {
    session_.known_device_ids = std::move(next_known);
    if (store_) store_->Save(session_);
  }
  if (changed || !silent) {
    BumpRevisionLocked();
  }
}

void AccountManager::SseLoop() {
  int backoff_sec = 1;
  while (true) {
    std::string api_base;
    std::string token;
    uint64_t epoch = 0;
    {
      std::unique_lock lock(mutex_);
      sse_cv_.wait(lock, [this] { return !running_ || session_.LoggedIn(); });
      if (!running_) break;
      api_base = session_.api_base_url;
      token = session_.access_token;
      epoch = sse_session_epoch_;
    }

    const auto result = AccountClient::StreamDeviceEvents(
        api_base, token,
        [this, &backoff_sec]() {
          backoff_sec = 1;
          std::lock_guard lock(mutex_);
          sse_connected_ = true;
          if (running_ && session_.LoggedIn()) {
            tasks_.push_back(WorkerTask{[this] { SyncProfileOnWorker(); }, false});
            cv_.notify_one();
          }
        },
        [this](std::vector<DeviceRecord> next_devices) {
          ApplyDevicesSnapshot(std::move(next_devices), true);
        },
        [this, epoch](std::function<void()> cancel_fn) {
          if (!cancel_fn) {
            std::lock_guard cancel_lock(sse_cancel_mutex_);
            sse_cancel_fn_ = nullptr;
            return;
          }
          std::lock_guard lock(mutex_);
          std::lock_guard cancel_lock(sse_cancel_mutex_);
          if (!running_ || !session_.LoggedIn() ||
              sse_session_epoch_ != epoch) {
            cancel_fn();
            sse_cancel_fn_ = nullptr;
          } else {
            sse_cancel_fn_ = std::move(cancel_fn);
          }
        },
        [this](UserInfo next_user) {
          ApplyUserProfileSnapshot(std::move(next_user));
        });

    {
      std::lock_guard lock(mutex_);
      sse_connected_ = false;
      if (!running_) break;
      if (sse_session_epoch_ != epoch || !session_.LoggedIn()) {
        backoff_sec = 1;
        continue;
      }
    }

    if (result.status_code == 401) {
      std::unique_lock lock(mutex_);
      if (running_ && session_.LoggedIn() && sse_session_epoch_ == epoch &&
          TryRefreshSession(lock)) {
        backoff_sec = 1;
        continue;
      }
    }

    std::unique_lock lock(mutex_);
    sse_cv_.wait_for(lock, std::chrono::seconds(backoff_sec), [this, epoch] {
      return !running_ || !session_.LoggedIn() || sse_session_epoch_ != epoch;
    });
    if (!running_) break;
    if (sse_session_epoch_ == epoch) {
      backoff_sec = std::min(backoff_sec * 2, 5);
    } else {
      backoff_sec = 1;
    }
  }
}

void AccountManager::FetchDevicesOnWorker(bool silent) {
  struct RefreshGuard {
    AccountManager* self;
    ~RefreshGuard() {
      std::lock_guard lock(self->mutex_);
      self->devices_refresh_queued_ = false;
      self->last_devices_refresh_at_ = std::chrono::steady_clock::now();
    }
  } guard{this};

  std::string api_base;
  std::string token;
  {
    std::lock_guard lock(mutex_);
    if (!session_.LoggedIn()) return;
    api_base = session_.api_base_url;
    token = session_.access_token;
  }
  auto res = AccountClient::ListDevices(api_base, token);
  if (!res.ok && res.status_code == 401) {
    {
      std::unique_lock lock(mutex_);
      if (TryRefreshSession(lock)) {
        token = session_.access_token;
      } else {
        return;
      }
    }
    res = AccountClient::ListDevices(api_base, token);
  }
  if (!res.ok) {
    if (!silent) {
      SetMessages("", "同步设备列表失败：" + res.error_message);
    } else {
      LOG_WARN("Silent account device refresh failed: {}", res.error_message);
    }
    return;
  }
  ApplyDevicesSnapshot(std::move(res.value), silent);
}

bool AccountManager::SyncLocalBindOnWorker(bool force_bind,
                                           bool refresh_devices) {
  struct QueueGuard {
    AccountManager* self;
    ~QueueGuard() {
      std::lock_guard lock(self->mutex_);
      if (self->local_sync_dirty_ && self->running_ &&
          self->session_.LoggedIn() && self->session_.auto_bind_local) {
        self->local_sync_dirty_ = false;
        self->tasks_.push_back(
            WorkerTask{[s = self] { s->SyncLocalBindOnWorker(false, false); },
                       false});
        self->cv_.notify_one();
      } else {
        self->local_sync_queued_ = false;
      }
    }
  } guard{this};

  std::string api_base;
  std::string token;
  std::string dev_id;
  std::string host;
  std::string os_name;
  std::string pwd;
  std::string alias;
  std::string group;
  bool in_control = false;
  std::string controlled_by;
  bool already_bound = false;
  bool password_changed = false;
  {
    std::lock_guard lock(mutex_);
    if (!session_.LoggedIn() || !session_.auto_bind_local) return false;
    if (local_device_id_.size() < 6) return false;
    api_base = session_.api_base_url;
    token = session_.access_token;
    dev_id = local_device_id_;
    host = local_hostname_;
    os_name = local_os_;
    pwd = local_password_;
    alias = session_.local_alias;
    group = session_.local_group;
    in_control = local_in_control_;
    controlled_by = local_controlled_by_;
    already_bound = (last_synced_device_id_ == dev_id);
    password_changed = (last_synced_password_ != pwd);
  }

  const bool routine_heartbeat =
      already_bound && !force_bind && !password_changed;

  ApiResult<DeviceRecord> res;
  if (already_bound && !force_bind) {
    res = AccountClient::Heartbeat(api_base, token, dev_id, host, os_name, pwd,
                                   in_control, controlled_by);
    if (!res.ok && res.status_code == 404) {
      res = AccountClient::BindLocalDevice(api_base, token, dev_id, alias, host,
                                           os_name, group, pwd, false,
                                           in_control, controlled_by);
    }
  } else {
    res = AccountClient::BindLocalDevice(api_base, token, dev_id, alias, host,
                                         os_name, group, pwd, force_bind,
                                         in_control, controlled_by);
  }

  if (!res.ok && res.status_code == 401) {
    {
      std::unique_lock lock(mutex_);
      if (TryRefreshSession(lock)) {
        token = session_.access_token;
      } else {
        local_sync_backoff_until_ =
            std::chrono::steady_clock::now() + std::chrono::seconds(30);
        return false;
      }
    }
    res = AccountClient::BindLocalDevice(api_base, token, dev_id, alias, host,
                                         os_name, group, pwd, force_bind,
                                         in_control, controlled_by);
  }

  if (!res.ok) {
    {
      std::lock_guard lock(mutex_);
      const auto backoff = (res.status_code == 409)
                               ? std::chrono::minutes(10)
                               : std::chrono::seconds(30);
      local_sync_backoff_until_ = std::chrono::steady_clock::now() + backoff;
    }
    if (res.status_code == 409) {
      SetMessages("", "本机已被其他账号绑定，可在账号面板强制换绑");
    } else {
      LOG_WARN("Failed to sync local host binding: {}", res.error_message);
    }
    return false;
  }

  {
    std::lock_guard lock(mutex_);
    last_synced_device_id_ = dev_id;
    last_synced_password_ = pwd;
    last_synced_in_control_ = in_control;
    last_synced_controlled_by_ = controlled_by;
    last_heartbeat_at_ = std::chrono::steady_clock::now();
    local_sync_backoff_until_ = {};
    for (auto& existing : devices_) {
      if (existing.device_id == res.value.device_id) {
        existing = res.value;
        BumpRevisionLocked();
        break;
      }
    }
  }
  if (refresh_devices && !routine_heartbeat) {
    FetchDevicesOnWorker();
  }
  return true;
}

void AccountManager::MaybeScheduleRelayProbeLocked(
    std::chrono::steady_clock::time_point now) {
  if (!running_ || relay_probe_queued_) return;
  if (!session_.LoggedIn() && relay_client_key_.empty()) return;
  if (local_device_id_.size() < 6) return;
  const bool due = last_relay_probe_at_.time_since_epoch().count() == 0 ||
                   (now - last_relay_probe_at_) >= relay_probe_interval_;
  if (!due) return;
  relay_probe_queued_ = true;
  last_relay_probe_at_ = now;
  tasks_.push_back(WorkerTask{[this] { ProbeRelaysOnWorker(); }, false});
  cv_.notify_one();
}

void AccountManager::ProbeRelaysOnWorker() {
  struct ClearGuard {
    AccountManager* self;
    ~ClearGuard() {
      std::lock_guard lock(self->mutex_);
      self->relay_probe_queued_ = false;
    }
  } guard{this};

  std::string api_base;
  std::string access_token;
  std::string client_key;
  std::string device_id;
  {
    std::lock_guard lock(mutex_);
    if (!running_) return;
    api_base = session_.api_base_url.empty() ? std::string(kDefaultAccountApiBase)
                                             : session_.api_base_url;
    access_token = session_.LoggedIn() ? session_.access_token : std::string();
    client_key = relay_client_key_;
    device_id = local_device_id_;
  }
  if (device_id.size() < 6 || (access_token.empty() && client_key.empty())) {
    return;
  }

  const auto list_res =
      AccountClient::ListRelayNodes(api_base, access_token, client_key);
  if (!list_res.ok) {
    return;
  }
  if (list_res.value.probe_interval_sec >= 30 &&
      list_res.value.probe_interval_sec <= 3600) {
    std::lock_guard lock(mutex_);
    relay_probe_interval_ = std::chrono::seconds(list_res.value.probe_interval_sec);
  }
  if (list_res.value.nodes.empty()) {
    return;
  }

  const auto samples = ProbeRelayNodes(list_res.value.nodes);
  if (samples.empty()) return;

  const auto rep_res = AccountClient::ReportRelayProbes(
      api_base, access_token, client_key, device_id, samples);
  if (rep_res.ok) {
    LOG_INFO("Reported {} relay latency probes for device {}", samples.size(),
             device_id);
  }
}

void AccountManager::SetMessages(const std::string& status,
                                 const std::string& error) {
  std::lock_guard lock(mutex_);
  status_message_ = status;
  error_message_ = error;
  status_is_connecting_ = false;
  connecting_device_id_.clear();
  BumpRevisionLocked();
}

void AccountManager::BumpRevisionLocked() { ++revision_; }

}  // namespace crossdesk::account
