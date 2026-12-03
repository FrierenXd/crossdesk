#include "account_manager.h"

#include <algorithm>
#include <utility>

#include "account_client.h"
#include "rd_log.h"

namespace crossdesk::account {

namespace {

constexpr auto kHeartbeatInterval = std::chrono::seconds(60);

std::string Trim(std::string s) {
  const auto first = s.find_first_not_of(" \t\r\n");
  if (first == std::string::npos) return "";
  const auto last = s.find_last_not_of(" \t\r\n");
  return s.substr(first, last - first + 1);
}

std::string NormalizeApiBase(std::string url) {
  url = Trim(std::move(url));
  while (!url.empty() && url.back() == '/') {
    url.pop_back();
  }
  if (url.empty()) {
    return kDefaultAccountApiBase;
  }
  return url;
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

  if (session_.LoggedIn()) {
    tasks_.push_back([this] {
      FetchDevicesOnWorker();
      SyncLocalBindOnWorker(false);
    });
    cv_.notify_one();
  }
}

void AccountManager::Stop() {
  {
    std::lock_guard lock(mutex_);
    if (!running_) return;
    running_ = false;
    tasks_.clear();
  }
  cv_.notify_all();
  if (worker_.joinable()) {
    worker_.join();
  }
}

void AccountManager::UpdateLocalHostInfo(const std::string& device_id,
                                         const std::string& hostname,
                                         const std::string& os_name,
                                         const std::string& access_password) {
  const std::string normalized_id = NormalizeDeviceId(device_id);
  bool should_sync = false;
  {
    std::lock_guard lock(mutex_);
    if (!running_) return;
    local_device_id_ = normalized_id;
    if (!hostname.empty()) local_hostname_ = hostname;
    if (!os_name.empty()) local_os_ = os_name;
    local_password_ = access_password;

    if (session_.LoggedIn() && session_.auto_bind_local &&
        normalized_id.size() >= 6) {
      const auto now = std::chrono::steady_clock::now();
      const bool changed = normalized_id != last_synced_device_id_ ||
                           access_password != last_synced_password_;
      const bool due = last_heartbeat_at_.time_since_epoch().count() == 0 ||
                       (now - last_heartbeat_at_) >= kHeartbeatInterval;
      if (changed || due) {
        last_heartbeat_at_ = now;
        should_sync = true;
      }
    }
  }
  if (should_sync) {
    Enqueue([this] { SyncLocalBindOnWorker(false); });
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
      label = local_hostname_.empty() ? "CrossDesk-Desktop" : local_hostname_;
    }
    const auto res = AccountClient::Login(base, user, password, label);
    if (!res.ok) {
      SetMessages("", res.error_message);
      return;
    }
    {
      std::lock_guard lock(mutex_);
      session_.api_base_url = base;
      session_.access_token = res.value.access_token;
      session_.refresh_token = res.value.refresh_token;
      session_.user = res.value.user;
      last_synced_device_id_.clear();
      last_synced_password_.clear();
      if (store_) store_->Save(session_);
      status_message_ = "已登录：" + (session_.user.display_name.empty()
                                           ? session_.user.username
                                           : session_.user.display_name);
      error_message_.clear();
      BumpRevisionLocked();
    }
    FetchDevicesOnWorker();
    SyncLocalBindOnWorker(false);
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
      label = local_hostname_.empty() ? "CrossDesk-Desktop" : local_hostname_;
    }
    const auto res = AccountClient::RegisterWithInvite(
        base, user, password, disp, inv, label);
    if (!res.ok) {
      SetMessages("", res.error_message);
      return;
    }
    {
      std::lock_guard lock(mutex_);
      session_.api_base_url = base;
      session_.access_token = res.value.access_token;
      session_.refresh_token = res.value.refresh_token;
      session_.user = res.value.user;
      last_synced_device_id_.clear();
      last_synced_password_.clear();
      if (store_) store_->Save(session_);
      status_message_ = "注册并登录成功";
      error_message_.clear();
      BumpRevisionLocked();
    }
    FetchDevicesOnWorker();
    SyncLocalBindOnWorker(false);
  });
}

void AccountManager::RequestLogout() {
  Enqueue([this] {
    std::string api_base;
    std::string refresh_token;
    {
      std::lock_guard lock(mutex_);
      api_base = session_.api_base_url;
      refresh_token = session_.refresh_token;
      session_.access_token.clear();
      session_.refresh_token.clear();
      session_.user = UserInfo{};
      devices_.clear();
      last_synced_device_id_.clear();
      last_synced_password_.clear();
      if (store_) store_->Save(session_);
      status_message_ = "已退出登录";
      error_message_.clear();
      BumpRevisionLocked();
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
      if (!enabled) {
        last_synced_device_id_.clear();
        last_synced_password_.clear();
      }
      BumpRevisionLocked();
    }
    if (!logged_in) return;
    if (enabled) {
      SyncLocalBindOnWorker(force_rebind);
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
      BumpRevisionLocked();
    }
  });
}

void AccountManager::ClearMessages() {
  std::lock_guard lock(mutex_);
  if (!status_message_.empty() || !error_message_.empty()) {
    status_message_.clear();
    error_message_.clear();
    BumpRevisionLocked();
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
  snap.user = session_.user;
  snap.devices = devices_;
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

void AccountManager::Enqueue(std::function<void()> task) {
  std::lock_guard lock(mutex_);
  if (!running_) return;
  tasks_.push_back(std::move(task));
  cv_.notify_one();
}

void AccountManager::WorkerLoop() {
  while (true) {
    std::function<void()> task;
    {
      std::unique_lock lock(mutex_);
      cv_.wait(lock, [this] { return !running_ || !tasks_.empty(); });
      if (!running_) break;
      task = std::move(tasks_.front());
      tasks_.pop_front();
      busy_ = true;
      BumpRevisionLocked();
    }
    try {
      task();
    } catch (const std::exception& e) {
      LOG_WARN("Account worker exception: {}", e.what());
      SetMessages("", e.what());
    }
    {
      std::lock_guard lock(mutex_);
      busy_ = !tasks_.empty();
      BumpRevisionLocked();
    }
  }
}

bool AccountManager::TryRefreshSession(std::unique_lock<std::mutex>& lock) {
  if (session_.refresh_token.empty()) return false;
  const std::string api_base = session_.api_base_url;
  const std::string refresh_token = session_.refresh_token;
  const std::string label =
      local_hostname_.empty() ? "CrossDesk-Desktop" : local_hostname_;
  lock.unlock();
  const auto res = AccountClient::Refresh(api_base, refresh_token, label);
  lock.lock();
  if (!res.ok) {
    if (res.status_code == 401 || res.status_code == 403) {
      session_.access_token.clear();
      session_.refresh_token.clear();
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
  session_.user = res.value.user;
  if (store_) store_->Save(session_);
  BumpRevisionLocked();
  return true;
}

void AccountManager::FetchDevicesOnWorker() {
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
    SetMessages("", "同步设备列表失败：" + res.error_message);
    return;
  }
  std::lock_guard lock(mutex_);
  devices_ = std::move(res.value);
  BumpRevisionLocked();
}

void AccountManager::SyncLocalBindOnWorker(bool force_bind) {
  std::string api_base;
  std::string token;
  std::string dev_id;
  std::string host;
  std::string os_name;
  std::string pwd;
  std::string alias;
  std::string group;
  bool already_bound = false;
  {
    std::lock_guard lock(mutex_);
    if (!session_.LoggedIn() || !session_.auto_bind_local) return;
    if (local_device_id_.size() < 6) return;
    api_base = session_.api_base_url;
    token = session_.access_token;
    dev_id = local_device_id_;
    host = local_hostname_;
    os_name = local_os_;
    pwd = local_password_;
    alias = session_.local_alias;
    group = session_.local_group;
    already_bound = (last_synced_device_id_ == dev_id);
  }

  ApiResult<DeviceRecord> res;
  if (already_bound && !force_bind) {
    res = AccountClient::Heartbeat(api_base, token, dev_id, host, os_name, pwd);
    if (!res.ok && res.status_code == 404) {
      res = AccountClient::BindLocalDevice(api_base, token, dev_id, alias, host,
                                           os_name, group, pwd, false);
    }
  } else {
    res = AccountClient::BindLocalDevice(api_base, token, dev_id, alias, host,
                                         os_name, group, pwd, force_bind);
  }

  if (!res.ok && res.status_code == 401) {
    {
      std::unique_lock lock(mutex_);
      if (TryRefreshSession(lock)) {
        token = session_.access_token;
      } else {
        return;
      }
    }
    res = AccountClient::BindLocalDevice(api_base, token, dev_id, alias, host,
                                         os_name, group, pwd, force_bind);
  }

  if (!res.ok) {
    if (res.status_code == 409) {
      SetMessages("", "本机已被其他账号绑定，可在账号面板强制换绑");
    } else {
      LOG_WARN("Failed to sync local host binding: {}", res.error_message);
    }
    return;
  }

  {
    std::lock_guard lock(mutex_);
    last_synced_device_id_ = dev_id;
    last_synced_password_ = pwd;
    last_heartbeat_at_ = std::chrono::steady_clock::now();
  }
  FetchDevicesOnWorker();
}

void AccountManager::SetMessages(const std::string& status,
                                 const std::string& error) {
  std::lock_guard lock(mutex_);
  status_message_ = status;
  error_message_ = error;
  BumpRevisionLocked();
}

void AccountManager::BumpRevisionLocked() { ++revision_; }

}  // namespace crossdesk::account
