#include "account_store.h"

#include <fstream>
#include <nlohmann/json.hpp>
#include <system_error>

#include "rd_log.h"

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace crossdesk::account {

AccountStore::AccountStore(std::filesystem::path config_dir)
    : file_path_(std::move(config_dir) / "account_session.json") {}

SessionData AccountStore::Load() const {
  SessionData data;
  std::error_code ec;
  if (!std::filesystem::exists(file_path_, ec)) {
    return data;
  }
  std::ifstream in(file_path_, std::ios::binary);
  if (!in) {
    return data;
  }
  try {
    nlohmann::json j;
    in >> j;
    if (!j.is_object()) {
      return data;
    }
    data.api_base_url = j.value("api_base_url", std::string(kDefaultAccountApiBase));
    if (data.api_base_url.empty()) {
      data.api_base_url = kDefaultAccountApiBase;
    }
    data.access_token = j.value("access_token", "");
    data.refresh_token = j.value("refresh_token", "");
    data.relay_token = j.value("relay_token", "");
    data.auto_bind_local = j.value("auto_bind_local", true);
    data.local_alias = j.value("local_alias", "");
    data.local_group = j.value("local_group", "");
    if (j.contains("known_device_ids") && j["known_device_ids"].is_array()) {
      for (const auto& item : j["known_device_ids"]) {
        if (item.is_string()) {
          data.known_device_ids.push_back(item.get<std::string>());
        }
      }
    }
    if (j.contains("user") && j["user"].is_object()) {
      const auto& u = j["user"];
      data.user.id = u.value("id", static_cast<int64_t>(0));
      data.user.username = u.value("username", "");
      data.user.display_name = u.value("display_name", "");
      data.user.role = u.value("role", "");
    }
  } catch (const std::exception& e) {
    LOG_WARN("Failed to parse account session file: {}", e.what());
    return SessionData{};
  }
  return data;
}

bool AccountStore::Save(const SessionData& session) const {
  std::error_code ec;
  std::filesystem::create_directories(file_path_.parent_path(), ec);

  nlohmann::json j = {
      {"api_base_url", session.api_base_url.empty() ? std::string(kDefaultAccountApiBase)
                                                    : session.api_base_url},
      {"access_token", session.access_token},
      {"refresh_token", session.refresh_token},
      {"relay_token", session.relay_token},
      {"auto_bind_local", session.auto_bind_local},
      {"local_alias", session.local_alias},
      {"local_group", session.local_group},
      {"known_device_ids", session.known_device_ids},
      {"user",
       {
           {"id", session.user.id},
           {"username", session.user.username},
           {"display_name", session.user.display_name},
           {"role", session.user.role},
       }},
  };

  const auto tmp_path = file_path_.string() + ".tmp";
  {
    std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
    if (!out) {
      LOG_WARN("Failed to open temp account session file for writing");
      return false;
    }
    out << j.dump(2);
    out.flush();
    if (!out.good()) {
      return false;
    }
  }
#ifndef _WIN32
  ::chmod(tmp_path.c_str(), 0600);
#endif
  std::filesystem::rename(tmp_path, file_path_, ec);
  if (ec) {
    std::filesystem::remove(file_path_, ec);
    ec.clear();
    std::filesystem::rename(tmp_path, file_path_, ec);
    if (ec) {
      LOG_WARN("Failed to replace account session file: {}", ec.message());
      std::filesystem::remove(tmp_path, ec);
      return false;
    }
  }
#ifndef _WIN32
  ::chmod(file_path_.c_str(), 0600);
#endif
  return true;
}

bool AccountStore::Clear() const {
  std::error_code ec;
  std::filesystem::remove(file_path_, ec);
  return !ec;
}

}  // namespace crossdesk::account
