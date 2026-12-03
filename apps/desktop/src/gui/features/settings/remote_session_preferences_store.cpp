#include "remote_session_preferences_store.h"

#include <cstdint>
#include <fstream>

#include <nlohmann/json.hpp>

#include "common/private_file.h"

namespace crossdesk {
namespace {
constexpr std::uintmax_t kMaxStoreBytes = 8 * 1024 * 1024;
constexpr int kMaxDisplayIndex = 64;

bool SameVideoSettings(const VideoSettings &lhs, const VideoSettings &rhs) {
  return lhs.quality == rhs.quality && lhs.frame_rate == rhs.frame_rate &&
         lhs.preference == rhs.preference;
}

std::optional<VideoSettings> ReadVideoSettings(const nlohmann::json &entry) {
  const auto it = entry.find("video_settings");
  if (it == entry.end() || !it->is_object()) return std::nullopt;
  const auto quality_it = it->find("quality");
  const auto fps_it = it->find("frame_rate");
  const auto pref_it = it->find("preference");
  if (quality_it == it->end() || fps_it == it->end() || pref_it == it->end() ||
      !quality_it->is_number_integer() || !fps_it->is_number_integer() ||
      !pref_it->is_number_integer()) {
    return std::nullopt;
  }
  VideoSettings parsed{quality_it->get<int>(), fps_it->get<int>(),
                       pref_it->get<int>(), 0, false};
  if (!ValidVideoSettings(parsed)) return std::nullopt;
  return parsed;
}

std::optional<bool> ReadBoolField(const nlohmann::json &entry,
                                  const char *key) {
  const auto it = entry.find(key);
  if (it == entry.end() || !it->is_boolean()) return std::nullopt;
  return it->get<bool>();
}

std::optional<int> ReadDisplayField(const nlohmann::json &entry) {
  const auto it = entry.find("selected_display");
  if (it == entry.end() || !it->is_number_integer()) return std::nullopt;
  const auto value = it->get<int64_t>();
  if (value < 0 || value > kMaxDisplayIndex) return std::nullopt;
  return static_cast<int>(value);
}

nlohmann::json PreferencesToJson(const RemoteSessionPreferences &prefs) {
  nlohmann::json entry = nlohmann::json::object();
  if (prefs.video_settings) {
    entry["video_settings"] = {
        {"quality", prefs.video_settings->quality},
        {"frame_rate", prefs.video_settings->frame_rate},
        {"preference", prefs.video_settings->preference},
    };
  }
  if (prefs.privacy_enabled) entry["privacy_enabled"] = *prefs.privacy_enabled;
  if (prefs.selected_display)
    entry["selected_display"] = *prefs.selected_display;
  if (prefs.audio_enabled) entry["audio_enabled"] = *prefs.audio_enabled;
  if (prefs.control_mouse) entry["control_mouse"] = *prefs.control_mouse;
  if (prefs.show_stats) entry["show_stats"] = *prefs.show_stats;
  if (prefs.fullscreen) entry["fullscreen"] = *prefs.fullscreen;
  return entry;
}

} // namespace

bool RemoteSessionPreferencesStore::Load(const std::filesystem::path &path) {
  std::lock_guard lock(mutex_);
  path_ = path;
  devices_.clear();
  try {
    if (!std::filesystem::exists(path_)) return true;
    if (std::filesystem::file_size(path_) > kMaxStoreBytes) return false;
    std::ifstream input(path_, std::ios::binary);
    const auto json = nlohmann::json::parse(input);
    if (!json.is_object() || json.value("version", 0) != 1 ||
        !json.contains("devices") || !json.at("devices").is_object()) {
      return false;
    }
    for (const auto &[device, entry] : json.at("devices").items()) {
      if (device.empty() || !entry.is_object()) continue;
      RemoteSessionPreferences prefs;
      prefs.video_settings = ReadVideoSettings(entry);
      prefs.privacy_enabled = ReadBoolField(entry, "privacy_enabled");
      prefs.selected_display = ReadDisplayField(entry);
      prefs.audio_enabled = ReadBoolField(entry, "audio_enabled");
      prefs.control_mouse = ReadBoolField(entry, "control_mouse");
      prefs.show_stats = ReadBoolField(entry, "show_stats");
      prefs.fullscreen = ReadBoolField(entry, "fullscreen");
      if (!prefs.Empty()) devices_.emplace(device, std::move(prefs));
    }
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

RemoteSessionPreferences
RemoteSessionPreferencesStore::Get(const std::string &device) const {
  if (device.empty()) return {};
  std::lock_guard lock(mutex_);
  const auto found = devices_.find(device);
  return found == devices_.end() ? RemoteSessionPreferences{} : found->second;
}

bool RemoteSessionPreferencesStore::Update(
    const std::string &device,
    const std::function<bool(RemoteSessionPreferences &)> &mutate) {
  if (device.empty()) return false;
  std::lock_guard lock(mutex_);
  if (path_.empty()) return false;
  auto updated = devices_;
  auto &prefs = updated[device];
  if (!mutate(prefs)) return true;
  if (prefs.Empty()) updated.erase(device);
  try {
    nlohmann::json json{{"version", 1}, {"devices", nlohmann::json::object()}};
    for (const auto &[id, saved] : updated) {
      if (!saved.Empty()) json["devices"][id] = PreferencesToJson(saved);
    }
    const auto text = json.dump(2);
    if (text.size() > kMaxStoreBytes) return false;
    private_file::EnsureDirectory(path_.parent_path());
    private_file::Write(path_, text);
    devices_ = std::move(updated);
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

bool RemoteSessionPreferencesStore::SetVideoSettings(
    const std::string &device, const VideoSettings &settings) {
  VideoSettings normalized{settings.quality, settings.frame_rate,
                           settings.preference, 0, false};
  if (!ValidVideoSettings(normalized)) return false;
  return Update(device, [&](RemoteSessionPreferences &prefs) {
    if (prefs.video_settings &&
        SameVideoSettings(*prefs.video_settings, normalized)) {
      return false;
    }
    prefs.video_settings = normalized;
    return true;
  });
}

bool RemoteSessionPreferencesStore::SetPrivacyEnabled(const std::string &device,
                                                      bool enabled) {
  return Update(device, [&](RemoteSessionPreferences &prefs) {
    if (prefs.privacy_enabled && *prefs.privacy_enabled == enabled)
      return false;
    prefs.privacy_enabled = enabled;
    return true;
  });
}

bool RemoteSessionPreferencesStore::SetSelectedDisplay(
    const std::string &device, int display_index) {
  if (display_index < 0 || display_index > kMaxDisplayIndex) return false;
  return Update(device, [&](RemoteSessionPreferences &prefs) {
    if (prefs.selected_display && *prefs.selected_display == display_index)
      return false;
    prefs.selected_display = display_index;
    return true;
  });
}

bool RemoteSessionPreferencesStore::SetAudioEnabled(const std::string &device,
                                                    bool enabled) {
  return Update(device, [&](RemoteSessionPreferences &prefs) {
    if (prefs.audio_enabled && *prefs.audio_enabled == enabled) return false;
    prefs.audio_enabled = enabled;
    return true;
  });
}

bool RemoteSessionPreferencesStore::SetControlMouse(const std::string &device,
                                                    bool enabled) {
  return Update(device, [&](RemoteSessionPreferences &prefs) {
    if (prefs.control_mouse && *prefs.control_mouse == enabled) return false;
    prefs.control_mouse = enabled;
    return true;
  });
}

bool RemoteSessionPreferencesStore::SetShowStats(const std::string &device,
                                                 bool visible) {
  return Update(device, [&](RemoteSessionPreferences &prefs) {
    if (prefs.show_stats && *prefs.show_stats == visible) return false;
    prefs.show_stats = visible;
    return true;
  });
}

bool RemoteSessionPreferencesStore::SetFullscreen(const std::string &device,
                                                  bool fullscreen) {
  return Update(device, [&](RemoteSessionPreferences &prefs) {
    if (prefs.fullscreen && *prefs.fullscreen == fullscreen) return false;
    prefs.fullscreen = fullscreen;
    return true;
  });
}

} // namespace crossdesk
