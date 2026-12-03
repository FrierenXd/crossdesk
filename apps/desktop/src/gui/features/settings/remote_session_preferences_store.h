#ifndef _REMOTE_SESSION_PREFERENCES_STORE_H_
#define _REMOTE_SESSION_PREFERENCES_STORE_H_

#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>

#include <remote_action.h>

namespace crossdesk {

struct RemoteSessionPreferences {
  std::optional<VideoSettings> video_settings;
  std::optional<bool> privacy_enabled;
  std::optional<int> selected_display;
  std::optional<bool> audio_enabled;
  std::optional<bool> control_mouse;
  std::optional<bool> show_stats;
  std::optional<bool> fullscreen;

  bool Empty() const {
    return !video_settings && !privacy_enabled && !selected_display &&
           !audio_enabled && !control_mouse && !show_stats && !fullscreen;
  }
};

class RemoteSessionPreferencesStore {
public:
  bool Load(const std::filesystem::path &path);
  RemoteSessionPreferences Get(const std::string &device) const;

  bool SetVideoSettings(const std::string &device,
                        const VideoSettings &settings);
  bool SetPrivacyEnabled(const std::string &device, bool enabled);
  bool SetSelectedDisplay(const std::string &device, int display_index);
  bool SetAudioEnabled(const std::string &device, bool enabled);
  bool SetControlMouse(const std::string &device, bool enabled);
  bool SetShowStats(const std::string &device, bool visible);
  bool SetFullscreen(const std::string &device, bool fullscreen);

private:
  bool Update(const std::string &device,
              const std::function<bool(RemoteSessionPreferences &)> &mutate);

  mutable std::mutex mutex_;
  std::filesystem::path path_;
  std::map<std::string, RemoteSessionPreferences> devices_;
};

} // namespace crossdesk

#endif
