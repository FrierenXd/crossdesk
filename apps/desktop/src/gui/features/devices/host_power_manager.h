#ifndef CROSSDESK_GUI_FEATURES_DEVICES_HOST_POWER_MANAGER_H_
#define CROSSDESK_GUI_FEATURES_DEVICES_HOST_POWER_MANAGER_H_

#include <memory>

namespace crossdesk {

// Keeps the host reachable for incoming remote connections by preventing idle
// system sleep (while still allowing display sleep/lock), suppressing macOS
// App Nap, and observing system wake notifications. Call on the UI/main thread.
class HostPowerManager {
 public:
  HostPowerManager();
  ~HostPowerManager();
  HostPowerManager(const HostPowerManager&) = delete;
  HostPowerManager& operator=(const HostPowerManager&) = delete;

  void SetPreventSystemSleep(bool enabled);
  bool TakeWakeEvent();
  void Shutdown();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace crossdesk

#endif  // CROSSDESK_GUI_FEATURES_DEVICES_HOST_POWER_MANAGER_H_
