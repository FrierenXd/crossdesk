#include "features/devices/host_power_manager.h"

#if defined(__APPLE__)

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#include <IOKit/pwr_mgt/IOPMLib.h>

#include <atomic>
#include <memory>

#include "rd_log.h"

namespace crossdesk {
namespace {

inline id RetainObj(id obj) {
#if !__has_feature(objc_arc)
  return [obj retain];
#else
  return obj;
#endif
}

inline void ReleaseObj(id obj) {
#if !__has_feature(objc_arc)
  [obj release];
#else
  (void)obj;
#endif
}

}  // namespace

struct HostPowerManager::Impl {
  bool configured = false;
  bool prevent_sleep = false;
  bool shutdown = false;
  IOPMAssertionID system_assertion = kIOPMNullAssertionID;
  id activity = nil;
  NSNotificationCenter* workspace_center = nil;
  id wake_observer = nil;
  std::shared_ptr<std::atomic<bool>> wake_pending =
      std::make_shared<std::atomic<bool>>(false);

  void EnsureWakeObserver() {
    if (wake_observer != nil) return;
    @autoreleasepool {
      workspace_center = NSWorkspace.sharedWorkspace.notificationCenter;
      auto pending = wake_pending;
      id observer = [workspace_center
          addObserverForName:NSWorkspaceDidWakeNotification
                      object:nil
                       queue:nil
                  usingBlock:^(NSNotification*) {
                    pending->store(true, std::memory_order_release);
                  }];
      wake_observer = RetainObj(observer);
    }
  }

  void ApplyAssertions(bool keep_system_awake) {
    @autoreleasepool {
      // Always suppress App Nap and automatic/sudden termination so background
      // heartbeats stay responsive even when the user disables sleep prevention.
      NSActivityOptions options =
          NSActivityBackground | NSActivitySuddenTerminationDisabled |
          NSActivityAutomaticTerminationDisabled;
      NSString* activity_reason = @"ufreedesk background remote access service";
      if (keep_system_awake) {
        options |= NSActivityIdleSystemSleepDisabled;
        activity_reason = @"ufreedesk keeping system awake for remote access";
      }
      id next_activity = RetainObj([[NSProcessInfo processInfo]
          beginActivityWithOptions:options
                            reason:activity_reason]);

      IOPMAssertionID next_assertion = kIOPMNullAssertionID;
      if (keep_system_awake) {
        const IOReturn result = IOPMAssertionCreateWithName(
            kIOPMAssertionTypePreventUserIdleSystemSleep,
            kIOPMAssertionLevelOn,
            CFSTR("ufreedesk keeping system awake for remote access"),
            &next_assertion);
        if (result != kIOReturnSuccess) {
          LOG_WARN("Cannot prevent macOS standby system idle sleep: {}", result);
          next_assertion = kIOPMNullAssertionID;
        }
      }

      if (system_assertion != kIOPMNullAssertionID) {
        IOPMAssertionRelease(system_assertion);
      }
      system_assertion = next_assertion;

      if (activity != nil) {
        [[NSProcessInfo processInfo] endActivity:activity];
        ReleaseObj(activity);
      }
      activity = next_activity;
    }
  }

  void ReleaseAll() {
    @autoreleasepool {
      if (wake_observer != nil && workspace_center != nil) {
        [workspace_center removeObserver:wake_observer];
        ReleaseObj(wake_observer);
        wake_observer = nil;
      }
      if (system_assertion != kIOPMNullAssertionID) {
        IOPMAssertionRelease(system_assertion);
        system_assertion = kIOPMNullAssertionID;
      }
      if (activity != nil) {
        [[NSProcessInfo processInfo] endActivity:activity];
        ReleaseObj(activity);
        activity = nil;
      }
    }
  }
};

HostPowerManager::HostPowerManager() : impl_(std::make_unique<Impl>()) {}

HostPowerManager::~HostPowerManager() { Shutdown(); }

void HostPowerManager::SetPreventSystemSleep(bool enabled) {
  if (!impl_ || impl_->shutdown) return;
  if (impl_->configured && impl_->prevent_sleep == enabled) return;
  impl_->configured = true;
  impl_->prevent_sleep = enabled;
  impl_->EnsureWakeObserver();
  impl_->ApplyAssertions(enabled);
  if (enabled) {
    LOG_INFO(
        "Enabled macOS standby system idle-sleep inhibition and App Nap suppression "
        "(display sleep allowed)");
  } else {
    LOG_INFO(
        "Disabled macOS standby system idle-sleep inhibition (App Nap suppression retained)");
  }
}

bool HostPowerManager::TakeWakeEvent() {
  if (!impl_ || impl_->shutdown) return false;
  return impl_->wake_pending->exchange(false, std::memory_order_acq_rel);
}

void HostPowerManager::Shutdown() {
  if (!impl_ || impl_->shutdown) return;
  impl_->shutdown = true;
  impl_->ReleaseAll();
}

}  // namespace crossdesk

#endif  // __APPLE__
