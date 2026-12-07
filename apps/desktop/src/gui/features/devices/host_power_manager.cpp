#include "features/devices/host_power_manager.h"

#ifndef __APPLE__

#include "rd_log.h"

#ifdef _WIN32
#include <windows.h>
#elif defined(__linux__) && !defined(__OHOS__)
#include <dbus/dbus.h>
#include <unistd.h>
#endif

namespace crossdesk {

#if defined(__linux__) && !defined(__OHOS__)
namespace {

constexpr const char* kApplication = "ufreedesk";
constexpr const char* kReason = "Keep system awake for incoming remote access";
constexpr int kDbusTimeoutMs = 1000;

struct ConnectionCloser {
  void operator()(DBusConnection* connection) const {
    dbus_connection_close(connection);
    dbus_connection_unref(connection);
  }
};
using BusConnection = std::unique_ptr<DBusConnection, ConnectionCloser>;
using BusMessage = std::unique_ptr<DBusMessage, decltype(&dbus_message_unref)>;

BusConnection OpenSystemBus() {
  DBusError error;
  dbus_error_init(&error);
  BusConnection connection(dbus_bus_get_private(DBUS_BUS_SYSTEM, &error));
  if (connection) {
    dbus_connection_set_exit_on_disconnect(connection.get(), false);
  } else {
    LOG_WARN("Cannot connect to system D-Bus for standby sleep inhibition: {}",
             error.message ? error.message : "unknown error");
  }
  dbus_error_free(&error);
  return connection;
}

BusConnection OpenSessionBus() {
  DBusError error;
  dbus_error_init(&error);
  BusConnection connection(dbus_bus_get_private(DBUS_BUS_SESSION, &error));
  if (connection) {
    dbus_connection_set_exit_on_disconnect(connection.get(), false);
  }
  dbus_error_free(&error);
  return connection;
}

BusMessage CallDbus(DBusConnection* connection, DBusMessage* message) {
  return BusMessage(dbus_connection_send_with_reply_and_block(
                        connection, message, kDbusTimeoutMs, nullptr),
                    dbus_message_unref);
}

}  // namespace
#endif

struct HostPowerManager::Impl {
  bool configured = false;
  bool prevent_sleep = false;
  bool shutdown = false;

#ifdef _WIN32
  HANDLE request = INVALID_HANDLE_VALUE;
  bool system_active = false;
  bool execution_active = false;

  void Acquire() {
    if (request != INVALID_HANDLE_VALUE) return;
    REASON_CONTEXT reason{};
    reason.Version = POWER_REQUEST_CONTEXT_VERSION;
    reason.Flags = POWER_REQUEST_CONTEXT_SIMPLE_STRING;
    wchar_t reason_text[] = L"ufreedesk keeping system awake for remote access";
    reason.Reason.SimpleReasonString = reason_text;
    request = PowerCreateRequest(&reason);
    if (request == INVALID_HANDLE_VALUE) {
      LOG_WARN("Cannot create standby power request: {}", GetLastError());
      return;
    }
    system_active = PowerSetRequest(request, PowerRequestSystemRequired) != 0;
    if (!system_active) {
      LOG_WARN("Cannot prevent standby system idle sleep: {}", GetLastError());
    }
    // Also request ExecutionRequired for Modern Standby (S0ix) laptops so
    // network connectivity and background signaling remain active on idle.
    execution_active = PowerSetRequest(request, PowerRequestExecutionRequired) != 0;
    if (!system_active && !execution_active) {
      CloseHandle(request);
      request = INVALID_HANDLE_VALUE;
    } else {
      LOG_INFO(
          "Enabled Windows standby sleep inhibition (system={}, execution={}, display sleep allowed)",
          system_active, execution_active);
    }
  }

  void Release() {
    if (request == INVALID_HANDLE_VALUE) return;
    if (execution_active) {
      PowerClearRequest(request, PowerRequestExecutionRequired);
      execution_active = false;
    }
    if (system_active) {
      PowerClearRequest(request, PowerRequestSystemRequired);
      system_active = false;
    }
    CloseHandle(request);
    request = INVALID_HANDLE_VALUE;
    LOG_INFO("Released standby system idle-sleep inhibition");
  }
#elif defined(__linux__) && !defined(__OHOS__)
  BusConnection session_bus;
  dbus_uint32_t gnome_cookie = 0;
  bool gnome_inhibited = false;
  int sleep_fd = -1;

  void Acquire() {
    if (sleep_fd >= 0 || gnome_inhibited) return;
    if (!dbus_threads_init_default()) {
      LOG_WARN("Cannot initialize D-Bus threads for standby sleep inhibition");
      return;
    }
    // On GNOME desktops, inhibit suspend (flag 4) without inhibiting session
    // idle/screensaver (flag 8) so the display can still sleep and lock.
    session_bus = OpenSessionBus();
    if (session_bus) {
      BusMessage message(
          dbus_message_new_method_call(
              "org.gnome.SessionManager", "/org/gnome/SessionManager",
              "org.gnome.SessionManager", "Inhibit"),
          dbus_message_unref);
      const dbus_uint32_t window = 0;
      const dbus_uint32_t flags = 4;  // Inhibit suspending the computer only.
      if (message &&
          dbus_message_append_args(message.get(), DBUS_TYPE_STRING, &kApplication,
                                   DBUS_TYPE_UINT32, &window,
                                   DBUS_TYPE_STRING, &kReason,
                                   DBUS_TYPE_UINT32, &flags,
                                   DBUS_TYPE_INVALID)) {
        auto reply = CallDbus(session_bus.get(), message.get());
        if (reply && dbus_message_get_args(reply.get(), nullptr,
                                           DBUS_TYPE_UINT32, &gnome_cookie,
                                           DBUS_TYPE_INVALID)) {
          gnome_inhibited = true;
        }
      }
      if (!gnome_inhibited) {
        session_bus.reset();
      }
    }

    auto system_bus = OpenSystemBus();
    if (system_bus) {
      BusMessage message(
          dbus_message_new_method_call(
              "org.freedesktop.login1", "/org/freedesktop/login1",
              "org.freedesktop.login1.Manager", "Inhibit"),
          dbus_message_unref);
      const char* what = "sleep";
      const char* mode = "block";
      if (message &&
          dbus_message_append_args(message.get(), DBUS_TYPE_STRING, &what,
                                   DBUS_TYPE_STRING, &kApplication,
                                   DBUS_TYPE_STRING, &kReason,
                                   DBUS_TYPE_STRING, &mode,
                                   DBUS_TYPE_INVALID)) {
        auto reply = CallDbus(system_bus.get(), message.get());
        if (!reply || !dbus_message_get_args(reply.get(), nullptr,
                                             DBUS_TYPE_UNIX_FD, &sleep_fd,
                                             DBUS_TYPE_INVALID)) {
          LOG_WARN("Cannot inhibit standby system sleep via logind");
        }
      }
    }
    if (gnome_inhibited || sleep_fd >= 0) {
      LOG_INFO(
          "Enabled Linux standby sleep inhibition (gnome={}, logind={}, display sleep allowed)",
          gnome_inhibited, sleep_fd >= 0);
    }
  }

  void Release() {
    if (sleep_fd < 0 && !gnome_inhibited) return;
    if (sleep_fd >= 0) {
      close(sleep_fd);
      sleep_fd = -1;
    }
    if (session_bus && gnome_inhibited &&
        dbus_connection_get_is_connected(session_bus.get())) {
      BusMessage message(
          dbus_message_new_method_call(
              "org.gnome.SessionManager", "/org/gnome/SessionManager",
              "org.gnome.SessionManager", "Uninhibit"),
          dbus_message_unref);
      if (message && dbus_message_append_args(
                         message.get(), DBUS_TYPE_UINT32, &gnome_cookie,
                         DBUS_TYPE_INVALID)) {
        dbus_message_set_no_reply(message.get(), true);
        dbus_connection_send(session_bus.get(), message.get(), nullptr);
        dbus_connection_flush(session_bus.get());
      }
    }
    session_bus.reset();
    gnome_inhibited = false;
    gnome_cookie = 0;
    LOG_INFO("Released Linux standby system sleep inhibition");
  }
#else
  void Acquire() {}
  void Release() {}
#endif
};

HostPowerManager::HostPowerManager() : impl_(std::make_unique<Impl>()) {}

HostPowerManager::~HostPowerManager() { Shutdown(); }

void HostPowerManager::SetPreventSystemSleep(bool enabled) {
  if (!impl_ || impl_->shutdown) return;
  if (impl_->configured && impl_->prevent_sleep == enabled) return;
  impl_->configured = true;
  impl_->prevent_sleep = enabled;
  if (enabled) {
    impl_->Acquire();
  } else {
    impl_->Release();
  }
}

bool HostPowerManager::TakeWakeEvent() { return false; }

void HostPowerManager::Shutdown() {
  if (!impl_ || impl_->shutdown) return;
  impl_->shutdown = true;
  impl_->Release();
}

}  // namespace crossdesk

#endif  // !__APPLE__
