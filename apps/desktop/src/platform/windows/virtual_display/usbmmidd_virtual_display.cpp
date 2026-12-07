/*
 * @Author: DI JUNKUN
 * @Date: 2026-09-20
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#include "usbmmidd_virtual_display.h"

// clang-format off
#include <Windows.h>
#include <initguid.h>  // defines GUID_DEVCLASS_DISPLAY in this unit
#include <SetupAPI.h>
#include <devguid.h>
// clang-format on

#include <algorithm>
#include <iterator>
#include <mutex>
#include <string>
#include <vector>

#include "rd_log.h"
#include "../screen_capturer/display_presence.h"
#include "../service/session_helper_shared.h"

namespace crossdesk {

namespace {

constexpr DWORD kInstallerPollIntervalMs = 250;
constexpr DWORD kDriverInstallTimeoutMs = 90 * 1000;
constexpr DWORD kInstallerCommandTimeoutMs = 20 * 1000;

std::string Narrow(const std::wstring& value) {
  if (value.empty()) return {};
  const int size = WideCharToMultiByte(CP_UTF8, 0, value.data(),
                                       static_cast<int>(value.size()), nullptr,
                                       0, nullptr, nullptr);
  std::string result(static_cast<size_t>((std::max)(size, 0)), '\0');
  if (size > 0) {
    WideCharToMultiByte(CP_UTF8, 0, value.data(),
                        static_cast<int>(value.size()), result.data(), size,
                        nullptr, nullptr);
  }
  return result;
}

void SetError(std::string* error, const std::string& message) {
  if (error != nullptr) *error = message;
}

std::filesystem::path CurrentExecutableDirectory() {
  wchar_t module_path[MAX_PATH] = {0};
  const DWORD length = GetModuleFileNameW(nullptr, module_path, MAX_PATH);
  if (length == 0 || length >= MAX_PATH) return {};
  return std::filesystem::path(module_path).parent_path();
}

struct UsbmmiddAdapter {
  std::wstring device_name;  // \\.\DISPLAYn
  bool attached_to_desktop = false;
};

std::vector<UsbmmiddAdapter> EnumerateUsbmmiddAdapters() {
  std::vector<UsbmmiddAdapter> adapters;
  for (DWORD index = 0;; ++index) {
    DISPLAY_DEVICEW device{sizeof(device)};
    if (!EnumDisplayDevicesW(nullptr, index, &device, 0)) break;
    if (!IsUsbmmiddAdapter(device.DeviceString, device.DeviceID)) continue;
    UsbmmiddAdapter adapter;
    adapter.device_name = device.DeviceName;
    adapter.attached_to_desktop =
        (device.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) != 0;
    adapters.push_back(std::move(adapter));
  }
  return adapters;
}

// Runs "<installer> <arguments>" hidden with the package folder as the
// working directory (the installer resolves usbmmIdd.dll relative to it).
bool RunUsbmmiddInstaller(const UsbmmiddPackage& package,
                          const std::wstring& arguments, DWORD timeout_ms,
                          std::string* error) {
  if (!package.Available()) {
    SetError(error, "usbmmidd_package_missing");
    return false;
  }
  std::wstring command_line =
      L"\"" + package.installer.wstring() + L"\" " + arguments;
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  const std::wstring working_directory = package.directory.wstring();
  if (!CreateProcessW(package.installer.c_str(), command_line.data(), nullptr,
                      nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                      working_directory.c_str(), &startup, &process)) {
    const DWORD code = GetLastError();
    // 740 (ERROR_ELEVATION_REQUIRED) is the non-elevated GUI fallback path.
    SetError(error, "usbmmidd_installer_launch_failed:" + std::to_string(code));
    return false;
  }
  CloseHandle(process.hThread);
  const DWORD wait = WaitForSingleObject(process.hProcess, timeout_ms);
  DWORD exit_code = 0;
  if (wait != WAIT_OBJECT_0) {
    TerminateProcess(process.hProcess, 1);
    CloseHandle(process.hProcess);
    SetError(error, wait == WAIT_TIMEOUT ? "usbmmidd_installer_timeout"
                                         : "usbmmidd_installer_wait_failed");
    return false;
  }
  GetExitCodeProcess(process.hProcess, &exit_code);
  CloseHandle(process.hProcess);
  if (exit_code != 0) {
    SetError(error, "usbmmidd_installer_exit:" + std::to_string(exit_code));
    return false;
  }
  return true;
}

// Waits until |predicate| holds or the deadline passes.
template <typename Predicate>
bool WaitUntil(DWORD timeout_ms, Predicate predicate) {
  const ULONGLONG deadline = GetTickCount64() + timeout_ms;
  while (true) {
    if (predicate()) return true;
    const ULONGLONG now = GetTickCount64();
    if (now >= deadline) return false;
    Sleep(static_cast<DWORD>(
        (std::min)(static_cast<ULONGLONG>(kInstallerPollIntervalMs),
                   deadline - now)));
  }
}

// The uninstaller removes the driver only when CrossDesk installed it, so a
// driver the user set up for other software is left alone. The helper runs as
// SYSTEM and the in-process path is elevated, so HKLM is writable here; a
// failure only costs a stale device node after uninstall.
void MarkUsbmmiddDriverInstalledByCrossDesk() {
  HKEY key = nullptr;
  const LONG open = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kUsbmmiddInstallMarkerKey,
                                    0, nullptr, 0, KEY_SET_VALUE, nullptr, &key,
                                    nullptr);
  if (open != ERROR_SUCCESS) {
    LOG_WARN("usbmmidd: failed to record the driver install marker, error={}",
             open);
    return;
  }
  const DWORD value = 1;
  const LONG set = RegSetValueExW(key, kUsbmmiddInstallMarkerValue, 0, REG_DWORD,
                                  reinterpret_cast<const BYTE*>(&value),
                                  sizeof(value));
  RegCloseKey(key);
  if (set != ERROR_SUCCESS) {
    LOG_WARN("usbmmidd: failed to record the driver install marker, error={}",
             set);
  }
}

bool IsUsbmmiddInstalledByCrossDesk() {
  DWORD value = 0;
  DWORD size = sizeof(value);
  return RegGetValueW(HKEY_LOCAL_MACHINE, kUsbmmiddInstallMarkerKey,
                      kUsbmmiddInstallMarkerValue,
                      RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr, &value,
                      &size) == ERROR_SUCCESS &&
         value != 0;
}

bool HasUsbmmiddAdminPrivileges() {
  BYTE admin_sid[SECURITY_MAX_SID_SIZE];
  DWORD size = sizeof(admin_sid);
  BOOL member = FALSE;
  return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin_sid,
                            &size) &&
         CheckTokenMembership(nullptr, admin_sid, &member) && member;
}

bool IsSessionHelperPipePresent() {
  DWORD session_id = 0xFFFFFFFF;
  if (!ProcessIdToSessionId(GetCurrentProcessId(), &session_id)) return false;
  const std::wstring pipe = GetCrossDeskSessionHelperPipeName(session_id);
  if (pipe.empty()) return false;
  if (WaitNamedPipeW(pipe.c_str(), 0)) return true;
  return GetLastError() == ERROR_SEM_TIMEOUT;
}

std::vector<VirtualDisplayMode> ReadConfiguredUsbmmiddModes() {
  std::vector<VirtualDisplayMode> modes;
  for (int index = 0; index < 10; ++index) {
    const std::wstring name = std::to_wstring(index);
    wchar_t buffer[64] = {0};
    DWORD size = sizeof(buffer);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kUsbmmiddMonitorsRegistryKey,
                     name.c_str(), RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                     nullptr, buffer, &size) != ERROR_SUCCESS) {
      continue;
    }
    VirtualDisplayMode parsed;
    if (ParseVirtualDisplayModeString(buffer, &parsed) &&
        std::find(modes.begin(), modes.end(), parsed) == modes.end()) {
      modes.push_back(parsed);
    }
  }
  return modes;
}

void ConfigureUsbmmiddMonitorModes(const UsbmmiddPackage& package) {
  if (!IsUsbmmiddInstalledByCrossDesk()) return;
  HKEY key = nullptr;
  const LONG open = RegCreateKeyExW(
      HKEY_LOCAL_MACHINE, kUsbmmiddMonitorsRegistryKey, 0, nullptr, 0,
      KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, nullptr, &key, nullptr);
  if (open != ERROR_SUCCESS) {
    LOG_WARN("usbmmidd: failed to open Monitors registry key, error={}", open);
    return;
  }
  bool changed = false;
  auto write_if_different = [&](const wchar_t* name,
                                const std::wstring& desired) {
    wchar_t existing[64] = {0};
    DWORD size = sizeof(existing);
    DWORD type = 0;
    if (RegQueryValueExW(key, name, nullptr, &type,
                         reinterpret_cast<BYTE*>(existing),
                         &size) == ERROR_SUCCESS &&
        type == REG_SZ && desired == existing) {
      return;
    }
    const DWORD bytes =
        static_cast<DWORD>((desired.size() + 1) * sizeof(wchar_t));
    if (RegSetValueExW(key, name, 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(desired.c_str()),
                       bytes) == ERROR_SUCCESS) {
      changed = true;
    }
  };
  write_if_different(nullptr, L"1920,1080");
  const size_t count =
      sizeof(kDefaultUsbmmiddSupportedModes) /
      sizeof(kDefaultUsbmmiddSupportedModes[0]);
  for (size_t index = 0; index < count && index < 10; ++index) {
    const auto& mode = kDefaultUsbmmiddSupportedModes[count - 1 - index];
    const std::wstring name = std::to_wstring(index);
    const std::wstring value =
        std::to_wstring(mode.width) + L"," + std::to_wstring(mode.height);
    write_if_different(name.c_str(), value);
  }
  RegCloseKey(key);
  if (changed && CountUsbmmiddMonitors() == 0 && package.Available()) {
    std::string restart_error;
    if (RunUsbmmiddInstaller(package, L"restart usbmmidd",
                             kInstallerCommandTimeoutMs, &restart_error)) {
      WaitUntil(5000, IsUsbmmiddDriverInstalled);
      LOG_INFO("usbmmidd: updated configured monitor modes and restarted driver");
    } else {
      LOG_WARN("usbmmidd: updated monitor modes but driver restart failed: {}",
               restart_error);
    }
  }
}

std::wstring GetPathSourceGdiDeviceName(const DISPLAYCONFIG_PATH_INFO& path) {
  DISPLAYCONFIG_SOURCE_DEVICE_NAME source{};
  source.header = {DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, sizeof(source),
                   path.sourceInfo.adapterId, path.sourceInfo.id};
  if (DisplayConfigGetDeviceInfo(&source.header) != ERROR_SUCCESS) return {};
  return source.viewGdiDeviceName;
}

bool IsUsbmmiddTopologyPath(const DISPLAYCONFIG_PATH_INFO& path,
                            const std::wstring& source_name) {
  if (!source_name.empty() && IsUsbmmiddDisplayDevice(source_name)) return true;
  DISPLAYCONFIG_ADAPTER_NAME adapter{};
  adapter.header = {DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME, sizeof(adapter),
                    path.targetInfo.adapterId, 0};
  if (DisplayConfigGetDeviceInfo(&adapter.header) == ERROR_SUCCESS &&
      ContainsCaseInsensitive(adapter.adapterDevicePath, kUsbmmiddHardwareId)) {
    return true;
  }
  DISPLAYCONFIG_TARGET_DEVICE_NAME target{};
  target.header = {DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME, sizeof(target),
                   path.targetInfo.adapterId, path.targetInfo.id};
  if (DisplayConfigGetDeviceInfo(&target.header) == ERROR_SUCCESS &&
      (ContainsCaseInsensitive(target.monitorDevicePath, kUsbmmiddHardwareId) ||
       ContainsCaseInsensitive(target.monitorFriendlyDeviceName,
                               kUsbmmiddAdapterDescription))) {
    return true;
  }
  return false;
}

bool DeviceHasCurrentSettings(const std::wstring& device) {
  if (device.empty()) return false;
  DEVMODEW mode{};
  mode.dmSize = sizeof(mode);
  return EnumDisplaySettingsW(device.c_str(), ENUM_CURRENT_SETTINGS, &mode) &&
         mode.dmPelsWidth > 0 && mode.dmPelsHeight > 0;
}

bool DeviceHasUsbmmiddHardwareId(HDEVINFO device_info,
                                 SP_DEVINFO_DATA* device_data) {
  DWORD required = 0;
  SetupDiGetDeviceRegistryPropertyW(device_info, device_data, SPDRP_HARDWAREID,
                                    nullptr, nullptr, 0, &required);
  if (required == 0) return false;
  std::vector<wchar_t> buffer(required / sizeof(wchar_t) + 2, L'\0');
  if (!SetupDiGetDeviceRegistryPropertyW(
          device_info, device_data, SPDRP_HARDWAREID, nullptr,
          reinterpret_cast<BYTE*>(buffer.data()),
          static_cast<DWORD>(buffer.size() * sizeof(wchar_t)), nullptr)) {
    return false;
  }
  // REG_MULTI_SZ: hardware ids separated by NUL, terminated by a double NUL.
  for (const wchar_t* id = buffer.data(); *id != L'\0'; id += wcslen(id) + 1) {
    if (ContainsCaseInsensitive(id, kUsbmmiddHardwareId)) return true;
  }
  return false;
}

std::vector<VirtualDisplayMode> EnumerateModes(const std::wstring& device) {
  std::vector<VirtualDisplayMode> modes;
  for (DWORD index = 0;; ++index) {
    DEVMODEW mode{};
    mode.dmSize = sizeof(mode);
    if (!EnumDisplaySettingsExW(device.c_str(), index, &mode, 0)) break;
    if (mode.dmBitsPerPel != 32) continue;
    const VirtualDisplayMode candidate{static_cast<int>(mode.dmPelsWidth),
                                       static_cast<int>(mode.dmPelsHeight)};
    if (std::find(modes.begin(), modes.end(), candidate) == modes.end()) {
      modes.push_back(candidate);
    }
  }
  return modes;
}

bool ValidDisplayMode(VirtualDisplayMode mode) {
  return mode.width > 0 && mode.height > 0 && mode.width <= 16384 &&
         mode.height <= 16384;
}

// One atomic registry value keeps the mode and its observation time together.
// HKCU works for a normal GUI; HKLM makes the same record available before
// login to the SYSTEM host. Pick the newest, not an arbitrarily preferred hive.
struct RememberedDisplayMode {
  VirtualDisplayMode mode;
  ULONGLONG observed_at = 0;
};
constexpr wchar_t kRememberedModeValue[] = L"LastAttachedDisplayModeV2";
std::mutex remembered_mode_mutex;
RememberedDisplayMode last_observed_mode;

RememberedDisplayMode ReadRememberedMode(HKEY root) {
  RememberedDisplayMode saved;
  DWORD size = sizeof(saved);
  if (RegGetValueW(root, kUsbmmiddInstallMarkerKey, kRememberedModeValue,
                   RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY, nullptr, &saved,
                   &size) == ERROR_SUCCESS && size == sizeof(saved) &&
      ValidDisplayMode(saved.mode)) return saved;
  // Migrate the packed value written by earlier versions.
  DWORD packed = 0;
  size = sizeof(packed);
  if (RegGetValueW(root, kUsbmmiddInstallMarkerKey, L"LastAttachedDisplayMode",
                   RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr, &packed,
                   &size) == ERROR_SUCCESS) {
    VirtualDisplayMode mode{static_cast<int>(packed >> 16),
                            static_cast<int>(packed & 0xffff)};
    if (ValidDisplayMode(mode)) return {mode, 0};
  }
  return {};
}

void SaveRememberedMode(HKEY root, const RememberedDisplayMode& record) {
  HKEY key = nullptr;
  if (RegCreateKeyExW(root, kUsbmmiddInstallMarkerKey, 0, nullptr, 0,
                      KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &key,
                      nullptr) != ERROR_SUCCESS) return;
  RegSetValueExW(key, kRememberedModeValue, 0, REG_BINARY,
                 reinterpret_cast<const BYTE*>(&record), sizeof(record));
  RegCloseKey(key);
}

struct PhysicalDisplayTarget {
  std::wstring device;
  std::wstring monitor_path;
  DISPLAYCONFIG_PATH_TARGET_INFO target;
  bool cloned = false;
};

std::vector<PhysicalDisplayTarget> ActivePhysicalDisplays(bool* queried) {
  *queried = false;
  for (int attempt = 0; attempt < 4; ++attempt) {
    UINT32 path_count = 0, mode_count = 0;
    if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &path_count,
                                    &mode_count) != ERROR_SUCCESS) break;
    // Once CCD is accessible, a racing/failed topology query is inconclusive.
    // Do not fall back to stale EnumDisplayDevices children in that window.
    *queried = true;
    std::vector<DISPLAYCONFIG_PATH_INFO> paths((std::max)(path_count, 1u));
    std::vector<DISPLAYCONFIG_MODE_INFO> modes((std::max)(mode_count, 1u));
    const LONG result = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &path_count,
        paths.data(), &mode_count, modes.data(), nullptr);
    if (result == ERROR_INSUFFICIENT_BUFFER) continue;
    if (result != ERROR_SUCCESS) break;
    std::vector<PhysicalDisplayTarget> displays;
    for (UINT32 i = 0; i < path_count; ++i) {
      const auto& path = paths[i];
      if (!(path.flags & DISPLAYCONFIG_PATH_ACTIVE) ||
          !path.targetInfo.targetAvailable ||
          path.targetInfo.outputTechnology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INDIRECT_WIRED ||
          path.targetInfo.outputTechnology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INDIRECT_VIRTUAL)
        continue;
      DISPLAYCONFIG_TARGET_DEVICE_NAME target{};
      target.header = {DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME, sizeof(target),
                       path.targetInfo.adapterId, path.targetInfo.id};
      if (DisplayConfigGetDeviceInfo(&target.header) != ERROR_SUCCESS ||
          !HasDisplayTargetIdentity(target)) continue;
      DISPLAYCONFIG_SOURCE_DEVICE_NAME source{};
      source.header = {DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, sizeof(source),
                       path.sourceInfo.adapterId, path.sourceInfo.id};
      if (DisplayConfigGetDeviceInfo(&source.header) != ERROR_SUCCESS) continue;
      const bool cloned = std::count_if(paths.begin(), paths.begin() + path_count,
          [&](const DISPLAYCONFIG_PATH_INFO& other) {
            return (other.flags & DISPLAYCONFIG_PATH_ACTIVE) &&
                other.sourceInfo.id == path.sourceInfo.id &&
                other.sourceInfo.adapterId.LowPart == path.sourceInfo.adapterId.LowPart &&
                other.sourceInfo.adapterId.HighPart == path.sourceInfo.adapterId.HighPart;
          }) > 1;
      displays.push_back({source.viewGdiDeviceName, target.monitorDevicePath,
                          path.targetInfo, cloned});
    }
    return displays;
  }
  return {};
}

}  // namespace

VirtualDisplayMode QueryAttachedPhysicalDisplayMode(std::wstring* device_name) {
  if (device_name) device_name->clear();
  VirtualDisplayMode attached;
  // RDP creates a display mode for that client, not the console's next boot.
  if (!GetSystemMetrics(SM_REMOTESESSION)) {
    bool queried = false;
    const auto sources = ActivePhysicalDisplays(&queried);
    for (DWORD index = 0;; ++index) {
      DISPLAY_DEVICEW adapter{sizeof(adapter)};
      if (!EnumDisplayDevicesW(nullptr, index, &adapter, 0)) break;
      if (!(adapter.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) ||
          (adapter.StateFlags & (DISPLAY_DEVICE_MIRRORING_DRIVER |
                                 DISPLAY_DEVICE_REMOTE)) ||
          IsUsbmmiddAdapter(adapter.DeviceString, adapter.DeviceID)) continue;
      // A converter can retain an active EnumDisplayDevices monitor after its
      // real target disappears. Require the corresponding available CCD path
      // when CCD is accessible; an IDD path must not validate a phantom GPU.
      if (queried && std::none_of(sources.begin(), sources.end(),
          [&](const PhysicalDisplayTarget& source) {
            return _wcsicmp(source.device.c_str(), adapter.DeviceName) == 0;
          })) continue;
      bool present = false;
      for (DWORD child = 0; !present; ++child) {
        DISPLAY_DEVICEW monitor{sizeof(monitor)};
        if (!EnumDisplayDevicesW(adapter.DeviceName, child, &monitor, 0)) break;
        present = (monitor.StateFlags & DISPLAY_DEVICE_ACTIVE) != 0 &&
                  monitor.DeviceID[0] != L'\0' &&
                  !ContainsCaseInsensitive(monitor.DeviceID, L"Default_Monitor");
      }
      DEVMODEW mode{};
      mode.dmSize = sizeof(mode);
      if (!present || !EnumDisplaySettingsExW(adapter.DeviceName, ENUM_CURRENT_SETTINGS, &mode, 0))
        continue;
      const VirtualDisplayMode current{static_cast<int>(mode.dmPelsWidth),
                                       static_cast<int>(mode.dmPelsHeight)};
      if (!ValidDisplayMode(current)) continue;
      if (!ValidDisplayMode(attached) ||
          (adapter.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE)) {
        attached = current;
        if (device_name) *device_name = adapter.DeviceName;
      }
      if (adapter.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) break;
    }
  }
  return attached;
}

bool RestoreAttachedPhysicalDisplayModes(std::string* error) {
  if (GetSystemMetrics(SM_REMOTESESSION) || CountUsbmmiddMonitors() != 0) {
    SetError(error, "physical_display_topology_not_ready");
    return false;
  }
  bool queried = false;
  const auto displays = ActivePhysicalDisplays(&queried);
  if (displays.empty()) {
    SetError(error, "physical_display_not_ready");
    return false;
  }
  bool restored = true;
  for (const auto& display : displays) {
    // One source mode affects every cloned target. Do not force a native 4K
    // mode onto another real/third-party screen sharing a 1080p clone source.
    if (display.cloned) {
      LOG_INFO("Physical display '{}': keeping the shared clone mode", Narrow(display.device));
      continue;
    }
    DISPLAYCONFIG_TARGET_PREFERRED_MODE preferred{};
    preferred.header = {DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_PREFERRED_MODE,
        sizeof(preferred), display.target.adapterId, display.target.id};
    const LONG preferred_error = DisplayConfigGetDeviceInfo(&preferred.header);
    DEVMODEW mode{};
    mode.dmSize = sizeof(mode);
    if (preferred_error != ERROR_SUCCESS ||
        !ValidDisplayMode({static_cast<int>(preferred.width), static_cast<int>(preferred.height)}) ||
        !EnumDisplaySettingsExW(display.device.c_str(), ENUM_CURRENT_SETTINGS, &mode, 0)) {
      SetError(error, "physical_display_preferred_mode_unavailable:" + std::to_string(preferred_error));
      restored = false;
      continue;
    }
    DWORD width = preferred.width, height = preferred.height;
    if (mode.dmDisplayOrientation == DMDO_90 || mode.dmDisplayOrientation == DMDO_270)
      std::swap(width, height);
    if (mode.dmPelsWidth == width && mode.dmPelsHeight == height) continue;
    const DWORD old_width = mode.dmPelsWidth, old_height = mode.dmPelsHeight;
    mode.dmPelsWidth = width;
    mode.dmPelsHeight = height;
    // Do not reuse the phantom's timing, change the primary screen/position,
    // or write this temporary recovery into the user's persistent settings.
    mode.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL | DM_DISPLAYORIENTATION;
    LONG result = ChangeDisplaySettingsExW(display.device.c_str(), &mode, nullptr, CDS_TEST, nullptr);
    if (result == DISP_CHANGE_SUCCESSFUL) {
      // Display numbers may be recycled during hotplug. Validate the target
      // identity again after CDS_TEST before changing this source's mode.
      const auto current = ActivePhysicalDisplays(&queried);
      const bool same_target = std::any_of(current.begin(), current.end(),
          [&](const PhysicalDisplayTarget& target) {
            return !target.cloned && target.device == display.device &&
                target.monitor_path == display.monitor_path &&
                target.target.id == display.target.id &&
                target.target.adapterId.LowPart == display.target.adapterId.LowPart &&
                target.target.adapterId.HighPart == display.target.adapterId.HighPart;
          });
      if (!same_target || CountUsbmmiddMonitors() != 0) {
        SetError(error, "physical_display_changed_during_restore");
        restored = false;
        continue;
      }
      result = ChangeDisplaySettingsExW(display.device.c_str(), &mode, nullptr, 0, nullptr);
    }
    if (result != DISP_CHANGE_SUCCESSFUL) {
      SetError(error, "physical_display_mode_change_failed:" + std::to_string(result));
      restored = false;
      continue;
    }
    DEVMODEW applied{};
    applied.dmSize = sizeof(applied);
    if (!EnumDisplaySettingsExW(display.device.c_str(), ENUM_CURRENT_SETTINGS, &applied, 0) ||
        applied.dmPelsWidth != width || applied.dmPelsHeight != height) {
      SetError(error, "physical_display_mode_not_applied");
      restored = false;
      continue;
    }
    LOG_INFO("Physical display '{}' restored from {}x{} to preferred {}x{}",
             Narrow(display.device), old_width, old_height, width, height);
  }
  return restored;
}

VirtualDisplayMode ResolveVirtualDisplayMode(bool remember_attached) {
  std::lock_guard lock(remembered_mode_mutex);
  RememberedDisplayMode saved = last_observed_mode;
  for (HKEY root : {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER}) {
    const auto record = ReadRememberedMode(root);
    if (ValidDisplayMode(record.mode) &&
        (!ValidDisplayMode(saved.mode) || record.observed_at > saved.observed_at))
      saved = record;
  }
  // A reattached physical screen may temporarily clone the fallback monitor.
  // Do not let that temporary desktop mode replace the original observation.
  const auto attached = remember_attached && CountUsbmmiddMonitors() == 0
                            ? QueryAttachedPhysicalDisplayMode()
                            : VirtualDisplayMode{};
  if (ValidDisplayMode(attached)) {
    if (attached != saved.mode) {
      FILETIME now{};
      GetSystemTimeAsFileTime(&now);
      saved = {attached, (static_cast<ULONGLONG>(now.dwHighDateTime) << 32) |
                             now.dwLowDateTime};
      LOG_INFO("Remembered attached display mode: {}x{}", attached.width,
               attached.height);
    }
    // Also propagate a record first observed by another process/hive. Avoid
    // repeated writes on the display probe's steady-state path.
    for (HKEY root : {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE}) {
      const auto record = ReadRememberedMode(root);
      if (record.mode != saved.mode || record.observed_at != saved.observed_at)
        SaveRememberedMode(root, saved);
    }
  }
  last_observed_mode = saved;  // Still usable when neither hive is writable.
  return ValidDisplayMode(saved.mode) ? saved.mode : kDefaultVirtualDisplayMode;
}

UsbmmiddPackage LocateUsbmmiddPackage() {
  UsbmmiddPackage package;
  const std::filesystem::path base = CurrentExecutableDirectory();
  if (base.empty()) return package;
  std::error_code ignored;
  for (const wchar_t* relative : kUsbmmiddPackageDirectories) {
    const std::filesystem::path directory = base / relative;
    const std::filesystem::path installer = directory / kUsbmmiddInstallerName;
    if (!std::filesystem::is_regular_file(installer, ignored)) continue;
    package.directory = directory;
    package.installer = installer;
    const std::filesystem::path inf = directory / kUsbmmiddInfName;
    if (std::filesystem::is_regular_file(inf, ignored)) package.inf = inf;
    break;
  }
  return package;
}

int CountUsbmmiddMonitors() {
  int count = 0;
  for (const auto& adapter : EnumerateUsbmmiddAdapters()) {
    if (adapter.attached_to_desktop) ++count;
  }
  return count;
}

std::wstring FindUsbmmiddDisplayDeviceName() {
  for (const auto& adapter : EnumerateUsbmmiddAdapters()) {
    if (adapter.attached_to_desktop) return adapter.device_name;
  }
  return {};
}

bool IsUsbmmiddDisplayDevice(const std::wstring& device_name) {
  for (const auto& adapter : EnumerateUsbmmiddAdapters()) {
    if (adapter.attached_to_desktop &&
        _wcsicmp(adapter.device_name.c_str(), device_name.c_str()) == 0)
      return true;
  }
  return false;
}

bool IsUsbmmiddDriverInstalled() {
  const HDEVINFO device_info = SetupDiGetClassDevsW(
      &GUID_DEVCLASS_DISPLAY, nullptr, nullptr, DIGCF_PRESENT);
  if (device_info == INVALID_HANDLE_VALUE) {
    // Fall back to the adapter list; it misses an installed-but-idle driver.
    return !EnumerateUsbmmiddAdapters().empty();
  }
  bool installed = false;
  SP_DEVINFO_DATA device_data{};
  device_data.cbSize = sizeof(device_data);
  for (DWORD index = 0;
       !installed && SetupDiEnumDeviceInfo(device_info, index, &device_data);
       ++index) {
    installed = DeviceHasUsbmmiddHardwareId(device_info, &device_data);
  }
  SetupDiDestroyDeviceInfoList(device_info);
  return installed || !EnumerateUsbmmiddAdapters().empty();
}

UsbmmiddStatus QueryUsbmmiddStatus() {
  UsbmmiddStatus status;
  const UsbmmiddPackage package = LocateUsbmmiddPackage();
  status.package_available = package.Available();
  status.package_directory = Narrow(package.directory.wstring());
  status.driver_installed = IsUsbmmiddDriverInstalled();
  status.plugged_monitors = CountUsbmmiddMonitors();
  return status;
}

bool IsUsbmmiddProvisioningAvailable() {
  if (GetSystemMetrics(SM_REMOTESESSION) != 0) return false;
  if (!LocateUsbmmiddPackage().Available()) return false;
  return HasUsbmmiddAdminPrivileges() || IsSessionHelperPipePresent();
}

std::vector<VirtualDisplayMode> GetAdvertisedUsbmmiddModes() {
  if (!IsUsbmmiddProvisioningAvailable()) return {};
  const std::wstring attached = FindUsbmmiddDisplayDeviceName();
  if (!attached.empty()) {
    auto modes = EnumerateModes(attached);
    if (!modes.empty()) return modes;
  }
  if (IsUsbmmiddDriverInstalled() && !IsUsbmmiddInstalledByCrossDesk()) {
    auto configured = ReadConfiguredUsbmmiddModes();
    if (!configured.empty()) return configured;
  }
  return std::vector<VirtualDisplayMode>(
      std::begin(kDefaultUsbmmiddSupportedModes),
      std::end(kDefaultUsbmmiddSupportedModes));
}

DisplayTopologySnapshot CaptureDisplayTopology() {
  DisplayTopologySnapshot snapshot;
  for (int attempt = 0; attempt < 4; ++attempt) {
    UINT32 path_count = 0;
    UINT32 mode_count = 0;
    if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &path_count,
                                    &mode_count) != ERROR_SUCCESS) {
      break;
    }
    std::vector<DISPLAYCONFIG_PATH_INFO> paths((std::max)(path_count, 1u));
    std::vector<DISPLAYCONFIG_MODE_INFO> modes((std::max)(mode_count, 1u));
    const LONG status = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &path_count,
                                           paths.data(), &mode_count,
                                           modes.data(), nullptr);
    if (status == ERROR_INSUFFICIENT_BUFFER) continue;
    if (status != ERROR_SUCCESS) break;
    paths.resize(path_count);
    modes.resize(mode_count);
    snapshot.paths = std::move(paths);
    snapshot.modes = std::move(modes);
    return snapshot;
  }
  return {};
}

bool SwitchTopologyToVirtualDisplay(const std::wstring& replaced_device,
                                    std::string* error) {
  if (!WaitUntil(3000, [] { return !FindUsbmmiddDisplayDeviceName().empty(); })) {
    SetError(error, "usbmmidd_monitor_not_attached");
    return false;
  }
  const DisplayTopologySnapshot current = CaptureDisplayTopology();
  if (!current.Valid()) {
    SetError(error, "display_topology_query_failed");
    return false;
  }
  std::vector<DISPLAYCONFIG_PATH_INFO> kept_paths;
  bool has_virtual = false;
  bool has_replaced = false;
  for (const auto& path : current.paths) {
    if (!(path.flags & DISPLAYCONFIG_PATH_ACTIVE)) continue;
    const std::wstring source_name = GetPathSourceGdiDeviceName(path);
    const bool is_virtual = IsUsbmmiddTopologyPath(path, source_name);
    const bool is_replaced =
        !is_virtual && !replaced_device.empty() &&
        _wcsicmp(source_name.c_str(), replaced_device.c_str()) == 0;
    if (is_virtual) has_virtual = true;
    if (is_replaced) {
      has_replaced = true;
      continue;
    }
    DISPLAYCONFIG_PATH_INFO cleaned = path;
    cleaned.flags = DISPLAYCONFIG_PATH_ACTIVE;
    cleaned.sourceInfo.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
    cleaned.targetInfo.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
    cleaned.sourceInfo.statusFlags = 0;
    cleaned.targetInfo.statusFlags = 0;
    kept_paths.push_back(cleaned);
  }
  if (!has_virtual) {
    SetError(error, "usbmmidd_topology_path_missing");
    return false;
  }
  if (!has_replaced) return true;
  const LONG applied = SetDisplayConfig(
      static_cast<UINT32>(kept_paths.size()), kept_paths.data(), 0, nullptr,
      SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES);
  if (applied == ERROR_SUCCESS) {
    LOG_INFO("usbmmidd: detached '{}' and switched display topology to virtual display",
             Narrow(replaced_device));
    return true;
  }
  LOG_WARN("usbmmidd: detach of '{}' failed (error={}); falling back to extend topology",
           Narrow(replaced_device), applied);
  const LONG extended =
      SetDisplayConfig(0, nullptr, 0, nullptr, SDC_TOPOLOGY_EXTEND | SDC_APPLY);
  if (extended == ERROR_SUCCESS) return true;
  SetError(error, "usbmmidd_topology_switch_failed:" + std::to_string(applied) +
                      ":" + std::to_string(extended));
  return false;
}

bool RestoreDisplayTopology(const DisplayTopologySnapshot& snapshot,
                            const std::wstring& origin_device,
                            std::string* error) {
  WaitUntil(2000, [] { return CountUsbmmiddMonitors() == 0; });
  const auto current = CaptureDisplayTopology();
  const bool origin_already_active =
      origin_device.empty() ? current.Valid()
                            : DeviceHasCurrentSettings(origin_device);
  if (origin_already_active &&
      (!snapshot.Valid() || current.paths.size() >= snapshot.paths.size())) {
    return true;
  }
  if (!snapshot.Valid()) {
    if (origin_already_active) return true;
    SetError(error, "display_topology_snapshot_missing");
    return false;
  }
  auto paths = snapshot.paths;
  auto modes = snapshot.modes;
  LONG restored = SetDisplayConfig(
      static_cast<UINT32>(paths.size()), paths.data(),
      static_cast<UINT32>(modes.size()), modes.data(),
      SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES);
  if (restored != ERROR_SUCCESS) {
    for (auto& path : paths) {
      path.flags = DISPLAYCONFIG_PATH_ACTIVE;
      path.sourceInfo.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
      path.targetInfo.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
      path.sourceInfo.statusFlags = 0;
      path.targetInfo.statusFlags = 0;
    }
    restored = SetDisplayConfig(
        static_cast<UINT32>(paths.size()), paths.data(), 0, nullptr,
        SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES);
  }
  if (restored != ERROR_SUCCESS) {
    SetError(error,
             "display_topology_restore_failed:" + std::to_string(restored));
    return false;
  }
  WaitUntil(2000, [&] {
    return origin_device.empty() ? CaptureDisplayTopology().Valid()
                                 : DeviceHasCurrentSettings(origin_device);
  });
  LOG_INFO("usbmmidd: restored display topology for '{}'", Narrow(origin_device));
  return true;
}

bool InstallUsbmmiddDriver(const UsbmmiddPackage& package, std::string* error) {
  if (IsUsbmmiddDriverInstalled()) return true;
  if (package.inf.empty()) {
    SetError(error, "usbmmidd_inf_missing");
    return false;
  }
  LOG_INFO("usbmmidd: installing driver from '{}'",
           Narrow(package.directory.wstring()));
  const std::wstring arguments = L"install \"" + package.inf.wstring() +
                                 L"\" " + kUsbmmiddHardwareId;
  if (!RunUsbmmiddInstaller(package, arguments, kDriverInstallTimeoutMs,
                            error)) {
    return false;
  }
  if (!WaitUntil(5000, IsUsbmmiddDriverInstalled)) {
    SetError(error, "usbmmidd_driver_not_present_after_install");
    return false;
  }
  MarkUsbmmiddDriverInstalledByCrossDesk();
  return true;
}

bool PlugUsbmmiddMonitor(const UsbmmiddPackage& package, DWORD timeout_ms,
                         std::string* error) {
  const int before = CountUsbmmiddMonitors();
  if (before >= kUsbmmiddMaxMonitors) {
    SetError(error, "usbmmidd_monitor_limit");
    return false;
  }
  if (!RunUsbmmiddInstaller(package, L"enableidd 1",
                            kInstallerCommandTimeoutMs, error)) {
    return false;
  }
  if (!WaitUntil(timeout_ms,
                 [before] { return CountUsbmmiddMonitors() > before; })) {
    SetError(error, "usbmmidd_monitor_not_attached");
    return false;
  }
  return true;
}

bool UnplugUsbmmiddMonitor(const UsbmmiddPackage& package, DWORD timeout_ms,
                           std::string* error) {
  const int before = CountUsbmmiddMonitors();
  if (before == 0) return true;
  if (!RunUsbmmiddInstaller(package, L"enableidd 0",
                            kInstallerCommandTimeoutMs, error)) {
    return false;
  }
  if (!WaitUntil(timeout_ms,
                 [before] { return CountUsbmmiddMonitors() < before; })) {
    SetError(error, "usbmmidd_monitor_still_attached");
    return false;
  }
  return true;
}

bool ApplyUsbmmiddDisplayMode(VirtualDisplayMode requested,
                              std::string* error, bool allow_with_physical) {
  std::wstring device;
  for (const auto& adapter : EnumerateUsbmmiddAdapters()) {
    if (adapter.attached_to_desktop) {
      device = adapter.device_name;
      break;
    }
  }
  if (device.empty()) {
    SetError(error, "usbmmidd_monitor_not_attached");
    return false;
  }
  // Recheck immediately before changing a mode: a physical monitor can return
  // while the driver is being installed/plugged. A cloned topology could resize
  // that monitor too; the capture owner will retire its fallback instead.
  if (!allow_with_physical &&
      ValidDisplayMode(QueryAttachedPhysicalDisplayMode())) {
    SetError(error, "physical_display_present");
    return false;
  }
  VirtualDisplayMode chosen;
  if (!ChooseVirtualDisplayMode(EnumerateModes(device), requested, &chosen)) {
    SetError(error, "usbmmidd_no_display_modes");
    return false;
  }
  DEVMODEW current{};
  current.dmSize = sizeof(current);
  if (EnumDisplaySettingsExW(device.c_str(), ENUM_CURRENT_SETTINGS, &current,
                             0) &&
      static_cast<int>(current.dmPelsWidth) == chosen.width &&
      static_cast<int>(current.dmPelsHeight) == chosen.height) {
    return true;
  }
  DEVMODEW mode{};
  mode.dmSize = sizeof(mode);
  mode.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL;
  mode.dmPelsWidth = static_cast<DWORD>(chosen.width);
  mode.dmPelsHeight = static_cast<DWORD>(chosen.height);
  mode.dmBitsPerPel = 32;
  const LONG result = ChangeDisplaySettingsExW(device.c_str(), &mode, nullptr,
                                               0, nullptr);
  if (result != DISP_CHANGE_SUCCESSFUL) {
    SetError(error, "usbmmidd_mode_change_failed:" + std::to_string(result));
    return false;
  }
  LOG_INFO("usbmmidd: display '{}' set to {}x{} (requested {}x{})",
           Narrow(device), chosen.width, chosen.height, requested.width,
           requested.height);
  return true;
}

bool ProvisionUsbmmiddDisplay(VirtualDisplayMode mode, int* plugged,
                              std::string* error, bool allow_with_physical) {
  if (plugged != nullptr) *plugged = 0;
  const UsbmmiddPackage package = LocateUsbmmiddPackage();
  if (!package.Available()) {
    SetError(error, "usbmmidd_package_missing");
    return false;
  }
  if (!InstallUsbmmiddDriver(package, error)) return false;
  ConfigureUsbmmiddMonitorModes(package);
  if (CountUsbmmiddMonitors() == 0) {
    if (!PlugUsbmmiddMonitor(package, 10 * 1000, error)) return false;
    if (plugged != nullptr) *plugged = 1;
  }
  std::string mode_error;
  if (!ApplyUsbmmiddDisplayMode(mode, &mode_error, allow_with_physical)) {
    LOG_WARN("usbmmidd: keeping the driver default mode, error={}", mode_error);
  }
  return true;
}

bool ReleaseUsbmmiddDisplays(int count, std::string* error) {
  const int to_unplug = (std::min)(count, CountUsbmmiddMonitors());
  if (to_unplug <= 0) return true;
  const UsbmmiddPackage package = LocateUsbmmiddPackage();
  if (!package.Available()) {
    SetError(error, "usbmmidd_package_missing");
    return false;
  }
  for (int index = 0; index < to_unplug; ++index) {
    if (!UnplugUsbmmiddMonitor(package, 10 * 1000, error)) return false;
  }
  return true;
}

}  // namespace crossdesk
