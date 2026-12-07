#include <cstdlib>
#include <iostream>
#include <vector>

#include <display_resolution.h>
#include "gui/runtime/display_resolution_state.h"
#include "platform/windows/virtual_display/usbmmidd_policy.h"

int main() {
  const auto expect = [](bool value, const char* message) {
    if (!value) {
      std::cerr << message << '\n';
      std::exit(1);
    }
  };

  // Plug command serialization & backwards-compatible parsing.
  {
    const auto normal =
        crossdesk::BuildVirtualDisplayPlugCommand({1920, 1080});
    expect(normal == "virtual-display-plug:1920x1080",
           "normal plug command format mismatch");
    crossdesk::VirtualDisplayMode mode;
    bool force = true;
    expect(crossdesk::ParseVirtualDisplayPlugCommand(normal, &mode, &force),
           "normal plug command should parse");
    expect(mode == crossdesk::VirtualDisplayMode{1920, 1080} && !force,
           "normal plug command should not set force");

    const auto forced =
        crossdesk::BuildVirtualDisplayPlugCommand({2560, 1440}, true);
    expect(forced == "virtual-display-plug:2560x1440:force",
           "forced plug command format mismatch");
    expect(crossdesk::ParseVirtualDisplayPlugCommand(forced, &mode, &force),
           "forced plug command should parse");
    expect(mode == crossdesk::VirtualDisplayMode{2560, 1440} && force,
           "forced plug command should set force");

    expect(!crossdesk::ParseVirtualDisplayPlugCommand(
               "virtual-display-plug:1920x1080:other", &mode, &force),
           "unknown suffix must be rejected");
  }

  // Registry monitor mode string parsing.
  {
    crossdesk::VirtualDisplayMode parsed;
    expect(crossdesk::ParseVirtualDisplayModeString(L"2560,1600", &parsed),
           "valid monitor mode string should parse");
    expect(parsed == crossdesk::VirtualDisplayMode{2560, 1600},
           "parsed monitor mode mismatch");
    expect(!crossdesk::ParseVirtualDisplayModeString(L"1920x1080", &parsed),
           "x separator must not parse as registry comma format");
    expect(!crossdesk::ParseVirtualDisplayModeString(L"0,1080", &parsed),
           "zero width must be rejected");
  }

  // Default virtual display modes count & alignment.
  {
    constexpr size_t count =
        sizeof(crossdesk::kDefaultUsbmmiddSupportedModes) /
        sizeof(crossdesk::kDefaultUsbmmiddSupportedModes[0]);
    expect(count == 10, "usbmmidd supports up to 10 configured modes");
    for (size_t i = 0; i < count; ++i) {
      const auto m = crossdesk::kDefaultUsbmmiddSupportedModes[i];
      expect(m.width > 0 && m.height > 0 && m.width % 16 == 0,
             "default virtual modes must be valid and 16-pixel aligned");
    }
  }

  // Resolution merging: deduplication, descending order, invalid filtering.
  {
    const std::vector<crossdesk::DisplayResolution> native = {
        {1280, 1024}, {1024, 768}, {800, 600}};
    const std::vector<crossdesk::DisplayResolution> virt = {
        {3840, 2160}, {1920, 1080}, {1024, 768}, {0, 0}};
    const auto merged = crossdesk::MergeDisplayResolutions(native, virt);
    expect(merged.size() == 5, "merged list should deduplicate and drop invalid");
    expect(merged[0] == crossdesk::DisplayResolution{3840, 2160}, "first 4K");
    expect(merged[1] == crossdesk::DisplayResolution{1920, 1080}, "second 1080p");
    expect(merged[2] == crossdesk::DisplayResolution{1280, 1024}, "third 1280x1024");
    expect(merged[3] == crossdesk::DisplayResolution{1024, 768}, "fourth 1024x768");
    expect(merged[4] == crossdesk::DisplayResolution{800, 600}, "fifth 800x600");
  }

  // DisplayResolutionState timeout window (45s for first-time driver install).
  {
    crossdesk::DisplayResolutionState state;
    crossdesk::DisplayResolutionInfo info;
    info.display_id = 0;
    info.display_key = "\\\\.\\DISPLAY1|headless";
    info.current = {1280, 1024};
    info.modes = {{1920, 1080}, {1280, 1024}};
    state.displays = {info};

    expect(state.Begin({0, info.display_key, {1920, 1080}}, 1000),
           "Begin should accept virtual resolution in merged modes");
    state.Expire(11000);
    expect(state.pending && !state.failed,
           "10s elapsed must not prematurely time out virtual display install");
    state.Expire(45999);
    expect(state.pending && !state.failed,
           "just under 45s must remain pending");
    state.Expire(46000);
    expect(!state.pending && state.failed,
           "45s elapsed must expire pending request");
  }

  std::cout << "Virtual display resolution policy checks passed\n";
  return 0;
}
