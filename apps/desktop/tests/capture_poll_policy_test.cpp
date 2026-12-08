#include <chrono>
#include <iostream>

#include "capture_poll_policy.h"

namespace {

using namespace std::chrono_literals;
using crossdesk::CapturePollPolicy;

bool Expect(bool condition, const char* message) {
  if (condition) return true;
  std::cerr << "FAIL: " << message << '\n';
  return false;
}

}  // namespace

int main() {
  bool ok = true;
  const auto t0 = CapturePollPolicy::Clock::now();

  // 1. Fresh policy starts with no wait.
  {
    CapturePollPolicy policy;
    const auto decision = policy.NextWait(t0);
    ok &= Expect(decision.mode == CapturePollPolicy::WaitMode::none,
                 "initial policy should not wait");
  }

  // 2. Presented desktop frame paces to target FPS; idle timeout switches to 1 ms polling.
  {
    CapturePollPolicy policy;
    policy.NoteFramePresented(t0);
    auto d1 = policy.NextWait(t0 + 1ms);
    ok &= Expect(d1.mode == CapturePollPolicy::WaitMode::pace_frame &&
                     policy.LastPresentedAt() == t0,
                 "presented frame should pace next iteration to target FPS");

    policy.NoteIdlePoll(t0 + 16ms, false);
    auto d2 = policy.NextWait(t0 + 16ms);
    ok &= Expect(d2.mode == CapturePollPolicy::WaitMode::poll_idle &&
                     d2.idle_sleep == CapturePollPolicy::kActiveIdlePollInterval,
                 "recent idle timeout should poll every 1 ms");

    // After sustained idle without pending readback, relax to 2 ms polling.
    auto d3 = policy.NextWait(t0 + 250ms);
    ok &= Expect(d3.mode == CapturePollPolicy::WaitMode::poll_idle &&
                     d3.idle_sleep == CapturePollPolicy::kDeepIdlePollInterval,
                 "sustained idle should relax to 2 ms polling");

    // Pending GPU readback must stay on fast 1 ms polling regardless of idle age.
    policy.NoteIdlePoll(t0 + 260ms, true);
    auto d4 = policy.NextWait(t0 + 260ms);
    ok &= Expect(d4.mode == CapturePollPolicy::WaitMode::poll_idle &&
                     d4.idle_sleep == CapturePollPolicy::kActiveIdlePollInterval,
                 "pending readback must keep 1 ms poll cadence");

    // Next presented frame immediately resumes frame-rate pacing and clears idle age.
    policy.NoteFramePresented(t0 + 261ms);
    auto d5 = policy.NextWait(t0 + 262ms);
    ok &= Expect(d5.mode == CapturePollPolicy::WaitMode::pace_frame &&
                     policy.LastPresentedAt() == t0 + 261ms,
                 "new desktop present should resume target FPS pacing");
  }

  // 3. Reset clears pacing and idle state (e.g. pause or duplication rebuild).
  {
    CapturePollPolicy policy;
    policy.NoteFramePresented(t0);
    policy.NoteIdlePoll(t0 + 50ms, false);
    policy.Reset();
    const auto d = policy.NextWait(t0 + 500ms);
    ok &= Expect(d.mode == CapturePollPolicy::WaitMode::none &&
                     policy.LastPresentedAt() == CapturePollPolicy::TimePoint{},
                 "reset should clear all wait state");
  }

  return ok ? 0 : 1;
}
