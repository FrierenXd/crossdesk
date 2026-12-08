#ifndef _CAPTURE_POLL_POLICY_H_
#define _CAPTURE_POLL_POLICY_H_

#include <chrono>

namespace crossdesk {

// Schedules DXGI capture waits so active desktop motion stays paced to the
// target frame rate while idle/timeout polls wake within 1-2 ms instead of
// sleeping a full frame interval before noticing the next desktop present.
class CapturePollPolicy {
 public:
  using Clock = std::chrono::steady_clock;
  using TimePoint = Clock::time_point;

  static constexpr auto kActiveIdlePollInterval = std::chrono::milliseconds(1);
  static constexpr auto kDeepIdlePollInterval = std::chrono::milliseconds(2);
  static constexpr auto kDeepIdleThreshold = std::chrono::milliseconds(200);

  enum class WaitMode {
    none,
    pace_frame,
    poll_idle,
  };

  struct WaitDecision {
    WaitMode mode = WaitMode::none;
    std::chrono::nanoseconds idle_sleep{0};
  };

  void Reset() {
    last_presented_at_ = {};
    idle_since_ = {};
    pace_next_ = false;
    poll_next_ = false;
    pending_readback_ = false;
  }

  void NoteFramePresented(TimePoint now) {
    last_presented_at_ = now;
    idle_since_ = {};
    pace_next_ = true;
    poll_next_ = false;
    pending_readback_ = false;
  }

  void NoteIdlePoll(TimePoint now, bool pending_readback) {
    if (idle_since_ == TimePoint{}) idle_since_ = now;
    pace_next_ = false;
    poll_next_ = true;
    pending_readback_ = pending_readback;
  }

  WaitDecision NextWait(TimePoint now) const {
    if (pace_next_ && last_presented_at_ != TimePoint{}) {
      return {WaitMode::pace_frame, std::chrono::nanoseconds(0)};
    }
    if (poll_next_) {
      const bool deep_idle =
          !pending_readback_ && idle_since_ != TimePoint{} &&
          now >= idle_since_ && now - idle_since_ >= kDeepIdleThreshold;
      return {WaitMode::poll_idle,
              deep_idle ? kDeepIdlePollInterval : kActiveIdlePollInterval};
    }
    return {WaitMode::none, std::chrono::nanoseconds(0)};
  }

  TimePoint LastPresentedAt() const { return last_presented_at_; }

 private:
  TimePoint last_presented_at_{};
  TimePoint idle_since_{};
  bool pace_next_ = false;
  bool poll_next_ = false;
  bool pending_readback_ = false;
};

}  // namespace crossdesk

#endif
