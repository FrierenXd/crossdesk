#ifndef _MOUSE_MOVE_COALESCER_H_
#define _MOUSE_MOVE_COALESCER_H_

#include <remote_action.h>

#include <algorithm>
#include <chrono>
#include <optional>

namespace crossdesk {

// Coalesces high-frequency pointer moves (e.g., 250-1000 Hz gaming mice or
// 120 Hz trackpads) to avoid flooding the unreliable data channel on higher
// RTT / relayed links while keeping zero added latency on the first move.
class MouseMoveCoalescer {
 public:
  using Clock = std::chrono::steady_clock;
  using TimePoint = Clock::time_point;
  static constexpr auto kDefaultMinInterval = std::chrono::milliseconds(8);

  explicit MouseMoveCoalescer(
      std::chrono::milliseconds min_interval = kDefaultMinInterval)
      : min_interval_(min_interval) {}

  // Returns an action to send immediately if the cadence window allows it.
  // Otherwise coalesces the latest position/delta and reports the remaining
  // delay before Flush() should be invoked.
  std::optional<RemoteAction> Submit(const RemoteAction& action, TimePoint now,
                                     std::chrono::milliseconds* flush_delay) {
    if (flush_delay) *flush_delay = std::chrono::milliseconds(0);
    if (!last_sent_at_ || now < *last_sent_at_ ||
        now - *last_sent_at_ >= min_interval_) {
      RemoteAction to_send = action;
      if (pending_ && pending_->m.relative && action.m.relative) {
        to_send.m.dx += pending_->m.dx;
        to_send.m.dy += pending_->m.dy;
      }
      pending_.reset();
      last_sent_at_ = now;
      return to_send;
    }

    if (pending_ && pending_->m.relative && action.m.relative) {
      pending_->m.dx += action.m.dx;
      pending_->m.dy += action.m.dy;
      pending_->m.x = action.m.x;
      pending_->m.y = action.m.y;
    } else {
      pending_ = action;
    }

    if (flush_delay) {
      const auto elapsed = now - *last_sent_at_;
      const auto remaining = min_interval_ - elapsed;
      const auto ms =
          std::chrono::duration_cast<std::chrono::milliseconds>(remaining)
              .count();
      *flush_delay = std::chrono::milliseconds(std::max<int64_t>(1, ms));
    }
    return std::nullopt;
  }

  std::optional<RemoteAction> Flush(TimePoint now) {
    if (!pending_) return std::nullopt;
    RemoteAction to_send = *pending_;
    pending_.reset();
    last_sent_at_ = now;
    return to_send;
  }

  // Called before a button press/release or scroll event, which already carries
  // the latest absolute pointer coordinates. Relative pending deltas are
  // returned to be sent first; stale absolute hovers are discarded.
  std::optional<RemoteAction> TakePendingBeforeNonMove(TimePoint now) {
    if (!pending_) return std::nullopt;
    if (pending_->m.relative) {
      RemoteAction to_send = *pending_;
      pending_.reset();
      last_sent_at_ = now;
      return to_send;
    }
    pending_.reset();
    return std::nullopt;
  }

  bool HasPending() const { return pending_.has_value(); }

  void Reset() {
    pending_.reset();
    last_sent_at_.reset();
  }

 private:
  std::chrono::milliseconds min_interval_;
  std::optional<TimePoint> last_sent_at_;
  std::optional<RemoteAction> pending_;
};

}  // namespace crossdesk

#endif
