#include <chrono>
#include <cmath>
#include <iostream>

#include <remote_action.h>

#include "features/input/mouse_move_coalescer.h"
#include "runtime/cursor_presentation.h"

namespace {

using namespace std::chrono_literals;

bool Expect(bool condition, const char* message) {
  if (condition) return true;
  std::cerr << "FAIL: " << message << '\n';
  return false;
}

crossdesk::RemoteAction MakeAbsMove(float x, float y) {
  crossdesk::RemoteAction action{};
  action.type = crossdesk::ControlType::mouse;
  action.m.flag = crossdesk::MouseFlag::move;
  action.m.x = x;
  action.m.y = y;
  action.m.relative = false;
  return action;
}

crossdesk::RemoteAction MakeRelMove(float dx, float dy) {
  crossdesk::RemoteAction action{};
  action.type = crossdesk::ControlType::mouse;
  action.m.flag = crossdesk::MouseFlag::move;
  action.m.dx = dx;
  action.m.dy = dy;
  action.m.relative = true;
  return action;
}

}  // namespace

int main() {
  bool ok = true;

  // 1. Embedded cursor mode keeps a zero-latency local cursor with synced shape.
  {
    crossdesk::CursorPresentation presentation;
    crossdesk::CursorState state{};
    state.render_mode = crossdesk::CursorRenderMode::embedded;
    state.visible = false;
    state.shape = crossdesk::RemoteCursorShape::text;
    presentation.Observe(state, 100);
    ok &= Expect(presentation.Resolve(110, crossdesk::HostPlatform::Windows) ==
                     crossdesk::RemoteCursorShape::text,
                 "embedded cursor should display synced remote shape locally");

    // Legacy/older hosts sending embedded + shape=none fall back to last visible shape.
    state.shape = crossdesk::RemoteCursorShape::none;
    presentation.Observe(state, 200);
    ok &= Expect(presentation.Resolve(210, crossdesk::HostPlatform::Windows) ==
                     crossdesk::RemoteCursorShape::text,
                 "embedded cursor without shape should keep last visible shape");
  }

  // 2. First embedded packet with shape=none defaults to arrow (never hidden).
  {
    crossdesk::CursorPresentation presentation;
    crossdesk::CursorState state{};
    state.render_mode = crossdesk::CursorRenderMode::embedded;
    state.visible = false;
    state.shape = crossdesk::RemoteCursorShape::none;
    presentation.Observe(state, 100);
    ok &= Expect(presentation.Resolve(105, crossdesk::HostPlatform::Windows) ==
                     crossdesk::RemoteCursorShape::default_cursor,
                 "initial embedded cursor without shape should default to arrow");
  }

  // 3. Explicit remote hidden mode (e.g. fullscreen game) still hides local cursor.
  {
    crossdesk::CursorPresentation presentation;
    crossdesk::CursorState state{};
    state.render_mode = crossdesk::CursorRenderMode::hidden;
    state.hidden_reason = crossdesk::CursorHiddenReason::system_hidden;
    state.visible = false;
    state.shape = crossdesk::RemoteCursorShape::none;
    presentation.Observe(state, 100);
    ok &= Expect(presentation.Resolve(110, crossdesk::HostPlatform::Windows) ==
                     crossdesk::RemoteCursorShape::none,
                 "explicit hidden cursor should stay hidden on Windows");
  }

  // 4. MouseMoveCoalescer: zero latency on first move, coalesces burst, flushes latest.
  {
    crossdesk::MouseMoveCoalescer coalescer(8ms);
    const auto t0 = crossdesk::MouseMoveCoalescer::Clock::now();
    std::chrono::milliseconds delay{0};

    auto first = coalescer.Submit(MakeAbsMove(0.1f, 0.2f), t0, &delay);
    ok &= Expect(first.has_value() && std::abs(first->m.x - 0.1f) < 1e-6f &&
                     delay == 0ms,
                 "first move must send immediately with 0ms delay");

    auto second = coalescer.Submit(MakeAbsMove(0.3f, 0.4f), t0 + 2ms, &delay);
    ok &= Expect(!second.has_value() && delay == 6ms && coalescer.HasPending(),
                 "burst move within window should coalesce with remaining delay");

    auto third = coalescer.Submit(MakeAbsMove(0.5f, 0.6f), t0 + 5ms, &delay);
    ok &= Expect(!third.has_value() && delay == 3ms,
                 "newer burst move should replace older pending position");

    auto flushed = coalescer.Flush(t0 + 8ms);
    ok &= Expect(flushed.has_value() && std::abs(flushed->m.x - 0.5f) < 1e-6f &&
                     std::abs(flushed->m.y - 0.6f) < 1e-6f &&
                     !coalescer.HasPending(),
                 "flush should emit latest coalesced absolute position");

    // Click/scroll discards stale pending absolute hover.
    ok &= Expect(!coalescer.Submit(MakeAbsMove(0.7f, 0.8f), t0 + 10ms, &delay)
                      .has_value(),
                 "move after flush within window should coalesce");
    auto before_click = coalescer.TakePendingBeforeNonMove(t0 + 11ms);
    ok &= Expect(!before_click.has_value() && !coalescer.HasPending(),
                 "absolute pending hover should be discarded before click");
  }

  // 5. MouseMoveCoalescer sums relative deltas without dropping motion.
  {
    crossdesk::MouseMoveCoalescer coalescer(8ms);
    const auto t0 = crossdesk::MouseMoveCoalescer::Clock::now();
    std::chrono::milliseconds delay{0};

    ok &= Expect(coalescer.Submit(MakeRelMove(4.0f, -2.0f), t0, &delay).has_value(),
                 "first relative move sends immediately");
    ok &= Expect(!coalescer.Submit(MakeRelMove(3.0f, 5.0f), t0 + 2ms, &delay)
                      .has_value(),
                 "second relative move coalesces");
    ok &= Expect(!coalescer.Submit(MakeRelMove(-1.0f, 2.0f), t0 + 4ms, &delay)
                      .has_value(),
                 "third relative move accumulates delta");
    auto pending = coalescer.TakePendingBeforeNonMove(t0 + 5ms);
    ok &= Expect(pending.has_value() && pending->m.relative &&
                     std::abs(pending->m.dx - 2.0f) < 1e-6f &&
                     std::abs(pending->m.dy - 7.0f) < 1e-6f,
                 "relative deltas must sum and flush before click");
  }

  return ok ? 0 : 1;
}
