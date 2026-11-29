#include "guard_service.h"

#include <cassert>
#include <iostream>

using namespace edr::guard;

int main() {
    MonitorPolicy policy;
    assert(policy.Observe({ServiceState::kStopped, 0}, 0).action ==
           MonitorAction::kIgnore);
    assert(policy.Observe({ServiceState::kRunning, 0}, 100).action ==
           MonitorAction::kIgnore);
    assert(policy.Observe({ServiceState::kStopped, 1067}, 200).action ==
           MonitorAction::kWaitForScm);
    assert(policy.Observe({ServiceState::kStopped, 1067}, 90199).action ==
           MonitorAction::kWaitForScm);
    assert(policy.Observe({ServiceState::kStopped, 1067}, 90200).action ==
           MonitorAction::kStart);

    policy.RecordStartAttempt(90200);
    assert(policy.Observe({ServiceState::kStartPending, 0}, 90201).action ==
           MonitorAction::kWaitForScm);
    assert(policy.Observe({ServiceState::kRunning, 0}, 90202).action ==
           MonitorAction::kIgnore);
    assert(policy.Observe({ServiceState::kStopPending, 0}, 90203).action ==
           MonitorAction::kIgnore);
    assert(policy.Observe({ServiceState::kStopped, 0}, 90204).action ==
           MonitorAction::kIgnore);
    assert(policy.Observe({ServiceState::kStopped, 1067}, 90205).action ==
           MonitorAction::kIgnore);

    MonitorPolicy throttled;
    throttled.Observe({ServiceState::kRunning, 0}, 0);
    throttled.Observe({ServiceState::kStopped, 1067}, 100);
    assert(throttled.Observe({ServiceState::kStopped, 1067}, 90100).action ==
           MonitorAction::kStart);
    throttled.RecordStartAttempt(90100);
    assert(throttled.Observe({ServiceState::kStopped, 1067}, 90101).action ==
           MonitorAction::kWaitForBackoff);

    MonitorPolicy windowed;
    windowed.Observe({ServiceState::kRunning, 0}, 0);
    windowed.Observe({ServiceState::kStopped, 1067}, 100);
    for (uint64_t t : {90100ull, 180102ull, 270104ull}) {
        assert(windowed.Observe({ServiceState::kStopped, 1067}, t).action ==
               MonitorAction::kStart);
        windowed.RecordStartAttempt(t);
        windowed.Observe({ServiceState::kRunning, 0}, t + 1);
        windowed.Observe({ServiceState::kStopped, 1067}, t + 2);
    }
    assert(windowed.Observe({ServiceState::kStopped, 1067}, 360106).action ==
           MonitorAction::kWaitForBackoff);
    assert(kRecoveryActions[0].delay_ms == 5000);
    assert(kRecoveryActions[1].delay_ms == 15000);
    assert(kRecoveryActions[2].kind == RecoveryActionKind::kRestart);
    std::cout << "guard service policy tests passed\n";
}
