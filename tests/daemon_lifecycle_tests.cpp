#include "daemon_lifecycle.hpp"

#include <iostream>
#include <string_view>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; ++failures; }
}
using namespace sentinel;

void initial_and_invalid_transitions() {
    DaemonLifecycle lifecycle;
    check(lifecycle.state() == DaemonState::starting &&
          lifecycle.stop_reason() == DaemonStopReason::none &&
          lifecycle.exit_code() == 1,
          "fresh lifecycle starts in starting state without stopped exit success");
    check(!lifecycle.finish(), "starting lifecycle cannot finish directly");
    check(!lifecycle.request_stop(DaemonStopReason::none), "stop requires a real reason");
    check(!lifecycle.request_stop(DaemonStopReason::sigterm),
          "starting lifecycle cannot request stop");
    check(lifecycle.state() == DaemonState::starting &&
          lifecycle.stop_reason() == DaemonStopReason::none,
          "invalid transitions do not mutate lifecycle");
}

void graceful_signal_lifecycles() {
    DaemonLifecycle term;
    check(term.start() && term.state() == DaemonState::running,
          "start moves lifecycle to running");
    check(!term.start(), "second start is rejected");
    check(!term.finish(), "running lifecycle cannot finish before stopping");
    check(term.exit_code() == 1, "nonstopped lifecycle does not report success");
    check(!term.request_stop(DaemonStopReason::none),
          "running lifecycle rejects absent reason");
    check(term.request_stop(DaemonStopReason::sigterm) &&
          term.state() == DaemonState::stopping &&
          term.stop_reason() == DaemonStopReason::sigterm,
          "SIGTERM moves running lifecycle to stopping");
    check(!term.request_stop(DaemonStopReason::sigint),
          "second stop request is rejected");
    check(term.stop_reason() == DaemonStopReason::sigterm,
          "first stop reason is retained");
    check(term.finish() && term.state() == DaemonState::stopped &&
          term.stop_reason() == DaemonStopReason::sigterm,
          "finish stops lifecycle and preserves reason");
    check(term.exit_code() == 0, "graceful SIGTERM shutdown reports success");
    check(!term.finish() && !term.start(),
          "stopped lifecycle rejects further transitions");

    DaemonLifecycle interrupt;
    check(interrupt.start() && interrupt.request_stop(DaemonStopReason::sigint) &&
          interrupt.finish(),
          "SIGINT follows the same graceful path");
    check(interrupt.exit_code() == 0, "graceful SIGINT shutdown reports success");
}

void fatal_stop_lifecycle() {
    DaemonLifecycle lifecycle;
    check(lifecycle.start() && lifecycle.request_stop(DaemonStopReason::fatal_error),
          "fatal error can stop a running lifecycle");
    check(lifecycle.state() == DaemonState::stopping &&
          lifecycle.stop_reason() == DaemonStopReason::fatal_error,
          "fatal reason is recorded");
    check(!lifecycle.request_stop(DaemonStopReason::sigterm),
          "later signal cannot replace fatal reason");
    check(lifecycle.finish(), "fatal stopping lifecycle can finish");
    check(lifecycle.exit_code() == 1, "fatal shutdown reports failure");
}
} // namespace

int main() {
    initial_and_invalid_transitions();
    graceful_signal_lifecycles();
    fatal_stop_lifecycle();
    if (failures != 0) {
        std::cerr << failures << " lifecycle checks failed\n";
        return 1;
    }
    return 0;
}
