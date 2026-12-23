#include "daemon_lifecycle.hpp"

namespace sentinel {

bool DaemonLifecycle::start() noexcept {
    if (state_ != DaemonState::starting) return false;
    state_ = DaemonState::running;
    return true;
}

bool DaemonLifecycle::request_stop(DaemonStopReason reason) noexcept {
    if (state_ != DaemonState::running || reason == DaemonStopReason::none) return false;
    state_ = DaemonState::stopping;
    reason_ = reason;
    return true;
}

bool DaemonLifecycle::finish() noexcept {
    if (state_ != DaemonState::stopping) return false;
    state_ = DaemonState::stopped;
    return true;
}

int DaemonLifecycle::exit_code() const noexcept {
    if (state_ != DaemonState::stopped) return 1;
    return reason_ == DaemonStopReason::sigint || reason_ == DaemonStopReason::sigterm ? 0 : 1;
}

} // namespace sentinel
