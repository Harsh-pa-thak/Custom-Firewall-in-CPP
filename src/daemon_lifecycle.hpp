#pragma once

namespace sentinel {

enum class DaemonState {
    starting,
    running,
    stopping,
    stopped,
};

enum class DaemonStopReason {
    none,
    sigint,
    sigterm,
    fatal_error,
};

class DaemonLifecycle {
public:
    DaemonState state() const noexcept { return state_; }
    DaemonStopReason stop_reason() const noexcept { return reason_; }

    // Valid only once from starting; otherwise returns false without mutation.
    bool start() noexcept;
    // Valid only while running with a real reason; first reason wins.
    bool request_stop(DaemonStopReason reason) noexcept;
    // Valid only once from stopping; otherwise returns false without mutation.
    bool finish() noexcept;
    // 0 for graceful signal shutdown after finish; 1 otherwise.
    int exit_code() const noexcept;

private:
    DaemonState state_{DaemonState::starting};
    DaemonStopReason reason_{DaemonStopReason::none};
};

} // namespace sentinel
