#include "daemon_lifecycle.hpp"
#include "rule_parser.hpp"
#include "stateful_firewall.hpp"

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <iostream>
#include <poll.h>
#include <stdexcept>
#include <string_view>
#include <sys/signalfd.h>
#include <system_error>
#include <unistd.h>

namespace {

void usage(std::ostream& out) {
    out << "Usage: sentineld <rule-file>\n"
           "       sentineld --help\n";
}

class SignalStopSource {
public:
    SignalStopSource() {
        sigset_t mask;
        if (::sigemptyset(&mask) != 0 || ::sigaddset(&mask, SIGINT) != 0 ||
            ::sigaddset(&mask, SIGTERM) != 0)
            throw std::runtime_error("cannot build shutdown signal set");
        if (::sigprocmask(SIG_BLOCK, &mask, &previous_) != 0)
            throw std::system_error(errno, std::generic_category(), "cannot block shutdown signals");
        fd_ = ::signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
        if (fd_ < 0) {
            const int error = errno;
            ::sigprocmask(SIG_SETMASK, &previous_, nullptr);
            throw std::system_error(error, std::generic_category(), "cannot create signal descriptor");
        }
    }
    ~SignalStopSource() {
        if (fd_ >= 0) ::close(fd_);
        ::sigprocmask(SIG_SETMASK, &previous_, nullptr);
    }
    SignalStopSource(const SignalStopSource&) = delete;
    SignalStopSource& operator=(const SignalStopSource&) = delete;

    int wait_for_signal() {
        for (;;) {
            pollfd descriptor{fd_, POLLIN, 0};
            const int ready = ::poll(&descriptor, 1, -1);
            if (ready < 0 && errno == EINTR) continue;
            if (ready < 0)
                throw std::system_error(errno, std::generic_category(), "poll signal descriptor");
            if (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL))
                throw std::runtime_error("shutdown signal descriptor failed");
            if (!(descriptor.revents & POLLIN)) continue;
            signalfd_siginfo info{};
            const ssize_t received = ::read(fd_, &info, sizeof(info));
            if (received < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            if (received < 0)
                throw std::system_error(errno, std::generic_category(), "read signal descriptor");
            if (received != static_cast<ssize_t>(sizeof(info)))
                throw std::runtime_error("incomplete signal descriptor record");
            return static_cast<int>(info.ssi_signo);
        }
    }

private:
    sigset_t previous_{};
    int fd_{-1};
};

const char* stop_reason_name(sentinel::DaemonStopReason reason) {
    switch (reason) {
    case sentinel::DaemonStopReason::sigint: return "SIGINT";
    case sentinel::DaemonStopReason::sigterm: return "SIGTERM";
    case sentinel::DaemonStopReason::fatal_error: return "fatal error";
    case sentinel::DaemonStopReason::none: return "none";
    }
    return "unknown";
}

} // namespace

int main(int argc, char* argv[]) try {
    if (argc == 2 && std::string_view{argv[1]} == "--help") {
        usage(std::cout);
        return 0;
    }
    if (argc != 2) {
        usage(std::cerr);
        return 2;
    }

    auto loaded = sentinel::load_rule_configuration(argv[1]);
    if (const auto* error = std::get_if<sentinel::RuleConfigurationError>(&loaded)) {
        std::cerr << argv[1] << ':' << error->line << ": " << error->message << '\n';
        return 1;
    }
    const auto config = std::get<sentinel::RuleConfiguration>(std::move(loaded));
    sentinel::StatefulFirewall engine(config.rules, config.default_action);

    SignalStopSource signals;
    sentinel::DaemonLifecycle lifecycle;
    if (!lifecycle.start()) {
        std::cerr << "sentineld: invalid lifecycle start\n";
        return 1;
    }
    std::cout << "Ready: rules=" << config.rules.size() << " default="
              << (config.default_action == sentinel::RuleAction::allow ? "allow" : "drop")
              << " (no packet queue or control socket attached)\n" << std::flush;
    static_cast<void>(engine);

    while (lifecycle.state() == sentinel::DaemonState::running) {
        try {
            const int signum = signals.wait_for_signal();
            sentinel::DaemonStopReason reason = sentinel::DaemonStopReason::fatal_error;
            if (signum == SIGINT) reason = sentinel::DaemonStopReason::sigint;
            else if (signum == SIGTERM) reason = sentinel::DaemonStopReason::sigterm;
            if (!lifecycle.request_stop(reason)) {
                std::cerr << "sentineld: invalid lifecycle stop transition\n";
                return 1;
            }
        } catch (const std::exception& error) {
            std::cerr << "sentineld: " << error.what() << '\n';
            if (!lifecycle.request_stop(sentinel::DaemonStopReason::fatal_error)) return 1;
        }
    }
    if (!lifecycle.finish()) {
        std::cerr << "sentineld: invalid lifecycle finish transition\n";
        return 1;
    }
    std::cout << "Stopped: " << stop_reason_name(lifecycle.stop_reason()) << '\n';
    return lifecycle.exit_code();
} catch (const std::exception& error) {
    std::cerr << "sentineld: " << error.what() << '\n';
    return 1;
}
