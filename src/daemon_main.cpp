#include "cli_command.hpp"
#include "control_server.hpp"
#include "daemon_lifecycle.hpp"
#include "policy_manager.hpp"
#include "policy_storage.hpp"
#include "rule_parser.hpp"
#include "security_log.hpp"
#include "traffic_statistics.hpp"

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/signalfd.h>
#include <sys/types.h>
#include <system_error>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <variant>

namespace {

void usage(std::ostream& out) {
    out << "Usage: sentineld [--socket <path>] [--state <path>] [--read-group <gid>] <rule-file>\n"
           "       sentineld --help\n";
}

void print_file_error(const std::string& path, std::size_t line,
                      const std::string& message) {
    std::cerr << path;
    if (line != 0) std::cerr << ':' << line;
    std::cerr << ": " << message << '\n';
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

    int fd() const noexcept { return fd_; }

    std::optional<int> read_signal() {
        signalfd_siginfo info{};
        const ssize_t received = ::read(fd_, &info, sizeof(info));
        if (received < 0 && (errno == EINTR || errno == EAGAIN)) return std::nullopt;
        if (received < 0)
            throw std::system_error(errno, std::generic_category(), "read signal descriptor");
        if (received != static_cast<ssize_t>(sizeof(info)))
            throw std::runtime_error("incomplete signal descriptor record");
        return static_cast<int>(info.ssi_signo);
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

const char* state_name(sentinel::DaemonState state) {
    switch (state) {
    case sentinel::DaemonState::starting: return "starting";
    case sentinel::DaemonState::running: return "running";
    case sentinel::DaemonState::stopping: return "stopping";
    case sentinel::DaemonState::stopped: return "stopped";
    }
    return "unknown";
}

std::uint64_t wall_time_ms() noexcept {
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return elapsed > 0 ? static_cast<std::uint64_t>(elapsed) : 0;
}

const char* action_name(sentinel::RuleAction action) noexcept {
    return action == sentinel::RuleAction::allow ? "allow" : "drop";
}

struct DaemonOptions {
    std::string rule_file;
    std::string socket_path;
    std::optional<std::string> state_path;
    std::optional<gid_t> read_group;
};

std::optional<gid_t> parse_group_id(std::string_view text) {
    if (text.empty()) return std::nullopt;
    std::uint64_t value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size())
        return std::nullopt;
    if (value >= static_cast<std::uint64_t>(std::numeric_limits<gid_t>::max()))
        return std::nullopt;
    return static_cast<gid_t>(value);
}

std::optional<DaemonOptions> parse_options(int argc, char* argv[]) {
    std::optional<std::string> rule_file;
    std::optional<std::string> socket_path;
    std::optional<std::string> state_path;
    std::optional<gid_t> read_group;
    const auto parse_path = [&](int index, std::size_t max_bytes) -> std::optional<std::string> {
        if (index >= argc) return std::nullopt;
        const std::string_view path{argv[index]};
        if (path.empty() || path.find('\0') != std::string_view::npos ||
            path.size() > max_bytes) {
            return std::nullopt;
        }
        return std::string(path);
    };
    for (int index = 1; index < argc; ++index) {
        const std::string_view argument{argv[index]};
        if (argument == "--socket") {
            if (socket_path) return std::nullopt;
            auto path = parse_path(++index, sentinel::max_unix_socket_path_bytes);
            if (!path) return std::nullopt;
            socket_path = std::move(*path);
            continue;
        }
        if (argument == "--state") {
            if (state_path) return std::nullopt;
            auto path = parse_path(++index, sentinel::max_cli_argument_bytes);
            if (!path) return std::nullopt;
            state_path = std::move(*path);
            continue;
        }
        if (argument == "--read-group") {
            if (read_group || index + 1 >= argc) return std::nullopt;
            const auto group = parse_group_id(argv[++index]);
            if (!group) return std::nullopt;
            read_group = *group;
            continue;
        }
        if (argument.starts_with('-') || rule_file) return std::nullopt;
        rule_file = std::string(argument);
    }
    if (!rule_file) return std::nullopt;
    return DaemonOptions{
        std::move(*rule_file),
        socket_path.value_or(std::string(sentinel::default_management_socket)),
        std::move(state_path),
        read_group,
    };
}

} // namespace

int main(int argc, char* argv[]) try {
    if (argc == 2 && std::string_view{argv[1]} == "--help") {
        usage(std::cout);
        return 0;
    }
    const auto options = parse_options(argc, argv);
    if (!options) {
        usage(std::cerr);
        return 2;
    }

    std::unique_ptr<sentinel::FilePolicyPersistence> persistence;
    std::unique_ptr<sentinel::PolicyManager> policy;
    if (options->state_path) {
        auto state = sentinel::load_policy_state(*options->state_path);
        sentinel::RuleStoreSnapshot snapshot;
        bool seed_from_rules = false;
        if (const auto* error = std::get_if<sentinel::PolicyStateError>(&state)) {
            if (!error->not_found) {
                print_file_error(*options->state_path, error->line, error->message);
                return 1;
            }
            seed_from_rules = true;
        } else {
            snapshot = std::get<sentinel::RuleStoreSnapshot>(std::move(state));
        }
        if (seed_from_rules) {
            auto loaded = sentinel::load_rule_configuration(options->rule_file);
            if (const auto* error =
                    std::get_if<sentinel::RuleConfigurationError>(&loaded)) {
                print_file_error(options->rule_file, error->line, error->message);
                return 1;
            }
            auto config = std::get<sentinel::RuleConfiguration>(std::move(loaded));
            const sentinel::RuleStore initial_store(std::move(config.rules),
                                                    config.default_action);
            snapshot = initial_store.snapshot();
            if (const auto error =
                    sentinel::save_policy_state(*options->state_path, snapshot)) {
                print_file_error(*options->state_path, error->line, error->message);
                return 1;
            }
        }
        persistence =
            std::make_unique<sentinel::FilePolicyPersistence>(*options->state_path);
        policy = std::make_unique<sentinel::PolicyManager>(
            std::move(snapshot), persistence.get());
    } else {
        auto loaded = sentinel::load_rule_configuration(options->rule_file);
        if (const auto* error = std::get_if<sentinel::RuleConfigurationError>(&loaded)) {
            print_file_error(options->rule_file, error->line, error->message);
            return 1;
        }
        auto config = std::get<sentinel::RuleConfiguration>(std::move(loaded));
        policy = std::make_unique<sentinel::PolicyManager>(
            std::move(config.rules), config.default_action);
    }

    sentinel::SecurityLog security_log;
    SignalStopSource signals;
    sentinel::DaemonLifecycle lifecycle;
    if (!lifecycle.start()) {
        std::cerr << "sentineld: invalid lifecycle start\n";
        return 1;
    }
    sentinel::ControlServer control(options->socket_path, options->read_group,
                                    sentinel::default_control_io_timeout_ms);
    const auto request_handler =
        [&](const sentinel::ControlRequest& request) -> sentinel::ControlResponse {
        return std::visit(
            [&](const auto& command) -> sentinel::ControlResponse {
                using Command = std::decay_t<decltype(command)>;
                if constexpr (std::is_same_v<Command, sentinel::ControlStatusRequest>) {
                    return {true, "state=" + std::string(state_name(lifecycle.state())) +
                                      " rules=" + std::to_string(policy->rule_count()) +
                                      " default=" + action_name(policy->default_action())};
                } else if constexpr (std::is_same_v<Command, sentinel::ControlStatsRequest>) {
                    return {true, sentinel::format_traffic_statistics(
                                      policy->engine().traffic_statistics(),
                                      policy->engine().size(),
                                      sentinel::max_control_response_message_bytes)};
                } else if constexpr (std::is_same_v<Command, sentinel::ControlRulesListRequest>) {
                    return {true, policy->format_rules(
                                      sentinel::max_control_response_message_bytes)};
                } else if constexpr (std::is_same_v<Command, sentinel::ControlRulesAddRequest>) {
                    auto result = policy->add_rule(command.rule);
                    if (const auto* error = std::get_if<sentinel::RuleStoreError>(&result)) {
                        security_log.record_rule_change_failed(
                            wall_time_ms(), sentinel::SecurityLogOperation::add,
                            sentinel::security_log_failure(error->code));
                        return {false, error->message};
                    }
                    const auto rule_id = std::get<sentinel::ManagedRule>(result).id;
                    security_log.record_rule_added(wall_time_ms(), rule_id);
                    return {true, "added rule id=" + std::to_string(rule_id)};
                } else if constexpr (std::is_same_v<Command, sentinel::ControlRulesRemoveRequest>) {
                    auto result = policy->remove_rule(command.rule_id);
                    if (const auto* error = std::get_if<sentinel::RuleStoreError>(&result)) {
                        security_log.record_rule_change_failed(
                            wall_time_ms(), sentinel::SecurityLogOperation::remove,
                            sentinel::security_log_failure(error->code));
                        return {false, error->message};
                    }
                    const auto rule_id = std::get<sentinel::ManagedRule>(result).id;
                    security_log.record_rule_removed(wall_time_ms(), rule_id);
                    return {true, "removed rule id=" + std::to_string(rule_id)};
                } else if constexpr (std::is_same_v<Command,
                                                     sentinel::ControlRulesReloadRequest>) {
                    auto loaded = sentinel::load_rule_configuration(command.rule_path);
                    if (const auto* error =
                            std::get_if<sentinel::RuleConfigurationError>(&loaded)) {
                        security_log.record_rule_change_failed(
                            wall_time_ms(), sentinel::SecurityLogOperation::reload,
                            sentinel::SecurityLogFailure::invalid_rule_file);
                        std::string detail = command.rule_path;
                        if (error->line != 0) {
                            detail += ':';
                            detail += std::to_string(error->line);
                        }
                        detail += ": ";
                        detail += error->message;
                        return {false, std::move(detail)};
                    }
                    auto config =
                        std::get<sentinel::RuleConfiguration>(std::move(loaded));
                    auto result = policy->reload_rules(std::move(config.rules),
                                                       config.default_action);
                    if (const auto* error =
                            std::get_if<sentinel::RuleStoreError>(&result)) {
                        security_log.record_rule_change_failed(
                            wall_time_ms(), sentinel::SecurityLogOperation::reload,
                            sentinel::security_log_failure(error->code));
                        return {false, error->message};
                    }
                    const auto& summary = std::get<sentinel::RuleReloadSummary>(result);
                    security_log.record_rules_reloaded(wall_time_ms(), summary.rule_count,
                                                       summary.default_action);
                    return {true, "reloaded rules=" +
                                      std::to_string(summary.rule_count) +
                                      " default=" + action_name(summary.default_action)};
                } else if constexpr (std::is_same_v<Command,
                                                     sentinel::ControlAlertsRequest>) {
                    return {true, sentinel::format_security_log_listing(
                                      security_log,
                                      sentinel::max_control_response_message_bytes)};
                }
            },
            request);
    };
    security_log.record_started(wall_time_ms(), policy->rule_count(),
                                policy->default_action(), options->state_path.has_value());
    std::cout << "Ready: rules=" << policy->rule_count() << " default="
              << action_name(policy->default_action())
              << " control-socket=" << control.path()
              << " (no packet queue attached)";
    if (options->read_group) std::cout << " read-group=" << *options->read_group;
    if (options->state_path) std::cout << " persistence=" << *options->state_path;
    std::cout << '\n' << std::flush;

    while (lifecycle.state() == sentinel::DaemonState::running) {
        try {
            std::array<pollfd, 2> descriptors{{
                {signals.fd(), POLLIN, 0},
                {control.fd(), POLLIN, 0},
            }};
            const int ready = ::poll(descriptors.data(), descriptors.size(), -1);
            if (ready < 0) {
                if (errno == EINTR) continue;
                throw std::system_error(errno, std::generic_category(), "poll daemon descriptors");
            }
            if (descriptors[0].revents & (POLLERR | POLLHUP | POLLNVAL))
                throw std::runtime_error("shutdown signal descriptor failed");
            if (descriptors[0].revents & POLLIN) {
                const auto signum = signals.read_signal();
                if (signum) {
                    sentinel::DaemonStopReason reason = sentinel::DaemonStopReason::fatal_error;
                    if (*signum == SIGINT) reason = sentinel::DaemonStopReason::sigint;
                    else if (*signum == SIGTERM) reason = sentinel::DaemonStopReason::sigterm;
                    if (!lifecycle.request_stop(reason)) {
                        std::cerr << "sentineld: invalid lifecycle stop transition\n";
                        return 1;
                    }
                    continue;
                }
            }
            if (descriptors[1].revents & (POLLERR | POLLHUP | POLLNVAL))
                throw std::runtime_error("control socket listener failed");
            if (descriptors[1].revents & POLLIN) {
                static_cast<void>(control.serve_one(request_handler));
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
