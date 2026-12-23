#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>

namespace sentinel {

inline constexpr std::size_t max_cli_argument_bytes = 4096;
inline constexpr std::size_t max_hex_characters = 131072;
inline constexpr std::size_t max_unix_socket_path_bytes = 107;
inline constexpr std::string_view default_management_socket = "/run/sentinel/control.sock";
inline constexpr std::uint32_t default_replay_max_entries = 4096;

struct HelpCommand {};
struct InspectHexCommand { std::string frame_hex; };
struct InspectPcapCommand {
    std::string capture_path;
    std::optional<std::string> rules_path;
};
struct ReplayStateCommand {
    std::string rules_path;
    std::string trace_path;
    std::uint32_t max_entries{default_replay_max_entries};
};
struct CaptureCommand {
    std::string interface;
    std::uint32_t seconds{};
    std::uint32_t max_packets{};
};
struct StatusCommand {};
struct StatsCommand {};
struct RulesListCommand {};
struct RulesAddCommand { std::string rule; };
struct RulesRemoveCommand { std::string rule_id; };
struct RulesReloadCommand { std::string rule_path; };
struct AlertsCommand {};

using CliAction = std::variant<HelpCommand, InspectHexCommand, InspectPcapCommand,
                               ReplayStateCommand, CaptureCommand, StatusCommand,
                               StatsCommand, RulesListCommand, RulesAddCommand,
                               RulesRemoveCommand, RulesReloadCommand, AlertsCommand>;

struct ParsedCommand {
    CliAction action;
    std::optional<std::string> socket_path;
};

enum class CliParseErrorCode {
    unknown_command,
    missing_argument,
    unexpected_argument,
    invalid_number,
    number_out_of_range,
    invalid_argument_value,
    invalid_hex,
    invalid_option,
    option_not_allowed,
};

struct CliCommandError {
    CliParseErrorCode code;
    std::string message;
};

using CliCommandResult = std::variant<ParsedCommand, CliCommandError>;

// Pure argv parser; args excludes the program name. No I/O or allocation
// beyond the returned typed command/error. Leading "--socket <path>" is
// accepted only for management commands; without it the daemon layer uses
// default_management_socket.
CliCommandResult parse_command(std::span<const std::string_view> args);

} // namespace sentinel
