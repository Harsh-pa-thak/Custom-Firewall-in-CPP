#include "cli_command.hpp"

#include <charconv>
#include <optional>
#include <utility>

namespace sentinel {
namespace {

CliCommandError make_error(CliParseErrorCode code, std::string message) {
    return {code, std::move(message)};
}

std::optional<CliCommandError> validate_text(std::string_view value,
                                             std::string_view label,
                                             std::size_t max_bytes) {
    if (value.empty())
        return make_error(CliParseErrorCode::invalid_argument_value,
                          std::string(label) + " must be non-empty");
    if (value.find('\0') != std::string_view::npos)
        return make_error(CliParseErrorCode::invalid_argument_value,
                          std::string(label) + " must not contain NUL");
    if (value.size() > max_bytes)
        return make_error(CliParseErrorCode::invalid_argument_value,
                          std::string(label) + " exceeds " + std::to_string(max_bytes) + " bytes");
    return std::nullopt;
}

std::optional<CliCommandError> validate_hex(std::string_view hex) {
    if (hex.empty())
        return make_error(CliParseErrorCode::invalid_hex,
                          "hexadecimal input must be non-empty");
    if (hex.size() > max_hex_characters)
        return make_error(CliParseErrorCode::invalid_hex,
                          "hexadecimal input exceeds 65536 bytes");
    if (hex.size() % 2 != 0)
        return make_error(CliParseErrorCode::invalid_hex,
                          "hexadecimal input must have an even number of characters");
    for (const char ch : hex) {
        const bool digit = ch >= '0' && ch <= '9';
        const bool lower = ch >= 'a' && ch <= 'f';
        const bool upper = ch >= 'A' && ch <= 'F';
        if (!digit && !lower && !upper)
            return make_error(CliParseErrorCode::invalid_hex,
                              "input must contain only hexadecimal characters");
    }
    return std::nullopt;
}

std::optional<CliCommandError> require_count(std::span<const std::string_view> rest,
                                             std::size_t expected,
                                             std::string_view command) {
    if (rest.size() < expected)
        return make_error(CliParseErrorCode::missing_argument,
                          std::string(command) + " is missing required arguments");
    if (rest.size() > expected)
        return make_error(CliParseErrorCode::unexpected_argument,
                          std::string(command) + " received unexpected arguments");
    return std::nullopt;
}

std::optional<CliCommandError> parse_bounded_number(std::string_view text,
                                                    std::uint32_t minimum,
                                                    std::uint32_t maximum,
                                                    std::string_view description,
                                                    std::uint32_t& value) {
    std::uint32_t parsed = 0;
    const auto conversion = std::from_chars(text.data(), text.data() + text.size(), parsed);
    if (text.empty() || (conversion.ec != std::errc{} && conversion.ec != std::errc::result_out_of_range) ||
        (conversion.ec == std::errc{} && conversion.ptr != text.data() + text.size())) {
        return make_error(CliParseErrorCode::invalid_number, std::string(description));
    }
    if (conversion.ec == std::errc::result_out_of_range || parsed < minimum || parsed > maximum)
        return make_error(CliParseErrorCode::number_out_of_range, std::string(description));
    value = parsed;
    return std::nullopt;
}

CliCommandResult offline_result(CliAction action,
                                const std::optional<std::string>& socket_path) {
    if (socket_path)
        return make_error(CliParseErrorCode::option_not_allowed,
                          "--socket is only valid with management commands");
    return ParsedCommand{std::move(action), std::nullopt};
}

CliCommandResult management_result(CliAction action, std::optional<std::string> socket_path) {
    return ParsedCommand{std::move(action), std::move(socket_path)};
}

} // namespace

CliCommandResult parse_command(std::span<const std::string_view> args) {
    std::size_t index = 0;
    std::optional<std::string> socket_path;
    if (index < args.size() && args[index] == "--socket") {
        if (index + 1 >= args.size())
            return make_error(CliParseErrorCode::missing_argument, "--socket requires a path");
        const auto path = args[index + 1];
        if (const auto problem = validate_text(path, "socket path", max_unix_socket_path_bytes))
            return *problem;
        socket_path = std::string(path);
        index += 2;
    }
    if (index >= args.size()) {
        if (socket_path)
            return make_error(CliParseErrorCode::missing_argument,
                              "--socket requires a management command");
        return ParsedCommand{HelpCommand{}, std::nullopt};
    }

    const auto command = args[index++];
    const auto rest = args.subspan(index);

    if (command == "--help") {
        if (const auto problem = require_count(rest, 0, "--help")) return *problem;
        return offline_result(HelpCommand{}, socket_path);
    }
    if (command == "inspect-hex") {
        if (const auto problem = require_count(rest, 1, "inspect-hex")) return *problem;
        if (const auto problem = validate_hex(rest[0])) return *problem;
        return offline_result(InspectHexCommand{std::string(rest[0])}, socket_path);
    }
    if (command == "inspect-pcap") {
        if (rest.empty())
            return make_error(CliParseErrorCode::missing_argument,
                              "inspect-pcap requires a capture file");
        if (const auto problem = validate_text(rest[0], "capture file", max_cli_argument_bytes))
            return *problem;
        if (rest.size() == 1)
            return offline_result(InspectPcapCommand{std::string(rest[0]), std::nullopt}, socket_path);
        if (rest[1] != "--rules") {
            if (rest[1].starts_with('-'))
                return make_error(CliParseErrorCode::invalid_option,
                                  "inspect-pcap accepts only --rules <rule-file>");
            return make_error(CliParseErrorCode::unexpected_argument,
                              "inspect-pcap received unexpected arguments");
        }
        if (rest.size() == 2)
            return make_error(CliParseErrorCode::missing_argument, "--rules requires a rule file");
        if (rest.size() > 3)
            return make_error(CliParseErrorCode::unexpected_argument,
                              "inspect-pcap received unexpected arguments");
        if (const auto problem = validate_text(rest[2], "rule file", max_cli_argument_bytes))
            return *problem;
        return offline_result(
            InspectPcapCommand{std::string(rest[0]), std::string(rest[2])}, socket_path);
    }
    if (command == "replay-state") {
        if (rest.size() < 2)
            return make_error(CliParseErrorCode::missing_argument,
                              "replay-state is missing rule and trace files");
        if (rest.size() > 3)
            return make_error(CliParseErrorCode::unexpected_argument,
                              "replay-state received unexpected arguments");
        if (const auto problem = validate_text(rest[0], "rule file", max_cli_argument_bytes))
            return *problem;
        if (const auto problem = validate_text(rest[1], "trace file", max_cli_argument_bytes))
            return *problem;
        std::uint32_t max_entries = default_replay_max_entries;
        if (rest.size() == 3) {
            if (const auto problem = parse_bounded_number(
                    rest[2], 0, 65536, "connection limit must be 0-65536", max_entries))
                return *problem;
        }
        return offline_result(
            ReplayStateCommand{std::string(rest[0]), std::string(rest[1]), max_entries},
            socket_path);
    }
    if (command == "capture") {
        if (const auto problem = require_count(rest, 3, "capture")) return *problem;
        if (const auto problem =
                validate_text(rest[0], "capture interface", max_cli_argument_bytes))
            return *problem;
        if (rest[0] == "any")
            return make_error(CliParseErrorCode::invalid_argument_value,
                              "capture interface must name one interface; 'any' is not supported");
        std::uint32_t seconds = 0;
        std::uint32_t max_packets = 0;
        if (const auto problem = parse_bounded_number(
                rest[1], 1, 60, "capture duration must be 1-60 seconds", seconds))
            return *problem;
        if (const auto problem = parse_bounded_number(
                rest[2], 1, 1000, "capture limit must be 1-1000 packets", max_packets))
            return *problem;
        return offline_result(
            CaptureCommand{std::string(rest[0]), seconds, max_packets}, socket_path);
    }
    if (command == "status") {
        if (const auto problem = require_count(rest, 0, "status")) return *problem;
        return management_result(StatusCommand{}, std::move(socket_path));
    }
    if (command == "stats") {
        if (const auto problem = require_count(rest, 0, "stats")) return *problem;
        return management_result(StatsCommand{}, std::move(socket_path));
    }
    if (command == "alerts") {
        if (const auto problem = require_count(rest, 0, "alerts")) return *problem;
        return management_result(AlertsCommand{}, std::move(socket_path));
    }
    if (command == "rules") {
        if (rest.empty())
            return make_error(CliParseErrorCode::missing_argument,
                              "rules requires a subcommand");
        const auto subcommand = rest[0];
        const auto subrest = rest.subspan(1);
        if (subcommand == "list") {
            if (const auto problem = require_count(subrest, 0, "rules list")) return *problem;
            return management_result(RulesListCommand{}, std::move(socket_path));
        }
        if (subcommand == "add" || subcommand == "remove" || subcommand == "reload") {
            if (subrest.empty())
                return make_error(CliParseErrorCode::missing_argument,
                                  "rules " + std::string(subcommand) + " requires one argument");
            if (subrest.size() > 1)
                return make_error(CliParseErrorCode::unexpected_argument,
                                  "rules " + std::string(subcommand) +
                                      " accepts one argument");
            if (const auto problem = validate_text(
                    subrest[0],
                    subcommand == "add" ? "rule" :
                    subcommand == "remove" ? "rule id" : "rule file",
                    max_cli_argument_bytes))
                return *problem;
            if (subcommand == "add" &&
                subrest[0].find_first_of("\r\n") != std::string_view::npos)
                return make_error(CliParseErrorCode::invalid_argument_value,
                                  "rule must be a single line");
            if (subcommand == "add")
                return management_result(RulesAddCommand{std::string(subrest[0])},
                                         std::move(socket_path));
            if (subcommand == "remove")
                return management_result(RulesRemoveCommand{std::string(subrest[0])},
                                         std::move(socket_path));
            return management_result(RulesReloadCommand{std::string(subrest[0])},
                                     std::move(socket_path));
        }
        return make_error(CliParseErrorCode::unknown_command, "unknown rules subcommand");
    }
    if (command.starts_with('-'))
        return make_error(CliParseErrorCode::invalid_option, "unknown option");
    return make_error(CliParseErrorCode::unknown_command, "unknown command");
}

} // namespace sentinel
