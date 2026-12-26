#include "cli_command.hpp"

#include <array>
#include <initializer_list>
#include <iostream>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; ++failures; }
}
using namespace sentinel;

CliCommandResult parse(std::initializer_list<std::string_view> tokens) {
    const std::vector<std::string_view> values(tokens);
    return parse_command(values);
}

const ParsedCommand* parsed(const CliCommandResult& result) {
    return std::get_if<ParsedCommand>(&result);
}

const CliCommandError* error(const CliCommandResult& result) {
    return std::get_if<CliCommandError>(&result);
}

template <typename Action>
const Action* action(const CliCommandResult& result) {
    const auto* command = parsed(result);
    return command ? std::get_if<Action>(&command->action) : nullptr;
}

void expect_error(std::initializer_list<std::string_view> tokens,
                  CliParseErrorCode code,
                  std::string_view message_part,
                  std::string_view label) {
    const auto result = parse(tokens);
    const auto* failure = error(result);
    check(failure && failure->code == code && !failure->message.empty() &&
          failure->message.find(message_part) != std::string::npos,
          label);
}

void help_and_unknown_commands() {
    const auto no_args = parse({});
    const auto* no_args_parsed = parsed(no_args);
    check(action<HelpCommand>(no_args) && !no_args_parsed->socket_path,
          "no arguments parses as help without socket override");
    const auto help = parse({"--help"});
    check(action<HelpCommand>(help) && !parsed(help)->socket_path,
          "--help parses as help");
    expect_error({"--help", "extra"}, CliParseErrorCode::unexpected_argument,
                 "unexpected", "--help rejects extra arguments");
    expect_error({"help"}, CliParseErrorCode::unknown_command, "unknown command",
                 "bare help is not a command");
    expect_error({"bogus"}, CliParseErrorCode::unknown_command, "unknown command",
                 "unknown command is rejected");
    expect_error({"--bogus"}, CliParseErrorCode::invalid_option, "unknown option",
                 "unknown top-level option is rejected");
    expect_error({"status", "--bogus"}, CliParseErrorCode::unexpected_argument,
                 "unexpected", "option after command is rejected");
}

void inspect_hex_parsing() {
    const auto valid = parse({"inspect-hex", "0aFF"});
    const auto* hex = action<InspectHexCommand>(valid);
    check(hex && hex->frame_hex == "0aFF" && !parsed(valid)->socket_path,
          "inspect-hex preserves valid hexadecimal text");
    expect_error({"inspect-hex"}, CliParseErrorCode::missing_argument, "missing",
                 "inspect-hex requires one argument");
    expect_error({"inspect-hex", "00", "11"}, CliParseErrorCode::unexpected_argument,
                 "unexpected", "inspect-hex rejects extra arguments");
    expect_error({"inspect-hex", ""}, CliParseErrorCode::invalid_hex, "non-empty",
                 "inspect-hex rejects empty input");
    expect_error({"inspect-hex", "abc"}, CliParseErrorCode::invalid_hex, "even",
                 "inspect-hex rejects odd input");
    expect_error({"inspect-hex", "0g"}, CliParseErrorCode::invalid_hex, "hexadecimal",
                 "inspect-hex rejects non-hexadecimal characters");
    const std::string embedded_nul("0\0", 2);
    expect_error({"inspect-hex", embedded_nul}, CliParseErrorCode::invalid_hex,
                 "hexadecimal", "inspect-hex rejects embedded NUL");

    const std::string max_hex(max_hex_characters, 'a');
    const std::array<std::string_view, 2> max_args{"inspect-hex", max_hex};
    const auto max_result = parse_command(max_args);
    const auto* max_command = action<InspectHexCommand>(max_result);
    check(max_command && max_command->frame_hex.size() == max_hex_characters,
          "inspect-hex accepts the maximum hexadecimal length");
    const std::string too_long(max_hex_characters + 2, 'a');
    const std::array<std::string_view, 2> long_args{"inspect-hex", too_long};
    const auto long_result = parse_command(long_args);
    const auto* long_error = error(long_result);
    check(long_error && long_error->code == CliParseErrorCode::invalid_hex &&
          long_error->message.find("65536") != std::string::npos,
          "inspect-hex rejects over-limit hexadecimal input");
}

void inspect_pcap_parsing() {
    const auto plain = parse({"inspect-pcap", "cap.pcap"});
    const auto* plain_command = action<InspectPcapCommand>(plain);
    check(plain_command && plain_command->capture_path == "cap.pcap" &&
          !plain_command->rules_path && !parsed(plain)->socket_path,
          "inspect-pcap parses a capture path without rules");
    const auto ruled = parse({"inspect-pcap", "cap.pcap", "--rules", "rules.sentinel"});
    const auto* ruled_command = action<InspectPcapCommand>(ruled);
    check(ruled_command && ruled_command->capture_path == "cap.pcap" &&
          ruled_command->rules_path && *ruled_command->rules_path == "rules.sentinel",
          "inspect-pcap parses capture and rule paths");
    expect_error({"inspect-pcap"}, CliParseErrorCode::missing_argument, "capture file",
                 "inspect-pcap requires a capture path");
    expect_error({"inspect-pcap", ""}, CliParseErrorCode::invalid_argument_value,
                 "non-empty", "inspect-pcap rejects empty capture path");
    expect_error({"inspect-pcap", "cap", "--rules"}, CliParseErrorCode::missing_argument,
                 "rule file", "inspect-pcap requires a rule file after --rules");
    expect_error({"inspect-pcap", "cap", "--rules", "rules", "extra"},
                 CliParseErrorCode::unexpected_argument, "unexpected",
                 "inspect-pcap rejects arguments after the rule file");
    expect_error({"inspect-pcap", "cap", "extra"}, CliParseErrorCode::unexpected_argument,
                 "unexpected", "inspect-pcap rejects positional extras");
    expect_error({"inspect-pcap", "cap", "--bogus"}, CliParseErrorCode::invalid_option,
                 "--rules", "inspect-pcap rejects unknown options");
    expect_error({"inspect-pcap", "cap", "--rules", ""},
                 CliParseErrorCode::invalid_argument_value, "non-empty",
                 "inspect-pcap rejects empty rule path");

    const std::string max_path(max_cli_argument_bytes, 'p');
    const std::array<std::string_view, 2> boundary{"inspect-pcap", max_path};
    check(action<InspectPcapCommand>(parse_command(boundary)) != nullptr,
          "inspect-pcap accepts a maximum-size path argument");
    const std::string long_path(max_cli_argument_bytes + 1, 'p');
    const std::array<std::string_view, 2> over_limit{"inspect-pcap", long_path};
    const auto over_limit_result = parse_command(over_limit);
    const auto* too_long = error(over_limit_result);
    check(too_long && too_long->code == CliParseErrorCode::invalid_argument_value,
          "inspect-pcap rejects over-limit path arguments");
}

void replay_state_parsing() {
    const auto default_limit = parse({"replay-state", "rules", "trace"});
    const auto* default_command = action<ReplayStateCommand>(default_limit);
    check(default_command && default_command->rules_path == "rules" &&
          default_command->trace_path == "trace" &&
          default_command->max_entries == default_replay_max_entries,
          "replay-state uses the documented default entry limit");
    const auto zero_result = parse({"replay-state", "r", "t", "0"});
    const auto max_result = parse({"replay-state", "r", "t", "65536"});
    const auto padded_result = parse({"replay-state", "r", "t", "0001"});
    const auto* zero = action<ReplayStateCommand>(zero_result);
    const auto* max = action<ReplayStateCommand>(max_result);
    const auto* padded = action<ReplayStateCommand>(padded_result);
    check(zero && zero->max_entries == 0 && max && max->max_entries == 65536 &&
          padded && padded->max_entries == 1,
          "replay-state accepts entry-limit boundaries and leading zeros");
    expect_error({"replay-state", "rules"}, CliParseErrorCode::missing_argument, "missing",
                 "replay-state requires two paths");
    expect_error({"replay-state", "r", "t", "1", "extra"},
                 CliParseErrorCode::unexpected_argument, "unexpected",
                 "replay-state rejects extra arguments");
    expect_error({"replay-state", "", "t"}, CliParseErrorCode::invalid_argument_value,
                 "non-empty", "replay-state rejects empty rule path");
    expect_error({"replay-state", "r", "t", "65537"},
                 CliParseErrorCode::number_out_of_range, "0-65536",
                 "replay-state rejects entries above the limit");
    expect_error({"replay-state", "r", "t", "-1"}, CliParseErrorCode::invalid_number,
                 "0-65536", "replay-state rejects negative entries");
    expect_error({"replay-state", "r", "t", "abc"}, CliParseErrorCode::invalid_number,
                 "0-65536", "replay-state rejects nonnumeric entries");
    expect_error({"replay-state", "r", "t", "999999999999999999999999999999"},
                 CliParseErrorCode::number_out_of_range, "0-65536",
                 "replay-state rejects overflowing entry limits");
}

void capture_parsing() {
    const auto first_result = parse({"capture", "enp0s3", "1", "1"});
    const auto last_result = parse({"capture", "enp0s3", "60", "1000"});
    const auto* first = action<CaptureCommand>(first_result);
    const auto* last = action<CaptureCommand>(last_result);
    check(first && first->interface == "enp0s3" && first->seconds == 1 &&
          first->max_packets == 1 && last && last->seconds == 60 &&
          last->max_packets == 1000,
          "capture parses interface and inclusive numeric boundaries");
    expect_error({"capture", "enp0s3", "1"}, CliParseErrorCode::missing_argument,
                 "missing", "capture requires three arguments");
    expect_error({"capture", "enp0s3", "1", "1", "extra"},
                 CliParseErrorCode::unexpected_argument, "unexpected",
                 "capture rejects extra arguments");
    expect_error({"capture", "", "1", "1"}, CliParseErrorCode::invalid_argument_value,
                 "non-empty", "capture rejects an empty interface");
    expect_error({"capture", "any", "1", "1"}, CliParseErrorCode::invalid_argument_value,
                 "any", "capture rejects the any interface");
    expect_error({"capture", "enp0s3", "0", "1"}, CliParseErrorCode::number_out_of_range,
                 "1-60", "capture rejects zero duration");
    expect_error({"capture", "enp0s3", "61", "1"}, CliParseErrorCode::number_out_of_range,
                 "1-60", "capture rejects over-limit duration");
    expect_error({"capture", "enp0s3", "abc", "1"}, CliParseErrorCode::invalid_number,
                 "1-60", "capture rejects nonnumeric duration");
    expect_error({"capture", "enp0s3", "1", "0"}, CliParseErrorCode::number_out_of_range,
                 "1-1000", "capture rejects zero packet limit");
    expect_error({"capture", "enp0s3", "1", "1001"},
                 CliParseErrorCode::number_out_of_range, "1-1000",
                 "capture rejects over-limit packet limit");
    expect_error({"capture", "enp0s3", "1", "abc"}, CliParseErrorCode::invalid_number,
                 "1-1000", "capture rejects nonnumeric packet limit");
}

void management_commands() {
    const auto status = parse({"status"});
    check(action<StatusCommand>(status) && !parsed(status)->socket_path,
          "status parses without a socket override");
    check(action<StatsCommand>(parse({"stats"})) != nullptr, "stats parses");
    check(action<AlertsCommand>(parse({"alerts"})) != nullptr, "alerts parses");
    check(action<RulesListCommand>(parse({"rules", "list"})) != nullptr,
          "rules list parses");
    const auto add_result = parse(
        {"rules", "add", "allow tcp from 10.0.0.1 to any destination-port 80"});
    const auto remove_result = parse({"rules", "remove", "7"});
    const auto reload_result = parse({"rules", "reload", "/etc/sentinel/rules.sentinel"});
    const auto* add = action<RulesAddCommand>(add_result);
    const auto* remove = action<RulesRemoveCommand>(remove_result);
    const auto* reload = action<RulesReloadCommand>(reload_result);
    check(add && add->rule == "allow tcp from 10.0.0.1 to any destination-port 80" &&
          remove && remove->rule_id == "7" &&
          reload && reload->rule_path == "/etc/sentinel/rules.sentinel",
          "management rules commands preserve their single argument");

    const auto socket_status = parse({"--socket", "/tmp/sentinel.sock", "status"});
    const auto* socket_parsed = parsed(socket_status);
    check(action<StatusCommand>(socket_status) && socket_parsed->socket_path &&
          *socket_parsed->socket_path == "/tmp/sentinel.sock",
          "leading --socket overrides the management socket path");
    const auto socket_add = parse({"--socket", "/tmp/sentinel.sock", "rules", "add",
                                   "allow tcp"});
    const auto* add_parsed = parsed(socket_add);
    check(action<RulesAddCommand>(socket_add) && add_parsed->socket_path &&
          *add_parsed->socket_path == "/tmp/sentinel.sock",
          "leading --socket applies to nested management commands");

    expect_error({"status", "extra"}, CliParseErrorCode::unexpected_argument,
                 "unexpected", "status rejects extra arguments");
    expect_error({"rules"}, CliParseErrorCode::missing_argument, "subcommand",
                 "rules requires a subcommand");
    expect_error({"rules", "bogus"}, CliParseErrorCode::unknown_command,
                 "rules subcommand", "unknown rules subcommand is rejected");
    expect_error({"rules", "list", "extra"}, CliParseErrorCode::unexpected_argument,
                 "unexpected", "rules list rejects extra arguments");
    expect_error({"rules", "add"}, CliParseErrorCode::missing_argument, "requires one",
                 "rules add requires a rule argument");
    expect_error({"rules", "add", "one", "two"}, CliParseErrorCode::unexpected_argument,
                 "one argument", "rules add rejects extra arguments");
    expect_error({"rules", "add", ""}, CliParseErrorCode::invalid_argument_value,
                 "non-empty", "rules add rejects an empty rule");
    const std::string embedded_nul("add\0rule", 8);
    expect_error({"rules", "add", embedded_nul}, CliParseErrorCode::invalid_argument_value,
                 "NUL", "rules add rejects embedded NUL");
    const std::string long_rule(max_cli_argument_bytes + 1, 'r');
    expect_error({"rules", "add", long_rule}, CliParseErrorCode::invalid_argument_value,
                 "exceeds", "rules add rejects over-limit rule text");
    expect_error({"rules", "add", "allow tcp\nblock any"},
                 CliParseErrorCode::invalid_argument_value, "single line",
                 "rules add rejects embedded line breaks");
    expect_error({"rules", "remove"}, CliParseErrorCode::missing_argument, "requires one",
                 "rules remove requires an id");
    expect_error({"rules", "reload"}, CliParseErrorCode::missing_argument, "requires one",
                 "rules reload requires a path");
    expect_error({"rules", "reload", ""}, CliParseErrorCode::invalid_argument_value,
                 "non-empty", "rules reload rejects an empty path");
}

void socket_option_validation() {
    expect_error({"--socket"}, CliParseErrorCode::missing_argument, "requires a path",
                 "--socket requires a path");
    expect_error({"--socket", "/tmp/sentinel.sock"}, CliParseErrorCode::missing_argument,
                 "management command", "--socket requires a management command");
    expect_error({"--socket", "", "status"}, CliParseErrorCode::invalid_argument_value,
                 "non-empty", "--socket rejects an empty path");
    const std::string embedded_nul("/tmp/a\0b", 8);
    expect_error({"--socket", embedded_nul, "status"},
                 CliParseErrorCode::invalid_argument_value, "NUL",
                 "--socket rejects embedded NUL");
    expect_error({"--socket", "/tmp/sentinel.sock", "--help"},
                 CliParseErrorCode::option_not_allowed, "management",
                 "--socket is rejected for help");
    expect_error({"--socket", "/tmp/sentinel.sock", "inspect-hex", "00"},
                 CliParseErrorCode::option_not_allowed, "management",
                 "--socket is rejected for offline commands");
    expect_error({"--socket", "/tmp/sentinel.sock", "inspect-pcap", "cap"},
                 CliParseErrorCode::option_not_allowed, "management",
                 "--socket is rejected for inspect-pcap");
    expect_error({"--socket", "/tmp/sentinel.sock", "status", "--socket", "/tmp/other"},
                 CliParseErrorCode::unexpected_argument, "unexpected",
                 "duplicate --socket is rejected");

    const std::string max_socket(max_unix_socket_path_bytes, 's');
    const std::array<std::string_view, 3> boundary{"--socket", max_socket, "status"};
    const auto boundary_result = parse_command(boundary);
    const auto* boundary_parsed = parsed(boundary_result);
    check(boundary_parsed && boundary_parsed->socket_path &&
          boundary_parsed->socket_path->size() == max_unix_socket_path_bytes,
          "maximum Unix socket path length is accepted");
    const std::string long_socket(max_unix_socket_path_bytes + 1, 's');
    const std::array<std::string_view, 3> over_limit{"--socket", long_socket, "status"};
    const auto over_limit_result = parse_command(over_limit);
    const auto* too_long = error(over_limit_result);
    check(too_long && too_long->code == CliParseErrorCode::invalid_argument_value &&
          too_long->message.find("107") != std::string::npos,
          "over-limit Unix socket path is rejected");
}

} // namespace

int main() {
    help_and_unknown_commands();
    inspect_hex_parsing();
    inspect_pcap_parsing();
    replay_state_parsing();
    capture_parsing();
    management_commands();
    socket_option_validation();
    if (failures != 0) {
        std::cerr << failures << " CLI command checks failed\n";
        return 1;
    }
    return 0;
}
