#include "control_protocol.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace {

int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

using namespace sentinel;

std::vector<std::uint8_t> bytes(std::string_view text) {
    return {text.begin(), text.end()};
}

void framing_tests() {
    auto encoded = encode_control_frame("STATUS");
    const auto* frame = std::get_if<std::string>(&encoded);
    check(frame && frame->size() == control_header_bytes + 6 &&
              frame->compare(0, 4, "SNT1") == 0 && (*frame)[7] == 6,
          "frame encodes magic and big-endian length");
    if (frame) {
        const auto decoded = decode_control_frame(bytes(*frame));
        const auto* payload = std::get_if<std::string>(&decoded);
        check(payload && *payload == "STATUS", "frame round trips payload");
    }

    const std::string maximum(max_control_frame_payload_bytes, 'x');
    auto max_encoded = encode_control_frame(maximum);
    const auto* max_frame = std::get_if<std::string>(&max_encoded);
    check(max_frame && max_frame->size() ==
                            control_header_bytes + max_control_frame_payload_bytes,
          "frame accepts the 65536-byte payload limit");
    if (max_frame) {
        const auto decoded = decode_control_frame(bytes(*max_frame));
        const auto* payload = std::get_if<std::string>(&decoded);
        check(payload && *payload == maximum, "maximum frame round trips");
        auto trailing = bytes(*max_frame);
        trailing.push_back(0);
        const auto trailing_result = decode_control_frame(trailing);
        const auto* trailing_error = std::get_if<ControlFrameError>(&trailing_result);
        check(trailing_error &&
                  trailing_error->code == ControlFrameErrorCode::trailing_bytes,
              "frame rejects trailing bytes");
    }

    auto empty = encode_control_frame({});
    const auto* empty_error = std::get_if<ControlFrameError>(&empty);
    check(empty_error && empty_error->code == ControlFrameErrorCode::invalid_length,
          "frame rejects empty payload");
    auto oversized = encode_control_frame(std::string(
        max_control_frame_payload_bytes + 1, 'x'));
    const auto* oversized_error = std::get_if<ControlFrameError>(&oversized);
    check(oversized_error &&
              oversized_error->code == ControlFrameErrorCode::payload_too_large,
          "frame rejects payload above 65536 bytes");

    const auto truncated_header = decode_control_frame(bytes("SNT1"));
    const auto* header_error = std::get_if<ControlFrameError>(&truncated_header);
    check(header_error && header_error->code == ControlFrameErrorCode::truncated_frame,
          "frame rejects truncated header");
    const auto bad_magic = decode_control_frame(bytes(std::string("NOPE\0\0\0\x01", 8)));
    const auto* magic_error = std::get_if<ControlFrameError>(&bad_magic);
    check(magic_error && magic_error->code == ControlFrameErrorCode::invalid_magic,
          "frame rejects wrong magic");
    const auto zero_length = decode_control_frame(bytes(std::string("SNT1\0\0\0\0", 8)));
    const auto* zero_error = std::get_if<ControlFrameError>(&zero_length);
    check(zero_error && zero_error->code == ControlFrameErrorCode::invalid_length,
          "frame rejects zero length");
    const auto too_large = decode_control_frame(
        bytes(std::string("SNT1\0\x01\0\x01", 8)));
    const auto* large_error = std::get_if<ControlFrameError>(&too_large);
    check(large_error && large_error->code == ControlFrameErrorCode::payload_too_large,
          "header rejects lengths above 65536");
    const auto truncated_payload =
        decode_control_frame(bytes(std::string("SNT1\0\0\0\x04ST", 10)));
    const auto* payload_error = std::get_if<ControlFrameError>(&truncated_payload);
    check(payload_error && payload_error->code == ControlFrameErrorCode::truncated_frame,
          "frame rejects truncated payload");

    std::array<std::uint8_t, control_header_bytes> header{
        'S', 'N', 'T', '1', 0, 0, 1, 2};
    const auto decoded_header = decode_control_header(header);
    const auto* valid_header = std::get_if<ControlFrameHeader>(&decoded_header);
    check(valid_header && valid_header->payload_length == 258,
          "header parses big-endian payload length");
}

void request_tests() {
    auto parsed = parse_control_request("STATUS");
    const auto* request = std::get_if<ControlRequest>(&parsed);
    check(request && std::holds_alternative<ControlStatusRequest>(*request),
          "STATUS request parses");
    if (request) {
        check(serialize_control_request(*request) == "STATUS",
              "STATUS request serializes");
    }

    parsed = parse_control_request("STATS");
    request = std::get_if<ControlRequest>(&parsed);
    check(request && std::holds_alternative<ControlStatsRequest>(*request),
          "STATS request parses");
    if (request) {
        check(serialize_control_request(*request) == "STATS",
              "STATS request serializes");
    }

    parsed = parse_control_request("RULES LIST");
    request = std::get_if<ControlRequest>(&parsed);
    check(request && std::holds_alternative<ControlRulesListRequest>(*request),
          "RULES LIST request parses");
    if (request) {
        check(serialize_control_request(*request) == "RULES LIST",
              "RULES LIST request serializes");
    }

    const std::string add_payload =
        "RULES ADD allow tcp from 10.0.0.1 to any destination-port 22";
    parsed = parse_control_request(add_payload);
    request = std::get_if<ControlRequest>(&parsed);
    const auto* add = request ? std::get_if<ControlRulesAddRequest>(request) : nullptr;
    check(add && add->rule == "allow tcp from 10.0.0.1 to any destination-port 22",
          "RULES ADD preserves the complete rule text");
    if (request) {
        check(serialize_control_request(*request) == add_payload,
              "RULES ADD request round trips");
    }

    parsed = parse_control_request("RULES ADD bogus");
    request = std::get_if<ControlRequest>(&parsed);
    add = request ? std::get_if<ControlRulesAddRequest>(request) : nullptr;
    check(add && add->rule == "bogus",
          "protocol forwards rule grammar to daemon rule validation");

    parsed = parse_control_request("RULES REMOVE 0042");
    request = std::get_if<ControlRequest>(&parsed);
    const auto* remove = request ? std::get_if<ControlRulesRemoveRequest>(request) : nullptr;
    check(remove && remove->rule_id == "0042",
          "RULES REMOVE preserves decimal rule id text");
    if (request) {
        check(serialize_control_request(*request) == "RULES REMOVE 0042",
              "RULES REMOVE request round trips");
    }

    parsed = parse_control_request("RULES REMOVE 18446744073709551616");
    request = std::get_if<ControlRequest>(&parsed);
    remove = request ? std::get_if<ControlRulesRemoveRequest>(request) : nullptr;
    check(remove && remove->rule_id == "18446744073709551616",
          "protocol forwards rule id range checks to the daemon store");

    const std::string reload_payload = "RULES RELOAD /tmp/rules file.sentinel";
    parsed = parse_control_request(reload_payload);
    request = std::get_if<ControlRequest>(&parsed);
    const auto* reload = request ? std::get_if<ControlRulesReloadRequest>(request) : nullptr;
    check(reload && reload->rule_path == "/tmp/rules file.sentinel",
          "RULES RELOAD preserves the complete rule file path");
    if (request) {
        check(serialize_control_request(*request) == reload_payload,
              "RULES RELOAD request round trips");
    }
    const std::string longest_path(max_control_rule_path_bytes, 'p');
    parsed = parse_control_request("RULES RELOAD " + longest_path);
    request = std::get_if<ControlRequest>(&parsed);
    reload = request ? std::get_if<ControlRulesReloadRequest>(request) : nullptr;
    check(reload && reload->rule_path.size() == max_control_rule_path_bytes,
          "RULES RELOAD accepts exactly 4096 path bytes");

    parsed = parse_control_request("ALERTS");
    request = std::get_if<ControlRequest>(&parsed);
    check(request && std::holds_alternative<ControlAlertsRequest>(*request),
          "ALERTS request parses");
    if (request) {
        check(serialize_control_request(*request) == "ALERTS",
              "ALERTS request serializes");
    }

    const auto expect_code = [](std::string_view payload, ControlRequestErrorCode code,
                                std::string_view label) {
        auto result = parse_control_request(payload);
        const auto* error = std::get_if<ControlRequestError>(&result);
        check(error && error->code == code && !error->message.empty(), label);
    };
    expect_code("", ControlRequestErrorCode::empty_payload,
                "empty request rejected");
    expect_code(std::string(max_control_request_payload_bytes + 1, 'X'),
                ControlRequestErrorCode::payload_too_large,
                "request payload above 8192 rejected");
    expect_code(std::string("STATUS\0", 7), ControlRequestErrorCode::invalid_character,
                "request NUL rejected");
    expect_code("STATUS\r", ControlRequestErrorCode::invalid_character,
                "request CR rejected");
    expect_code("STATUS\n", ControlRequestErrorCode::invalid_character,
                "request LF rejected");
    expect_code("RULES ADD allow tcp from any to any\nblock any from any to any",
                ControlRequestErrorCode::invalid_character,
                "multi-line RULES ADD rejected");
    expect_code("STATUS now", ControlRequestErrorCode::invalid_arguments,
                "status arguments rejected");
    expect_code("STATS extra", ControlRequestErrorCode::invalid_arguments,
                "stats arguments rejected");
    expect_code("STATS ", ControlRequestErrorCode::invalid_arguments,
                "stats trailing space rejected");
    expect_code("RULES LIST extra", ControlRequestErrorCode::invalid_arguments,
                "rules list arguments rejected");
    expect_code("ALERTS extra", ControlRequestErrorCode::invalid_arguments,
                "alerts arguments rejected");
    expect_code("ALERTS ", ControlRequestErrorCode::invalid_arguments,
                "alerts trailing space rejected");
    expect_code("RULES ADD", ControlRequestErrorCode::invalid_arguments,
                "rules add without rule rejected");
    expect_code("RULES ADD ", ControlRequestErrorCode::invalid_arguments,
                "rules add with empty rule rejected");
    expect_code("RULES REMOVE", ControlRequestErrorCode::invalid_arguments,
                "rules remove without id rejected");
    expect_code("RULES REMOVE ", ControlRequestErrorCode::invalid_arguments,
                "rules remove with empty id rejected");
    expect_code("RULES REMOVE 1 extra", ControlRequestErrorCode::invalid_arguments,
                "rules remove extra argument rejected");
    expect_code("RULES REMOVE -1", ControlRequestErrorCode::invalid_arguments,
                "rules remove negative id rejected");
    expect_code("RULES REMOVE 1x", ControlRequestErrorCode::invalid_arguments,
                "rules remove non-decimal id rejected");
    expect_code("RULES RELOAD", ControlRequestErrorCode::invalid_arguments,
                "rules reload without file rejected");
    expect_code("RULES RELOAD ", ControlRequestErrorCode::invalid_arguments,
                "rules reload with empty path rejected");
    expect_code("RULES RELOAD " + std::string(max_control_rule_path_bytes + 1, 'p'),
                ControlRequestErrorCode::invalid_arguments,
                "rules reload path above 4096 bytes rejected");
    expect_code("RULES RELOAD red\nblock any from any to any",
                ControlRequestErrorCode::invalid_character,
                "multiline rules reload rejected");
    expect_code("RULES BOGUS", ControlRequestErrorCode::unknown_command,
                "unknown rules request rejected");
    expect_code("BOGUS", ControlRequestErrorCode::unknown_command,
                "unknown request rejected");
}

void response_tests() {
    auto parsed = parse_control_response("OK state=running rules=1 default=block");
    const auto* response = std::get_if<ControlResponse>(&parsed);
    check(response && response->ok &&
              response->message == "state=running rules=1 default=block",
          "OK response parses status detail");
    parsed = parse_control_response("OK");
    response = std::get_if<ControlResponse>(&parsed);
    check(response && response->ok && response->message.empty(),
          "OK response accepts empty detail");
    parsed = parse_control_response("OK rules=2 default=drop\n1: allow tcp\n2: block udp");
    response = std::get_if<ControlResponse>(&parsed);
    check(response && response->ok &&
              response->message == "rules=2 default=drop\n1: allow tcp\n2: block udp",
          "OK response preserves multiline rule listing");
    parsed = parse_control_response("ERR denied");
    response = std::get_if<ControlResponse>(&parsed);
    check(response && !response->ok && response->message == "denied",
          "ERR response parses failure detail");
    parsed = parse_control_response("MAYBE");
    check(std::holds_alternative<std::string>(parsed),
          "unknown response prefix rejected");
    parsed = parse_control_response("OK ");
    check(std::holds_alternative<std::string>(parsed),
          "empty OK detail rejected");
    parsed = parse_control_response("ERR ");
    check(std::holds_alternative<std::string>(parsed),
          "empty ERR detail rejected");
    parsed = parse_control_response("ERR denied\nmore");
    check(std::holds_alternative<std::string>(parsed),
          "multiline ERR detail rejected");
    parsed = parse_control_response("OK line1\rline2");
    check(std::holds_alternative<std::string>(parsed), "CR response rejected");
    parsed = parse_control_response(std::string("OK line1\0line2", 14));
    check(std::holds_alternative<std::string>(parsed), "NUL response rejected");
    const std::string max_detail(max_control_response_message_bytes, 'x');
    parsed = parse_control_response("OK " + max_detail);
    response = std::get_if<ControlResponse>(&parsed);
    check(response && response->message.size() == max_control_response_message_bytes,
          "maximum response detail parses");
    parsed = parse_control_response("OK " + max_detail + "x");
    check(std::holds_alternative<std::string>(parsed),
          "over-limit response detail rejected");

    std::string dirty = "line1\r\nline2";
    dirty.push_back('\0');
    dirty += "line3";
    const auto sanitized = serialize_control_response({true, dirty});
    check(sanitized == "OK line1 \nline2 line3",
          "successful response keeps line separators and sanitizes NUL/CR");
    const auto sanitized_error = serialize_control_response({false, dirty});
    check(sanitized_error == "ERR line1  line2 line3",
          "failure response remains single-line");
    const auto long_response =
        serialize_control_response({true, std::string(70000, 'x')});
    check(long_response.size() == 3 + max_control_response_message_bytes,
          "response serialization caps message bytes");
    const auto long_error =
        serialize_control_response({false, std::string(70000, 'x')});
    check(long_error.size() == max_control_frame_payload_bytes &&
              std::holds_alternative<std::string>(encode_control_frame(long_error)),
          "maximum ERR response fits the frame payload limit");
}

} // namespace

int main() {
    framing_tests();
    request_tests();
    response_tests();
    if (failures != 0) {
        std::cerr << failures << " control protocol checks failed\n";
        return 1;
    }
    std::cout << "Control protocol tests passed\n";
    return 0;
}
