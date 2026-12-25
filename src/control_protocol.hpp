#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <variant>

namespace sentinel {

inline constexpr std::size_t control_header_bytes = 8;
inline constexpr std::size_t max_control_frame_payload_bytes = 65536;
inline constexpr std::size_t max_control_request_payload_bytes = 8192;
inline constexpr std::size_t max_control_rule_path_bytes = 4096;
inline constexpr std::size_t max_control_response_message_bytes =
    max_control_frame_payload_bytes - 4;

enum class ControlFrameErrorCode {
    invalid_magic,
    invalid_length,
    payload_too_large,
    truncated_frame,
    trailing_bytes,
};

struct ControlFrameError {
    ControlFrameErrorCode code;
    std::string message;
};

using ControlFrameEncodeResult = std::variant<std::string, ControlFrameError>;
using ControlFrameDecodeResult = std::variant<std::string, ControlFrameError>;

struct ControlFrameHeader {
    std::size_t payload_length;
};

using ControlHeaderResult = std::variant<ControlFrameHeader, ControlFrameError>;

// Frames are: "SNT1", a big-endian uint32 payload length, then the payload.
// Encoding rejects empty payloads and payloads above the fixed frame limit.
ControlFrameEncodeResult encode_control_frame(std::string_view payload);
ControlHeaderResult decode_control_header(
    std::span<const std::uint8_t, control_header_bytes> header);
ControlFrameDecodeResult decode_control_frame(std::span<const std::uint8_t> frame);

struct ControlStatusRequest {};
struct ControlStatsRequest {};
struct ControlRulesListRequest {};
struct ControlRulesAddRequest { std::string rule; };
struct ControlRulesRemoveRequest { std::string rule_id; };
struct ControlRulesReloadRequest { std::string rule_path; };
struct ControlAlertsRequest {};
using ControlRequest = std::variant<ControlStatusRequest, ControlStatsRequest,
                                    ControlRulesListRequest, ControlRulesAddRequest,
                                    ControlRulesRemoveRequest, ControlRulesReloadRequest,
                                    ControlAlertsRequest>;

enum class ControlRequestErrorCode {
    empty_payload,
    payload_too_large,
    invalid_character,
    unknown_command,
    invalid_arguments,
};

struct ControlRequestError {
    ControlRequestErrorCode code;
    std::string message;
};

using ControlRequestParseResult = std::variant<ControlRequest, ControlRequestError>;

// Daemon-side validation of request text; never trusts CLI parser decisions.
ControlRequestParseResult parse_control_request(std::string_view payload);
std::string serialize_control_request(const ControlRequest& request);

struct ControlResponse {
    bool ok{};
    std::string message;
};

using ControlResponseParseResult = std::variant<ControlResponse, std::string>;

ControlResponseParseResult parse_control_response(std::string_view payload);
std::string serialize_control_response(const ControlResponse& response);

} // namespace sentinel
