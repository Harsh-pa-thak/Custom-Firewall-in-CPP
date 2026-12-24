#include "control_protocol.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <utility>

namespace sentinel {
namespace {

constexpr std::array<char, 4> control_magic{'S', 'N', 'T', '1'};

ControlFrameError frame_error(ControlFrameErrorCode code, std::string message) {
    return {code, std::move(message)};
}

bool is_clean_text(std::string_view text) {
    return text.find_first_of(std::string_view{"\0\r\n", 3}) == std::string_view::npos;
}

} // namespace

ControlFrameEncodeResult encode_control_frame(std::string_view payload) {
    if (payload.empty())
        return frame_error(ControlFrameErrorCode::invalid_length,
                           "control frame payload must be non-empty");
    if (payload.size() > max_control_frame_payload_bytes)
        return frame_error(ControlFrameErrorCode::payload_too_large,
                           "control frame payload exceeds 65536 bytes");

    std::string frame(control_header_bytes + payload.size(), '\0');
    std::copy(control_magic.begin(), control_magic.end(), frame.begin());
    const auto length = static_cast<std::uint32_t>(payload.size());
    frame[4] = static_cast<char>((length >> 24) & 0xff);
    frame[5] = static_cast<char>((length >> 16) & 0xff);
    frame[6] = static_cast<char>((length >> 8) & 0xff);
    frame[7] = static_cast<char>(length & 0xff);
    std::copy(payload.begin(), payload.end(), frame.begin() + control_header_bytes);
    return frame;
}

ControlHeaderResult decode_control_header(
    std::span<const std::uint8_t, control_header_bytes> header) {
    for (std::size_t i = 0; i < control_magic.size(); ++i) {
        if (header[i] != static_cast<std::uint8_t>(control_magic[i]))
            return frame_error(ControlFrameErrorCode::invalid_magic,
                               "control frame magic must be SNT1");
    }
    const auto length =
        (static_cast<std::uint32_t>(header[4]) << 24) |
        (static_cast<std::uint32_t>(header[5]) << 16) |
        (static_cast<std::uint32_t>(header[6]) << 8) |
        static_cast<std::uint32_t>(header[7]);
    if (length == 0)
        return frame_error(ControlFrameErrorCode::invalid_length,
                           "control frame payload must be non-empty");
    if (length > max_control_frame_payload_bytes)
        return frame_error(ControlFrameErrorCode::payload_too_large,
                           "control frame payload exceeds 65536 bytes");
    return ControlFrameHeader{length};
}

ControlFrameDecodeResult decode_control_frame(std::span<const std::uint8_t> frame) {
    if (frame.size() < control_header_bytes)
        return frame_error(ControlFrameErrorCode::truncated_frame,
                           "control frame header is truncated");
    const std::span<const std::uint8_t, control_header_bytes> header(frame.data(),
                                                                     control_header_bytes);
    auto decoded_header = decode_control_header(header);
    if (const auto* error = std::get_if<ControlFrameError>(&decoded_header)) return *error;
    const auto payload_length = std::get<ControlFrameHeader>(decoded_header).payload_length;
    const auto expected = control_header_bytes + payload_length;
    if (frame.size() < expected)
        return frame_error(ControlFrameErrorCode::truncated_frame,
                           "control frame payload is truncated");
    if (frame.size() > expected)
        return frame_error(ControlFrameErrorCode::trailing_bytes,
                           "control frame has trailing bytes");
    const auto* begin = reinterpret_cast<const char*>(frame.data() + control_header_bytes);
    return std::string(begin, payload_length);
}

ControlRequestParseResult parse_control_request(std::string_view payload) {
    if (payload.empty())
        return ControlRequestError{ControlRequestErrorCode::empty_payload,
                                   "control request must be non-empty"};
    if (payload.size() > max_control_request_payload_bytes)
        return ControlRequestError{ControlRequestErrorCode::payload_too_large,
                                   "control request exceeds 8192 bytes"};
    if (!is_clean_text(payload))
        return ControlRequestError{ControlRequestErrorCode::invalid_character,
                                   "control request must be one line without NUL"};

    if (payload == "STATUS") return ControlRequest{ControlStatusRequest{}};
    if (payload.starts_with("STATUS "))
        return ControlRequestError{ControlRequestErrorCode::invalid_arguments,
                                   "status does not accept arguments"};
    return ControlRequestError{ControlRequestErrorCode::unknown_command,
                               "unsupported control request"};
}

std::string serialize_control_request(const ControlRequest& request) {
    return std::visit([](const auto&) { return std::string{"STATUS"}; }, request);
}

ControlResponseParseResult parse_control_response(std::string_view payload) {
    if (payload.empty() || payload.size() > max_control_frame_payload_bytes ||
        !is_clean_text(payload)) {
        return std::string{"control response must be bounded single-line text"};
    }
    if (payload == "OK") return ControlResponse{true, {}};
    if (payload.starts_with("OK ") && payload.size() > 3)
        return ControlResponse{true, std::string(payload.substr(3))};
    if (payload.starts_with("ERR ") && payload.size() > 4)
        return ControlResponse{false, std::string(payload.substr(4))};
    return std::string{"control response must start with OK or ERR followed by text"};
}

std::string serialize_control_response(const ControlResponse& response) {
    auto message = response.message;
    if (message.size() > max_control_response_message_bytes) {
        message.resize(max_control_response_message_bytes);
    }
    for (auto& character : message) {
        if (character == '\0' || character == '\r' || character == '\n') character = ' ';
    }
    std::string payload = response.ok ? "OK" : "ERR";
    if (!message.empty()) {
        payload += ' ';
        payload += message;
    }
    return payload;
}

} // namespace sentinel
