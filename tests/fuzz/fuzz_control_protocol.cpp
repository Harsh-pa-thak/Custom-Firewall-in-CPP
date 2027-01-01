#include "control_protocol.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <variant>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const auto payload = std::string_view(reinterpret_cast<const char*>(data), size);

    if (size >= sentinel::control_header_bytes) {
        std::array<std::uint8_t, sentinel::control_header_bytes> header{};
        for (std::size_t i = 0; i < header.size(); ++i) header[i] = data[i];
        (void)sentinel::decode_control_header(header);
    }

    const std::span<const std::uint8_t> frame(data, size);
    if (const auto decoded = sentinel::decode_control_frame(frame);
        const auto* frame_payload = std::get_if<std::string>(&decoded)) {
        (void)sentinel::parse_control_request(*frame_payload);
    }

    const auto request = sentinel::parse_control_request(payload);
    if (const auto* parsed = std::get_if<sentinel::ControlRequest>(&request)) {
        const auto serialized = sentinel::serialize_control_request(*parsed);
        const auto reparsed = sentinel::parse_control_request(serialized);
        if (!std::holds_alternative<sentinel::ControlRequest>(reparsed)) std::abort();
        if (sentinel::serialize_control_request(std::get<sentinel::ControlRequest>(reparsed)) != serialized) {
            std::abort();
        }
    }

    const auto response = sentinel::parse_control_response(payload);
    if (const auto* parsed = std::get_if<sentinel::ControlResponse>(&response)) {
        (void)sentinel::serialize_control_response(*parsed);
    }
    return 0;
}
