#pragma once

#include "control_protocol.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <variant>

namespace sentinel {

inline constexpr int default_control_io_timeout_ms = 1000;

enum class ControlIoErrorCode {
    timeout,
    closed,
    connection_failed,
    protocol_error,
    system_error,
    invalid_argument,
};

struct ControlIoError {
    ControlIoErrorCode code;
    std::string message;
};

using ControlReadResult = std::variant<std::string, ControlIoError>;
using ControlWriteResult = std::optional<ControlIoError>;

// Reads exactly one bounded frame from a nonblocking (or poll-driven) socket.
ControlReadResult read_control_frame(int fd, std::size_t maximum_payload_bytes,
                                     int timeout_ms);
ControlWriteResult write_control_frame(int fd, std::string_view payload, int timeout_ms);

} // namespace sentinel
