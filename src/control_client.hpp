#pragma once

#include "control_io.hpp"

#include <string>
#include <string_view>
#include <variant>

namespace sentinel {

using ControlClientResult = std::variant<std::string, ControlIoError>;

// Sends one framed request and returns the raw framed response payload.
// The peer must serve one request per connection and close when finished.
ControlClientResult exchange_control_payload(
    std::string_view socket_path, std::string_view request_payload,
    int timeout_ms = default_control_io_timeout_ms);

} // namespace sentinel
