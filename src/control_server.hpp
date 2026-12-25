#pragma once

#include "control_access.hpp"
#include "control_io.hpp"
#include "control_protocol.hpp"
#include "unix_socket_listener.hpp"

#include <functional>
#include <optional>
#include <string>

namespace sentinel {

class ControlServer {
public:
    using Handler = std::function<ControlResponse(const ControlRequest&)>;

    explicit ControlServer(const std::string& socket_path,
                           int io_timeout_ms = default_control_io_timeout_ms);
    ControlServer(const std::string& socket_path,
                  std::optional<gid_t> read_only_group,
                  int io_timeout_ms = default_control_io_timeout_ms);
    ControlServer(const std::string& socket_path, ControlAccessPolicy policy,
                  int io_timeout_ms = default_control_io_timeout_ms);
    ControlServer(const ControlServer&) = delete;
    ControlServer& operator=(const ControlServer&) = delete;
    ControlServer(ControlServer&&) = delete;
    ControlServer& operator=(ControlServer&&) = delete;

    int fd() const noexcept { return listener_.fd(); }
    const std::string& path() const noexcept { return listener_.path(); }

    // Accepts at most one pending client and serves one request/response.
    // Returns false when no client was pending. Client I/O failures are contained.
    bool serve_one(const Handler& handler);

private:
    UnixSocketListener listener_;
    ControlAccessPolicy policy_;
    int io_timeout_ms_;
};

} // namespace sentinel
