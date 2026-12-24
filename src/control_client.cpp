#include "control_client.hpp"

#include <cerrno>
#include <chrono>
#include <cstring>
#include <optional>
#include <poll.h>
#include <string>
#include <system_error>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>

namespace sentinel {
namespace {

using Clock = std::chrono::steady_clock;

class SocketDescriptor {
public:
    explicit SocketDescriptor(int fd) noexcept : fd_(fd) {}
    ~SocketDescriptor() {
        if (fd_ >= 0) ::close(fd_);
    }
    SocketDescriptor(const SocketDescriptor&) = delete;
    SocketDescriptor& operator=(const SocketDescriptor&) = delete;
    int get() const noexcept { return fd_; }

private:
    int fd_;
};

std::string errno_message(int error) {
    return std::error_code(error, std::generic_category()).message();
}

std::optional<ControlIoError> wait_for_connect(int fd, int timeout_ms) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 0);
    for (;;) {
        const auto now = Clock::now();
        int remaining = 0;
        if (now < deadline) {
            remaining = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (remaining <= 0) remaining = 1;
        }
        pollfd descriptor{fd, POLLOUT, 0};
        const int ready = ::poll(&descriptor, 1, remaining);
        if (ready == 0)
            return ControlIoError{ControlIoErrorCode::timeout, "connection timed out"};
        if (ready < 0) {
            if (errno == EINTR) continue;
            return ControlIoError{ControlIoErrorCode::connection_failed,
                                  "poll connect: " + errno_message(errno)};
        }
        int socket_error = 0;
        socklen_t size = sizeof(socket_error);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &size) != 0)
            socket_error = errno;
        if (socket_error != 0)
            return ControlIoError{ControlIoErrorCode::connection_failed,
                                  "connect: " + errno_message(socket_error)};
        return std::nullopt;
    }
}

ControlIoError connect_error(std::string_view path, std::string detail) {
    return {ControlIoErrorCode::connection_failed,
            "cannot connect to control socket '" + std::string(path) + "': " + std::move(detail)};
}

} // namespace

ControlClientResult exchange_control_payload(std::string_view socket_path,
                                             std::string_view request_payload,
                                             int timeout_ms) {
    if (socket_path.empty() || socket_path.find('\0') != std::string_view::npos) {
        return ControlIoError{ControlIoErrorCode::invalid_argument,
                              "control socket path must be non-empty without NUL"};
    }
    sockaddr_un address{};
    if (socket_path.size() >= sizeof(address.sun_path)) {
        return ControlIoError{ControlIoErrorCode::invalid_argument,
                              "control socket path exceeds " +
                                  std::to_string(sizeof(address.sun_path) - 1) + " bytes"};
    }
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, socket_path.data(), socket_path.size());

    const int raw_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (raw_fd < 0) {
        return connect_error(socket_path, "create socket: " + errno_message(errno));
    }
    const SocketDescriptor socket(raw_fd);

    int connected = 0;
    for (;;) {
        connected = ::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address),
                              sizeof(address));
        if (connected == 0 || errno != EINTR) break;
    }
    if (connected != 0) {
        const int error = errno;
        if (error != EINPROGRESS && error != EAGAIN) {
            return connect_error(socket_path, errno_message(error));
        }
        if (const auto problem = wait_for_connect(socket.get(), timeout_ms)) {
            if (problem->code == ControlIoErrorCode::timeout)
                return connect_error(socket_path, "timed out");
            return connect_error(socket_path, problem->message);
        }
    }

    if (const auto problem = write_control_frame(socket.get(), request_payload, timeout_ms))
        return ControlIoError{problem->code, "send control request: " + problem->message};
    auto response =
        read_control_frame(socket.get(), max_control_frame_payload_bytes, timeout_ms);
    if (const auto* problem = std::get_if<ControlIoError>(&response))
        return ControlIoError{problem->code, "receive control response: " + problem->message};
    return std::get<std::string>(response);
}

} // namespace sentinel
