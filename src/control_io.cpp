#include "control_io.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <poll.h>
#include <system_error>
#include <sys/socket.h>
#include <utility>

namespace sentinel {
namespace {

using Clock = std::chrono::steady_clock;

std::string errno_message(int error) {
    return std::error_code(error, std::generic_category()).message();
}

int remaining_timeout_ms(Clock::time_point deadline) noexcept {
    const auto now = Clock::now();
    if (now >= deadline) return 0;
    const auto remaining =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    if (remaining <= 0) return 1;
    if (remaining > INT_MAX) return INT_MAX;
    return static_cast<int>(remaining);
}

std::optional<ControlIoError> wait_for_event(int fd, short events,
                                             Clock::time_point deadline) {
    for (;;) {
        pollfd descriptor{fd, events, 0};
        const int ready = ::poll(&descriptor, 1, remaining_timeout_ms(deadline));
        if (ready == 0) {
            return ControlIoError{ControlIoErrorCode::timeout, "control I/O timed out"};
        }
        if (ready < 0) {
            if (errno == EINTR) continue;
            return ControlIoError{ControlIoErrorCode::system_error,
                                  "poll control socket: " + errno_message(errno)};
        }
        if (descriptor.revents & POLLNVAL) {
            return ControlIoError{ControlIoErrorCode::system_error,
                                  "control socket descriptor is invalid"};
        }
        if (descriptor.revents & POLLERR) {
            int socket_error = 0;
            socklen_t size = sizeof(socket_error);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &size) != 0)
                socket_error = errno;
            return ControlIoError{ControlIoErrorCode::system_error,
                                  "control socket error: " +
                                      errno_message(socket_error == 0 ? ECONNRESET : socket_error)};
        }
        if ((descriptor.revents & events) != 0 || (descriptor.revents & POLLHUP) != 0)
            return std::nullopt;
    }
}

std::optional<ControlIoError> read_exact(int fd, std::uint8_t* data, std::size_t size,
                                         Clock::time_point deadline) {
    std::size_t received = 0;
    while (received < size) {
        const ssize_t result = ::recv(fd, data + received, size - received, MSG_DONTWAIT);
        if (result > 0) {
            received += static_cast<std::size_t>(result);
            continue;
        }
        if (result == 0) {
            return ControlIoError{ControlIoErrorCode::closed,
                                  "control connection closed before a complete frame"};
        }
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return ControlIoError{ControlIoErrorCode::system_error,
                                  "read control socket: " + errno_message(errno)};
        }
        if (const auto problem = wait_for_event(fd, POLLIN, deadline)) return problem;
    }
    return std::nullopt;
}

ControlIoError protocol_error(std::string message) {
    return {ControlIoErrorCode::protocol_error, std::move(message)};
}

} // namespace

ControlReadResult read_control_frame(int fd, std::size_t maximum_payload_bytes,
                                     int timeout_ms) {
    if (maximum_payload_bytes == 0 ||
        maximum_payload_bytes > max_control_frame_payload_bytes) {
        return ControlIoError{ControlIoErrorCode::invalid_argument,
                              "invalid maximum control frame payload"};
    }
    const auto deadline =
        Clock::now() + std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 0);
    std::array<std::uint8_t, control_header_bytes> header{};
    if (const auto problem = read_exact(fd, header.data(), header.size(), deadline))
        return *problem;
    auto decoded = decode_control_header(header);
    if (const auto* error = std::get_if<ControlFrameError>(&decoded))
        return protocol_error(error->message);
    const auto payload_length = std::get<ControlFrameHeader>(decoded).payload_length;
    if (payload_length > maximum_payload_bytes) {
        return protocol_error("control frame payload exceeds " +
                              std::to_string(maximum_payload_bytes) + " bytes");
    }
    std::string payload(payload_length, '\0');
    if (const auto problem = read_exact(
            fd, reinterpret_cast<std::uint8_t*>(payload.data()), payload.size(), deadline))
        return *problem;
    return payload;
}

ControlWriteResult write_control_frame(int fd, std::string_view payload, int timeout_ms) {
    auto encoded = encode_control_frame(payload);
    if (const auto* error = std::get_if<ControlFrameError>(&encoded))
        return protocol_error(error->message);
    const auto& frame = std::get<std::string>(encoded);
    const auto deadline =
        Clock::now() + std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 0);
    std::size_t sent = 0;
    while (sent < frame.size()) {
        const ssize_t result =
            ::send(fd, frame.data() + sent, frame.size() - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (result > 0) {
            sent += static_cast<std::size_t>(result);
            continue;
        }
        if (result < 0 && errno == EINTR) continue;
        if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (const auto problem = wait_for_event(fd, POLLOUT, deadline)) return problem;
            continue;
        }
        const int error = result == 0 ? EPIPE : errno;
        return ControlIoError{ControlIoErrorCode::system_error,
                              "write control socket: " + errno_message(error)};
    }
    return std::nullopt;
}

} // namespace sentinel
