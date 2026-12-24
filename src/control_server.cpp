#include "control_server.hpp"

#include <exception>
#include <unistd.h>
#include <utility>

namespace sentinel {
namespace {

class ClientDescriptor {
public:
    explicit ClientDescriptor(int fd) noexcept : fd_(fd) {}
    ~ClientDescriptor() {
        if (fd_ >= 0) ::close(fd_);
    }
    ClientDescriptor(const ClientDescriptor&) = delete;
    ClientDescriptor& operator=(const ClientDescriptor&) = delete;

private:
    int fd_;
};

} // namespace

ControlServer::ControlServer(const std::string& socket_path, int io_timeout_ms)
    : listener_(socket_path), io_timeout_ms_(io_timeout_ms) {}

bool ControlServer::serve_one(const Handler& handler) {
    const auto accepted = listener_.accept_client();
    if (!accepted) return false;
    const ClientDescriptor client(*accepted);
    const auto reply = [&](const ControlResponse& response) {
        static_cast<void>(write_control_frame(
            *accepted, serialize_control_response(response), io_timeout_ms_));
    };

    auto request_frame =
        read_control_frame(*accepted, max_control_request_payload_bytes, io_timeout_ms_);
    if (const auto* io_error = std::get_if<ControlIoError>(&request_frame)) {
        if (io_error->code == ControlIoErrorCode::protocol_error)
            reply({false, "invalid request: " + io_error->message});
        return true;
    }

    auto parsed = parse_control_request(std::get<std::string>(request_frame));
    if (const auto* error = std::get_if<ControlRequestError>(&parsed)) {
        reply({false, "invalid request: " + error->message});
        return true;
    }

    ControlResponse response{false, "internal request failure"};
    try {
        response = handler(std::get<ControlRequest>(parsed));
    } catch (const std::exception&) {
        response = {false, "internal request failure"};
    } catch (...) {
        response = {false, "internal request failure"};
    }
    reply(response);
    return true;
}

} // namespace sentinel
