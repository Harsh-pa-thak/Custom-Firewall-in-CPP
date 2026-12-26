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
    : ControlServer(socket_path, ControlAccessPolicy::for_current_process(),
                    io_timeout_ms) {}

ControlServer::ControlServer(const std::string& socket_path,
                             std::optional<gid_t> read_only_group, int io_timeout_ms)
    : ControlServer(socket_path,
                    ControlAccessPolicy::for_current_process(read_only_group),
                    io_timeout_ms) {}

ControlServer::ControlServer(const std::string& socket_path,
                             ControlAccessPolicy policy, int io_timeout_ms)
    : listener_(socket_path, policy.read_only_group()),
      policy_(policy),
      io_timeout_ms_(io_timeout_ms) {}

bool ControlServer::serve_one(const Handler& handler) {
    const auto accepted = listener_.accept_client();
    if (!accepted) return false;
    const ClientDescriptor client(*accepted);
    const auto reply = [&](const ControlResponse& response) {
        static_cast<void>(write_control_frame(
            *accepted, serialize_control_response(response), io_timeout_ms_));
    };
    const auto deny = [&](const char* reason) {
        static_cast<void>(read_control_frame(
            *accepted, max_control_request_payload_bytes, io_timeout_ms_));
        reply({false, reason});
    };

    const auto credentials = read_control_peer_credentials(*accepted);
    if (!credentials) {
        deny("unauthorized");
        return true;
    }
    const ControlRole role = policy_.classify(*credentials);
    if (role == ControlRole::denied) {
        deny("unauthorized");
        return true;
    }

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

    const auto& request = std::get<ControlRequest>(parsed);
    if (!control_role_allows(role, required_access(request))) {
        reply({false, "unauthorized: administrator access required"});
        return true;
    }

    ControlResponse response{false, "internal request failure"};
    try {
        response = handler(request);
    } catch (const std::exception&) {
        response = {false, "internal request failure"};
    } catch (...) {
        response = {false, "internal request failure"};
    }
    reply(response);
    return true;
}

} // namespace sentinel
