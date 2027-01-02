#include "control_client.hpp"
#include "control_io.hpp"
#include "control_protocol.hpp"
#include "control_server.hpp"
#include "unix_socket_listener.hpp"

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <variant>
#include <vector>

namespace {

int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

using namespace sentinel;

class TempDirectory {
public:
    TempDirectory() {
        std::string pattern = "/tmp/sentinel-control-test-XXXXXX";
        char* created = ::mkdtemp(pattern.data());
        if (!created) throw std::runtime_error("mkdtemp failed");
        path_ = created;
    }
    ~TempDirectory() {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }
    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;
    const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
};

class RawSocket {
public:
    explicit RawSocket(int fd) noexcept : fd_(fd) {}
    ~RawSocket() {
        if (fd_ >= 0) ::close(fd_);
    }
    RawSocket(const RawSocket&) = delete;
    RawSocket& operator=(const RawSocket&) = delete;
    int get() const noexcept { return fd_; }

private:
    int fd_;
};

sockaddr_un make_address(std::string_view path) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.data(), path.size());
    return address;
}

RawSocket connect_raw(std::string_view path) {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) throw std::runtime_error("raw socket failed");
    auto address = make_address(path);
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        ::close(fd);
        throw std::runtime_error("raw connect failed");
    }
    return RawSocket(fd);
}

void send_all(int fd, std::string_view data) {
    std::size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t result =
            ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0) throw std::runtime_error("raw send failed");
        sent += static_cast<std::size_t>(result);
    }
}

std::string encoded(std::string_view payload) {
    auto frame = encode_control_frame(payload);
    const auto* bytes = std::get_if<std::string>(&frame);
    if (!bytes) throw std::runtime_error("test frame encoding failed");
    return *bytes;
}

std::string raw_header(std::string_view magic, std::uint32_t length) {
    std::string header(magic);
    header.push_back(static_cast<char>((length >> 24) & 0xff));
    header.push_back(static_cast<char>((length >> 16) & 0xff));
    header.push_back(static_cast<char>((length >> 8) & 0xff));
    header.push_back(static_cast<char>(length & 0xff));
    return header;
}

ControlResponse status_handler(const ControlRequest&) {
    return {true, "state=running rules=1 default=block"};
}

ControlResponse listing_handler(const ControlRequest&) {
    return {true, "rules=2 default=block\n1: allow tcp from any to any\n"
                  "2: block udp from any to any"};
}

ControlResponse throwing_handler(const ControlRequest&) {
    throw std::runtime_error("handler failed");
}

void expect_server_error(ControlServer& server, std::string_view raw,
                         std::string_view expected_part) {
    auto client = connect_raw(server.path());
    send_all(client.get(), raw);
    const bool handled = server.serve_one(status_handler);
    check(handled, "server accepted malformed request client");
    auto response =
        read_control_frame(client.get(), max_control_frame_payload_bytes, 300);
    const auto* payload = std::get_if<std::string>(&response);
    check(payload != nullptr, "malformed request receives framed error");
    if (!payload) return;
    auto parsed = parse_control_response(*payload);
    const auto* error_response = std::get_if<ControlResponse>(&parsed);
    check(error_response && !error_response->ok &&
              error_response->message.find(expected_part) != std::string::npos,
          "malformed request receives ERR diagnostic");
}

void listener_lifecycle_tests(const TempDirectory& temporary) {
    const auto socket_path = temporary.path() / "lifecycle.sock";
    {
        UnixSocketListener listener(socket_path.string());
        check(std::filesystem::exists(socket_path), "listener creates socket path");
        struct stat info {};
        check(::lstat(socket_path.c_str(), &info) == 0 && S_ISSOCK(info.st_mode) &&
                  (info.st_mode & 0777) == 0600,
              "default control socket is mode 0600");
        bool duplicate_failed = false;
        try {
            UnixSocketListener duplicate(socket_path.string());
        } catch (const std::system_error& error) {
            duplicate_failed =
                std::string_view(error.what()).find("bind control socket") !=
                std::string_view::npos;
        }
        check(duplicate_failed, "active socket path cannot be bound twice");
        check(std::filesystem::exists(socket_path),
              "failed duplicate bind preserves the active socket path");
    }
    check(!std::filesystem::exists(socket_path), "listener removes its socket path");

    const auto stale = temporary.path() / "stale.sock";
    {
        const int raw = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (raw < 0) throw std::runtime_error("raw socket failed");
        const auto address = make_address(stale.string());
        if (::bind(raw, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
            ::close(raw);
            throw std::runtime_error("raw bind failed");
        }
        ::close(raw);
    }
    check(std::filesystem::exists(stale), "stale socket fixture exists");
    {
        UnixSocketListener listener(stale.string());
        check(std::filesystem::exists(stale), "listener recovers a stale socket path");
    }
    check(!std::filesystem::exists(stale), "recovered listener removes its socket path");

    const auto preexisting = temporary.path() / "existing.sock";
    {
        std::ofstream output(preexisting);
        output << "keep";
    }
    bool bind_failed = false;
    try {
        UnixSocketListener listener(preexisting.string());
    } catch (const std::system_error& error) {
        bind_failed = std::string_view(error.what()).find("bind control socket") !=
                      std::string_view::npos;
    }
    std::ifstream input(preexisting);
    std::string contents;
    input >> contents;
    check(bind_failed && contents == "keep",
          "listener refuses and preserves a preexisting path");

    const auto replaced = temporary.path() / "replaced.sock";
    {
        UnixSocketListener listener(replaced.string());
        std::filesystem::remove(replaced);
        std::ofstream output(replaced);
        output << "replacement";
    }
    std::ifstream replaced_input(replaced);
    contents.clear();
    replaced_input >> contents;
    check(contents == "replacement",
          "listener cleanup does not unlink a replaced path");
    std::filesystem::remove(replaced);

    const auto grouped = temporary.path() / "grouped.sock";
    {
        UnixSocketListener listener(grouped.string(), ::getegid());
        struct stat info {};
        check(::lstat(grouped.c_str(), &info) == 0 && S_ISSOCK(info.st_mode) &&
                  (info.st_mode & 0777) == 0660 && info.st_gid == ::getegid(),
              "group listener creates mode 0660 socket with requested group");
    }
    check(!std::filesystem::exists(grouped), "group listener removes its socket path");
}

void access_control_server_tests(const TempDirectory& temporary) {
    const uid_t other_uid = ::geteuid() == 0 ? 1 : 0;

    {
        const auto denied_path = temporary.path() / "denied.sock";
        ControlAccessPolicy denied_policy(other_uid);
        ControlServer server(denied_path.string(), denied_policy, 60);
        bool invoked = false;
        auto handler = [&](const ControlRequest&) -> ControlResponse {
            invoked = true;
            return {true, "should not run"};
        };
        auto client = connect_raw(server.path());
        send_all(client.get(), encoded("STATUS"));
        check(server.serve_one(handler), "server consumes denied peer connection");
        auto response =
            read_control_frame(client.get(), max_control_frame_payload_bytes, 300);
        const auto* payload = std::get_if<std::string>(&response);
        auto parsed = payload ? parse_control_response(*payload)
                              : ControlResponseParseResult{std::string{"no frame"}};
        const auto* error = std::get_if<ControlResponse>(&parsed);
        check(error && !error->ok && error->message == "unauthorized" && !invoked,
              "unmatched peer receives unauthorized without handler execution");
    }

    {
        const auto read_path = temporary.path() / "read-only.sock";
        ControlAccessPolicy read_policy(other_uid, ::getegid());
        ControlServer server(read_path.string(), read_policy, 60);
        struct stat info {};
        check(::lstat(read_path.c_str(), &info) == 0 &&
                  (info.st_mode & 0777) == 0660 && info.st_gid == ::getegid(),
              "read-only group policy creates a group-readable socket");
        int invoked = 0;
        auto handler = [&](const ControlRequest&) -> ControlResponse {
            ++invoked;
            return {true, "allowed read"};
        };
        {
            auto client = connect_raw(server.path());
            send_all(client.get(), encoded("STATUS"));
            check(server.serve_one(handler), "server accepts read-only peer STATUS");
            auto response =
                read_control_frame(client.get(), max_control_frame_payload_bytes, 300);
            const auto* payload = std::get_if<std::string>(&response);
            auto parsed = payload ? parse_control_response(*payload)
                                  : ControlResponseParseResult{std::string{"no frame"}};
            const auto* ok = std::get_if<ControlResponse>(&parsed);
            check(ok && ok->ok && ok->message == "allowed read" && invoked == 1,
                  "read-only peer may execute read requests");
        }
        {
            auto client = connect_raw(server.path());
            send_all(client.get(), encoded(
                "RULES ADD allow tcp from any to any destination-port 22"));
            check(server.serve_one(handler), "server consumes read-only mutation request");
            auto response =
                read_control_frame(client.get(), max_control_frame_payload_bytes, 300);
            const auto* payload = std::get_if<std::string>(&response);
            auto parsed = payload ? parse_control_response(*payload)
                                  : ControlResponseParseResult{std::string{"no frame"}};
            const auto* error = std::get_if<ControlResponse>(&parsed);
            check(error && !error->ok &&
                      error->message == "unauthorized: administrator access required" &&
                      invoked == 1,
                  "read-only peer cannot execute management requests");
        }
    }
}

void server_tests(const TempDirectory& temporary) {
    const auto socket_path = temporary.path() / "server.sock";
    ControlServer server(socket_path.string(), 60);

    {
        auto client = connect_raw(server.path());
        send_all(client.get(), encoded("STATUS"));
        check(server.serve_one(status_handler), "server accepts STATUS request");
        auto response =
            read_control_frame(client.get(), max_control_frame_payload_bytes, 300);
        const auto* payload = std::get_if<std::string>(&response);
        check(payload &&
                  *payload == "OK state=running rules=1 default=block",
              "server returns framed status response");
    }
    expect_server_error(server, encoded("STATUS now"),
                        "status does not accept arguments");
    expect_server_error(server, encoded("RULES LIST extra"),
                        "rules list does not accept arguments");
    expect_server_error(server, encoded("RULES ADD"), "rules add requires a rule");
    expect_server_error(server, encoded("RULES REMOVE abc"),
                        "decimal rule id");
    expect_server_error(server, encoded("RULES RELOAD"), "rules reload requires a rule file");
    expect_server_error(server, encoded("BOGUS"), "unsupported control request");
    expect_server_error(server, raw_header("NOPE", 6), "magic");
    expect_server_error(server, raw_header("SNT1", 0), "non-empty");
    expect_server_error(server, raw_header("SNT1", 100000), "exceeds");
    expect_server_error(server, raw_header("SNT1", 8193), "8192");

    {
        auto client = connect_raw(server.path());
        send_all(client.get(), encoded("RULES LIST"));
        check(server.serve_one(listing_handler), "server accepts RULES LIST request");
        auto response =
            read_control_frame(client.get(), max_control_frame_payload_bytes, 300);
        const auto* payload = std::get_if<std::string>(&response);
        auto parsed = payload ? parse_control_response(*payload)
                              : ControlResponseParseResult{std::string{"no frame"}};
        const auto* listing = std::get_if<ControlResponse>(&parsed);
        check(listing && listing->ok &&
                  listing->message ==
                      "rules=2 default=block\n1: allow tcp from any to any\n"
                      "2: block udp from any to any",
              "server transports multiline rule listing response");
    }

    {
        auto client = connect_raw(server.path());
        send_all(client.get(), encoded("STATUS"));
        const bool handled = server.serve_one(throwing_handler);
        check(handled, "throwing handler connection is contained");
        auto response =
            read_control_frame(client.get(), max_control_frame_payload_bytes, 300);
        const auto* payload = std::get_if<std::string>(&response);
        check(payload && *payload == "ERR internal request failure",
              "throwing handler returns bounded error response");
    }

    {
        auto partial = connect_raw(server.path());
        send_all(partial.get(), "SNT1");
        check(server.serve_one(status_handler),
              "incomplete request still consumes one accepted client");
    }
    {
        auto client = connect_raw(server.path());
        send_all(client.get(), encoded("STATUS"));
        check(server.serve_one(status_handler),
              "server remains usable after malformed and incomplete requests");
        auto response =
            read_control_frame(client.get(), max_control_frame_payload_bytes, 300);
        const auto* payload = std::get_if<std::string>(&response);
        check(payload && payload->starts_with("OK state=running"),
              "server returns valid response after failures");
    }
}

void client_tests(const TempDirectory& temporary) {
    const auto down_path = temporary.path() / "absent.sock";
    auto down = exchange_control_payload(down_path.string(), "STATUS", 200);
    const auto* down_error = std::get_if<ControlIoError>(&down);
    check(down_error && down_error->code == ControlIoErrorCode::connection_failed &&
              down_error->message.find("cannot connect to control socket") !=
                  std::string::npos,
          "client reports a missing daemon socket");

    auto empty = exchange_control_payload("", "STATUS", 200);
    const auto* empty_error = std::get_if<ControlIoError>(&empty);
    check(empty_error && empty_error->code == ControlIoErrorCode::invalid_argument,
          "client rejects an empty socket path");
    const std::string long_path(128, 's');
    auto too_long = exchange_control_payload(long_path, "STATUS", 200);
    const auto* long_error = std::get_if<ControlIoError>(&too_long);
    check(long_error && long_error->code == ControlIoErrorCode::invalid_argument,
          "client rejects an over-limit socket path");

    const auto socket_path = temporary.path() / "client.sock";
    ControlServer server(socket_path.string(), 200);
    std::jthread serving([&](std::stop_token stop) {
        while (!stop.stop_requested()) {
            pollfd descriptor{server.fd(), POLLIN, 0};
            const int ready = ::poll(&descriptor, 1, 20);
            if (ready > 0 && (descriptor.revents & POLLIN))
                static_cast<void>(server.serve_one(status_handler));
        }
    });
    auto response = exchange_control_payload(socket_path.string(), "STATUS", 500);
    serving.request_stop();
    serving.join();
    const auto* response_payload = std::get_if<std::string>(&response);
    check(response_payload &&
              *response_payload == "OK state=running rules=1 default=block",
          "client exchanges one framed request and response");

    const auto closing_path = temporary.path() / "closing.sock";
    UnixSocketListener closing_listener(closing_path.string());
    std::jthread closer([&](std::stop_token stop) {
        while (!stop.stop_requested()) {
            pollfd descriptor{closing_listener.fd(), POLLIN, 0};
            if (::poll(&descriptor, 1, 20) > 0 && (descriptor.revents & POLLIN)) {
                if (const auto client = closing_listener.accept_client()) {
                    ::close(*client);
                    return;
                }
            }
        }
    });
    auto closed = exchange_control_payload(closing_path.string(), "STATUS", 500);
    closer.request_stop();
    closer.join();
    check(std::holds_alternative<ControlIoError>(closed),
          "client reports closed peer before response");
}

} // namespace

int main() {
    TempDirectory temporary;
    listener_lifecycle_tests(temporary);
    access_control_server_tests(temporary);
    server_tests(temporary);
    client_tests(temporary);
    if (failures != 0) {
        std::cerr << failures << " control socket checks failed\n";
        return 1;
    }
    std::cout << "Control socket tests passed\n";
    return 0;
}
