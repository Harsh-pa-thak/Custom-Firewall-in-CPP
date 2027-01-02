#include "unix_socket_listener.hpp"

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <stdexcept>
#include <system_error>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>

namespace sentinel {
namespace {

// Removes only a socket that exists, refuses connections, and still matches
// the inspected inode. Non-socket paths and active listeners are preserved.
void remove_stale_socket(const std::string& path, const sockaddr_un& address) {
    struct stat initial {};
    if (::lstat(path.c_str(), &initial) != 0) {
        if (errno == ENOENT) return;
        throw std::system_error(errno, std::generic_category(),
                                "inspect control socket " + path);
    }
    if (!S_ISSOCK(initial.st_mode)) return;

    const int probe = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (probe < 0) {
        throw std::system_error(errno, std::generic_category(),
                                "create control socket probe");
    }
    const int connected =
        ::connect(probe, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    const int connect_error = connected == 0 ? 0 : errno;
    ::close(probe);
    if (connected == 0 || connect_error != ECONNREFUSED) return;

    struct stat current {};
    if (::lstat(path.c_str(), &current) != 0) {
        if (errno == ENOENT) return;
        throw std::system_error(errno, std::generic_category(),
                                "inspect control socket " + path);
    }
    if (current.st_dev != initial.st_dev || current.st_ino != initial.st_ino) return;
    if (::unlink(path.c_str()) != 0 && errno != ENOENT) {
        throw std::system_error(errno, std::generic_category(),
                                "remove stale control socket " + path);
    }
}

} // namespace

UnixSocketListener::UnixSocketListener(std::string path,
                                       std::optional<gid_t> read_only_group)
    : path_(std::move(path)) {
    if (path_.empty() || path_.find('\0') != std::string::npos) {
        throw std::invalid_argument("control socket path must be non-empty without NUL");
    }
    sockaddr_un address{};
    if (path_.size() >= sizeof(address.sun_path)) {
        throw std::invalid_argument("control socket path exceeds " +
                                    std::to_string(sizeof(address.sun_path) - 1) + " bytes");
    }

    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path_.data(), path_.size());
    remove_stale_socket(path_, address);

    fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd_ < 0) {
        throw std::system_error(errno, std::generic_category(), "create control socket");
    }

    if (::bind(fd_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        const int error = errno;
        ::close(fd_);
        fd_ = -1;
        throw std::system_error(error, std::generic_category(),
                                "bind control socket " + path_);
    }
    bound_ = true;

    struct stat info {};
    if (::lstat(path_.c_str(), &info) != 0) {
        const int error = errno;
        cleanup();
        throw std::system_error(error, std::generic_category(),
                                "inspect control socket " + path_);
    }
    have_identity_ = true;
    device_ = info.st_dev;
    inode_ = info.st_ino;

    if (read_only_group &&
        ::chown(path_.c_str(), static_cast<uid_t>(-1), *read_only_group) != 0) {
        const int error = errno;
        cleanup();
        throw std::system_error(error, std::generic_category(),
                                "set control socket group " + path_);
    }
    if (::chmod(path_.c_str(), read_only_group ? 0660 : 0600) != 0) {
        const int error = errno;
        cleanup();
        throw std::system_error(error, std::generic_category(),
                                "set control socket permissions " + path_);
    }
    struct stat secured {};
    if (::lstat(path_.c_str(), &secured) != 0 || secured.st_dev != device_ ||
        secured.st_ino != inode_) {
        cleanup();
        throw std::runtime_error("control socket path changed while setting permissions: " +
                                 path_);
    }

    if (::listen(fd_, 8) != 0) {
        const int error = errno;
        cleanup();
        throw std::system_error(error, std::generic_category(),
                                "listen on control socket " + path_);
    }
}

UnixSocketListener::~UnixSocketListener() { cleanup(); }

void UnixSocketListener::cleanup() noexcept {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    if (bound_ && have_identity_) {
        struct stat info {};
        if (::lstat(path_.c_str(), &info) == 0 && info.st_dev == device_ &&
            info.st_ino == inode_) {
            static_cast<void>(::unlink(path_.c_str()));
        }
    }
    bound_ = false;
    have_identity_ = false;
}

std::optional<int> UnixSocketListener::accept_client() {
    for (;;) {
        const int client = ::accept4(fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (client >= 0) return client;
        if (errno == EINTR || errno == ECONNABORTED) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return std::nullopt;
        throw std::system_error(errno, std::generic_category(), "accept control connection");
    }
}

} // namespace sentinel
