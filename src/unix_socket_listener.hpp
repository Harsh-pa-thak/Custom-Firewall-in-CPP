#pragma once

#include <optional>
#include <string>
#include <sys/types.h>

namespace sentinel {

class UnixSocketListener {
public:
    // Binds a new stream socket. A stale socket that refuses connections is
    // unlinked after identity recheck; active sockets and non-socket paths are
    // preserved. Owner-only (0600) unless a read-only group (0660) is requested.
    explicit UnixSocketListener(std::string path,
                                std::optional<gid_t> read_only_group = std::nullopt);
    ~UnixSocketListener();
    UnixSocketListener(const UnixSocketListener&) = delete;
    UnixSocketListener& operator=(const UnixSocketListener&) = delete;
    UnixSocketListener(UnixSocketListener&&) = delete;
    UnixSocketListener& operator=(UnixSocketListener&&) = delete;

    int fd() const noexcept { return fd_; }
    const std::string& path() const noexcept { return path_; }

    // Returns a nonblocking CLOEXEC client fd, or nullopt when none is pending.
    std::optional<int> accept_client();

private:
    void cleanup() noexcept;

    std::string path_;
    int fd_{-1};
    bool bound_{};
    bool have_identity_{};
    dev_t device_{};
    ino_t inode_{};
};

} // namespace sentinel
