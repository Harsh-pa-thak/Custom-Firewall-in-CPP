#pragma once

#include "control_protocol.hpp"

#include <optional>
#include <sys/types.h>

namespace sentinel {

struct ControlPeerCredentials {
    pid_t process_id{};
    uid_t user_id{};
    gid_t group_id{};
};

// Reads Linux SO_PEERCRED credentials captured when the peer connected.
std::optional<ControlPeerCredentials> read_control_peer_credentials(int fd) noexcept;

enum class ControlRole {
    denied,
    read_only,
    administrator,
};

enum class ControlAccess {
    read,
    manage,
};

class ControlAccessPolicy {
public:
    explicit ControlAccessPolicy(
        uid_t administrator_uid,
        std::optional<gid_t> read_only_group = std::nullopt) noexcept;
    static ControlAccessPolicy for_current_process(
        std::optional<gid_t> read_only_group = std::nullopt) noexcept;

    uid_t administrator_uid() const noexcept { return administrator_uid_; }
    std::optional<gid_t> read_only_group() const noexcept {
        return read_only_group_;
    }

    ControlRole classify(const ControlPeerCredentials& credentials) const noexcept;

private:
    uid_t administrator_uid_;
    std::optional<gid_t> read_only_group_;
};

ControlAccess required_access(const ControlRequest& request) noexcept;
bool control_role_allows(ControlRole role, ControlAccess access) noexcept;

} // namespace sentinel
