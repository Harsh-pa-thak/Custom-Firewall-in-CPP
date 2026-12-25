#include "control_access.hpp"

#include <sys/socket.h>
#include <type_traits>
#include <unistd.h>
#include <variant>

namespace sentinel {

std::optional<ControlPeerCredentials> read_control_peer_credentials(int fd) noexcept {
    if (fd < 0) return std::nullopt;
    ucred credentials{};
    socklen_t length = sizeof(credentials);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0)
        return std::nullopt;
    if (length != sizeof(credentials) || credentials.pid < 0)
        return std::nullopt;
    return ControlPeerCredentials{credentials.pid, credentials.uid, credentials.gid};
}

ControlAccessPolicy::ControlAccessPolicy(
    uid_t administrator_uid, std::optional<gid_t> read_only_group) noexcept
    : administrator_uid_(administrator_uid), read_only_group_(read_only_group) {}

ControlAccessPolicy ControlAccessPolicy::for_current_process(
    std::optional<gid_t> read_only_group) noexcept {
    return ControlAccessPolicy(::geteuid(), read_only_group);
}

ControlRole ControlAccessPolicy::classify(
    const ControlPeerCredentials& credentials) const noexcept {
    if (credentials.user_id == administrator_uid_)
        return ControlRole::administrator;
    if (read_only_group_ && credentials.group_id == *read_only_group_)
        return ControlRole::read_only;
    return ControlRole::denied;
}

ControlAccess required_access(const ControlRequest& request) noexcept {
    return std::visit(
        [](const auto& command) -> ControlAccess {
            using Command = std::decay_t<decltype(command)>;
            if constexpr (std::is_same_v<Command, ControlRulesAddRequest> ||
                          std::is_same_v<Command, ControlRulesRemoveRequest> ||
                          std::is_same_v<Command, ControlRulesReloadRequest>) {
                return ControlAccess::manage;
            } else {
                return ControlAccess::read;
            }
        },
        request);
}

bool control_role_allows(ControlRole role, ControlAccess access) noexcept {
    if (role == ControlRole::administrator) return true;
    return role == ControlRole::read_only && access == ControlAccess::read;
}

} // namespace sentinel
