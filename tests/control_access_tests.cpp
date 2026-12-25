#include "control_access.hpp"
#include "control_protocol.hpp"

#include <iostream>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

namespace {

int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

using namespace sentinel;

void peer_credential_tests() {
    check(!read_control_peer_credentials(-1).has_value(),
          "invalid descriptor has no peer credentials");

    int descriptors[2]{-1, -1};
    const bool created =
        ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, descriptors) == 0;
    check(created, "socketpair for peer credentials created");
    if (created) {
        const auto credentials = read_control_peer_credentials(descriptors[1]);
        check(credentials.has_value(), "connected socketpair has peer credentials");
        if (credentials) {
            check(credentials->process_id == ::getpid(),
                  "peer credentials report the process id");
            check(credentials->user_id == ::geteuid(),
                  "peer credentials report the effective user id");
            check(credentials->group_id == ::getegid(),
                  "peer credentials report the effective group id");
        }
        ::close(descriptors[0]);
        ::close(descriptors[1]);
        check(!read_control_peer_credentials(descriptors[0]).has_value(),
              "closed descriptor has no peer credentials");
    }
}

void policy_tests() {
    const uid_t owner_uid = ::geteuid();
    const uid_t other_uid = owner_uid == 0 ? 1 : 0;
    const gid_t owner_gid = ::getegid();
    const gid_t other_gid = owner_gid == 0 ? 1 : 0;

    ControlAccessPolicy owner_only(owner_uid);
    check(owner_only.administrator_uid() == owner_uid,
          "policy keeps its administrator uid");
    check(!owner_only.read_only_group().has_value(),
          "owner-only policy has no read-only group");
    check(owner_only.classify(ControlPeerCredentials{10, owner_uid, other_gid}) ==
              ControlRole::administrator,
          "matching uid is an administrator regardless of gid");
    check(owner_only.classify(ControlPeerCredentials{11, other_uid, owner_gid}) ==
              ControlRole::denied,
          "mismatched uid is denied without a read-only group");

    ControlAccessPolicy grouped(owner_uid, owner_gid);
    check(grouped.read_only_group() == owner_gid, "policy keeps its read-only group");
    check(grouped.classify(ControlPeerCredentials{12, owner_uid, other_gid}) ==
              ControlRole::administrator,
          "administrator uid wins over read-only group");
    check(grouped.classify(ControlPeerCredentials{13, other_uid, owner_gid}) ==
              ControlRole::read_only,
          "matching non-owner gid is read-only");
    check(grouped.classify(ControlPeerCredentials{14, other_uid, other_gid}) ==
              ControlRole::denied,
          "non-owner with unmatched gid is denied");

    const auto current = ControlAccessPolicy::for_current_process(owner_gid);
    check(current.administrator_uid() == owner_uid && current.read_only_group() == owner_gid,
          "current-process policy uses effective uid and requested group");
}

void request_tests() {
    check(required_access(ControlRequest{ControlStatusRequest{}}) == ControlAccess::read,
          "STATUS is a read request");
    check(required_access(ControlRequest{ControlStatsRequest{}}) == ControlAccess::read,
          "STATS is a read request");
    check(required_access(ControlRequest{ControlAlertsRequest{}}) == ControlAccess::read,
          "ALERTS is a read request");
    check(required_access(ControlRequest{ControlRulesListRequest{}}) == ControlAccess::read,
          "RULES LIST is a read request");
    check(required_access(ControlRequest{ControlRulesAddRequest{"allow icmp from any to any"}}) ==
              ControlAccess::manage,
          "RULES ADD is a management request");
    check(required_access(ControlRequest{ControlRulesRemoveRequest{"1"}}) ==
              ControlAccess::manage,
          "RULES REMOVE is a management request");
    check(required_access(ControlRequest{ControlRulesReloadRequest{"/tmp/rules"}}) ==
              ControlAccess::manage,
          "RULES RELOAD is a management request");

    check(control_role_allows(ControlRole::administrator, ControlAccess::read),
          "administrator may read");
    check(control_role_allows(ControlRole::administrator, ControlAccess::manage),
          "administrator may manage");
    check(control_role_allows(ControlRole::read_only, ControlAccess::read),
          "read-only role may read");
    check(!control_role_allows(ControlRole::read_only, ControlAccess::manage),
          "read-only role may not manage");
    check(!control_role_allows(ControlRole::denied, ControlAccess::read),
          "denied role may not read");
    check(!control_role_allows(ControlRole::denied, ControlAccess::manage),
          "denied role may not manage");
}

} // namespace

int main() {
    peer_credential_tests();
    policy_tests();
    request_tests();
    if (failures != 0) {
        std::cerr << failures << " control access checks failed\n";
        return 1;
    }
    std::cout << "Control access tests passed\n";
    return 0;
}
