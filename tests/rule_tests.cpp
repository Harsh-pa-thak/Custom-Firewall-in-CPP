#include "rule.hpp"

#include <iostream>
#include <string_view>

namespace {
int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}
} // namespace

int main() {
    const sentinel::Rule default_rule{};
    check(default_rule.action == sentinel::RuleAction::drop,
          "omitted action does not implicitly allow");
    check(!default_rule.source_address && !default_rule.destination_address &&
              !default_rule.protocol && !default_rule.source_port &&
              !default_rule.destination_port,
          "omitted conditions have no restriction");

    sentinel::Rule ssh_rule{};
    ssh_rule.source_address = sentinel::Ipv4Address{192, 168, 100, 10};
    ssh_rule.destination_address = sentinel::Ipv4Address{192, 168, 100, 20};
    ssh_rule.protocol = 6; // IPv4 protocol number for TCP.
    ssh_rule.destination_port = 22;
    ssh_rule.action = sentinel::RuleAction::allow;
    check(ssh_rule.source_address == sentinel::Ipv4Address{192, 168, 100, 10} &&
              ssh_rule.destination_address == sentinel::Ipv4Address{192, 168, 100, 20} &&
              ssh_rule.protocol == 6 && ssh_rule.destination_port == 22 &&
              !ssh_rule.source_port && ssh_rule.action == sentinel::RuleAction::allow,
          "TCP/22 policy can be represented without restricting the source port");

    ssh_rule.source_port = 0;
    check(ssh_rule.source_port.has_value() && ssh_rule.source_port == 0,
          "explicit port zero is distinct from an omitted port");
    ssh_rule.source_port = 65535;
    check(ssh_rule.source_port == 65535, "maximum port can be represented");
    ssh_rule.source_port.reset();
    check(!ssh_rule.source_port, "a condition can be removed explicitly");

    const sentinel::Ipv4Address client{192, 168, 100, 10};
    const sentinel::Ipv4Address server{192, 168, 100, 20};
    check(sentinel::matches_addresses(default_rule, client, server),
          "no address conditions matches any address pair, regardless of action");
    check(sentinel::matches_addresses(ssh_rule, client, server),
          "both exact address conditions match");
    check(!sentinel::matches_addresses(ssh_rule, server, client),
          "reversed direction does not match");
    for (std::size_t octet = 0; octet < client.size(); ++octet) {
        auto wrong_source = client;
        wrong_source[octet] ^= 1;
        auto wrong_destination = server;
        wrong_destination[octet] ^= 1;
        check(!sentinel::matches_addresses(ssh_rule, wrong_source, server),
              "source mismatch in any octet fails");
        check(!sentinel::matches_addresses(ssh_rule, client, wrong_destination),
              "destination mismatch in any octet fails");
    }

    auto source_only = ssh_rule;
    source_only.destination_address.reset();
    check(sentinel::matches_addresses(source_only, client, client) &&
              !sentinel::matches_addresses(source_only, server, server),
          "omitting destination leaves source restriction active");
    auto destination_only = ssh_rule;
    destination_only.source_address.reset();
    check(sentinel::matches_addresses(destination_only, server, server) &&
              !sentinel::matches_addresses(destination_only, client, client),
          "omitting source leaves destination restriction active");

    auto zero_source = default_rule;
    zero_source.source_address = sentinel::Ipv4Address{0, 0, 0, 0};
    check(sentinel::matches_addresses(zero_source, {0, 0, 0, 0}, server) &&
              !sentinel::matches_addresses(zero_source, client, server),
          "explicit zero address is exact, not a wildcard");

    return failures == 0 ? 0 : 1;
}
