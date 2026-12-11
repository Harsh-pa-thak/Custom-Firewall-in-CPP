#include "rule.hpp"

#include <iostream>
#include <limits>
#include <stdexcept>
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
    ssh_rule.source_address = sentinel::Ipv4Cidr{{192, 168, 100, 10}, 32};
    ssh_rule.destination_address = sentinel::Ipv4Cidr{{192, 168, 100, 20}, 32};
    ssh_rule.protocol = 6; // IPv4 protocol number for TCP.
    ssh_rule.destination_port = 22;
    ssh_rule.action = sentinel::RuleAction::allow;
    check(ssh_rule.source_address && ssh_rule.destination_address &&
              ssh_rule.source_address->network_address() == sentinel::Ipv4Address{192, 168, 100, 10} &&
              ssh_rule.destination_address->network_address() == sentinel::Ipv4Address{192, 168, 100, 20} &&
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
    zero_source.source_address = sentinel::Ipv4Cidr{{0, 0, 0, 0}, 32};
    check(sentinel::matches_addresses(zero_source, {0, 0, 0, 0}, server) &&
              !sentinel::matches_addresses(zero_source, client, server),
          "explicit zero address is exact, not a wildcard");

    const sentinel::Ipv4Cidr subnet{{192, 168, 100, 42}, 24};
    check(subnet.network_address() == sentinel::Ipv4Address{192, 168, 100, 0} &&
              subnet.prefix_length() == 24,
          "CIDR construction normalizes host bits");
    check(subnet.contains(client) && subnet.contains({192, 168, 100, 0}) &&
              subnet.contains({192, 168, 100, 255}),
          "/24 includes interior and both endpoints");
    check(!subnet.contains({192, 168, 99, 255}) && !subnet.contains({192, 168, 101, 0}),
          "/24 excludes immediate neighboring ranges");

    const sentinel::Ipv4Cidr half_subnet{{192, 168, 100, 200}, 25};
    check(half_subnet.network_address() == sentinel::Ipv4Address{192, 168, 100, 128} &&
              half_subnet.contains({192, 168, 100, 128}) &&
              half_subnet.contains({192, 168, 100, 255}) &&
              !half_subnet.contains({192, 168, 100, 127}) &&
              !half_subnet.contains({192, 168, 101, 0}),
          "/25 matches the upper half of an octet range");

    const sentinel::Ipv4Cidr any{{192, 168, 100, 42}, 0};
    check(any.network_address() == sentinel::Ipv4Address{0, 0, 0, 0} &&
              any.contains({0, 0, 0, 0}) && any.contains({255, 255, 255, 255}),
          "/0 includes the entire IPv4 address space");
    const sentinel::Ipv4Cidr pair{{192, 168, 100, 11}, 31};
    check(pair.contains({192, 168, 100, 10}) && pair.contains({192, 168, 100, 11}) &&
              !pair.contains({192, 168, 100, 9}) && !pair.contains({192, 168, 100, 12}),
          "/31 includes exactly two neighboring addresses");
    const sentinel::Ipv4Cidr exact{client};
    check(exact.prefix_length() == 32 && exact.contains(client) && !exact.contains(server),
          "default /32 preserves exact matching");

    // For every prefix, flipping a network bit must fail; a host bit must match.
    for (int prefix = 0; prefix <= 32; ++prefix) {
        const sentinel::Ipv4Cidr range{client, prefix};
        check(range.contains(client), "every prefix contains its original address");
        for (int bit = 0; bit < 32; ++bit) {
            auto changed = client;
            changed[bit / 8] ^= static_cast<std::uint8_t>(0x80u >> (bit % 8));
            check(range.contains(changed) == (bit >= prefix),
                  "only changes to host bits retain membership");
        }
    }
    for (const int prefix : {-1, 33, 256, std::numeric_limits<int>::min(),
                              std::numeric_limits<int>::max()}) {
        bool rejected = false;
        try {
            const sentinel::Ipv4Cidr invalid{client, prefix};
            (void)invalid;
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        check(rejected, "invalid prefix is rejected before mask construction");
    }

    sentinel::Rule subnet_rule{};
    subnet_rule.source_address = subnet;
    subnet_rule.destination_address = sentinel::Ipv4Cidr{{10, 0, 0, 99}, 24};
    check(sentinel::matches_addresses(subnet_rule, client, {10, 0, 0, 7}),
          "both source and destination subnet conditions match");
    check(!sentinel::matches_addresses(subnet_rule, {192, 168, 101, 1}, {10, 0, 0, 7}) &&
              !sentinel::matches_addresses(subnet_rule, client, {10, 0, 1, 7}),
          "either subnet condition can reject the address pair");
    subnet_rule.source_address = any;
    check(sentinel::matches_addresses(subnet_rule, {203, 0, 113, 5}, {10, 0, 0, 7}) &&
              !sentinel::matches_addresses(subnet_rule, client, {10, 0, 1, 7}),
          "source /0 does not bypass the destination restriction");

    return failures == 0 ? 0 : 1;
}
