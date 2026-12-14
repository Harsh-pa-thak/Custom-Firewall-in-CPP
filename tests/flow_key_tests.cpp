#include "flow_key.hpp"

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
    const sentinel::FlowKey tcp{
        {192, 168, 100, 10}, {192, 168, 100, 20}, 50000, 443, 6};
    const auto copy = tcp;
    check(tcp == copy, "identical endpoints and protocol identify the same flow");

    for (std::size_t octet = 0; octet < 4; ++octet) {
        auto changed = tcp;
        changed.source_address[octet] ^= 1;
        check(changed != tcp, "each source address octet contributes to identity");
        changed = tcp;
        changed.destination_address[octet] ^= 1;
        check(changed != tcp, "each destination address octet contributes to identity");
    }
    auto changed = tcp;
    ++changed.source_port;
    check(changed != tcp, "another client port identifies a different flow");
    changed = tcp;
    ++changed.destination_port;
    check(changed != tcp, "another service port identifies a different flow");
    changed = tcp;
    changed.protocol = 17;
    check(changed != tcp, "TCP and UDP with identical endpoints are distinct");

    const sentinel::FlowKey reply{tcp.destination_address, tcp.source_address,
                                 tcp.destination_port, tcp.source_port, tcp.protocol};
    check(reply != tcp, "swapped endpoints identify the reverse direction");
    check(sentinel::reverse_flow_key(tcp) == reply,
          "reversal swaps both endpoints and preserves protocol");
    check(sentinel::reverse_flow_key(reply) == tcp, "reversing twice restores the key");

    const sentinel::FlowKey limits{{0, 0, 0, 0}, {255, 255, 255, 255}, 0, 65535, 255};
    check(limits.source_port == 0 && limits.destination_port == 65535 &&
              limits.protocol == 255,
          "storage preserves boundaries without claiming protocol validity");
    const sentinel::FlowKey zero{};
    check(zero.source_address == std::array<std::uint8_t, 4>{} &&
              zero.destination_address == std::array<std::uint8_t, 4>{} &&
              zero.source_port == 0 && zero.destination_port == 0 && zero.protocol == 0,
          "default fields are initialized; zero is a value, not a wildcard");
    check(zero != limits, "boundary values remain distinct");
    const auto reversed_limits = sentinel::reverse_flow_key(limits);
    check(reversed_limits.source_address == limits.destination_address &&
              reversed_limits.destination_address == limits.source_address &&
              reversed_limits.source_port == 65535 && reversed_limits.destination_port == 0 &&
              reversed_limits.protocol == 255,
          "reversal preserves numeric boundaries");
    return failures == 0 ? 0 : 1;
}
