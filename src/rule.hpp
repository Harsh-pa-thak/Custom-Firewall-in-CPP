#pragma once

#include <array>
#include <cstdint>
#include <optional>

namespace sentinel {

using Ipv4Address = std::array<std::uint8_t, 4>;

class Ipv4Cidr {
public:
    // Throws std::invalid_argument for prefixes outside 0..32.
    // Host bits are cleared; omitting the prefix means an exact /32 match.
    explicit Ipv4Cidr(Ipv4Address address, int prefix_length = 32);

    bool contains(const Ipv4Address& address) const;
    Ipv4Address network_address() const;
    int prefix_length() const { return prefix_length_; }

private:
    std::uint32_t network_;
    std::uint32_t mask_;
    int prefix_length_;
};

enum class RuleAction {
    allow,
    drop,
};

// Stored conditions; validate_rule checks protocol/port consistency.
// An absent condition means no restriction on that field.
struct Rule {
    std::optional<Ipv4Cidr> source_address;
    std::optional<Ipv4Cidr> destination_address;
    std::optional<std::uint8_t> protocol;
    std::optional<std::uint16_t> source_port;
    std::optional<std::uint16_t> destination_port;
    RuleAction action{RuleAction::drop};
};

// Checks only address conditions, not protocol, ports or action.
bool matches_addresses(const Rule& rule, const Ipv4Address& source,
                       const Ipv4Address& destination);

struct EthernetIpv4Packet;

// Throws std::invalid_argument if an explicit non-TCP/UDP protocol has ports.
void validate_rule(const Rule& rule);

// Requires successfully parsed packet data. Checks conditions, not action.
// Invalid rule configuration throws; a packet mismatch returns false.
bool matches_rule(const Rule& rule, const EthernetIpv4Packet& packet);

} // namespace sentinel
