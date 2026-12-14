#pragma once

#include <array>
#include <cstdint>
#include <variant>

namespace sentinel {

enum class FlowDirection { original, reverse };

// Directional IPv4 transport identity, not proof of a valid connection.
// Addresses use wire-order octets; ports are decoded numeric values.
// This value type does not validate protocols or extract keys from packets.
// ICMP and IPv6 require different handling.
struct FlowKey {
    std::array<std::uint8_t, 4> source_address{};
    std::array<std::uint8_t, 4> destination_address{};
    std::uint16_t source_port{};
    std::uint16_t destination_port{};
    std::uint8_t protocol{};

    bool operator==(const FlowKey&) const = default;
};

constexpr FlowKey reverse_flow_key(const FlowKey& key) noexcept {
    return {key.destination_address, key.source_address,
            key.destination_port, key.source_port, key.protocol};
}

struct ParsedIpv4Packet;

enum class FlowKeyError {
    fragmented_packet,
    unsupported_protocol,
    missing_transport_header,
    inconsistent_transport_headers,
};

using FlowKeyResult = std::variant<FlowKey, FlowKeyError>;

// Consumes successfully parsed IPv4 data; does not revalidate raw packet bytes.
// Rejects all fragments, including first fragments. No ports are invented.
// Error priority: fragment, unsupported protocol, inconsistent headers, missing header.
FlowKeyResult extract_flow_key(const ParsedIpv4Packet& packet);

} // namespace sentinel
