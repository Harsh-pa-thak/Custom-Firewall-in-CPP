#pragma once

#include "ethernet.hpp"
#include "ipv4.hpp"
#include "tcp.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <variant>

namespace sentinel {

struct EthernetIpv4Packet {
    EthernetFrame ethernet;
    Ipv4Packet ipv4;
    std::optional<TcpHeader> tcp;
};

struct UnsupportedEtherType {
    std::uint16_t value;
};

using FrameParseResult = std::variant<EthernetIpv4Packet, EthernetError,
                                      Ipv4HeaderError, TcpError, UnsupportedEtherType>;

FrameParseResult parse_ethernet_ipv4(std::span<const std::uint8_t> frame);

} // namespace sentinel
