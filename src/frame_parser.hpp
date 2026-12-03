#pragma once

#include "ethernet.hpp"
#include "ipv4.hpp"
#include "icmp.hpp"
#include "tcp.hpp"
#include "udp.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <variant>

namespace sentinel {

struct EthernetIpv4Packet {
    EthernetFrame ethernet;
    Ipv4Packet ipv4;
    std::optional<TcpHeader> tcp;
    std::optional<UdpHeader> udp;
    std::optional<IcmpHeader> icmp;
};

struct UnsupportedEtherType {
    std::uint16_t value;
};

using FrameParseResult = std::variant<EthernetIpv4Packet, EthernetError,
                                      Ipv4HeaderError, TcpError, UdpError, IcmpError, UnsupportedEtherType>;

FrameParseResult parse_ethernet_ipv4(std::span<const std::uint8_t> frame);

} // namespace sentinel
