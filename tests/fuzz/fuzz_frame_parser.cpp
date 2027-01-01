#include "frame_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <variant>

namespace {

template <typename... Ts>
struct Overloaded : Ts... {
    using Ts::operator()...;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::uint8_t> frame(data, size);
    const auto result = sentinel::parse_ethernet_ipv4(frame);

    if (const auto* packet = std::get_if<sentinel::EthernetIpv4Packet>(&result)) {
        const auto& ethernet = packet->ethernet;
        if (ethernet.payload_offset > size || ethernet.payload_length > size - ethernet.payload_offset) {
            std::abort();
        }
        const auto& ipv4 = packet->ipv4;
        const auto ip_payload_size = size - ethernet.payload_offset;
        if (ipv4.header.header_length_bytes < 20 ||
            ipv4.header.header_length_bytes > ipv4.header.total_length_bytes ||
            ipv4.header.total_length_bytes > ip_payload_size) {
            std::abort();
        }
        if (ipv4.payload_offset != ipv4.header.header_length_bytes ||
            ipv4.payload_length != ipv4.header.total_length_bytes - ipv4.header.header_length_bytes ||
            ipv4.options.size() != ipv4.header.header_length_bytes - 20) {
            std::abort();
        }
        const bool fragment = ipv4.more_fragments || ipv4.fragment_offset_bytes != 0;
        if (packet->tcp && (fragment || ipv4.header.protocol != 6)) std::abort();
        if (packet->udp && (fragment || ipv4.header.protocol != 17)) std::abort();
        if (packet->icmp && (fragment || ipv4.header.protocol != 1)) std::abort();
    }
    return 0;
}
