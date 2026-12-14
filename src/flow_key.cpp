#include "flow_key.hpp"
#include "frame_parser.hpp"

namespace sentinel {

FlowKeyResult extract_flow_key(const ParsedIpv4Packet& packet) {
    const auto& ip = packet.ipv4;
    if (ip.more_fragments || ip.fragment_offset_bytes != 0) {
        return FlowKeyError::fragmented_packet;
    }
    const auto protocol = ip.header.protocol;
    if (protocol != 6 && protocol != 17) {
        return FlowKeyError::unsupported_protocol;
    }
    if (packet.icmp || (protocol == 6 && packet.udp) ||
        (protocol == 17 && packet.tcp)) {
        return FlowKeyError::inconsistent_transport_headers;
    }
    FlowKey key{ip.header.source_address, ip.header.destination_address, 0, 0, protocol};
    if (protocol == 6) {
        if (!packet.tcp) return FlowKeyError::missing_transport_header;
        key.source_port = packet.tcp->source_port;
        key.destination_port = packet.tcp->destination_port;
    } else {
        if (!packet.udp) return FlowKeyError::missing_transport_header;
        key.source_port = packet.udp->source_port;
        key.destination_port = packet.udp->destination_port;
    }
    return key;
}

} // namespace sentinel
