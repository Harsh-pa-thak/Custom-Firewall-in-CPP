#include "ethernet.hpp"
#include "frame_parser.hpp"
#include "icmp.hpp"
#include "ipv4.hpp"
#include "tcp.hpp"
#include "udp.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace {

int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

void set_ipv4_checksum(std::span<std::uint8_t> packet) {
    packet[10] = packet[11] = 0;
    const auto header_length = static_cast<std::size_t>(packet[0] & 0x0f) * 4;
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i < header_length; i += 2) {
        sum += (static_cast<std::uint32_t>(packet[i]) << 8) | packet[i + 1];
    }
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    const auto checksum = static_cast<std::uint16_t>(~sum);
    packet[10] = static_cast<std::uint8_t>(checksum >> 8);
    packet[11] = static_cast<std::uint8_t>(checksum);
}

bool is_ipv4_error(const sentinel::Ipv4PacketResult& result,
                   sentinel::Ipv4HeaderError expected) {
    const auto* error = std::get_if<sentinel::Ipv4HeaderError>(&result);
    return error && *error == expected;
}

bool is_ipv4_header_error(const sentinel::Ipv4HeaderResult& result,
                          sentinel::Ipv4HeaderError expected) {
    const auto* error = std::get_if<sentinel::Ipv4HeaderError>(&result);
    return error && *error == expected;
}

const char* ipv4_header_invariant(std::span<const std::uint8_t> packet,
                                  const sentinel::Ipv4HeaderStart& header) {
    if (header.version != 4) return "header version must be 4";
    if (header.header_length_bytes < 20 || header.header_length_bytes > 60 ||
        header.header_length_bytes % 4 != 0) {
        return "header length must be 20-60 and a multiple of four";
    }
    if (header.header_length_bytes > packet.size()) return "header length exceeds input";
    if (header.total_length_bytes < header.header_length_bytes) {
        return "total length must cover the header";
    }
    return nullptr;
}

const char* ipv4_packet_invariant(std::span<const std::uint8_t> packet,
                                  const sentinel::Ipv4Packet& parsed) {
    if (const char* error = ipv4_header_invariant(packet, parsed.header)) return error;
    if (parsed.header.total_length_bytes > packet.size()) {
        return "total length exceeds input";
    }
    if (parsed.payload_offset != parsed.header.header_length_bytes) {
        return "payload offset must equal header length";
    }
    if (parsed.payload_offset + parsed.payload_length != parsed.header.total_length_bytes) {
        return "payload bounds must match total length";
    }
    if (parsed.options.size() != parsed.header.header_length_bytes - 20) {
        return "option byte count must match header length";
    }
    if (parsed.dont_fragment && (parsed.more_fragments || parsed.fragment_offset_bytes != 0)) {
        return "DF cannot coexist with fragmentation";
    }
    if (parsed.more_fragments &&
        (parsed.payload_length == 0 || parsed.payload_length % 8 != 0)) {
        return "non-final fragments require a positive multiple-of-eight payload";
    }
    return nullptr;
}

const char* tcp_invariant(std::span<const std::uint8_t> segment,
                          const sentinel::TcpHeader& header) {
    if (header.header_length < 20 || header.header_length > 60 ||
        header.header_length % 4 != 0) {
        return "TCP header length must be 20-60 and a multiple of four";
    }
    if (header.header_length > segment.size()) return "TCP header length exceeds input";
    if (header.payload_offset != header.header_length) return "TCP payload offset mismatch";
    if (header.payload_offset + header.payload_length != segment.size()) {
        return "TCP payload bounds must reach the input end";
    }
    if (header.options.size() != header.header_length - 20) {
        return "TCP option byte count mismatch";
    }
    return nullptr;
}

const char* udp_invariant(std::span<const std::uint8_t> datagram,
                          const sentinel::UdpHeader& header) {
    const auto length = static_cast<std::size_t>(header.length);
    if (length < 8) return "UDP length below header size";
    if (length > datagram.size()) return "UDP length exceeds input";
    if (header.payload_offset != 8) return "UDP payload offset must be eight";
    if (header.payload_length != length - 8) return "UDP payload length mismatch";
    return nullptr;
}

const char* icmp_invariant(std::span<const std::uint8_t> message,
                           const sentinel::IcmpHeader& header) {
    if (message.empty()) return "ICMP message cannot be empty";
    const bool echo_type = header.type == 0 || header.type == 8;
    if (static_cast<bool>(header.echo) != echo_type) return "ICMP echo presence mismatch";
    const std::size_t expected_offset = echo_type ? 8 : 4;
    if (message.size() < expected_offset) return "ICMP message shorter than its header";
    if (header.remaining_offset != expected_offset) return "ICMP remaining offset mismatch";
    if (header.remaining_length != message.size() - expected_offset) {
        return "ICMP remaining length mismatch";
    }
    return nullptr;
}

const char* ethernet_invariant(std::span<const std::uint8_t> frame,
                               const sentinel::EthernetFrame& parsed) {
    if (frame.size() < 14) return "Ethernet frame shorter than header";
    if (parsed.payload_offset != 14) return "Ethernet payload offset must be 14";
    if (parsed.payload_length != frame.size() - 14) return "Ethernet payload length mismatch";
    if (parsed.ether_type == 0x8100 || parsed.ether_type == 0x88a8) {
        return "accepted Ethernet frame has a supported VLAN type";
    }
    if (parsed.ether_type < 1536) return "accepted Ethernet frame has non-EtherType value";
    return nullptr;
}

const char* frame_invariant(std::span<const std::uint8_t> frame,
                            const sentinel::EthernetIpv4Packet& parsed) {
    if (const char* error = ethernet_invariant(frame, parsed.ethernet)) return error;
    const auto ipv4_bytes = frame.subspan(parsed.ethernet.payload_offset,
                                          parsed.ethernet.payload_length);
    if (const char* error = ipv4_packet_invariant(ipv4_bytes, parsed.ipv4)) return error;
    const bool fragmented =
        parsed.ipv4.more_fragments || parsed.ipv4.fragment_offset_bytes != 0;
    const auto transports = static_cast<int>(parsed.tcp.has_value()) +
                            static_cast<int>(parsed.udp.has_value()) +
                            static_cast<int>(parsed.icmp.has_value());
    if (fragmented && transports != 0) return "fragmented packet parsed a transport header";
    if (fragmented) return nullptr;
    if (parsed.ipv4.header.protocol == 6) {
        if (!parsed.tcp || parsed.udp || parsed.icmp) return "TCP dispatch mismatch";
        const auto transport = ipv4_bytes.subspan(parsed.ipv4.payload_offset,
                                                   parsed.ipv4.payload_length);
        if (const char* error = tcp_invariant(transport, *parsed.tcp)) return error;
    } else if (parsed.ipv4.header.protocol == 17) {
        if (!parsed.udp || parsed.tcp || parsed.icmp) return "UDP dispatch mismatch";
        const auto transport = ipv4_bytes.subspan(parsed.ipv4.payload_offset,
                                                   parsed.ipv4.payload_length);
        if (const char* error = udp_invariant(transport, *parsed.udp)) return error;
    } else if (parsed.ipv4.header.protocol == 1) {
        if (!parsed.icmp || parsed.tcp || parsed.udp) return "ICMP dispatch mismatch";
        const auto transport = ipv4_bytes.subspan(parsed.ipv4.payload_offset,
                                                   parsed.ipv4.payload_length);
        if (const char* error = icmp_invariant(transport, *parsed.icmp)) return error;
    } else if (parsed.tcp || parsed.udp || parsed.icmp) {
        return "unsupported protocol parsed a transport header";
    }
    return nullptr;
}

void test_ethernet_exhaustive() {
    std::array<std::uint8_t, 14> frame{};
    for (std::uint32_t type = 0; type <= 0xffff; ++type) {
        frame[12] = static_cast<std::uint8_t>(type >> 8);
        frame[13] = static_cast<std::uint8_t>(type);
        const auto result = sentinel::parse_ethernet_frame(frame);
        if (type == 0x8100 || type == 0x88a8) {
            const auto* error = std::get_if<sentinel::EthernetError>(&result);
            check(error && *error == sentinel::EthernetError::unsupported_vlan,
                  "EtherType must reject VLAN tags");
        } else if (type <= 1500) {
            const auto* error = std::get_if<sentinel::EthernetError>(&result);
            check(error && *error == sentinel::EthernetError::unsupported_length_frame,
                  "EtherType must reject 802.3 length values");
        } else if (type < 1536) {
            const auto* error = std::get_if<sentinel::EthernetError>(&result);
            check(error && *error == sentinel::EthernetError::invalid_type_length,
                  "EtherType must reject reserved 1501-1535 values");
        } else {
            const auto* parsed = std::get_if<sentinel::EthernetFrame>(&result);
            check(parsed && parsed->ether_type == type &&
                      parsed->payload_offset == 14 && parsed->payload_length == 0,
                  "EtherType must accept values from 1536 upward");
        }
    }
    for (std::size_t size = 0; size < 14; ++size) {
        const auto result = sentinel::parse_ethernet_frame(std::span{frame}.first(size));
        const auto* error = std::get_if<sentinel::EthernetError>(&result);
        check(error && *error == sentinel::EthernetError::truncated_header,
              "all short Ethernet headers must be rejected");
    }
}

void test_ipv4_header_version_ihl_exhaustive() {
    std::array<std::uint8_t, 20> packet{};
    for (std::uint32_t first = 0; first <= 0xff; ++first) {
        packet[0] = static_cast<std::uint8_t>(first);
        packet[3] = 20;
        const auto result = sentinel::parse_ipv4_header_start(packet);
        const auto version = static_cast<std::uint8_t>(first >> 4);
        const auto ihl = static_cast<std::uint8_t>(first & 0x0f);
        if (version != 4) {
            check(is_ipv4_header_error(result, sentinel::Ipv4HeaderError::unsupported_version),
                  "non-IPv4 versions must be rejected");
        } else if (ihl < 5) {
            check(is_ipv4_header_error(result, sentinel::Ipv4HeaderError::invalid_header_length),
                  "IHL below five must be rejected");
        } else if (static_cast<std::size_t>(ihl) * 4 > packet.size()) {
            check(is_ipv4_header_error(result, sentinel::Ipv4HeaderError::truncated),
                  "IHL beyond the captured header must be truncated");
        } else {
            const auto* header = std::get_if<sentinel::Ipv4HeaderStart>(&result);
            check(header && header->header_length_bytes == static_cast<std::size_t>(ihl) * 4,
                  "IHL fitting the captured header must decode its byte length");
        }
    }
}

void test_ipv4_checksum_mutations() {
    std::array<std::uint8_t, 20> packet{};
    packet[0] = 0x45;
    packet[1] = 0xab;
    packet[2] = 0;
    packet[3] = 20;
    packet[4] = 0x12;
    packet[5] = 0x34;
    packet[8] = 64;
    packet[9] = 17;
    packet[12] = 192;
    packet[15] = 1;
    packet[16] = 10;
    packet[19] = 2;
    set_ipv4_checksum(packet);
    check(std::holds_alternative<sentinel::Ipv4Packet>(sentinel::parse_ipv4_packet(packet)),
          "base checksummed header must parse");
    for (std::size_t byte = 1; byte < packet.size(); ++byte) {
        if (byte == 2 || byte == 3) continue;
        for (std::uint8_t bit = 0; bit < 8; ++bit) {
            auto mutated = packet;
            mutated[byte] ^= static_cast<std::uint8_t>(1u << bit);
            check(is_ipv4_error(sentinel::parse_ipv4_packet(mutated),
                                sentinel::Ipv4HeaderError::invalid_checksum),
                  "single-bit checksum mutation must be rejected");
        }
    }
}

void test_ipv4_options() {
    for (std::size_t ihl = 5; ihl <= 15; ++ihl) {
        const std::size_t header_length = ihl * 4;
        std::vector<std::uint8_t> base(header_length, 0);
        base[0] = static_cast<std::uint8_t>(0x40 | ihl);
        base[3] = static_cast<std::uint8_t>(header_length);
        base[9] = 17;
        set_ipv4_checksum(base);
        auto parsed = sentinel::parse_ipv4_packet(base);
        const auto* zero_options = std::get_if<sentinel::Ipv4Packet>(&parsed);
        check(zero_options && zero_options->options.size() == header_length - 20,
              "zero-filled options must parse for every IHL");

        auto nop_options = base;
        for (std::size_t offset = 20; offset < header_length; ++offset) {
            nop_options[offset] = 1;
        }
        set_ipv4_checksum(nop_options);
        parsed = sentinel::parse_ipv4_packet(nop_options);
        check(std::holds_alternative<sentinel::Ipv4Packet>(parsed),
              "NOP-only options must parse for every IHL");

        for (std::size_t eol = 20; eol < header_length; ++eol) {
            auto eol_packet = base;
            for (std::size_t offset = 20; offset < eol; ++offset) {
                eol_packet[offset] = 1;
            }
            eol_packet[eol] = 0;
            for (std::size_t offset = eol + 1; offset < header_length; ++offset) {
                eol_packet[offset] = 0;
            }
            set_ipv4_checksum(eol_packet);
            parsed = sentinel::parse_ipv4_packet(eol_packet);
            check(std::holds_alternative<sentinel::Ipv4Packet>(parsed),
                  "EOL with zero padding must parse at every option offset");

            if (eol + 1 < header_length) {
                auto bad_padding = eol_packet;
                bad_padding[eol + 1] = 1;
                set_ipv4_checksum(bad_padding);
                check(is_ipv4_error(sentinel::parse_ipv4_packet(bad_padding),
                                    sentinel::Ipv4HeaderError::invalid_options),
                      "nonzero byte after EOL must be rejected");
            }
        }

        for (std::size_t offset = 20; offset < header_length; ++offset) {
            auto valid_length = base;
            for (std::size_t prior = 20; prior < offset; ++prior) {
                valid_length[prior] = 1;
            }
            valid_length[offset] = 0x82;
            if (offset + 1 >= header_length) {
                set_ipv4_checksum(valid_length);
                check(is_ipv4_error(sentinel::parse_ipv4_packet(valid_length),
                                    sentinel::Ipv4HeaderError::invalid_options),
                      "option type without a length byte must be rejected");
                continue;
            }
            const std::size_t remaining = header_length - offset;
            valid_length[offset + 1] = static_cast<std::uint8_t>(remaining);
            if (remaining > 2) {
                valid_length[offset + 2] = 0xaa;
            }
            set_ipv4_checksum(valid_length);
            parsed = sentinel::parse_ipv4_packet(valid_length);
            check(std::holds_alternative<sentinel::Ipv4Packet>(parsed),
                  "option length ending exactly at the header end must parse");

            for (const std::uint8_t bad_length : {std::uint8_t{0}, std::uint8_t{1}}) {
                auto bad = base;
                bad[offset] = 0x82;
                if (offset + 1 < header_length) bad[offset + 1] = bad_length;
                set_ipv4_checksum(bad);
                check(is_ipv4_error(sentinel::parse_ipv4_packet(bad),
                                    sentinel::Ipv4HeaderError::invalid_options),
                      "option length below two must be rejected");
            }
            if (remaining < 255) {
                auto too_long = base;
                too_long[offset] = 0x82;
                too_long[offset + 1] = static_cast<std::uint8_t>(remaining + 1);
                set_ipv4_checksum(too_long);
                check(is_ipv4_error(sentinel::parse_ipv4_packet(too_long),
                                    sentinel::Ipv4HeaderError::invalid_options),
                      "option extending past the header must be rejected");
            }
        }
    }
}

void test_ipv4_fragments_exhaustive() {
    for (std::uint32_t fragment = 0; fragment <= 0xffff; ++fragment) {
        std::array<std::uint8_t, 28> packet{};
        packet[0] = 0x45;
        packet[3] = 28;
        packet[6] = static_cast<std::uint8_t>(fragment >> 8);
        packet[7] = static_cast<std::uint8_t>(fragment);
        packet[8] = 64;
        packet[9] = 17;
        set_ipv4_checksum(packet);
        const auto result = sentinel::parse_ipv4_packet(packet);
        const bool reserved = (fragment & 0x8000) != 0;
        const bool dont_fragment = (fragment & 0x4000) != 0;
        const bool conflicts = dont_fragment && (fragment & 0x3fff) != 0;
        if (reserved || conflicts) {
            check(is_ipv4_error(result, sentinel::Ipv4HeaderError::invalid_fragment_flags),
                  "reserved flag or DF fragmentation conflict must be rejected");
        } else {
            const auto* parsed = std::get_if<sentinel::Ipv4Packet>(&result);
            check(parsed && parsed->dont_fragment == dont_fragment &&
                      parsed->more_fragments == ((fragment & 0x2000) != 0) &&
                      parsed->fragment_offset_bytes == ((fragment & 0x1fff) * 8),
                  "valid fragment fields must be decoded exactly");
        }
    }
    for (std::size_t payload = 0; payload <= 17; ++payload) {
        std::vector<std::uint8_t> packet(20 + payload, 0);
        packet[0] = 0x45;
        packet[3] = static_cast<std::uint8_t>(packet.size());
        packet[6] = 0x20;
        packet[8] = 64;
        packet[9] = 17;
        set_ipv4_checksum(packet);
        const auto result = sentinel::parse_ipv4_packet(packet);
        if (payload == 0 || payload % 8 != 0) {
            check(is_ipv4_error(result, sentinel::Ipv4HeaderError::invalid_fragment_length),
                  "MF payload not a positive multiple of eight must be rejected");
        } else {
            check(std::holds_alternative<sentinel::Ipv4Packet>(result),
                  "MF payload that is a positive multiple of eight must parse");
        }
    }
}

void test_udp_lengths_exhaustive() {
    std::array<std::uint8_t, 8> datagram{};
    for (std::uint32_t length = 0; length <= 0xffff; ++length) {
        datagram[4] = static_cast<std::uint8_t>(length >> 8);
        datagram[5] = static_cast<std::uint8_t>(length);
        const auto result = sentinel::parse_udp_datagram(datagram);
        if (length < 8) {
            const auto* error = std::get_if<sentinel::UdpError>(&result);
            check(error && *error == sentinel::UdpError::invalid_length,
                  "UDP length below eight must be rejected");
        } else if (length > 8) {
            const auto* error = std::get_if<sentinel::UdpError>(&result);
            check(error && *error == sentinel::UdpError::truncated_datagram,
                  "UDP length beyond the input must be rejected");
        } else {
            const auto* parsed = std::get_if<sentinel::UdpHeader>(&result);
            check(parsed && parsed->length == 8 && parsed->payload_length == 0,
                  "UDP length eight must parse with no payload");
        }
    }
    std::vector<std::uint8_t> maximum(0xffff, 0);
    maximum[4] = 0xff;
    maximum[5] = 0xff;
    const auto parsed = sentinel::parse_udp_datagram(maximum);
    const auto* header = std::get_if<sentinel::UdpHeader>(&parsed);
    check(header && header->length == 0xffff && header->payload_length == 0xffff - 8,
          "maximum UDP length must parse with a full payload");
    maximum[4] = 0;
    maximum[5] = 8;
    const auto trailing = sentinel::parse_udp_datagram(maximum);
    const auto* trailing_header = std::get_if<sentinel::UdpHeader>(&trailing);
    check(trailing_header && trailing_header->payload_length == 0,
          "UDP length must exclude trailing bytes");
}

void test_tcp_header_lengths_exhaustive() {
    for (std::uint32_t nibble = 0; nibble <= 0x0f; ++nibble) {
        for (std::size_t size = 0; size <= 60; ++size) {
            std::vector<std::uint8_t> segment(size, 0);
            if (size >= 13) {
                segment[12] = static_cast<std::uint8_t>(nibble << 4);
            }
            const auto result = sentinel::parse_tcp_segment(segment);
            const std::size_t header_length = nibble * 4;
            if (size < 20) {
                const auto* error = std::get_if<sentinel::TcpError>(&result);
                check(error && *error == sentinel::TcpError::truncated_header,
                      "TCP segment shorter than 20 bytes must be truncated");
            } else if (header_length < 20) {
                const auto* error = std::get_if<sentinel::TcpError>(&result);
                check(error && *error == sentinel::TcpError::invalid_header_length,
                      "TCP data offset below five must be invalid");
            } else if (header_length > size) {
                const auto* error = std::get_if<sentinel::TcpError>(&result);
                check(error && *error == sentinel::TcpError::truncated_header,
                      "TCP header longer than input must be truncated");
            } else {
                const auto* parsed = std::get_if<sentinel::TcpHeader>(&result);
                check(parsed && parsed->header_length == header_length &&
                          parsed->payload_length == size - header_length &&
                          parsed->options.size() == header_length - 20,
                      "valid TCP data offsets must decode exact bounds");
            }
        }
    }
}

void test_icmp_type_and_size_exhaustive() {
    for (std::uint32_t type = 0; type <= 0xff; ++type) {
        for (std::size_t size = 0; size <= 12; ++size) {
            std::vector<std::uint8_t> message(size, 0);
            if (size >= 1) message[0] = static_cast<std::uint8_t>(type);
            if (size >= 2) message[1] = static_cast<std::uint8_t>(size);
            if (size >= 4) {
                message[2] = 0x12;
                message[3] = 0x34;
            }
            if (size >= 8) {
                message[4] = 0xab;
                message[5] = 0xcd;
                message[6] = 0x01;
                message[7] = 0x02;
            }
            const auto result = sentinel::parse_icmp_message(message);
            const bool echo_type = type == 0 || type == 8;
            if (size < 4) {
                const auto* error = std::get_if<sentinel::IcmpError>(&result);
                check(error && *error == sentinel::IcmpError::truncated_header,
                      "ICMP message shorter than common header must be truncated");
            } else if (echo_type && size < 8) {
                const auto* error = std::get_if<sentinel::IcmpError>(&result);
                check(error && *error == sentinel::IcmpError::truncated_echo_header,
                      "short ICMP echo message must be truncated");
            } else {
                const auto* parsed = std::get_if<sentinel::IcmpHeader>(&result);
                check(parsed && parsed->type == type && parsed->code == size &&
                          parsed->checksum == 0x1234 &&
                          static_cast<bool>(parsed->echo) == echo_type &&
                          parsed->remaining_offset == (echo_type ? 8 : 4) &&
                          parsed->remaining_length == size - parsed->remaining_offset,
                      "ICMP type and size dispatch must match the contract");
                if (parsed && echo_type) {
                    check(parsed->echo->identifier == 0xabcd &&
                              parsed->echo->sequence == 0x0102,
                          "ICMP echo fields must be decoded in network byte order");
                }
            }
        }
    }
}

void test_frame_dispatch_protocol_exhaustive() {
    for (std::uint32_t protocol = 0; protocol <= 0xff; ++protocol) {
        std::array<std::uint8_t, 14 + 20 + 8> frame{};
        frame[12] = 0x08;
        frame[13] = 0x00;
        frame[14] = 0x45;
        frame[17] = 28;
        frame[22] = 64;
        frame[23] = static_cast<std::uint8_t>(protocol);
        set_ipv4_checksum(std::span{frame}.subspan(14, 20));
        const auto result = sentinel::parse_ethernet_ipv4(frame);
        if (protocol == 6) {
            const auto* error = std::get_if<sentinel::TcpError>(&result);
            check(error && *error == sentinel::TcpError::truncated_header,
                  "protocol six must dispatch to TCP");
        } else if (protocol == 17) {
            const auto* error = std::get_if<sentinel::UdpError>(&result);
            check(error && *error == sentinel::UdpError::invalid_length,
                  "protocol seventeen must dispatch to UDP");
        } else if (protocol == 1) {
            const auto* parsed = std::get_if<sentinel::EthernetIpv4Packet>(&result);
            check(parsed && parsed->icmp && !parsed->tcp && !parsed->udp,
                  "protocol one must dispatch to ICMP");
        } else {
            const auto* parsed = std::get_if<sentinel::EthernetIpv4Packet>(&result);
            check(parsed && !parsed->tcp && !parsed->udp && !parsed->icmp,
                  "other protocols must parse without transport headers");
        }
    }
}

struct XorShift64 {
    std::uint64_t state = 0x9e3779b97f4a7c15ULL;

    std::uint64_t next() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        return state;
    }
};

void check_invariants_on_random_inputs() {
    XorShift64 rng;
    for (std::size_t iteration = 0; iteration < 10000; ++iteration) {
        const std::size_t length = static_cast<std::size_t>(rng.next() % 161);
        std::vector<std::uint8_t> input(length);
        for (auto& byte : input) byte = static_cast<std::uint8_t>(rng.next());
        try {
            const auto ethernet = sentinel::parse_ethernet_frame(input);
            if (const auto* parsed = std::get_if<sentinel::EthernetFrame>(&ethernet)) {
                check(ethernet_invariant(input, *parsed) == nullptr,
                      "random Ethernet success must satisfy bounds invariants");
            }
            const auto header = sentinel::parse_ipv4_header_start(input);
            if (const auto* parsed = std::get_if<sentinel::Ipv4HeaderStart>(&header)) {
                check(ipv4_header_invariant(input, *parsed) == nullptr,
                      "random IPv4 header success must satisfy bounds invariants");
            }
            const auto packet = sentinel::parse_ipv4_packet(input);
            if (const auto* parsed = std::get_if<sentinel::Ipv4Packet>(&packet)) {
                check(ipv4_packet_invariant(input, *parsed) == nullptr,
                      "random IPv4 packet success must satisfy bounds invariants");
            }
            const auto tcp = sentinel::parse_tcp_segment(input);
            if (const auto* parsed = std::get_if<sentinel::TcpHeader>(&tcp)) {
                check(tcp_invariant(input, *parsed) == nullptr,
                      "random TCP success must satisfy bounds invariants");
            }
            const auto udp = sentinel::parse_udp_datagram(input);
            if (const auto* parsed = std::get_if<sentinel::UdpHeader>(&udp)) {
                check(udp_invariant(input, *parsed) == nullptr,
                      "random UDP success must satisfy bounds invariants");
            }
            const auto icmp = sentinel::parse_icmp_message(input);
            if (const auto* parsed = std::get_if<sentinel::IcmpHeader>(&icmp)) {
                check(icmp_invariant(input, *parsed) == nullptr,
                      "random ICMP success must satisfy bounds invariants");
            }
            const auto parsed = sentinel::parse_ipv4_with_transport(input);
            if (const auto* value = std::get_if<sentinel::ParsedIpv4Packet>(&parsed)) {
                check(ipv4_packet_invariant(input, value->ipv4) == nullptr,
                      "random dispatch success must satisfy IPv4 invariants");
            }
        } catch (const std::exception& exception) {
            check(false, std::string("random input threw: ") + exception.what());
            return;
        } catch (...) {
            check(false, "random input threw a non-standard exception");
            return;
        }
    }
}

std::vector<std::uint8_t> valid_udp_frame() {
    std::vector<std::uint8_t> frame(14 + 20 + 8 + 16, 0);
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[14] = 0x45;
    frame[17] = 28 + 16;
    frame[22] = 64;
    frame[23] = 17;
    frame[34] = 0xc3;
    frame[35] = 0x50;
    frame[37] = 53;
    frame[38] = 0;
    frame[39] = 24;
    set_ipv4_checksum(std::span{frame}.subspan(14, 20));
    return frame;
}

void check_structured_mutations() {
    const auto base = valid_udp_frame();
    check(std::holds_alternative<sentinel::EthernetIpv4Packet>(
              sentinel::parse_ethernet_ipv4(base)),
          "structured mutation base frame must parse");
    XorShift64 rng{0x2a4b6c8d9e0f1357ULL};
    for (std::size_t iteration = 0; iteration < 4000; ++iteration) {
        auto mutated = base;
        const std::size_t mutations = 1 + static_cast<std::size_t>(rng.next() % 4);
        for (std::size_t i = 0; i < mutations; ++i) {
            const std::size_t index = static_cast<std::size_t>(rng.next() % mutated.size());
            if (rng.next() & 1) {
                mutated[index] ^= static_cast<std::uint8_t>(1u << (rng.next() % 8));
            } else {
                mutated[index] = static_cast<std::uint8_t>(rng.next());
            }
        }
        const std::size_t length = static_cast<std::size_t>(rng.next() % (mutated.size() + 1));
        mutated.resize(length);
        try {
            const auto result = sentinel::parse_ethernet_ipv4(mutated);
            if (const auto* parsed = std::get_if<sentinel::EthernetIpv4Packet>(&result)) {
                check(frame_invariant(mutated, *parsed) == nullptr,
                      "mutated frame success must satisfy frame invariants");
            }
            const auto replay = sentinel::parse_ethernet_ipv4(mutated);
            check(result.index() == replay.index(),
                  "deterministic parser must return the same alternative");
        } catch (const std::exception& exception) {
            check(false, std::string("mutated frame threw: ") + exception.what());
            return;
        } catch (...) {
            check(false, "mutated frame threw a non-standard exception");
            return;
        }
    }
}

} // namespace

int main() {
    test_ethernet_exhaustive();
    test_ipv4_header_version_ihl_exhaustive();
    test_ipv4_checksum_mutations();
    test_ipv4_options();
    test_ipv4_fragments_exhaustive();
    test_udp_lengths_exhaustive();
    test_tcp_header_lengths_exhaustive();
    test_icmp_type_and_size_exhaustive();
    test_frame_dispatch_protocol_exhaustive();
    check_invariants_on_random_inputs();
    check_structured_mutations();
    return failures == 0 ? 0 : 1;
}
