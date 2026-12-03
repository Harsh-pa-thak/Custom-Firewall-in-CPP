#include "frame_parser.hpp"

#include <array>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <string_view>
#include <variant>
#include <vector>

namespace {

void usage(std::ostream& out) {
    out << "Sentinel - educational Linux firewall and IDS\n"
           "Usage: sentinel [--help]\n"
           "       sentinel inspect-hex <ethernet-frame-hex>\n";
}

int hex_value(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

const char* error_message(sentinel::EthernetError error) {
    switch (error) {
    case sentinel::EthernetError::truncated_header: return "truncated Ethernet header";
    case sentinel::EthernetError::unsupported_vlan: return "VLAN-tagged frames are unsupported";
    case sentinel::EthernetError::unsupported_length_frame: return "IEEE 802.3 length frames are unsupported";
    case sentinel::EthernetError::invalid_type_length: return "invalid Ethernet type/length field";
    }
    return "unknown Ethernet error";
}

const char* error_message(sentinel::Ipv4HeaderError error) {
    switch (error) {
    case sentinel::Ipv4HeaderError::truncated: return "truncated IPv4 packet";
    case sentinel::Ipv4HeaderError::unsupported_version: return "unsupported IP version";
    case sentinel::Ipv4HeaderError::invalid_header_length: return "invalid IPv4 header length";
    case sentinel::Ipv4HeaderError::invalid_total_length: return "invalid IPv4 total length";
    case sentinel::Ipv4HeaderError::invalid_checksum: return "invalid IPv4 header checksum";
    case sentinel::Ipv4HeaderError::invalid_options: return "invalid IPv4 options";
    case sentinel::Ipv4HeaderError::invalid_fragment_flags: return "invalid IPv4 fragment flags";
    case sentinel::Ipv4HeaderError::invalid_fragment_length: return "invalid IPv4 fragment length";
    }
    return "unknown IPv4 error";
}

void print_mac(const std::array<std::uint8_t, 6>& address) {
    for (std::size_t i = 0; i < address.size(); ++i) {
        if (i != 0) std::cout << ':';
        std::cout << std::hex << std::setfill('0') << std::setw(2)
                  << static_cast<unsigned>(address[i]);
    }
    std::cout << std::dec << std::setfill(' ');
}

void print_ipv4(const std::array<std::uint8_t, 4>& address) {
    for (std::size_t i = 0; i < address.size(); ++i) {
        if (i != 0) std::cout << '.';
        std::cout << static_cast<unsigned>(address[i]);
    }
}

int inspect_hex(std::string_view hex) {
    constexpr std::size_t max_hex_chars = 131072;
    if (hex.empty()) {
        std::cerr << "Error: hexadecimal input must be non-empty.\n";
        return 1;
    }
    if (hex.size() > max_hex_chars) {
        std::cerr << "Error: hexadecimal input exceeds 65536 bytes.\n";
        return 1;
    }
    if (hex.size() % 2 != 0) {
        std::cerr << "Error: hexadecimal input must have an even number of characters.\n";
        return 1;
    }

    std::vector<std::uint8_t> bytes;
    bytes.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int high = hex_value(hex[i]);
        const int low = hex_value(hex[i + 1]);
        if (high < 0 || low < 0) {
            std::cerr << "Error: input must contain only hexadecimal characters.\n";
            return 1;
        }
        bytes.push_back(static_cast<std::uint8_t>((high << 4) | low));
    }

    const auto result = sentinel::parse_ethernet_ipv4(bytes);
    if (const auto* error = std::get_if<sentinel::EthernetError>(&result)) {
        std::cerr << "Error: " << error_message(*error) << '\n';
        return 1;
    }
    if (const auto* error = std::get_if<sentinel::Ipv4HeaderError>(&result)) {
        std::cerr << "Error: " << error_message(*error) << '\n';
        return 1;
    }
    if (const auto* unsupported = std::get_if<sentinel::UnsupportedEtherType>(&result)) {
        std::cerr << "Error: unsupported EtherType: 0x" << std::hex << std::setfill('0')
                  << std::setw(4) << unsupported->value << '\n';
        return 1;
    }

    const auto& packet = std::get<sentinel::EthernetIpv4Packet>(result);
    std::cout << "Source MAC: "; print_mac(packet.ethernet.source);
    std::cout << "\nDestination MAC: "; print_mac(packet.ethernet.destination);
    std::cout << "\nSource IPv4: "; print_ipv4(packet.ipv4.header.source_address);
    std::cout << "\nDestination IPv4: "; print_ipv4(packet.ipv4.header.destination_address);
    std::cout << "\nIP protocol: " << static_cast<unsigned>(packet.ipv4.header.protocol)
              << "\nIPv4 total length: " << packet.ipv4.header.total_length_bytes
              << "\nIPv4 payload length: " << packet.ipv4.payload_length << '\n';
    if (packet.ipv4.more_fragments || packet.ipv4.fragment_offset_bytes != 0) {
        std::cout << "IPv4 fragment: reassembly is not supported\n";
    }
    return 0;
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc == 1 || (argc == 2 && std::string_view{argv[1]} == "--help")) {
        usage(std::cout);
        return 0;
    }
    if (argc == 3 && std::string_view{argv[1]} == "inspect-hex") {
        return inspect_hex(argv[2]);
    }
    usage(std::cerr);
    return 1;
}
