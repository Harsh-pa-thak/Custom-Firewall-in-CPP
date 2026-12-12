#include "frame_parser.hpp"
#include "rule_parser.hpp"
#ifdef SENTINEL_HAS_PCAP
#include "live_capture.hpp"
#include "pcap_reader.hpp"
#endif

#include <array>
#include <charconv>
#include <csignal>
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
           "       sentinel inspect-hex <ethernet-frame-hex>\n"
           "       sentinel inspect-pcap <capture-file> [--rules <rule-file>]\n"
           "       sentinel capture <interface> <seconds> <max-packets>\n";
}

bool parse_unsigned(std::string_view text, unsigned& value) {
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    return !text.empty() && result.ec == std::errc{} && result.ptr == text.data() + text.size();
}

#ifdef SENTINEL_HAS_PCAP
volatile std::sig_atomic_t capture_interrupted = 0;
void handle_capture_interrupt(int) { capture_interrupted = 1; }

class InterruptHandler {
public:
    InterruptHandler() : previous_(std::signal(SIGINT, handle_capture_interrupt)) {}
    ~InterruptHandler() { if (previous_ != SIG_ERR) std::signal(SIGINT, previous_); }
    bool installed() const { return previous_ != SIG_ERR; }
private:
    using Handler = void (*)(int);
    Handler previous_;
};
#endif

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

struct VerdictCounts {
    std::size_t allowed{};
    std::size_t dropped{};
};

int inspect_frame(std::span<const std::uint8_t> bytes,
                  const sentinel::RuleConfiguration* config = nullptr,
                  VerdictCounts* counts = nullptr) {
    const auto result = sentinel::parse_ethernet_ipv4(bytes);
    if (const auto* error = std::get_if<sentinel::EthernetError>(&result)) {
        std::cerr << "Error: " << error_message(*error) << '\n';
        return 1;
    }
    if (const auto* error = std::get_if<sentinel::Ipv4HeaderError>(&result)) {
        std::cerr << "Error: " << error_message(*error) << '\n';
        return 1;
    }
    if (const auto* error = std::get_if<sentinel::TcpError>(&result)) {
        switch (*error) {
        case sentinel::TcpError::truncated_header:
            std::cerr << "Error: truncated TCP header\n"; break;
        case sentinel::TcpError::invalid_header_length:
            std::cerr << "Error: invalid TCP header length\n"; break;
        }
        return 1;
    }
    if (const auto* error = std::get_if<sentinel::UdpError>(&result)) {
        switch (*error) {
        case sentinel::UdpError::truncated_header:
            std::cerr << "Error: truncated UDP header\n"; break;
        case sentinel::UdpError::invalid_length:
            std::cerr << "Error: invalid UDP length\n"; break;
        case sentinel::UdpError::truncated_datagram:
            std::cerr << "Error: truncated UDP datagram\n"; break;
        }
        return 1;
    }
    if (const auto* error = std::get_if<sentinel::IcmpError>(&result)) {
        switch (*error) {
        case sentinel::IcmpError::truncated_header:
            std::cerr << "Error: truncated ICMP header\n"; break;
        case sentinel::IcmpError::truncated_echo_header:
            std::cerr << "Error: truncated ICMP echo header\n"; break;
        }
        return 1;
    }
    if (const auto* unsupported = std::get_if<sentinel::UnsupportedEtherType>(&result)) {
        std::cerr << "Error: unsupported EtherType: 0x" << std::hex << std::setfill('0')
                  << std::setw(4) << unsupported->value << std::dec << std::setfill(' ') << '\n';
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
    if (packet.tcp) {
        const auto& tcp = *packet.tcp;
        std::cout << "TCP source port: " << tcp.source_port
                  << "\nTCP destination port: " << tcp.destination_port
                  << "\nTCP flags:";
        if (tcp.flags == 0) std::cout << " (none)";
        if (tcp.flags & 0x01) std::cout << " FIN";
        if (tcp.flags & 0x02) std::cout << " SYN";
        if (tcp.flags & 0x04) std::cout << " RST";
        if (tcp.flags & 0x08) std::cout << " PSH";
        if (tcp.flags & 0x10) std::cout << " ACK";
        if (tcp.flags & 0x20) std::cout << " URG";
        if (tcp.flags & 0x40) std::cout << " ECE";
        if (tcp.flags & 0x80) std::cout << " CWR";
        std::cout << '\n';
    }
    if (packet.udp) {
        const auto& udp = *packet.udp;
        std::cout << "UDP source port: " << udp.source_port
                  << "\nUDP destination port: " << udp.destination_port
                  << "\nUDP length: " << udp.length
                  << "\nUDP payload length: " << udp.payload_length << '\n';
    }
    if (packet.icmp) {
        const auto& icmp = *packet.icmp;
        std::cout << "ICMP type: " << static_cast<unsigned>(icmp.type)
                  << "\nICMP code: " << static_cast<unsigned>(icmp.code) << '\n';
        if (icmp.echo) {
            std::cout << "ICMP echo identifier: " << icmp.echo->identifier
                      << "\nICMP echo sequence: " << icmp.echo->sequence << '\n';
        }
    }
    if (config) {
        const auto decision = sentinel::evaluate_policy(config->rules, packet, config->default_action);
        const bool allowed = decision.action == sentinel::RuleAction::allow;
        std::cout << "Offline verdict: " << (allowed ? "ALLOW" : "DROP");
        if (decision.matched_rule_index) {
            std::cout << " (rule line " << config->rule_lines.at(*decision.matched_rule_index)
                      << (allowed ? ", matching allow and no matching block" : ", matching block overrides allows")
                      << ")\n";
        } else {
            std::cout << " (default at line " << config->default_line << ", no rule matched)\n";
        }
        if (counts) ++(allowed ? counts->allowed : counts->dropped);
    }
    return 0;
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
    return inspect_frame(bytes);
}

int inspect_pcap(const char* path, const char* rule_path = nullptr) {
#ifdef SENTINEL_HAS_PCAP
    std::optional<sentinel::RuleConfiguration> config;
    if (rule_path) {
        auto loaded = sentinel::load_rule_configuration(rule_path);
        if (const auto* error = std::get_if<sentinel::RuleConfigurationError>(&loaded)) {
            std::cerr << rule_path;
            if (error->line != 0) std::cerr << ':' << error->line;
            std::cerr << ": " << error->message << '\n';
            return 1;
        }
        config = std::get<sentinel::RuleConfiguration>(std::move(loaded));
        std::cout << "Offline policy: " << rule_path << " (deny-overrides; no traffic enforcement)\n";
    }
    VerdictCounts counts;
    std::size_t packet_number = 0;
    std::size_t rejected = 0;
    const auto result = sentinel::read_pcap_file(path, [&](const sentinel::CapturedPacket& packet) {
        ++packet_number;
        std::cout << "Packet " << packet_number << ": captured " << packet.bytes.size()
                  << " bytes, original " << packet.original_length << " bytes\n";
        if (inspect_frame(packet.bytes, config ? &*config : nullptr, &counts) != 0) {
            ++rejected;
            if (config) std::cout << "Offline verdict: NOT EVALUATED (packet parsing failed or unsupported)\n";
        }
    });
    if (const auto* error = std::get_if<sentinel::PcapReadError>(&result)) {
        switch (error->code) {
        case sentinel::PcapReadErrorCode::open_failed:
            std::cerr << "Error opening capture: "; break;
        case sentinel::PcapReadErrorCode::read_failed:
            std::cerr << "Error reading capture: "; break;
        case sentinel::PcapReadErrorCode::unsupported_link_type:
            std::cerr << "Error: "; break;
        }
        std::cerr << error->message << '\n';
        return 1;
    }
    std::cout << "Packets read: " << std::get<sentinel::PcapReadSummary>(result).packet_count
              << "; packets not analyzed: " << rejected << '\n';
    if (config) std::cout << "Policy totals: ALLOW " << counts.allowed << "; DROP " << counts.dropped
                          << "; NOT EVALUATED " << rejected << '\n';
    return rejected == 0 ? 0 : 1;
#else
    (void)path;
    (void)rule_path;
    std::cerr << "Error: PCAP support unavailable; install libpcap development files and rebuild.\n";
    return 1;
#endif
}

int capture_interface(std::string_view interface, std::string_view duration_text,
                      std::string_view count_text) {
    if (interface.empty() || interface == "any") {
        std::cerr << "Error: specify one interface; 'any' is not supported.\n";
        return 1;
    }
    unsigned seconds = 0;
    if (!parse_unsigned(duration_text, seconds) || seconds < 1 || seconds > 60) {
        std::cerr << "Error: capture duration must be 1-60 seconds.\n";
        return 1;
    }
    unsigned max_packets = 0;
    if (!parse_unsigned(count_text, max_packets) || max_packets < 1 || max_packets > 1000) {
        std::cerr << "Error: capture limit must be 1-1000 packets.\n";
        return 1;
    }
#ifdef SENTINEL_HAS_PCAP
    capture_interrupted = 0;
    const InterruptHandler handler;
    if (!handler.installed()) {
        std::cerr << "Error: could not install Ctrl+C handler.\n";
        return 1;
    }
    std::size_t packet_number = 0;
    std::size_t rejected = 0;
    std::cout << "Capturing on " << interface << " for up to " << seconds << " seconds or "
              << max_packets << " packets; press Ctrl+C to stop.\n" << std::flush;
    const auto result = sentinel::capture_live(
        {std::string(interface), seconds, max_packets},
        [&](const sentinel::CapturedPacket& packet) {
            ++packet_number;
            std::cout << "Packet " << packet_number << ": captured " << packet.bytes.size()
                      << " bytes, original " << packet.original_length << " bytes\n" << std::flush;
            if (inspect_frame(packet.bytes) != 0) ++rejected;
        },
        [] { return capture_interrupted != 0; });
    if (const auto* error = std::get_if<sentinel::LiveCaptureError>(&result)) {
        std::cerr << "Error during capture: " << error->message << '\n';
        return 1;
    }
    const auto& summary = std::get<sentinel::LiveCaptureSummary>(result);
    std::cout << "Packets captured: " << summary.packet_count
              << "; packets not analyzed: " << rejected << '\n';
    if (capture_interrupted) return 130;
    return 0;
#else
    (void)interface;
    std::cerr << "Error: live capture unavailable; install libpcap development files and rebuild.\n";
    return 1;
#endif
}

} // namespace

int main(int argc, char* argv[]) try {
    if (argc == 1 || (argc == 2 && std::string_view{argv[1]} == "--help")) {
        usage(std::cout);
        return 0;
    }
    if (argc == 3 && std::string_view{argv[1]} == "inspect-hex") {
        return inspect_hex(argv[2]);
    }
    if (argc == 3 && std::string_view{argv[1]} == "inspect-pcap") {
        return inspect_pcap(argv[2]);
    }
    if (argc == 5 && std::string_view{argv[1]} == "inspect-pcap" &&
        std::string_view{argv[3]} == "--rules") {
        return inspect_pcap(argv[2], argv[4]);
    }
    if (argc == 5 && std::string_view{argv[1]} == "capture") {
        return capture_interface(argv[2], argv[3], argv[4]);
    }
    usage(std::cerr);
    return 1;
} catch (const std::exception& error) {
    std::cerr << "Error: " << error.what() << '\n';
    return 1;
}
