#include "cli_command.hpp"
#include "control_client.hpp"
#include "control_protocol.hpp"
#include "frame_parser.hpp"
#include "rule_parser.hpp"
#include "stateful_replay.hpp"
#ifdef SENTINEL_HAS_PCAP
#include "live_capture.hpp"
#include "pcap_reader.hpp"
#endif

#include <array>
#include <charconv>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <variant>
#include <vector>

namespace {

void usage(std::ostream& out) {
    out << "Sentinel - educational Linux firewall and IDS\n"
           "Usage: sentinel [--help]\n"
           "       sentinel inspect-hex <ethernet-frame-hex>\n"
           "       sentinel inspect-pcap <capture-file> [--rules <rule-file>]\n"
           "       sentinel replay-state <rule-file> <trace-file> [max-entries]\n"
           "       sentinel capture <interface> <seconds> <max-packets>\n"
           "       sentinel [--socket <path>] status\n"
           "       sentinel [--socket <path>] stats\n"
           "       sentinel [--socket <path>] alerts\n"
           "       sentinel [--socket <path>] rules list\n"
           "       sentinel [--socket <path>] rules add <rule>\n"
           "       sentinel [--socket <path>] rules remove <id>\n"
           "       sentinel [--socket <path>] rules reload <file>\n";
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
        std::cerr << "Error: " << sentinel::ipv4_error_message(*error) << '\n';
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

int execute_management(const std::optional<std::string>& socket_override,
                       std::string_view request_payload) {
    const std::string socket_path =
        socket_override.value_or(std::string(sentinel::default_management_socket));
    auto exchanged =
        sentinel::exchange_control_payload(socket_path, request_payload);
    if (const auto* error = std::get_if<sentinel::ControlIoError>(&exchanged)) {
        std::cerr << "Error: " << error->message << '\n';
        return 1;
    }
    auto response = sentinel::parse_control_response(std::get<std::string>(exchanged));
    if (const auto* error = std::get_if<std::string>(&response)) {
        std::cerr << "Error: invalid control response: " << *error << '\n';
        return 1;
    }
    const auto& parsed_response = std::get<sentinel::ControlResponse>(response);
    if (!parsed_response.ok) {
        std::cerr << "Error: " << parsed_response.message << '\n';
        return 1;
    }
    if (!parsed_response.message.empty()) std::cout << parsed_response.message << '\n';
    return 0;
}

int dispatch(const sentinel::ParsedCommand& parsed) {
    return std::visit(
        [&](const auto& command) -> int {
            using Command = std::decay_t<decltype(command)>;
            if constexpr (std::is_same_v<Command, sentinel::HelpCommand>) {
                usage(std::cout);
                return 0;
            } else if constexpr (std::is_same_v<Command, sentinel::InspectHexCommand>) {
                return inspect_hex(command.frame_hex);
            } else if constexpr (std::is_same_v<Command, sentinel::InspectPcapCommand>) {
                return inspect_pcap(
                    command.capture_path.c_str(),
                    command.rules_path ? command.rules_path->c_str() : nullptr);
            } else if constexpr (std::is_same_v<Command, sentinel::ReplayStateCommand>) {
                return sentinel::replay_state(
                    command.rules_path.c_str(), command.trace_path.c_str(),
                    command.max_entries);
            } else if constexpr (std::is_same_v<Command, sentinel::CaptureCommand>) {
                return capture_interface(
                    command.interface, std::to_string(command.seconds),
                    std::to_string(command.max_packets));
            } else if constexpr (std::is_same_v<Command, sentinel::StatusCommand>) {
                return execute_management(
                    parsed.socket_path,
                    sentinel::serialize_control_request(
                        sentinel::ControlRequest{sentinel::ControlStatusRequest{}}));
            } else if constexpr (std::is_same_v<Command, sentinel::StatsCommand>) {
                return execute_management(
                    parsed.socket_path,
                    sentinel::serialize_control_request(
                        sentinel::ControlRequest{sentinel::ControlStatsRequest{}}));
            } else if constexpr (std::is_same_v<Command, sentinel::AlertsCommand>) {
                return execute_management(
                    parsed.socket_path,
                    sentinel::serialize_control_request(
                        sentinel::ControlRequest{sentinel::ControlAlertsRequest{}}));
            } else if constexpr (std::is_same_v<Command, sentinel::RulesListCommand>) {
                return execute_management(
                    parsed.socket_path,
                    sentinel::serialize_control_request(
                        sentinel::ControlRequest{sentinel::ControlRulesListRequest{}}));
            } else if constexpr (std::is_same_v<Command, sentinel::RulesAddCommand>) {
                return execute_management(
                    parsed.socket_path,
                    sentinel::serialize_control_request(
                        sentinel::ControlRequest{
                            sentinel::ControlRulesAddRequest{command.rule}}));
            } else if constexpr (std::is_same_v<Command, sentinel::RulesRemoveCommand>) {
                return execute_management(
                    parsed.socket_path,
                    sentinel::serialize_control_request(
                        sentinel::ControlRequest{
                            sentinel::ControlRulesRemoveRequest{command.rule_id}}));
            } else if constexpr (std::is_same_v<Command, sentinel::RulesReloadCommand>) {
                std::error_code error;
                auto resolved =
                    std::filesystem::absolute(std::filesystem::path{command.rule_path}, error);
                if (error) {
                    std::cerr << "Error: cannot resolve rule file path: "
                              << error.message() << '\n';
                    return 1;
                }
                auto rule_path = resolved.string();
                if (rule_path.empty() ||
                    rule_path.size() > sentinel::max_cli_argument_bytes ||
                    rule_path.find('\0') != std::string::npos) {
                    std::cerr << "Error: resolved rule file path exceeds 4096 bytes\n";
                    return 1;
                }
                return execute_management(
                    parsed.socket_path,
                    sentinel::serialize_control_request(
                        sentinel::ControlRequest{
                            sentinel::ControlRulesReloadRequest{std::move(rule_path)}}));
            }
        },
        parsed.action);
}

} // namespace

int main(int argc, char* argv[]) try {
    std::vector<std::string_view> args;
    if (argc > 1) args.reserve(static_cast<std::size_t>(argc - 1));
    for (int index = 1; index < argc; ++index) args.emplace_back(argv[index]);

    auto parsed = sentinel::parse_command(args);
    if (const auto* error = std::get_if<sentinel::CliCommandError>(&parsed)) {
        std::cerr << "Error: " << error->message << '\n';
        usage(std::cerr);
        return 2;
    }
    return dispatch(std::get<sentinel::ParsedCommand>(parsed));
} catch (const std::exception& error) {
    std::cerr << "Error: " << error.what() << '\n';
    return 1;
}
