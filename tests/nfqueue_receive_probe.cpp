#include "nfqueue_binding.hpp"
#include "frame_parser.hpp"
#include "rule_parser.hpp"

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <exception>
#include <iostream>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter.h>
#include <linux/netlink.h>
#include <optional>
#include <poll.h>
#include <string_view>
#include <sys/socket.h>
#include <utility>

namespace {

constexpr std::uint16_t queue_number = 42046;
constexpr int wait_ms = 15000;
constexpr unsigned copy_bytes = 65531;

struct Receipt {
    std::uint32_t id = 0;
    int copied_bytes = 0;
    const char* error = nullptr;
    std::error_code verdict_error;
    std::exception_ptr packet_exception;
    sentinel::Ipv4HeaderStart ipv4;
    const sentinel::RuleConfiguration* rules = nullptr;
    std::optional<sentinel::PolicyDecision> decision;
    std::uint32_t sent_verdict = NF_ACCEPT;
};

std::error_code system_error() noexcept {
    return {errno ? errno : EIO, std::generic_category()};
}

int on_packet(nfq_q_handle* queue, nfgenmsg* message, nfq_data* data, void* context) noexcept {
    auto& receipt = *static_cast<Receipt*>(context);
    if (receipt.copied_bytes != 0) {
        receipt.error = "Expected one packet notification";
        return -1;
    }
    const auto* header = nfq_get_msg_packet_hdr(data);
    unsigned char* bytes = nullptr;
    const int count = nfq_get_payload(data, &bytes);
    if (!header || message->nfgen_family != AF_INET || count <= 0 || !bytes) {
        receipt.error = "Expected a packet ID and copied IPv4 bytes";
        return -1;
    }

    receipt.id = ntohl(header->packet_id);
    receipt.copied_bytes = count;
    try {
        const auto result = sentinel::parse_ipv4_with_transport({bytes, static_cast<std::size_t>(count)});
        if (const auto* error = std::get_if<sentinel::Ipv4HeaderError>(&result)) {
            receipt.error = sentinel::ipv4_error_message(*error);
            return -1;
        }
        const auto* packet = std::get_if<sentinel::ParsedIpv4Packet>(&result);
        if (!packet) {
            if (std::holds_alternative<sentinel::TcpError>(result)) {
                receipt.error = "invalid or truncated TCP header";
            } else if (std::holds_alternative<sentinel::UdpError>(result)) {
                receipt.error = "invalid or truncated UDP packet";
            } else {
                receipt.error = "invalid or truncated ICMP message";
            }
            return -1;
        }
        receipt.ipv4 = packet->ipv4.header;
        if (receipt.rules) {
            receipt.decision = sentinel::evaluate_policy(receipt.rules->rules, *packet,
                                                          receipt.rules->default_action);
        }
    } catch (...) {
        // Report exceptions in C++ after libnetfilter_queue returns to the caller.
        receipt.packet_exception = std::current_exception();
        return -1;
    }
    // Without a rule file, the receive-only lab probe releases a valid packet.
    const std::uint32_t verdict =
        receipt.decision && receipt.decision->action == sentinel::RuleAction::drop
            ? NF_DROP : NF_ACCEPT;
    errno = 0;
    if (nfq_set_verdict(queue, receipt.id, verdict, 0, nullptr) < 0) {
        receipt.verdict_error = system_error();
        return -1;
    }
    receipt.sent_verdict = verdict;
    return 0;
}

void receive_datagram(nfq_handle* connection, Receipt& receipt) {
    const int fd = nfq_fd(connection);
    if (fd < 0) {
        throw std::runtime_error("NFQUEUE connection lacks a socket");
    }
    pollfd socket{fd, POLLIN, 0};
    const int ready = poll(&socket, 1, wait_ms);
    if (ready < 0) {
        throw std::system_error(system_error(), "poll NFQUEUE socket");
    }
    if (ready == 0) {
        throw std::runtime_error("Timed out waiting for an NFQUEUE packet");
    }
    if (!(socket.revents & POLLIN)) {
        throw std::runtime_error("NFQUEUE socket reported an error or closed");
    }

    alignas(nlmsghdr) std::array<char, 128 * 1024> buffer;
    sockaddr_nl sender{};
    socklen_t sender_size = sizeof(sender);
    const auto length = recvfrom(fd, buffer.data(), buffer.size(), MSG_DONTWAIT | MSG_TRUNC,
                                 reinterpret_cast<sockaddr*>(&sender), &sender_size);
    if (length < 0) {
        throw std::system_error(system_error(), "read NFQUEUE socket");
    }
    if (sender_size < sizeof(sender) || sender.nl_family != AF_NETLINK || sender.nl_pid != 0
        || length < static_cast<decltype(length)>(sizeof(nlmsghdr))
        || static_cast<std::size_t>(length) > buffer.size()) {
        throw std::runtime_error("Expected a complete kernel Netlink datagram");
    }

    const auto status = nfq_handle_packet(connection, buffer.data(), static_cast<int>(length));
    if (receipt.packet_exception) {
        std::rethrow_exception(receipt.packet_exception);
    }
    if (receipt.verdict_error) {
        throw std::system_error(receipt.verdict_error, "send NFQUEUE probe verdict");
    }
    if (receipt.error) {
        throw std::runtime_error(receipt.error);
    }
    if (status != 0 || receipt.copied_bytes == 0) {
        throw std::runtime_error("Netlink datagram did not produce a valid packet notification");
    }
}

} // namespace

// Use only with the isolated lab's temporary rule for one client ICMP echo request.
int main(int argc, char** argv) {
    unsigned copy_range = copy_bytes;
    const char* rules_path = nullptr;
    if (argc == 2 && std::string_view(argv[1]) == "--header-only") {
        copy_range = 20;
    } else if (argc == 3 && std::string_view(argv[1]) == "--rules") {
        rules_path = argv[2];
    } else if (argc != 1) {
        std::cerr << "Usage: nfqueue_receive_probe [--header-only | --rules FILE]\n";
        return 2;
    }
    try {
        std::optional<sentinel::RuleConfiguration> rules;
        if (rules_path) {
            auto loaded = sentinel::load_rule_configuration(rules_path);
            if (const auto* error = std::get_if<sentinel::RuleConfigurationError>(&loaded)) {
                std::cerr << rules_path;
                if (error->line != 0) {
                    std::cerr << ':' << error->line;
                }
                std::cerr << ": " << error->message << '\n';
                return 1;
            }
            rules = std::get<sentinel::RuleConfiguration>(std::move(loaded));
        }
        Receipt receipt;
        receipt.rules = rules ? &*rules : nullptr;
        sentinel::NfqueueBinding binding(queue_number, on_packet, &receipt);
        errno = 0;
        if (nfq_set_mode(binding.native_queue(), NFQNL_COPY_PACKET, copy_range) < 0) {
            throw std::system_error(system_error(), "configure NFQUEUE packet copying");
        }
        std::cout << "Ready on queue " << queue_number << std::endl;
        receive_datagram(binding.native_connection(), receipt);
        if (const auto error = binding.close()) {
            throw std::system_error(error, "release NFQUEUE binding");
        }
        std::cout << "Received IPv4 packet ID " << receipt.id << " with "
                  << receipt.copied_bytes << " copied bytes and sent "
                  << (receipt.sent_verdict == NF_DROP ? "NF_DROP" : "NF_ACCEPT") << '\n';
        std::cout << "Parsed IPv4 protocol " << static_cast<unsigned>(receipt.ipv4.protocol)
                  << ", total length " << receipt.ipv4.total_length_bytes << " bytes\n";
        if (const auto& decision = receipt.decision) {
            std::cout << "Policy decision: "
                      << (decision->action == sentinel::RuleAction::allow ? "ALLOW" : "DROP");
            if (const auto index = decision->matched_rule_index) {
                std::cout << " (rule line " << rules->rule_lines[*index] << ")\n";
            } else {
                std::cout << " (default on line " << rules->default_line << ")\n";
            }
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
