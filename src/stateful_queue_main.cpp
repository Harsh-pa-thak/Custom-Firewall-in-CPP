#include "nfqueue_binding.hpp"
#include "rule_parser.hpp"
#include "stateful_firewall.hpp"
#include "detection_pipeline.hpp"
#include "temporary_block_table.hpp"

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <iostream>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter.h>
#include <linux/netlink.h>
#include <poll.h>
#include <stdexcept>
#include <string_view>
#include <sys/socket.h>

namespace {
volatile std::sig_atomic_t interrupted = 0;
void stop(int signal) { interrupted = signal; }
std::uint64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}
unsigned number(std::string_view text, unsigned maximum) {
    unsigned value{};
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() ||
        value == 0 || value > maximum) throw std::invalid_argument("numeric argument out of range");
    return value;
}
struct Context {
    sentinel::StatefulFirewall& engine;
    const sentinel::RuleConfiguration& rules;
    unsigned limit;
    std::uint64_t deadline;
    unsigned count{};
    bool fatal{};
};

void configure_queue(nfq_q_handle* queue) {
    // The mask/value pair clears FAIL_OPEN so a full or missing receiver cannot accept queued packets.
    if (nfq_set_mode(queue, NFQNL_COPY_PACKET, 65535) < 0 ||
        nfq_set_queue_maxlen(queue, 256) < 0 ||
        nfq_set_queue_flags(queue, NFQA_CFG_F_FAIL_OPEN, 0) < 0)
        throw std::runtime_error("cannot configure fail-closed NFQUEUE");
}

int packet_callback(nfq_q_handle* queue, nfgenmsg* message, nfq_data* data, void* opaque) noexcept {
    auto& context = *static_cast<Context*>(opaque);
    const auto* header = nfq_get_msg_packet_hdr(data);
    if (!header) { context.fatal = true; return -1; }
    const auto id = ntohl(header->packet_id);
    std::uint32_t verdict = NF_DROP;
    try {
        unsigned char* bytes = nullptr;
        const int length = nfq_get_payload(data, &bytes);
        if (!interrupted && context.count < context.limit && now_ms() < context.deadline &&
            message && message->nfgen_family == AF_INET && length > 0 && bytes) {
            const auto decision = context.engine.evaluate_ipv4(
                {bytes, static_cast<std::size_t>(length)}, now_ms());
            verdict = decision.action == sentinel::RuleAction::allow ? NF_ACCEPT : NF_DROP;
            std::cout << "Packet " << id << ": " << (verdict == NF_ACCEPT ? "ALLOW" : "DROP")
                      << " (" << sentinel::state_reason_message(decision.reason) << ')';
            if (decision.rule_index) std::cout << " rule-line=" << context.rules.rule_lines.at(*decision.rule_index);
            if (decision.tcp_phase) std::cout << " tcp=" << sentinel::tcp_phase_name(*decision.tcp_phase);
            if (decision.tcp_error) std::cout << " detail=" << sentinel::tcp_state_error_message(*decision.tcp_error);
            std::cout << '\n';
            if (decision.reason == sentinel::StateReason::resource_failure) context.fatal = true;
        }
    } catch (...) {
        context.fatal = true;
        verdict = NF_DROP;
    }
    ++context.count;
    if (nfq_set_verdict(queue, id, verdict, 0, nullptr) < 0) context.fatal = true;
    return context.fatal ? -1 : 0;
}
} // namespace

int main(int argc, char** argv) try {
    if (argc != 5 && argc != 7) {
        std::cerr << "Usage (isolated VM only): sentinel-stateful RULES QUEUE SECONDS MAX-PACKETS [--ids-lab observe|tuned|block|allowlist]\n";
        return 2;
    }
    const std::string_view profile = argc == 7 ? argv[6] : "";
    if (argc == 7 && (std::string_view(argv[5]) != "--ids-lab" ||
        (profile != "observe" && profile != "tuned" && profile != "block" && profile != "allowlist")))
        throw std::invalid_argument("invalid IDS lab profile");
    const auto queue = number(argv[2], 65535);
    const auto seconds = number(argv[3], 300);
    const auto packets = number(argv[4], 100000);
    auto loaded = sentinel::load_rule_configuration(argv[1]);
    if (const auto* error = std::get_if<sentinel::RuleConfigurationError>(&loaded)) {
        std::cerr << argv[1] << ':' << error->line << ": " << error->message << '\n';
        return 1;
    }
    const auto rules = std::get<sentinel::RuleConfiguration>(std::move(loaded));
    sentinel::AlertLog alerts(1024);
    sentinel::DetectionConfig detection_config;
    if (profile == "tuned") detection_config.port_scan.port_threshold = 16;
    sentinel::DetectionPipeline detection(detection_config, alerts);
    sentinel::TemporaryBlockConfig block_config;
    block_config.enabled = profile == "block" || profile == "allowlist";
    block_config.block_duration_ms = 5000;
    if (profile == "allowlist") block_config.allowlist.emplace_back(sentinel::Ipv4Address{192, 168, 100, 10}, 32);
    sentinel::TemporaryBlockTable blocks(block_config);
    sentinel::StatefulFirewall engine(rules.rules, rules.default_action);
    if (!profile.empty()) engine.set_security_listener(&detection);
    if (block_config.enabled) engine.set_temporary_block_table(&blocks);
    Context context{engine, rules, packets, now_ms() + seconds * 1000u};
    if (std::signal(SIGINT, stop) == SIG_ERR || std::signal(SIGTERM, stop) == SIG_ERR)
        throw std::runtime_error("cannot install shutdown handlers");
    sentinel::NfqueueBinding binding(static_cast<std::uint16_t>(queue), packet_callback, &context);
    configure_queue(binding.native_queue());
    const int fd = nfq_fd(binding.native_connection());
    if (fd < 0) throw std::runtime_error("NFQUEUE socket unavailable");
    std::cout << "Ready on queue " << queue << std::endl;
    std::size_t printed_alerts = 0;
    bool block_attempted = false;
    while (!interrupted && context.count < packets && now_ms() < context.deadline) {
        const auto timestamp = now_ms();
        engine.expire(timestamp);
        if (!profile.empty()) detection.expire(timestamp);
        if (block_config.enabled) {
            const auto removed = blocks.expire(timestamp);
            if (removed) std::cout << "Expired blocks=" << removed << std::endl;
            if (context.count && !block_attempted) {
                std::cout << "Lab block source=192.168.100.10 result="
                          << sentinel::block_result_name(blocks.block({192, 168, 100, 10}, timestamp))
                          << " duration-ms=5000" << std::endl;
                block_attempted = true;
            }
        }
        while (printed_alerts < alerts.size()) {
            const auto& alert = alerts.alerts()[printed_alerts++];
            std::cout << "Alert " << sentinel::alert_kind_name(alert.kind)
                      << " observed=" << alert.observed << " threshold=" << alert.threshold
                      << " window-ms=" << alert.window_ms << std::endl;
        }
        pollfd socket{fd, POLLIN, 0};
        const int ready = poll(&socket, 1, 100);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) throw std::runtime_error("NFQUEUE poll failed");
        if (ready == 0) continue;
        if (!(socket.revents & POLLIN)) throw std::runtime_error("NFQUEUE socket failed");
        alignas(nlmsghdr) std::array<char, 128 * 1024> buffer{};
        sockaddr_nl sender{};
        socklen_t sender_length = sizeof(sender);
        const auto length = recvfrom(fd, buffer.data(), buffer.size(), MSG_DONTWAIT | MSG_TRUNC,
                                     reinterpret_cast<sockaddr*>(&sender), &sender_length);
        if (length < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            // Netlink overrun drops affected packets fail-closed; drain remaining verdicts.
            if (errno == ENOBUFS) continue;
            throw std::system_error(errno, std::generic_category(), "NFQUEUE receive failed");
        }
        if (length < static_cast<ssize_t>(sizeof(nlmsghdr)) ||
            length > static_cast<ssize_t>(buffer.size()) || sender_length < sizeof(sender) ||
            sender.nl_family != AF_NETLINK || sender.nl_pid != 0)
            throw std::runtime_error("incomplete or non-kernel NFQUEUE datagram");
        if (nfq_handle_packet(binding.native_connection(), buffer.data(), static_cast<int>(length)) < 0 || context.fatal)
            throw std::runtime_error("NFQUEUE packet processing or verdict failed");
    }
    if (const auto error = binding.close()) throw std::system_error(error, "release stateful queue");
    if (!profile.empty()) {
        for (; printed_alerts < alerts.size(); ++printed_alerts)
            std::cout << "Alert " << sentinel::alert_kind_name(alerts.alerts()[printed_alerts].kind) << '\n';
        std::cout << "IDS alerts=" << alerts.size() << " lost=" << alerts.dropped()
                  << " listener-failures=" << engine.security_listener_failures() << '\n';
        if (alerts.dropped() || engine.security_listener_failures())
            throw std::runtime_error("incomplete IDS lab observation");
    }
    std::cout << "Processed " << context.count << " packets; entries=" << engine.size() << '\n';
    return interrupted ? 128 + interrupted : 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
