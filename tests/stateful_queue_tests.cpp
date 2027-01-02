#define main sentinel_queue_program_main
#include "../src/stateful_queue_main.cpp"
#undef main

#include <string_view>
#include <vector>

namespace {
std::vector<unsigned char> payload;
nfqnl_msg_packet_hdr packet_header{};
bool missing_header = false;
bool null_payload_bytes = false;
bool verdict_failure = false;
std::uint32_t sent = 99;
unsigned sends = 0;
int mode_failure = 0;
int maxlen_failure = 0;
int flags_failure = 0;
unsigned mode_calls = 0;
unsigned maxlen_calls = 0;
unsigned flags_calls = 0;
std::uint8_t seen_mode = 0;
unsigned seen_len = 0;
std::uint32_t seen_maxlen = 0;
std::uint32_t seen_mask = 0;
std::uint32_t seen_flags = 0;
int failures = 0;
void check(bool value, const char* message) {
    if (!value) { std::cerr << "FAIL: " << message << '\n'; ++failures; }
}
void udp_payload() {
    payload.assign(28, 0);
    payload[0] = 0x45; payload[3] = 28; payload[8] = 64; payload[9] = 17;
    payload[12] = 10; payload[15] = 1; payload[16] = 10; payload[19] = 2;
    payload[20] = 0xc3; payload[21] = 0x50; payload[23] = 53; payload[25] = 8;
    unsigned sum = 0;
    for (std::size_t i = 0; i < 20; i += 2) sum += (payload[i] << 8) | payload[i + 1];
    while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
    const auto value = static_cast<std::uint16_t>(~sum);
    payload[10] = value >> 8; payload[11] = value & 255;
}
} // namespace

extern "C" nfqnl_msg_packet_hdr* __wrap_nfq_get_msg_packet_hdr(nfq_data*) {
    return missing_header ? nullptr : &packet_header;
}
extern "C" int __wrap_nfq_get_payload(nfq_data*, unsigned char** bytes) {
    *bytes = null_payload_bytes ? nullptr : payload.data();
    return static_cast<int>(payload.size());
}
extern "C" int __wrap_nfq_set_mode(nfq_q_handle*, std::uint8_t mode, unsigned int len) {
    ++mode_calls;
    seen_mode = mode;
    seen_len = len;
    return mode_failure;
}
extern "C" int __wrap_nfq_set_queue_maxlen(nfq_q_handle*, std::uint32_t queuelen) {
    ++maxlen_calls;
    seen_maxlen = queuelen;
    return maxlen_failure;
}
extern "C" int __wrap_nfq_set_queue_flags(nfq_q_handle*, std::uint32_t mask, std::uint32_t flags) {
    ++flags_calls;
    seen_mask = mask;
    seen_flags = flags;
    return flags_failure;
}
extern "C" int __wrap_nfq_set_verdict(nfq_q_handle*, std::uint32_t id, std::uint32_t verdict,
                                      std::uint32_t length, const unsigned char*) {
    check(id == 42 && length == 0, "verdict preserves ID and does not replace packet bytes");
    sent = verdict; ++sends;
    return verdict_failure ? -1 : 0;
}

int main() {
    sentinel::RuleConfiguration rules;
    rules.default_action = sentinel::RuleAction::allow;
    sentinel::StatefulFirewall engine({}, rules.default_action);
    Context context{engine, rules, 10, now_ms() + 10000};
    packet_header.packet_id = htonl(42);
    nfgenmsg message{}; message.nfgen_family = AF_INET;
    udp_payload();
    check(packet_callback(nullptr, &message, nullptr, &context) == 0 && sent == NF_ACCEPT,
          "valid allowed packet receives ACCEPT");
    payload.resize(10);
    check(packet_callback(nullptr, &message, nullptr, &context) == 0 && sent == NF_DROP,
          "truncated packet receives explicit DROP");
    udp_payload();
    context.limit = context.count;
    check(packet_callback(nullptr, &message, nullptr, &context) == 0 && sent == NF_DROP,
          "packets past processing bound are dropped");
    context.limit = 100;
    interrupted = SIGTERM;
    check(packet_callback(nullptr, &message, nullptr, &context) == 0 && sent == NF_DROP,
          "shutdown drops further queued notifications");
    interrupted = 0;
    context.deadline = 0;
    check(packet_callback(nullptr, &message, nullptr, &context) == 0 && sent == NF_DROP,
          "runtime deadline is enforced inside callback");
    context.deadline = now_ms() + 10000;
    message.nfgen_family = AF_INET6;
    check(packet_callback(nullptr, &message, nullptr, &context) == 0 && sent == NF_DROP,
          "unexpected address family fails closed");
    message.nfgen_family = AF_INET;
    verdict_failure = true;
    check(packet_callback(nullptr, &message, nullptr, &context) == -1 && context.fatal,
          "verdict delivery failure stops receiver");
    verdict_failure = false;
    context.fatal = false;
    missing_header = true;
    const auto prior_sends = sends;
    check(packet_callback(nullptr, &message, nullptr, &context) == -1 && context.fatal && sends == prior_sends,
          "missing packet ID stops receiver without inventing a verdict ID");
    missing_header = false;
    sentinel::StatefulFirewall blocked({});
    Context blocked_context{blocked, rules, 10, now_ms() + 10000};
    check(packet_callback(nullptr, &message, nullptr, &blocked_context) == 0 && sent == NF_DROP,
          "policy denial is sent as DROP");

    context.limit = 100;
    context.deadline = now_ms() + 10000;
    context.fatal = false;
    udp_payload();
    null_payload_bytes = true;
    check(packet_callback(nullptr, &message, nullptr, &context) == 0 && sent == NF_DROP &&
          !context.fatal,
          "missing payload bytes receives explicit DROP");
    null_payload_bytes = false;
    payload.clear();
    check(packet_callback(nullptr, &message, nullptr, &context) == 0 && sent == NF_DROP &&
          !context.fatal,
          "empty payload receives explicit DROP");
    udp_payload();
    check(packet_callback(nullptr, nullptr, nullptr, &context) == 0 && sent == NF_DROP &&
          !context.fatal,
          "missing netfilter message receives explicit DROP");
    payload.assign(20, 0);
    const auto before_malformed = sends;
    check(packet_callback(nullptr, &message, nullptr, &context) == 0 && sent == NF_DROP &&
          sends == before_malformed + 1 && !context.fatal,
          "malformed IPv4 payload receives DROP and the receiver continues");

    configure_queue(nullptr);
    check(mode_calls == 1 && maxlen_calls == 1 && flags_calls == 1,
          "queue configuration calls mode, maxlen and flags once");
    check(seen_mode == NFQNL_COPY_PACKET && seen_len == 65535,
          "queue copy mode and range are fixed");
    check(seen_maxlen == 256, "queue bounded capacity is 256");
    check(seen_mask == NFQA_CFG_F_FAIL_OPEN && seen_flags == 0,
          "queue configuration explicitly clears fail-open");

    auto reset_config = []() {
        mode_calls = maxlen_calls = flags_calls = 0;
        seen_mode = 0; seen_len = 0; seen_maxlen = seen_mask = seen_flags = 0;
        mode_failure = maxlen_failure = flags_failure = 0;
    };
    auto configure_fails = [&](const char* label) {
        try {
            configure_queue(nullptr);
            check(false, label);
        } catch (const std::runtime_error& exception) {
            check(std::string_view(exception.what()) == "cannot configure fail-closed NFQUEUE",
                  "queue configuration failure message");
        }
    };
    reset_config();
    mode_failure = -1;
    configure_fails("mode failure did not throw");
    check(mode_calls == 1 && maxlen_calls == 0 && flags_calls == 0,
          "mode failure stops before later queue configuration");
    reset_config();
    maxlen_failure = -1;
    configure_fails("maxlen failure did not throw");
    check(mode_calls == 1 && maxlen_calls == 1 && flags_calls == 0,
          "maxlen failure stops before flag configuration");
    reset_config();
    flags_failure = -1;
    configure_fails("flag failure did not throw");
    check(mode_calls == 1 && maxlen_calls == 1 && flags_calls == 1,
          "flag failure reports the complete configuration attempt");
    return failures == 0 ? 0 : 1;
}
