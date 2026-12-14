#define main sentinel_queue_program_main
#include "../src/stateful_queue_main.cpp"
#undef main

#include <vector>

namespace {
std::vector<unsigned char> payload;
nfqnl_msg_packet_hdr packet_header{};
bool missing_header = false;
bool verdict_failure = false;
std::uint32_t sent = 99;
unsigned sends = 0;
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
    *bytes = payload.data();
    return static_cast<int>(payload.size());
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
    return failures == 0 ? 0 : 1;
}
