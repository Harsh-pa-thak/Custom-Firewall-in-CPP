#include "rule_parser.hpp"
#include "frame_parser.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <algorithm>
#include <array>
#include <sys/stat.h>

namespace {
int failures = 0;
void check(bool ok, const char* message) {
    if (!ok) { std::cerr << "FAIL: " << message << '\n'; ++failures; }
}
bool rejects(std::string_view text, std::size_t line) {
    const auto result = sentinel::parse_rule_configuration(text);
    const auto* error = std::get_if<sentinel::RuleConfigurationError>(&result);
    return error && error->line == line && !error->message.empty();
}
}
int main(int argc, char** argv) {
    using namespace sentinel;
    if (argc != 2) return 2;
    auto parsed = parse_rule_configuration(
        "# policy\r\n\tdefault block # explicit default\r\n\r\n"
        "allow tcp from 192.168.100.42/24 to 192.168.100.20 source-port 0 destination-port 65535\n"
        "block udp from any to any destination-port 53\n"
        "allow icmp from any to any\n"
        "allow any from any to any source-port 22");
    const auto* config = std::get_if<RuleConfiguration>(&parsed);
    check(config && config->rules.size() == 4 && config->default_line == 2 &&
          config->rule_lines == std::vector<std::size_t>{4,5,6,7}, "comments, CRLF, source lines and final line");
    if (config) {
        const auto& rule = config->rules[0];
        check(rule.protocol == 6 && rule.source_port == 0 && rule.destination_port == 65535 &&
              rule.source_address->network_address() == Ipv4Address{192,168,100,0} &&
              rule.destination_address->prefix_length() == 32, "parsed rule preserves all fields");
        check(!config->rules[3].protocol && config->rules[3].source_port == 22,
              "any protocol with ports remains unrestricted between TCP and UDP");
    }
    for (auto text : {"default allow", "default block\n"}) {
        check(std::holds_alternative<RuleConfiguration>(parse_rule_configuration(text)), "default-only policy");
    }
    check(rejects("", 1) && rejects("# only a comment\n", 1), "missing default rejected");
    check(rejects("allow tcp from any to any\ndefault block", 1), "late default rejected");
    check(rejects("default block\ndefault allow", 2), "duplicate default rejected");
    check(rejects("default deny", 1) && rejects("default block extra", 1), "invalid default rejected");
    for (const auto line : {
        "allow tcp from any", "allow tcp any to any", "permit tcp from any to any",
        "allow TCP from any to any", "allow sctp from any to any", "allow tcp from 256.1.1.1 to any",
        "allow tcp from any to 1.2.3.4/33", "allow icmp from any to any destination-port 22",
        "allow tcp from any to any destination-port 99999", "allow tcp from any to any source-port",
        "allow tcp from any to any source-port 1 source-port 2",
        "allow tcp from any to any destination-port 22 source-port 2",
        "allow tcp from any to any destination-port 22 trailing",
        "allow tcp from any to any destination-port -1", "allow tcp from any to any destination-port 022"}) {
        check(rejects("default block\nallow any from any to any\n" + std::string(line), 3),
              "invalid later rule rejects entire policy with correct line");
    }
    check(rejects(std::string("default block\nallow tcp from any to any") + '\0' + 'x', 2), "NUL cannot hide extra tokens");
    check(rejects(std::string(max_rule_file_bytes + 1, '#'), 0), "file byte limit");
    check(rejects(std::string(max_rule_line_bytes + 1, '#'), 1), "line byte limit");
    check(std::holds_alternative<RuleConfiguration>(parse_rule_configuration(
        std::string(max_rule_line_bytes, '#') + "\ndefault block")), "exact line limit");
    std::string many = "default block\n";
    for (std::size_t i=0; i<max_rule_count; ++i) many += "allow any from any to any\n";
    check(std::holds_alternative<RuleConfiguration>(parse_rule_configuration(many)), "exact rule count limit");
    check(rejects(many + "allow any from any to any", max_rule_count + 2), "excess rule count");
    std::string exact_bytes = "default block\n";
    while (exact_bytes.size() < max_rule_file_bytes) {
        const auto remaining = max_rule_file_bytes - exact_bytes.size();
        const auto count = std::min<std::size_t>(remaining, 100);
        exact_bytes += count == 1 ? "\n" : std::string(count - 1, '#') + "\n";
    }
    check(std::holds_alternative<RuleConfiguration>(parse_rule_configuration(exact_bytes)), "exact file byte limit");

    EthernetIpv4Packet packet{};
    packet.ipv4.header.source_address = {192,168,100,10};
    packet.ipv4.header.destination_address = {192,168,100,20};
    packet.ipv4.header.protocol = 6;
    packet.tcp.emplace();
    packet.tcp->source_port = 50000;
    packet.tcp->destination_port = 22;
    std::array<std::string,3> rules{
        "allow tcp from 192.168.100.10 to any destination-port 22\n",
        "block tcp from 192.168.100.0/24 to any\n",
        "block udp from any to any\n"};
    std::array<int,3> order{0,1,2};
    do {
        const auto result = parse_rule_configuration("default allow\n" + rules[order[0]] + rules[order[1]] + rules[order[2]]);
        const auto& policy = std::get<RuleConfiguration>(result);
        const auto decision = evaluate_policy(policy.rules, packet, policy.default_action);
        const auto block_index = static_cast<std::size_t>(std::find(order.begin(), order.end(), 1) - order.begin());
        check(decision.action == RuleAction::drop && decision.matched_rule_index == block_index &&
              policy.rule_lines[block_index] == block_index + 2, "parsed overlap denies in every permutation and explains source line");
    } while (std::next_permutation(order.begin(), order.end()));

    const std::filesystem::path dir{argv[1]};
    std::filesystem::create_directories(dir);
    const auto path = dir / "policy.sentinel";
    { std::ofstream file(path); file << "default block\nallow tcp from any to any\n"; }
    check(std::holds_alternative<RuleConfiguration>(load_rule_configuration(path.string())), "load valid file");
    { std::ofstream file(path); file << "default block\nbroken\n"; }
    check(std::holds_alternative<RuleConfigurationError>(load_rule_configuration(path.string())), "load invalid file");
    { std::ofstream file(path); file << std::string(max_rule_file_bytes + 1, '9'); }
    check(std::holds_alternative<RuleConfigurationError>(load_rule_configuration(path.string())), "loader bounds bytes read");
    check(std::holds_alternative<RuleConfigurationError>(load_rule_configuration((dir / "missing" / "rules").string())), "missing file error");
    const auto directory_result = load_rule_configuration(dir.string());
    const auto* directory_error = std::get_if<RuleConfigurationError>(&directory_result);
    check(directory_error && directory_error->message.find("regular") != std::string::npos,
          "directory read error reports non-regular file");
    const auto fifo_path = dir / "rules.pipe";
    std::filesystem::remove(fifo_path);
    const bool fifo_created = ::mkfifo(fifo_path.c_str(), 0600) == 0;
    check(fifo_created, "fixture creates named pipe");
    if (fifo_created) {
        const auto fifo_result = load_rule_configuration(fifo_path.string());
        const auto* fifo_error = std::get_if<RuleConfigurationError>(&fifo_result);
        check(fifo_error && fifo_error->message.find("regular") != std::string::npos,
              "loader rejects special files without blocking");
    }
    return failures ? 1 : 0;
}
