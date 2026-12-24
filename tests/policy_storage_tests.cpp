#include "policy_manager.hpp"
#include "policy_storage.hpp"
#include "rule_parser.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <utility>
#include <vector>

namespace {

int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

using namespace sentinel;

Rule parse_rule_line(std::string_view line) {
    auto parsed = parse_rule_configuration("default block\n" + std::string(line));
    const auto* configuration = std::get_if<RuleConfiguration>(&parsed);
    if (!configuration || configuration->rules.size() != 1)
        throw std::runtime_error("invalid rule fixture");
    return configuration->rules.front();
}

template <typename Function>
bool throws_invalid_argument(Function&& function) {
    try {
        function();
    } catch (const std::invalid_argument&) {
        return true;
    } catch (...) {
    }
    return false;
}

bool rejects_state(std::string_view text, std::size_t line, std::string_view fragment) {
    const auto parsed = parse_policy_state(text);
    const auto* error = std::get_if<PolicyStateError>(&parsed);
    return error && error->line == line &&
           error->message.find(fragment) != std::string::npos;
}

class MemoryPersistence final : public PolicyPersistence {
public:
    std::optional<RuleStoreError> save(const RuleStoreSnapshot& snapshot) override {
        if (fail) {
            return RuleStoreError{RuleStoreErrorCode::persistence_failed,
                                  "simulated storage failure"};
        }
        saves.push_back(snapshot);
        return std::nullopt;
    }

    bool fail{false};
    std::vector<RuleStoreSnapshot> saves;
};

bool has_temporary_file(const std::filesystem::path& directory) {
    for (const auto& entry : std::filesystem::directory_iterator(directory)) {
        if (entry.path().filename().string().find(".tmp.") != std::string::npos) return true;
    }
    return false;
}

void snapshot_and_state_format() {
    const auto allow_tcp = parse_rule_line(
        "allow tcp from 10.0.0.1 to any destination-port 22");
    const auto block_udp = parse_rule_line(
        "block udp from any to any destination-port 53");
    const auto allow_icmp = parse_rule_line("allow icmp from any to any");

    RuleStore store({allow_tcp, block_udp}, RuleAction::allow);
    auto prepared_result = store.prepare_add("allow icmp from any to any");
    const auto* prepared = std::get_if<ManagedRule>(&prepared_result);
    check(prepared && prepared->id == 3, "initial store prepares next id");
    if (prepared) {
        const auto next_snapshot = store.snapshot_after_add(*prepared);
        check(next_snapshot.entries.size() == 3 && next_snapshot.entries.back().id == 3 &&
                  next_snapshot.next_id == 4 && next_snapshot.default_action == RuleAction::allow,
              "snapshot_after_add previews entries, default and next id");
        store.commit_add(std::get<ManagedRule>(std::move(prepared_result)));
    }

    const std::string text = format_policy_state(store.snapshot());
    const std::string expected =
        "sentinel-policy 1\n"
        "next-id 4\n"
        "default allow\n"
        "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
        "2: block udp from any to any destination-port 53\n"
        "3: allow icmp from any to any\n";
    check(text == expected, "policy state has deterministic canonical format");

    const auto parsed = parse_policy_state(text);
    const auto* loaded = std::get_if<RuleStoreSnapshot>(&parsed);
    check(loaded && format_policy_state(*loaded) == text,
          "policy state format round trips entries, default and next id");
    if (loaded) {
        const RuleStore restored(*loaded);
        auto next_result = restored.prepare_add("block tcp from any to any");
        const auto* next = std::get_if<ManagedRule>(&next_result);
        check(next && next->id == 4 && restored.size() == 3,
              "restored store continues monotonic id allocation");
    }

    const RuleStoreSnapshot sparse{{{3, allow_tcp}, {9, block_udp}}, RuleAction::allow, 12};
    const std::string sparse_text = format_policy_state(sparse);
    const auto sparse_parsed = parse_policy_state(sparse_text);
    const auto* sparse_loaded = std::get_if<RuleStoreSnapshot>(&sparse_parsed);
    check(sparse_loaded && format_policy_state(*sparse_loaded) == sparse_text,
          "policy state preserves id gaps and next id");
    if (sparse_loaded) {
        const RuleStore sparse_store(*sparse_loaded);
        auto add = sparse_store.prepare_add("allow icmp from any to any");
        const auto* next = std::get_if<ManagedRule>(&add);
        check(next && next->id == 12, "restored sparse ids do not reuse gaps");
    }

    const RuleStore empty_store({}, RuleAction::drop);
    const auto empty_parsed = parse_policy_state(format_policy_state(empty_store.snapshot()));
    check(std::holds_alternative<RuleStoreSnapshot>(empty_parsed),
          "empty default-only policy state round trips");

    const auto max_id = std::numeric_limits<std::uint64_t>::max();
    RuleStore near_max(RuleStoreSnapshot{{{max_id - 1, allow_icmp}}, RuleAction::drop, max_id});
    auto final_add = near_max.prepare_add("block tcp from any to any");
    const auto* final_prepared = std::get_if<ManagedRule>(&final_add);
    check(final_prepared && final_prepared->id == max_id,
          "store can prepare the final uint64 id");
    if (final_prepared) {
        const auto max_snapshot = near_max.snapshot_after_add(*final_prepared);
        check(max_snapshot.next_id == 0, "issuing max uint64 id wraps next-id to exhausted");
        near_max.commit_add(std::get<ManagedRule>(std::move(final_add)));
        const auto exhausted = near_max.prepare_add("allow icmp from any to any");
        const auto* error = std::get_if<RuleStoreError>(&exhausted);
        check(error && error->code == RuleStoreErrorCode::id_exhausted,
              "exhausted id space refuses further additions");
        const std::string exhausted_text = format_policy_state(near_max.snapshot());
        check(exhausted_text.find("next-id 0\n") != std::string::npos,
              "exhausted state serializes next-id 0");
        const auto exhausted_parse = parse_policy_state(exhausted_text);
        const auto* restored = std::get_if<RuleStoreSnapshot>(&exhausted_parse);
        check(restored && restored->next_id == 0, "exhausted next-id 0 loads");
        if (restored) {
            const RuleStore exhausted_store(*restored);
            const auto add = exhausted_store.prepare_add("allow icmp from any to any");
            const auto* add_error = std::get_if<RuleStoreError>(&add);
            check(add_error && add_error->code == RuleStoreErrorCode::id_exhausted,
                  "restored exhausted store refuses additions");
        }
    }

    check(throws_invalid_argument([&] {
              const RuleStore invalid_ids(
                  RuleStoreSnapshot{{{3, allow_icmp}, {2, block_udp}}, RuleAction::drop, 1});
          }),
          "restored store rejects decreasing ids");
    check(throws_invalid_argument([&] {
              const RuleStore invalid_zero(
                  RuleStoreSnapshot{{{0, allow_icmp}}, RuleAction::drop, 1});
          }),
          "restored store rejects zero id");
    check(throws_invalid_argument([&] {
              const RuleStore invalid_next(
                  RuleStoreSnapshot{{{5, allow_icmp}}, RuleAction::drop, 5});
          }),
          "restored store rejects next-id not above active ids");
    Rule unsupported;
    unsupported.protocol = 99;
    check(throws_invalid_argument([&] {
              const RuleStore invalid_rule(
                  RuleStoreSnapshot{{{1, unsupported}}, RuleAction::drop, 2});
          }),
          "restored store validates rules");
}

void state_parser_errors() {
    std::string many = "sentinel-policy 1\nnext-id 4097\ndefault drop\n";
    for (std::size_t index = 1; index <= 4096; ++index) {
        many += std::to_string(index) + ": allow icmp from any to any\n";
    }
    const auto max_parsed = parse_policy_state(many);
    const auto* max_loaded = std::get_if<RuleStoreSnapshot>(&max_parsed);
    check(max_loaded && max_loaded->entries.size() == 4096,
          "policy state accepts exactly 4096 rules under 1 MiB");
    check(rejects_state(many + "4097: allow icmp from any to any\n", 4100, "exceeds 4096 rules"),
          "policy state rejects 4097 rules");
    check(rejects_state(std::string(max_policy_state_bytes + 1, '#'), 0, "1 MiB"),
          "policy state parser rejects oversized content");
    check(rejects_state("", 1, "sentinel-policy 1"),
          "policy state rejects empty content");
    check(rejects_state("sentinel-policy 2\nnext-id 1\ndefault drop\n", 1, "sentinel-policy 1"),
          "policy state rejects unknown version");
    check(rejects_state("sentinel-policy 1\r\nnext-id 1\ndefault drop\n", 1,
                        "sentinel-policy 1"),
          "policy state rejects CRLF header");
    check(rejects_state("sentinel-policy 1\nnext-id 01\ndefault drop\n", 2, "canonical"),
          "policy state rejects noncanonical next-id");
    check(rejects_state("sentinel-policy 1\nnext-id -1\ndefault drop\n", 2, "canonical"),
          "policy state rejects negative next-id");
    check(rejects_state("sentinel-policy 1\nnext-id 18446744073709551616\ndefault drop\n", 2,
                        "canonical"),
          "policy state rejects overflowing next-id");
    check(rejects_state("sentinel-policy 1\nnext-id 1\ndefault block\n", 3, "default allow"),
          "policy state requires canonical drop action");
    check(rejects_state("sentinel-policy 1\nnext-id 1\ndefault drop\nextra\n", 4,
                        "<id>: <canonical rule>"),
          "policy state rejects malformed rule line");
    check(rejects_state("sentinel-policy 1\nnext-id 2\ndefault drop\n0: allow icmp from any to any\n",
                        4, "positive"),
          "policy state rejects zero rule id");
    check(rejects_state("sentinel-policy 1\nnext-id 2\ndefault drop\n01: allow icmp from any to any\n",
                        4, "canonical"),
          "policy state rejects leading-zero rule id");
    check(rejects_state(
              "sentinel-policy 1\nnext-id 4\ndefault drop\n"
              "2: allow icmp from any to any\n2: allow tcp from any to any\n",
              5, "strictly increasing"),
          "policy state rejects duplicate or decreasing rule ids");
    check(rejects_state("sentinel-policy 1\nnext-id 2\ndefault drop\n1: allow  icmp from any to any\n",
                        4, "canonical format"),
          "policy state rejects noncanonical rule spacing");
    check(rejects_state("sentinel-policy 1\nnext-id 2\ndefault drop\n1: allow tcp from 10.0.0.1 to any\n",
                        4, "canonical format"),
          "policy state rejects incomplete canonical address prefix");
    check(rejects_state("sentinel-policy 1\nnext-id 2\ndefault drop\n1: permit icmp from any to any\n",
                        4, "action"),
          "policy state rejects invalid rule action");
    check(rejects_state("sentinel-policy 1\nnext-id 1\ndefault drop\n1: allow icmp from any to any\n",
                        2, "exceed all active rule ids"),
          "policy state rejects next-id at or below active id");
    check(rejects_state("sentinel-policy 1\nnext-id 3\ndefault drop\n1: allow icmp from any to any\n\n",
                        5, "empty rule line"),
          "policy state rejects extra blank trailing line");
}

void file_loading_saving(const std::filesystem::path& root) {
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);
    const auto allow_tcp = parse_rule_line(
        "allow tcp from 10.0.0.1 to any destination-port 22");
    const auto block_udp = parse_rule_line(
        "block udp from any to any destination-port 53");
    const auto allow_icmp = parse_rule_line("allow icmp from any to any");
    const RuleStoreSnapshot first{{{1, allow_tcp}, {4, block_udp}}, RuleAction::allow, 5};
    const RuleStoreSnapshot second{{{7, allow_icmp}}, RuleAction::drop, 0};

    const auto state_path = root / "policy.state";
    const auto missing = load_policy_state(state_path.string());
    const auto* missing_error = std::get_if<PolicyStateError>(&missing);
    check(missing_error && missing_error->not_found, "missing state reports not_found");

    check(!save_policy_state(state_path.string(), first), "first state save succeeds");
    struct stat metadata {};
    check(::stat(state_path.c_str(), &metadata) == 0 &&
              (metadata.st_mode & 0777) == 0600,
          "saved policy state is mode 0600");
    check(!has_temporary_file(root), "successful save leaves no temporary file");
    const auto loaded = load_policy_state(state_path.string());
    const auto* loaded_snapshot = std::get_if<RuleStoreSnapshot>(&loaded);
    check(loaded_snapshot &&
              format_policy_state(*loaded_snapshot) == format_policy_state(first),
          "saved state loads with identical policy and ids");

    const RuleStoreSnapshot invalid{{{0, allow_icmp}}, RuleAction::drop, 1};
    const auto invalid_save = save_policy_state(state_path.string(), invalid);
    check(invalid_save && invalid_save->message.find("invalid policy state") != std::string::npos,
          "save rejects invalid snapshot");
    const auto after_invalid = load_policy_state(state_path.string());
    const auto* after_invalid_snapshot = std::get_if<RuleStoreSnapshot>(&after_invalid);
    check(after_invalid_snapshot &&
              format_policy_state(*after_invalid_snapshot) == format_policy_state(first),
          "failed save preserves previous state file");

    check(!save_policy_state(state_path.string(), second), "second atomic save succeeds");
    const auto loaded_second = load_policy_state(state_path.string());
    const auto* second_snapshot = std::get_if<RuleStoreSnapshot>(&loaded_second);
    check(second_snapshot &&
              format_policy_state(*second_snapshot) == format_policy_state(second),
          "atomic replacement loads the new state");
    check(!has_temporary_file(root), "replacement save leaves no temporary file");

    const auto missing_parent = root / "missing" / "policy.state";
    const auto missing_parent_save = save_policy_state(missing_parent.string(), first);
    check(missing_parent_save &&
              missing_parent_save->message.find("cannot create temporary") != std::string::npos,
          "save fails when parent directory is missing");

    const auto directory_state = root / "state-directory";
    std::filesystem::create_directory(directory_state);
    const auto directory_load = load_policy_state(directory_state.string());
    const auto* directory_error = std::get_if<PolicyStateError>(&directory_load);
    check(directory_error && directory_error->message.find("regular file") != std::string::npos,
          "state loader rejects directory");
    const auto directory_save = save_policy_state(directory_state.string(), first);
    check(directory_save &&
              directory_save->message.find("cannot replace") != std::string::npos &&
              !has_temporary_file(root),
          "save over a directory fails cleanly and removes temporary file");

    const auto fifo_state = root / "policy.pipe";
    const bool fifo_created = ::mkfifo(fifo_state.c_str(), 0600) == 0;
    check(fifo_created, "state fixture creates named pipe");
    if (fifo_created) {
        const auto fifo_load = load_policy_state(fifo_state.string());
        const auto* fifo_error = std::get_if<PolicyStateError>(&fifo_load);
        check(fifo_error && fifo_error->message.find("regular file") != std::string::npos,
              "state loader rejects special files without blocking");
    }

    const auto oversized_path = root / "oversized.state";
    {
        std::ofstream file(oversized_path, std::ios::binary);
        std::string oversized(max_policy_state_bytes + 1, '#');
        file.write(oversized.data(), static_cast<std::streamsize>(oversized.size()));
    }
    const auto oversized_load = load_policy_state(oversized_path.string());
    const auto* oversized_error = std::get_if<PolicyStateError>(&oversized_load);
    check(oversized_error && oversized_error->message.find("1 MiB") != std::string::npos,
          "file loader bounds state bytes");

    const auto malformed_path = root / "malformed.state";
    {
        std::ofstream file(malformed_path);
        file << "sentinel-policy 1\nnext-id 2\ndefault drop\n1: allow  icmp from any to any\n";
    }
    const auto malformed = load_policy_state(malformed_path.string());
    const auto* malformed_error = std::get_if<PolicyStateError>(&malformed);
    check(malformed_error && malformed_error->line == 4 &&
              malformed_error->message.find("canonical") != std::string::npos,
          "file loader reports canonical state error line");

    FilePolicyPersistence persistence(state_path.string());
    check(!persistence.save(first), "file persistence adapter saves successfully");
    FilePolicyPersistence bad_persistence(missing_parent.string());
    const auto adapter_error = bad_persistence.save(first);
    check(adapter_error && adapter_error->code == RuleStoreErrorCode::persistence_failed &&
              adapter_error->message.find(missing_parent.string()) != std::string::npos,
          "file persistence wraps write failure with path");
    check(has_temporary_file(root) == false, "adapter failures leave no temporary files");
}

void manager_persistence_coordination() {
    const auto allow_udp = parse_rule_line(
        "allow udp from 10.0.0.1 to any destination-port 53");
    MemoryPersistence memory;
    PolicyManager policy({allow_udp}, RuleAction::drop, &memory);

    auto added = policy.add_rule("allow icmp from any to any");
    const auto* added_rule = std::get_if<ManagedRule>(&added);
    check(added_rule && added_rule->id == 2 && memory.saves.size() == 1,
          "successful add persists a candidate snapshot");
    if (!memory.saves.empty()) {
        check(memory.saves.back().entries.size() == 2 &&
                  memory.saves.back().next_id == 3 &&
                  format_policy_state(memory.saves.back()) == format_policy_state(policy.snapshot()),
              "add persists entries and next id matching committed policy");
    }

    const std::string before_failure = format_policy_state(policy.snapshot());
    memory.fail = true;
    auto failed_add = policy.add_rule("block tcp from any to any");
    const auto* failed_add_error = std::get_if<RuleStoreError>(&failed_add);
    check(failed_add_error && failed_add_error->code == RuleStoreErrorCode::persistence_failed &&
              format_policy_state(policy.snapshot()) == before_failure,
          "persistence failure leaves add uncommitted");
    auto failed_remove = policy.remove_rule("1");
    const auto* failed_remove_error = std::get_if<RuleStoreError>(&failed_remove);
    check(failed_remove_error &&
              failed_remove_error->code == RuleStoreErrorCode::persistence_failed &&
              format_policy_state(policy.snapshot()) == before_failure,
          "persistence failure leaves remove uncommitted");
    auto failed_reload = policy.reload_rules({}, RuleAction::allow);
    const auto* failed_reload_error = std::get_if<RuleStoreError>(&failed_reload);
    check(failed_reload_error &&
              failed_reload_error->code == RuleStoreErrorCode::persistence_failed &&
              format_policy_state(policy.snapshot()) == before_failure,
          "persistence failure leaves reload uncommitted");

    memory.fail = false;
    const std::size_t saves_before_remove = memory.saves.size();
    auto removed = policy.remove_rule("1");
    check(std::holds_alternative<ManagedRule>(removed) &&
              memory.saves.size() == saves_before_remove + 1 &&
              format_policy_state(memory.saves.back()) == format_policy_state(policy.snapshot()),
          "successful remove persists committed snapshot");
    auto reloaded = policy.reload_rules({allow_udp}, RuleAction::allow);
    check(std::holds_alternative<RuleReloadSummary>(reloaded) &&
              format_policy_state(memory.saves.back()) == format_policy_state(policy.snapshot()),
          "successful reload persists fresh ids and default");

    const auto restored_before = policy.snapshot();
    MemoryPersistence restored_memory;
    PolicyManager restored(restored_before, &restored_memory);
    check(format_policy_state(restored.snapshot()) == format_policy_state(restored_before),
          "restored manager keeps ids, rules and default");
    auto restored_add = restored.add_rule("allow icmp from any to any");
    const auto* restored_rule = std::get_if<ManagedRule>(&restored_add);
    check(restored_rule && restored_rule->id == restored_before.next_id &&
              restored_memory.saves.size() == 1 &&
              format_policy_state(restored_memory.saves.back()) ==
                  format_policy_state(restored.snapshot()),
          "restored manager continues id allocation and persistence");
}

} // namespace

int main(int argc, char** argv) {
    snapshot_and_state_format();
    state_parser_errors();
    if (argc > 1) file_loading_saving(argv[1]);
    manager_persistence_coordination();
    if (failures != 0) {
        std::cerr << failures << " policy storage checks failed\n";
        return 1;
    }
    std::cout << "Policy storage tests passed\n";
    return 0;
}
