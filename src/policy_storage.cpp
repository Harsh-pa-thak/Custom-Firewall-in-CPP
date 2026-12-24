#include "policy_storage.hpp"
#include "rule.hpp"
#include "rule_parser.hpp"

#include <array>
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <optional>
#include <stdexcept>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace sentinel {
namespace {

class ScopedDescriptor {
public:
    explicit ScopedDescriptor(int descriptor) noexcept : descriptor_(descriptor) {}
    ~ScopedDescriptor() {
        if (descriptor_ >= 0) ::close(descriptor_);
    }
    ScopedDescriptor(const ScopedDescriptor&) = delete;
    ScopedDescriptor& operator=(const ScopedDescriptor&) = delete;
    int get() const noexcept { return descriptor_; }
    int release() noexcept {
        const int value = descriptor_;
        descriptor_ = -1;
        return value;
    }

private:
    int descriptor_;
};

PolicyStateError state_error(std::size_t line, std::string message) {
    return PolicyStateError{line, std::move(message), false};
}

std::string error_message(int error) {
    return std::error_code(error, std::generic_category()).message();
}

std::optional<std::uint64_t> parse_decimal_id(std::string_view text) {
    if (text.empty()) return std::nullopt;
    for (const char character : text) {
        if (character < '0' || character > '9') return std::nullopt;
    }
    std::uint64_t value = 0;
    const auto converted = std::from_chars(text.data(), text.data() + text.size(), value);
    if (converted.ec != std::errc{} || converted.ptr != text.data() + text.size())
        return std::nullopt;
    if (std::to_string(value) != text) return std::nullopt;
    return value;
}

} // namespace

PolicyStateResult parse_policy_state(std::string_view text) {
    if (text.size() > max_policy_state_bytes)
        return state_error(0, "policy state exceeds 1 MiB");

    std::size_t cursor = 0;
    std::size_t line_number = 0;
    const auto next_line = [&]() -> std::optional<std::string_view> {
        if (cursor >= text.size()) return std::nullopt;
        const auto newline = text.find('\n', cursor);
        const auto line = newline == std::string_view::npos
            ? text.substr(cursor)
            : text.substr(cursor, newline - cursor);
        cursor = newline == std::string_view::npos ? text.size() : newline + 1;
        ++line_number;
        return line;
    };

    const auto header = next_line();
    if (!header || *header != "sentinel-policy 1")
        return state_error(1, "expected sentinel-policy 1");
    const auto next_id_line = next_line();
    constexpr std::string_view next_id_prefix = "next-id ";
    if (!next_id_line || !next_id_line->starts_with(next_id_prefix))
        return state_error(2, "expected next-id <decimal>");
    const auto parsed_next_id = parse_decimal_id(next_id_line->substr(next_id_prefix.size()));
    if (!parsed_next_id) return state_error(2, "next-id must be a canonical uint64");
    const auto default_line = next_line();
    RuleAction default_action = RuleAction::drop;
    if (!default_line || (*default_line != "default allow" && *default_line != "default drop"))
        return state_error(3, "expected default allow or default drop");
    if (*default_line == "default allow") default_action = RuleAction::allow;

    RuleStoreSnapshot snapshot;
    snapshot.default_action = default_action;
    snapshot.next_id = *parsed_next_id;
    snapshot.entries.reserve(max_rule_count);
    while (const auto line = next_line()) {
        if (line->size() > max_rule_line_bytes)
            return state_error(line_number, "line exceeds 4096 bytes");
        if (line->empty()) return state_error(line_number, "empty rule line");
        const auto separator = line->find(": ");
        if (separator == std::string_view::npos)
            return state_error(line_number, "expected <id>: <canonical rule>");
        const auto id_text = line->substr(0, separator);
        const auto rule_text = line->substr(separator + 2);
        const auto id = parse_decimal_id(id_text);
        if (!id) return state_error(line_number, "rule id must be a canonical uint64");
        if (*id == 0) return state_error(line_number, "rule id must be positive");
        if (snapshot.entries.size() >= max_rule_count)
            return state_error(line_number, "policy state exceeds 4096 rules");
        if (!snapshot.entries.empty() && *id <= snapshot.entries.back().id)
            return state_error(line_number, "rule ids must be strictly increasing");
        if (rule_text.empty()) return state_error(line_number, "rule text is empty");

        std::string configuration = "default block\n";
        configuration.append(rule_text);
        auto parsed = parse_rule_configuration(configuration);
        if (const auto* error = std::get_if<RuleConfigurationError>(&parsed))
            return state_error(line_number, error->message);
        auto& rules = std::get<RuleConfiguration>(parsed).rules;
        if (rules.size() != 1) return state_error(line_number, "expected exactly one rule");
        if (format_rule(rules.front()) != rule_text)
            return state_error(line_number, "rule must use canonical format");
        snapshot.entries.push_back(ManagedRule{*id, std::move(rules.front())});
    }

    if (snapshot.next_id != 0 && !snapshot.entries.empty() &&
        snapshot.entries.back().id >= snapshot.next_id) {
        return state_error(2, "next-id must be 0 or exceed all active rule ids");
    }
    return snapshot;
}

PolicyStateResult load_policy_state(const std::string& path) {
    const int descriptor =
        ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (descriptor < 0) {
        if (errno == ENOENT) return PolicyStateError{0, "policy state file not found", true};
        return state_error(0, "cannot open policy state file: " + error_message(errno));
    }
    const ScopedDescriptor input(descriptor);
    struct stat metadata {};
    if (::fstat(input.get(), &metadata) != 0)
        return state_error(0, "cannot inspect policy state file: " + error_message(errno));
    if (!S_ISREG(metadata.st_mode))
        return state_error(0, "policy state file must be a regular file");

    std::string text;
    std::array<char, 4096> buffer{};
    while (true) {
        const ssize_t count = ::read(input.get(), buffer.data(), buffer.size());
        if (count < 0) {
            if (errno == EINTR) continue;
            return state_error(0, "cannot read policy state file: " + error_message(errno));
        }
        if (count == 0) break;
        const auto chunk = static_cast<std::size_t>(count);
        if (text.size() + chunk > max_policy_state_bytes)
            return state_error(0, "policy state exceeds 1 MiB");
        text.append(buffer.data(), chunk);
    }
    return parse_policy_state(text);
}

std::string format_policy_state(const RuleStoreSnapshot& snapshot) {
    std::string text = "sentinel-policy 1\nnext-id " +
                       std::to_string(snapshot.next_id) + "\ndefault " +
                       (snapshot.default_action == RuleAction::allow ? "allow" : "drop") +
                       "\n";
    for (const auto& entry : snapshot.entries) {
        text += std::to_string(entry.id);
        text += ": ";
        text += format_rule(entry.rule);
        text += '\n';
    }
    return text;
}

std::optional<PolicyStateError> save_policy_state(const std::string& path,
                                                 const RuleStoreSnapshot& snapshot) {
    std::string content;
    try {
        const RuleStore validated(snapshot);
        content = format_policy_state(validated.snapshot());
    } catch (const std::exception& error) {
        return state_error(0, std::string("invalid policy state snapshot: ") + error.what());
    }
    if (content.size() > max_policy_state_bytes)
        return state_error(0, "policy state exceeds 1 MiB");

    std::string pattern = path + ".tmp.XXXXXX";
    std::vector<char> temporary(pattern.begin(), pattern.end());
    temporary.push_back('\0');
    int descriptor = ::mkstemp(temporary.data());
    if (descriptor < 0)
        return state_error(0, "cannot create temporary policy state file: " +
                                  error_message(errno));
    std::string temporary_path(temporary.data());
    const auto cleanup = [&]() {
        if (descriptor >= 0) {
            ::close(descriptor);
            descriptor = -1;
        }
        if (!temporary_path.empty()) {
            ::unlink(temporary_path.c_str());
            temporary_path.clear();
        }
    };

    if (::fcntl(descriptor, F_SETFD, FD_CLOEXEC) != 0) {
        const int error = errno;
        cleanup();
        return state_error(0, "cannot configure temporary policy state file: " +
                                  error_message(error));
    }

    std::size_t offset = 0;
    while (offset < content.size()) {
        const ssize_t written =
            ::write(descriptor, content.data() + offset, content.size() - offset);
        if (written < 0) {
            if (errno == EINTR) continue;
            const int error = errno;
            cleanup();
            return state_error(0, "cannot write policy state file: " + error_message(error));
        }
        if (written == 0) {
            cleanup();
            return state_error(0, "short write while saving policy state");
        }
        offset += static_cast<std::size_t>(written);
    }
    if (::fsync(descriptor) != 0) {
        const int error = errno;
        cleanup();
        return state_error(0, "cannot sync policy state file: " + error_message(error));
    }
    if (::close(descriptor) != 0) {
        const int error = errno;
        descriptor = -1;
        cleanup();
        return state_error(0, "cannot close policy state file: " + error_message(error));
    }
    descriptor = -1;
    if (::rename(temporary_path.c_str(), path.c_str()) != 0) {
        const int error = errno;
        cleanup();
        return state_error(0, "cannot replace policy state file: " + error_message(error));
    }
    temporary_path.clear();
    return std::nullopt;
}

FilePolicyPersistence::FilePolicyPersistence(std::string path) : path_(std::move(path)) {}

std::optional<RuleStoreError> FilePolicyPersistence::save(const RuleStoreSnapshot& snapshot) {
    if (const auto error = save_policy_state(path_, snapshot)) {
        return RuleStoreError{RuleStoreErrorCode::persistence_failed,
                              "cannot persist policy state " + path_ + ": " + error->message};
    }
    return std::nullopt;
}

} // namespace sentinel
