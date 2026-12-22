#pragma once

#include "rule.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace sentinel {

enum class BlockResult {
    blocked,
    disabled,
    allowlisted,
    full,
    clock_regression,
};

const char* block_result_name(BlockResult result) noexcept;

struct TemporaryBlockConfig {
    bool enabled{false};
    std::size_t max_entries{1024};
    std::uint64_t block_duration_ms{60000};
    std::vector<Ipv4Cidr> allowlist{};
};

// Explicit opt-in source-address blocking with bounded state and monotonic
// expiry. Default configuration is disabled. is_blocked() is non-mutating and
// treats entries as expired at exact expiry; call expire() to reclaim state.
class TemporaryBlockTable {
public:
    static constexpr std::size_t max_entries_limit = 65536;
    static constexpr std::size_t max_allowlist_entries = 4096;

    explicit TemporaryBlockTable(TemporaryBlockConfig config = {});

    BlockResult block(const Ipv4Address& source, std::uint64_t now_ms);
    bool unblock(const Ipv4Address& source) noexcept;
    bool is_blocked(const Ipv4Address& source, std::uint64_t now_ms) const noexcept;
    // Throws std::invalid_argument if now_ms precedes a recorded block time.
    std::size_t expire(std::uint64_t now_ms);

    bool enabled() const noexcept { return enabled_; }
    std::size_t max_entries() const noexcept { return max_entries_; }
    std::uint64_t block_duration_ms() const noexcept { return block_duration_ms_; }
    std::size_t allowlist_size() const noexcept { return allowlist_.size(); }
    bool is_allowlisted(const Ipv4Address& source) const noexcept;
    std::size_t size() const noexcept { return entries_.size(); }

private:
    struct Entry {
        Ipv4Address source{};
        std::uint64_t expires_ms{};
    };

    bool enabled_;
    std::size_t max_entries_;
    std::uint64_t block_duration_ms_;
    std::vector<Ipv4Cidr> allowlist_;
    std::optional<std::uint64_t> last_time_;
    std::vector<Entry> entries_;
};

} // namespace sentinel
