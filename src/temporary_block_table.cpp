#include "temporary_block_table.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace sentinel {
namespace {
TemporaryBlockConfig validate_config(TemporaryBlockConfig config) {
    if (config.max_entries > TemporaryBlockTable::max_entries_limit)
        throw std::invalid_argument("temporary block limit exceeds 65536");
    if (config.block_duration_ms == 0)
        throw std::invalid_argument("temporary block duration must be positive");
    if (config.allowlist.size() > TemporaryBlockTable::max_allowlist_entries)
        throw std::invalid_argument("temporary block allowlist exceeds 4096 entries");
    return config;
}

std::uint64_t saturating_expiry(std::uint64_t now_ms, std::uint64_t duration_ms) noexcept {
    const auto maximum = std::numeric_limits<std::uint64_t>::max();
    return maximum - now_ms < duration_ms ? maximum : now_ms + duration_ms;
}
} // namespace

const char* block_result_name(BlockResult result) noexcept {
    switch (result) {
    case BlockResult::blocked: return "blocked";
    case BlockResult::disabled: return "disabled";
    case BlockResult::allowlisted: return "allowlisted";
    case BlockResult::full: return "full";
    case BlockResult::clock_regression: return "clock_regression";
    }
    return "unknown block result";
}

TemporaryBlockTable::TemporaryBlockTable(TemporaryBlockConfig config)
    : enabled_(validate_config(config).enabled),
      max_entries_(config.max_entries),
      block_duration_ms_(config.block_duration_ms),
      allowlist_(std::move(config.allowlist)) {
    entries_.reserve(max_entries_);
}

bool TemporaryBlockTable::is_allowlisted(const Ipv4Address& source) const noexcept {
    return std::any_of(allowlist_.begin(), allowlist_.end(),
        [&](const Ipv4Cidr& cidr) { return cidr.contains(source); });
}

BlockResult TemporaryBlockTable::block(const Ipv4Address& source, std::uint64_t now_ms) {
    if (!enabled_) return BlockResult::disabled;
    if (last_time_ && now_ms < *last_time_) return BlockResult::clock_regression;
    last_time_ = now_ms;
    if (is_allowlisted(source)) return BlockResult::allowlisted;

    const auto expires = saturating_expiry(now_ms, block_duration_ms_);
    const auto existing = std::find_if(entries_.begin(), entries_.end(),
        [&](const Entry& entry) { return entry.source == source; });
    if (existing != entries_.end()) {
        existing->expires_ms = expires;
        return BlockResult::blocked;
    }
    if (entries_.size() >= max_entries_) return BlockResult::full;
    entries_.push_back(Entry{source, expires});
    return BlockResult::blocked;
}

bool TemporaryBlockTable::unblock(const Ipv4Address& source) noexcept {
    const auto existing = std::find_if(entries_.begin(), entries_.end(),
        [&](const Entry& entry) { return entry.source == source; });
    if (existing == entries_.end()) return false;
    entries_.erase(existing);
    return true;
}

bool TemporaryBlockTable::is_blocked(const Ipv4Address& source, std::uint64_t now_ms) const noexcept {
    if (!enabled_ || is_allowlisted(source)) return false;
    return std::any_of(entries_.begin(), entries_.end(),
        [&](const Entry& entry) { return entry.source == source && entry.expires_ms > now_ms; });
}

std::size_t TemporaryBlockTable::expire(std::uint64_t now_ms) {
    if (last_time_ && now_ms < *last_time_)
        throw std::invalid_argument("temporary block clock moved backwards");
    last_time_ = now_ms;
    const auto removed = std::count_if(entries_.begin(), entries_.end(),
        [&](const Entry& entry) { return entry.expires_ms <= now_ms; });
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
        [&](const Entry& entry) { return entry.expires_ms <= now_ms; }), entries_.end());
    return static_cast<std::size_t>(removed);
}

} // namespace sentinel
