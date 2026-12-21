#pragma once

#include "rule.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace sentinel {

struct CounterConfig {
    std::size_t max_entries{4096};
    std::uint64_t window_ms{10000};
    std::uint32_t buckets{10};
};

enum class CounterResult {
    counted,
    full,
    clock_regression,
};

// Bucket-quantized per-source sliding window: bucket_ms = window_ms / buckets.
// Events remain counted while query_bucket - event_bucket < buckets.
// Recording is globally monotonic; count() is a non-mutating lookup.
class TrafficCounterTable {
public:
    static constexpr std::size_t max_entries_limit = 65536;
    static constexpr std::uint32_t max_buckets = 64;

    explicit TrafficCounterTable(CounterConfig config = {});

    CounterResult record(const Ipv4Address& source, std::uint64_t now_ms);
    std::uint64_t count(const Ipv4Address& source, std::uint64_t now_ms) const;
    // Throws std::invalid_argument if now_ms is earlier than a recorded time.
    std::size_t expire(std::uint64_t now_ms);

    std::size_t size() const noexcept { return entries_.size(); }
    std::size_t max_entries() const noexcept { return max_entries_; }
    std::uint64_t window_ms() const noexcept { return window_ms_; }
    std::uint32_t buckets() const noexcept { return buckets_; }
    std::uint64_t bucket_ms() const noexcept { return bucket_ms_; }

private:
    struct Entry {
        Ipv4Address source{};
        std::uint64_t newest_bucket{};
        std::vector<std::uint64_t> counts;
    };

    Entry* find(const Ipv4Address& source) noexcept;
    const Entry* find(const Ipv4Address& source) const noexcept;
    void advance(Entry& entry, std::uint64_t current_bucket) const noexcept;

    std::size_t max_entries_;
    std::uint64_t window_ms_;
    std::uint32_t buckets_;
    std::uint64_t bucket_ms_;
    std::optional<std::uint64_t> last_time_;
    std::vector<Entry> entries_;
};

} // namespace sentinel
