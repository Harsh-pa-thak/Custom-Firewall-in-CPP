#include "traffic_counter.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace sentinel {
namespace {
CounterConfig validate_config(CounterConfig config) {
    if (config.max_entries > TrafficCounterTable::max_entries_limit)
        throw std::invalid_argument("counter entry limit exceeds 65536");
    if (config.window_ms == 0)
        throw std::invalid_argument("counter window must be positive");
    if (config.buckets == 0 || config.buckets > TrafficCounterTable::max_buckets)
        throw std::invalid_argument("counter bucket count must be 1..64");
    if (config.window_ms % config.buckets != 0)
        throw std::invalid_argument("counter window must be divisible by buckets");
    return config;
}

std::uint64_t saturating_add(std::uint64_t left, std::uint64_t right) noexcept {
    const auto maximum = std::numeric_limits<std::uint64_t>::max();
    return maximum - left < right ? maximum : left + right;
}
} // namespace

TrafficCounterTable::TrafficCounterTable(CounterConfig config)
    : max_entries_(validate_config(config).max_entries),
      window_ms_(config.window_ms),
      buckets_(config.buckets),
      bucket_ms_(config.window_ms / config.buckets) {
    entries_.reserve(max_entries_);
}

TrafficCounterTable::Entry* TrafficCounterTable::find(const Ipv4Address& source) noexcept {
    const auto entry = std::find_if(entries_.begin(), entries_.end(),
        [&](const Entry& stored) { return stored.source == source; });
    return entry == entries_.end() ? nullptr : &*entry;
}

const TrafficCounterTable::Entry* TrafficCounterTable::find(const Ipv4Address& source) const noexcept {
    const auto entry = std::find_if(entries_.begin(), entries_.end(),
        [&](const Entry& stored) { return stored.source == source; });
    return entry == entries_.end() ? nullptr : &*entry;
}

void TrafficCounterTable::advance(Entry& entry, std::uint64_t current_bucket) const noexcept {
    const auto steps = current_bucket - entry.newest_bucket;
    if (steps >= buckets_) {
        std::fill(entry.counts.begin(), entry.counts.end(), 0);
    } else {
        for (std::uint64_t step = 1; step <= steps; ++step)
            entry.counts[static_cast<std::size_t>((entry.newest_bucket + step) % buckets_)] = 0;
    }
    entry.newest_bucket = current_bucket;
}

CounterResult TrafficCounterTable::record(const Ipv4Address& source, std::uint64_t now_ms) {
    if (last_time_ && now_ms < *last_time_) return CounterResult::clock_regression;
    last_time_ = now_ms;
    const auto bucket = now_ms / bucket_ms_;
    auto* entry = find(source);
    if (!entry) {
        if (entries_.size() >= max_entries_) return CounterResult::full;
        Entry created{source, bucket, std::vector<std::uint64_t>(buckets_, 0)};
        created.counts[static_cast<std::size_t>(bucket % buckets_)] = 1;
        entries_.push_back(std::move(created));
        return CounterResult::counted;
    }
    advance(*entry, bucket);
    auto& slot = entry->counts[static_cast<std::size_t>(bucket % buckets_)];
    if (slot != std::numeric_limits<std::uint64_t>::max()) ++slot;
    return CounterResult::counted;
}

std::uint64_t TrafficCounterTable::count(const Ipv4Address& source, std::uint64_t now_ms) const {
    const auto* entry = find(source);
    if (!entry) return 0;
    const auto query_bucket = now_ms / bucket_ms_;
    std::uint64_t total = 0;
    for (std::uint32_t k = 0; k < buckets_; ++k) {
        if (entry->newest_bucket < k) break;
        const auto bucket = entry->newest_bucket - k;
        if (bucket > query_bucket || query_bucket - bucket >= buckets_) continue;
        total = saturating_add(total,
            entry->counts[static_cast<std::size_t>(bucket % buckets_)]);
    }
    return total;
}

std::size_t TrafficCounterTable::expire(std::uint64_t now_ms) {
    if (last_time_ && now_ms < *last_time_)
        throw std::invalid_argument("counter clock moved backwards");
    last_time_ = now_ms;
    const auto bucket = now_ms / bucket_ms_;
    std::size_t removed = 0;
    for (auto entry = entries_.begin(); entry != entries_.end();) {
        advance(*entry, bucket);
        const bool empty = std::all_of(entry->counts.begin(), entry->counts.end(),
            [](std::uint64_t count) { return count == 0; });
        if (empty) {
            entry = entries_.erase(entry);
            ++removed;
        } else {
            ++entry;
        }
    }
    return removed;
}

} // namespace sentinel
