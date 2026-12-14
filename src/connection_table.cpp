#include "connection_table.hpp"

#include <algorithm>

namespace sentinel {

ConnectionTable::ConnectionTable(std::size_t max_entries)
    : max_entries_(max_entries) {
    entries_.reserve(max_entries);
}

std::optional<FlowDirection> ConnectionTable::lookup(const FlowKey& key) const {
    const auto reverse = reverse_flow_key(key);
    for (const auto& entry : entries_) {
        if (entry.key == key) return FlowDirection::original;
        if (entry.key == reverse) return FlowDirection::reverse;
    }
    return std::nullopt;
}

bool ConnectionTable::contains(const FlowKey& key) const {
    return lookup(key).has_value();
}

FlowInsertResult ConnectionTable::insert(const FlowKey& key, std::optional<ConnectionState> state) {
    if (contains(key)) return FlowInsertResult::already_present;
    if (entries_.size() >= max_entries_) return FlowInsertResult::full;
    entries_.push_back({key, state});
    return FlowInsertResult::inserted;
}

bool ConnectionTable::erase(const FlowKey& key) {
    const auto reverse = reverse_flow_key(key);
    const auto entry = std::find_if(entries_.begin(), entries_.end(),
        [&](const Entry& stored) { return stored.key == key || stored.key == reverse; });
    if (entry == entries_.end()) return false;
    entries_.erase(entry);
    return true;
}

std::optional<ConnectionState> ConnectionTable::state(const FlowKey& key) const {
    const auto reverse = reverse_flow_key(key);
    for (const auto& entry : entries_)
        if (entry.key == key || entry.key == reverse) return entry.state;
    return std::nullopt;
}

bool ConnectionTable::update(const FlowKey& key, const ConnectionState& state) {
    const auto reverse = reverse_flow_key(key);
    for (auto& entry : entries_) {
        if (entry.key == key || entry.key == reverse) {
            entry.state = state;
            return true;
        }
    }
    return false;
}

std::size_t ConnectionTable::expire(std::uint64_t now_ms) {
    return std::erase_if(entries_, [now_ms](const Entry& entry) {
        return entry.state && now_ms >= entry.state->last_seen_ms &&
            now_ms - entry.state->last_seen_ms >= entry.state->timeout_ms;
    });
}

} // namespace sentinel
