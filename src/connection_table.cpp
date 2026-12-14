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
        if (entry == key) return FlowDirection::original;
        if (entry == reverse) return FlowDirection::reverse;
    }
    return std::nullopt;
}

bool ConnectionTable::contains(const FlowKey& key) const {
    return lookup(key).has_value();
}

FlowInsertResult ConnectionTable::insert(const FlowKey& key) {
    if (contains(key)) return FlowInsertResult::already_present;
    if (entries_.size() >= max_entries_) return FlowInsertResult::full;
    entries_.push_back(key);
    return FlowInsertResult::inserted;
}

bool ConnectionTable::erase(const FlowKey& key) {
    const auto reverse = reverse_flow_key(key);
    const auto entry = std::find_if(entries_.begin(), entries_.end(),
        [&](const FlowKey& stored) { return stored == key || stored == reverse; });
    if (entry == entries_.end()) return false;
    entries_.erase(entry);
    return true;
}

} // namespace sentinel
