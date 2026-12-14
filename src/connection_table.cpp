#include "connection_table.hpp"

#include <algorithm>

namespace sentinel {

ConnectionTable::ConnectionTable(std::size_t max_entries)
    : max_entries_(max_entries) {
    entries_.reserve(max_entries);
}

bool ConnectionTable::contains(const FlowKey& key) const {
    return std::find(entries_.begin(), entries_.end(), key) != entries_.end();
}

FlowInsertResult ConnectionTable::insert(const FlowKey& key) {
    if (contains(key)) return FlowInsertResult::already_present;
    if (entries_.size() >= max_entries_) return FlowInsertResult::full;
    entries_.push_back(key);
    return FlowInsertResult::inserted;
}

bool ConnectionTable::erase(const FlowKey& key) {
    const auto entry = std::find(entries_.begin(), entries_.end(), key);
    if (entry == entries_.end()) return false;
    entries_.erase(entry);
    return true;
}

} // namespace sentinel
