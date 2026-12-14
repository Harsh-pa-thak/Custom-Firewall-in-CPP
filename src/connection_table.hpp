#pragma once

#include "flow_key.hpp"

#include <cstddef>
#include <optional>
#include <vector>

namespace sentinel {

enum class FlowInsertResult { inserted, already_present, full };
enum class FlowDirection { original, reverse };

// Membership alone does not mean a connection is established or allowed.
class ConnectionTable {
public:
    explicit ConnectionTable(std::size_t max_entries);

    // Direction is relative to first insertion; identical endpoints use original.
    std::optional<FlowDirection> lookup(const FlowKey& key) const;
    bool contains(const FlowKey& key) const;
    FlowInsertResult insert(const FlowKey& key);
    bool erase(const FlowKey& key);
    std::size_t size() const noexcept { return entries_.size(); }
    std::size_t max_entries() const noexcept { return max_entries_; }

private:
    std::size_t max_entries_;
    std::vector<FlowKey> entries_;
};

} // namespace sentinel
