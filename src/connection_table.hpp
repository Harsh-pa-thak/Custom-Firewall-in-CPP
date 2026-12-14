#pragma once

#include "flow_key.hpp"

#include <cstddef>
#include <vector>

namespace sentinel {

enum class FlowInsertResult { inserted, already_present, full };

// Membership alone does not mean a connection is established or allowed.
class ConnectionTable {
public:
    explicit ConnectionTable(std::size_t max_entries);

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
