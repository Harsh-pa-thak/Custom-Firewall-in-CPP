#pragma once

#include "flow_key.hpp"
#include "tcp_state.hpp"

#include <cstddef>
#include <optional>
#include <vector>

namespace sentinel {

enum class FlowInsertResult { inserted, already_present, full };

struct ConnectionState {
    std::optional<TcpState> tcp;
    bool udp_reply_seen{};
    std::uint64_t last_seen_ms{};
    std::uint64_t timeout_ms{};
};

// Membership alone does not mean a connection is established or allowed.
class ConnectionTable {
public:
    explicit ConnectionTable(std::size_t max_entries);

    // Direction is relative to first insertion; identical endpoints use original.
    std::optional<FlowDirection> lookup(const FlowKey& key) const;
    bool contains(const FlowKey& key) const;
    FlowInsertResult insert(const FlowKey& key,
                            std::optional<ConnectionState> state = std::nullopt);
    bool erase(const FlowKey& key);
    std::optional<ConnectionState> state(const FlowKey& key) const;
    bool update(const FlowKey& key, const ConnectionState& state);
    std::size_t expire(std::uint64_t now_ms);
    std::size_t size() const noexcept { return entries_.size(); }
    std::size_t max_entries() const noexcept { return max_entries_; }

private:
    std::size_t max_entries_;
    struct Entry {
        FlowKey key;
        std::optional<ConnectionState> state;
    };
    std::vector<Entry> entries_;
};

} // namespace sentinel
