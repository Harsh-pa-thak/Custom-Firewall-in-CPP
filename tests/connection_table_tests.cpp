#include "connection_table.hpp"

#include <iostream>
#include <limits>
#include <stdexcept>
#include <string_view>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}
} // namespace

int main() {
    using sentinel::FlowInsertResult;
    using sentinel::FlowDirection;
    const sentinel::FlowKey tcp{
        {192, 168, 100, 10}, {192, 168, 100, 20}, 50000, 443, 6};
    auto udp = tcp;
    udp.protocol = 17;
    auto other = tcp;
    ++other.source_port;

    sentinel::ConnectionTable table{2};
    check(table.size() == 0 && table.max_entries() == 2, "new table is empty with explicit limit");
    check(!table.contains(tcp) && !table.erase(tcp), "lookup and removal of absent flow fail");
    check(table.insert(tcp) == FlowInsertResult::inserted, "first insertion succeeds");
    check(table.contains(tcp) && table.size() == 1, "inserted key can be found");
    check(table.insert(tcp) == FlowInsertResult::already_present && table.size() == 1,
          "duplicate consumes no capacity");
    check(table.insert(udp) == FlowInsertResult::inserted && table.size() == 2,
          "same endpoints with another protocol consume a separate entry");
    check(table.insert(tcp) == FlowInsertResult::already_present,
          "duplicate is recognized even when full");
    check(table.insert(other) == FlowInsertResult::full, "new flow is refused at limit");
    check(table.contains(tcp) && table.contains(udp) && !table.contains(other) && table.size() == 2,
          "full-table rejection preserves existing entries");
    check(table.erase(tcp) && !table.contains(tcp) && table.contains(udp) && table.size() == 1,
          "removal affects only the selected key");
    check(!table.erase(tcp), "repeated removal reports absent");
    check(table.insert(other) == FlowInsertResult::inserted, "removed capacity can be reused");

    sentinel::ConnectionTable disabled{0};
    check(disabled.insert(tcp) == FlowInsertResult::full && disabled.size() == 0,
          "zero-capacity table refuses every insertion");
    sentinel::ConnectionTable single{1};
    check(single.insert(tcp) == FlowInsertResult::inserted &&
              single.insert(other) == FlowInsertResult::full,
          "one-entry boundary is enforced");

    const sentinel::FlowKey reverse{tcp.destination_address, tcp.source_address,
                                   tcp.destination_port, tcp.source_port, tcp.protocol};
    check(single.contains(reverse), "reverse endpoints find the same entry");
    check(single.lookup(tcp) == FlowDirection::original &&
              single.lookup(reverse) == FlowDirection::reverse,
          "lookup reports direction relative to insertion");
    check(single.insert(reverse) == FlowInsertResult::already_present && single.size() == 1,
          "reverse duplicate consumes no slot even when full");
    check(single.lookup(tcp) == FlowDirection::original,
          "reverse insertion preserves the original orientation");
    check(!single.lookup(other), "unrelated flow has no direction match");
    auto wrong_protocol = reverse;
    wrong_protocol.protocol = 17;
    check(!single.contains(wrong_protocol), "reverse lookup still requires matching protocol");
    const sentinel::FlowKey only_addresses{tcp.destination_address, tcp.source_address,
                                          tcp.source_port, tcp.destination_port, tcp.protocol};
    const sentinel::FlowKey only_ports{tcp.source_address, tcp.destination_address,
                                      tcp.destination_port, tcp.source_port, tcp.protocol};
    check(!single.contains(only_addresses) && !single.contains(only_ports),
          "swapping only addresses or only ports cannot identify the reverse flow");
    check(single.erase(reverse) && single.size() == 0 &&
              !single.contains(tcp) && !single.contains(reverse),
          "reverse removal removes the shared entry in both directions");
    check(!single.erase(reverse), "repeated reverse removal reports absent");
    check(single.insert(reverse) == FlowInsertResult::inserted &&
              single.lookup(reverse) == FlowDirection::original &&
              single.lookup(tcp) == FlowDirection::reverse,
          "either endpoint may be the first observed direction");

    sentinel::ConnectionTable pairs{3};
    check(pairs.insert(tcp) == FlowInsertResult::inserted &&
              pairs.insert(udp) == FlowInsertResult::inserted &&
              pairs.insert(other) == FlowInsertResult::inserted,
          "distinct flows coexist");
    check(pairs.lookup(sentinel::reverse_flow_key(udp)) == FlowDirection::reverse &&
              pairs.lookup(sentinel::reverse_flow_key(other)) == FlowDirection::reverse,
          "reverse lookup works beyond the first entry");
    check(pairs.erase(reverse) && pairs.contains(udp) && pairs.contains(other) && pairs.size() == 2,
          "reverse removal preserves unrelated entries");

    sentinel::ConnectionTable identical{1};
    const sentinel::FlowKey self{{127, 0, 0, 1}, {127, 0, 0, 1}, 1234, 1234, 17};
    check(identical.insert(self) == FlowInsertResult::inserted &&
              identical.lookup(self) == FlowDirection::original &&
              identical.insert(sentinel::reverse_flow_key(self)) == FlowInsertResult::already_present,
          "identical endpoints deterministically use original direction");

    sentinel::ConnectionTable same_address{1};
    auto local = self;
    local.destination_port = 4321;
    check(same_address.insert(local) == FlowInsertResult::inserted &&
              same_address.lookup(sentinel::reverse_flow_key(local)) == FlowDirection::reverse,
          "same address with different ports retains direction");
    sentinel::ConnectionTable same_port{1};
    auto equal_ports = tcp;
    equal_ports.destination_port = equal_ports.source_port;
    check(same_port.insert(equal_ports) == FlowInsertResult::inserted &&
              same_port.lookup(sentinel::reverse_flow_key(equal_ports)) == FlowDirection::reverse,
          "same port with different addresses retains direction");

    bool rejected = false;
    try {
        sentinel::ConnectionTable impossible{std::numeric_limits<std::size_t>::max()};
    } catch (const std::length_error&) {
        rejected = true;
    }
    check(rejected, "unrepresentable capacity fails explicitly before allocation");
    return failures == 0 ? 0 : 1;
}
