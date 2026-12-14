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
    check(!single.contains(reverse), "reverse association is not yet implemented");

    bool rejected = false;
    try {
        sentinel::ConnectionTable impossible{std::numeric_limits<std::size_t>::max()};
    } catch (const std::length_error&) {
        rejected = true;
    }
    check(rejected, "unrepresentable capacity fails explicitly before allocation");
    return failures == 0 ? 0 : 1;
}
