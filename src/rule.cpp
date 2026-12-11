#include "rule.hpp"

#include <stdexcept>

namespace sentinel {
namespace {
std::uint32_t address_value(const Ipv4Address& address) {
    return (static_cast<std::uint32_t>(address[0]) << 24) |
           (static_cast<std::uint32_t>(address[1]) << 16) |
           (static_cast<std::uint32_t>(address[2]) << 8) |
           static_cast<std::uint32_t>(address[3]);
}
} // namespace

Ipv4Cidr::Ipv4Cidr(Ipv4Address address, int prefix_length)
    : network_{0}, mask_{0}, prefix_length_{prefix_length} {
    if (prefix_length < 0 || prefix_length > 32) {
        throw std::invalid_argument("IPv4 prefix length must be between 0 and 32");
    }
    // /0 is special: shifting a 32-bit value by 32 would be undefined.
    mask_ = prefix_length == 0 ? 0 : (std::uint32_t{0xffffffff} << (32 - prefix_length));
    network_ = address_value(address) & mask_;
}

bool Ipv4Cidr::contains(const Ipv4Address& address) const {
    return (address_value(address) & mask_) == network_;
}

Ipv4Address Ipv4Cidr::network_address() const {
    return {static_cast<std::uint8_t>(network_ >> 24),
            static_cast<std::uint8_t>(network_ >> 16),
            static_cast<std::uint8_t>(network_ >> 8),
            static_cast<std::uint8_t>(network_)};
}

bool matches_addresses(const Rule& rule, const Ipv4Address& source,
                       const Ipv4Address& destination) {
    if (rule.source_address && !rule.source_address->contains(source)) {
        return false;
    }
    if (rule.destination_address && !rule.destination_address->contains(destination)) {
        return false;
    }
    return true;
}

} // namespace sentinel
