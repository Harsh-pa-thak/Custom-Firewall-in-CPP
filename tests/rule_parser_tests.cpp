#include "rule_parser.hpp"

#include <iostream>
#include <string>
#include <string_view>

namespace {
int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

bool is_port(std::string_view text, std::uint16_t expected) {
    const auto result = sentinel::parse_rule_port(text);
    const auto* port = std::get_if<std::uint16_t>(&result);
    return port && *port == expected;
}

bool is_error(std::string_view text) {
    const auto result = sentinel::parse_rule_port(text);
    const auto* error = std::get_if<sentinel::RulePortError>(&result);
    return error && *error == sentinel::RulePortError::invalid_port;
}

bool is_address(std::string_view text, sentinel::Ipv4Address network, int prefix) {
    const auto result = sentinel::parse_rule_address(text);
    const auto* address = std::get_if<sentinel::Ipv4Cidr>(&result);
    return address && address->network_address() == network &&
           address->prefix_length() == prefix;
}

bool is_address_error(std::string_view text, sentinel::RuleAddressError expected) {
    const auto result = sentinel::parse_rule_address(text);
    const auto* error = std::get_if<sentinel::RuleAddressError>(&result);
    return error && *error == expected;
}
} // namespace

int main() {
    check(is_port("22", 22), "SSH port is preserved");
    check(is_port("443", 443), "HTTPS port is preserved");
    check(is_port("0", 0), "zero is a valid numeric port");
    check(is_port("65535", 65535), "maximum port is accepted");

    for (const std::string_view text : {"", "65536", "99999", "100000",
             "-1", "+22", "22x", "x22", "2.2", "0x16", "22 3",
             " 22", "22 ", "22\n", "\t22", "00", "022", "any"}) {
        check(is_error(text), "invalid port token returns an error");
    }
    check(is_error(std::string(10000, '9')), "huge number is rejected safely");
    check(is_error(std::string(10000, '0')), "huge zero string is rejected");
    check(is_error(std::string_view{"22\0x", 4}), "embedded NUL cannot hide trailing data");
    check(is_error(std::string_view{"\xff", 1}), "non-ASCII byte is rejected");

    // string_view's length is authoritative even without a terminating NUL.
    const char token[] = {'4', '4', '3', 'x'};
    check(is_port(std::string_view{token, 3}, 443), "bounded view reads only its token");

    for (std::uint32_t port = 0; port <= 65535; ++port) {
        if (!is_port(std::to_string(port), static_cast<std::uint16_t>(port))) {
            check(false, "every valid port must round-trip without changing value");
            break;
        }
    }
    check(is_port("53", 53), "valid parsing still works after invalid inputs");

    check(is_address("192.168.100.10", {192, 168, 100, 10}, 32),
          "address without prefix becomes an exact /32");
    check(is_address("192.168.100.42/24", {192, 168, 100, 0}, 24),
          "host bits are cleared for /24");
    check(is_address("192.168.100.200/25", {192, 168, 100, 128}, 25),
          "partial-octet prefix is normalized");
    check(is_address("255.255.255.255/0", {0, 0, 0, 0}, 0),
          "/0 matches the entire IPv4 space");
    check(is_address("255.255.255.255/32", {255, 255, 255, 255}, 32),
          "longest valid token and maximum octets are accepted");
    check(is_address("0.0.0.0", {0, 0, 0, 0}, 32), "zero address remains exact");

    for (int prefix = 0; prefix <= 32; ++prefix) {
        check(is_address("0.0.0.0/" + std::to_string(prefix), {0, 0, 0, 0}, prefix),
              "every valid prefix is accepted and preserved");
    }
    for (std::size_t position = 0; position < 4; ++position) {
        for (unsigned value = 0; value <= 256; ++value) {
            sentinel::Ipv4Address expected{1, 2, 3, 4};
            std::string text;
            for (std::size_t index = 0; index < 4; ++index) {
                if (index != 0) text += '.';
                text += std::to_string(index == position ? value : expected[index]);
            }
            if (value == 256) {
                check(is_address_error(text, sentinel::RuleAddressError::invalid_address),
                      "256 is rejected in every octet position");
            } else {
                expected[position] = static_cast<std::uint8_t>(value);
                check(is_address(text, expected, 32), "each valid octet value is preserved");
            }
        }
    }

    for (const std::string_view text : {"", "1.2.3", "1.2.3.4.5", ".1.2.3",
             "1..2.3", "1.2.3.", "999.2.3.4", "01.2.3.4", "-1.2.3.4",
             "+1.2.3.4", "1.2.3.x", " 1.2.3.4", "1.2.3.4 ", "1.2.3.4\n",
             "0x1.2.3.4", "localhost", "::1", "any", "/24"}) {
        check(is_address_error(text, sentinel::RuleAddressError::invalid_address),
              "malformed address returns an address error");
    }
    for (const std::string_view suffix : {"", "33", "999", "-1", "+1", "01",
             "24x", "24/1", " 24", "24 "}) {
        check(is_address_error("1.2.3.4/" + std::string(suffix),
                               sentinel::RuleAddressError::invalid_prefix),
              "malformed prefix returns a prefix error");
    }
    check(is_address_error(std::string(10000, '9'),
                           sentinel::RuleAddressError::invalid_address),
          "oversized address is rejected");
    check(is_address_error(std::string_view{"1.2.3.4\0", 8},
                           sentinel::RuleAddressError::invalid_address),
          "embedded NUL is rejected");
    check(is_address_error(std::string_view{"1.2.3.\xff", 7},
                           sentinel::RuleAddressError::invalid_address),
          "non-ASCII octet is rejected");
    const char address_token[] = {'1', '.', '2', '.', '3', '.', '4', 'x'};
    check(is_address(std::string_view{address_token, 7}, {1, 2, 3, 4}, 32),
          "address parsing respects a bounded view without a terminator");

    const auto subnet_result = sentinel::parse_rule_address("192.168.100.42/24");
    const auto* subnet = std::get_if<sentinel::Ipv4Cidr>(&subnet_result);
    check(subnet && subnet->contains({192, 168, 100, 10}) &&
              !subnet->contains({192, 168, 101, 10}),
          "parsed CIDR integrates with existing address matching");

    if (failures == 0) {
        std::cout << "Port and IPv4/CIDR parsing passed\n";
    }
    return failures == 0 ? 0 : 1;
}
