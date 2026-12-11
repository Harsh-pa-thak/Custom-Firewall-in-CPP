#include "rule.hpp"

#include <iostream>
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
    // Add the default-action test here before implementing rule.hpp.

    return failures == 0 ? 0 : 1;
}
