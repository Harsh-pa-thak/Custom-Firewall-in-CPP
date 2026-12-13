#include "nfqueue_binding.hpp"

#include <iostream>

// Run manually in the isolated VM with an unused queue and no rules targeting it.
int main() {
    constexpr std::uint16_t queue_number = 42045;
    try {
        // Two sequential bindings confirm the first release permits reuse.
        for (int attempt = 0; attempt < 2; ++attempt) {
            sentinel::NfqueueBinding binding(queue_number);
            if (const auto error = binding.close()) {
                std::cerr << "NFQUEUE cleanup failed: " << error.message() << '\n';
                return 1;
            }
        }
        std::cout << "Bound and released queue " << queue_number << " twice.\n";
        return 0;
    } catch (const std::system_error& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
