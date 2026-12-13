#include "nfqueue_connection.hpp"

#include <iostream>

// Run explicitly in the isolated VM; deliberately not an automatic CTest test.
int main() {
    try {
        sentinel::NfqueueConnection connection;
        if (const auto error = connection.close()) {
            std::cerr << "nfq_close: " << error.message() << '\n';
            return 1;
        }
        std::cout << "NFQUEUE connection opened and closed; no queue bound.\n";
        return 0;
    } catch (const std::system_error& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
