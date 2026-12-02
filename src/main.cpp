#include <iostream>
#include <string_view>

int main(int argc, char* argv[]) {
    if (argc == 1 ||
        (argc == 2 && std::string_view{argv[1]} == "--help")) {
        std::cout << "Sentinel - educational Linux firewall and IDS\n"
                     "Usage: sentinel [--help]\n";
        return 0;
    }

    std::cerr << "Unknown arguments. Run sentinel --help for usage.\n";
    return 1;
}