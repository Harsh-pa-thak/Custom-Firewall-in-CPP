#include "live_capture.hpp"

#include <iostream>
#include <string_view>
#include <variant>

namespace {
int failures = 0;
void check_invalid(const sentinel::LiveCaptureConfig& config, std::string_view name) {
    const auto result = sentinel::capture_live(config, [](const sentinel::CapturedPacket&) {}, [] { return false; });
    const auto* error = std::get_if<sentinel::LiveCaptureError>(&result);
    if (!error || error->code != sentinel::LiveCaptureErrorCode::invalid_config) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
} // namespace

int main() {
    check_invalid({"", 5, 10}, "empty interface");
    check_invalid({"any", 5, 10}, "all-interfaces device rejected");
    check_invalid({"lo", 0, 10}, "zero duration");
    check_invalid({"lo", 61, 10}, "duration above limit");
    check_invalid({"lo", 5, 0}, "zero packet count");
    check_invalid({"lo", 5, 1001}, "packet count above limit");
    return failures == 0 ? 0 : 1;
}
