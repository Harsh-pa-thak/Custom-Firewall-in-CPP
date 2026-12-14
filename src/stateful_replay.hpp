#pragma once

#include <cstddef>

namespace sentinel {
int replay_state(const char* rules_path, const char* trace_path, std::size_t max_entries);
}
