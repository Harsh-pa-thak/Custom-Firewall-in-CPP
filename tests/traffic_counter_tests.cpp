#include "traffic_counter.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; ++failures; }
}
using namespace sentinel;

Ipv4Address addr(std::uint8_t last) { return Ipv4Address{10, 0, 0, last}; }

void config_validation() {
    TrafficCounterTable defaults;
    check(defaults.max_entries() == 4096 && defaults.window_ms() == 10000 &&
          defaults.buckets() == 10 && defaults.bucket_ms() == 1000 && defaults.size() == 0,
          "default config is 4096 entries, 10s window and 1s buckets");
    auto invalid = [](CounterConfig config, std::string_view message) {
        bool threw = false;
        try { TrafficCounterTable table(config); }
        catch (const std::invalid_argument&) { threw = true; }
        check(threw, message);
    };
    CounterConfig config;
    config.max_entries = TrafficCounterTable::max_entries_limit;
    TrafficCounterTable maximum(config);
    check(maximum.max_entries() == 65536 && maximum.size() == 0, "maximum entry capacity accepted");
    config.max_entries = TrafficCounterTable::max_entries_limit + 1;
    invalid(config, "entry capacity above hard limit rejected");
    config = {}; config.window_ms = 0;
    invalid(config, "zero window rejected");
    config = {}; config.buckets = 0;
    invalid(config, "zero buckets rejected");
    config = {}; config.buckets = TrafficCounterTable::max_buckets + 1;
    invalid(config, "bucket count above hard limit rejected");
    config = {}; config.window_ms = 10000; config.buckets = 3;
    invalid(config, "window not divisible by buckets rejected");
    config = {}; config.window_ms = 3; config.buckets = 3;
    TrafficCounterTable one_ms(config);
    check(one_ms.bucket_ms() == 1, "one-millisecond buckets accepted");
    config = {}; config.window_ms = 6400; config.buckets = TrafficCounterTable::max_buckets;
    TrafficCounterTable many_buckets(config);
    check(many_buckets.bucket_ms() == 100 && many_buckets.buckets() == 64,
          "maximum buckets accepted");
}

void window_boundaries() {
    CounterConfig config;
    config.max_entries = 8;
    TrafficCounterTable counter(config);
    const auto a = addr(1);
    check(counter.record(a, 0) == CounterResult::counted &&
          counter.record(a, 0) == CounterResult::counted &&
          counter.record(a, 0) == CounterResult::counted, "same-bucket records accepted");
    check(counter.count(a, 0) == 3 && counter.count(a, 999) == 3,
          "current bucket count includes all events");
    check(counter.count(a, 1000) == 3 && counter.count(a, 9999) == 3,
          "event retained through the last valid bucket");
    check(counter.count(a, 10000) == 0, "exact window rotation expires the oldest bucket");
    check(counter.count(a, 9999) == 3, "count lookup does not mutate state");

    check(counter.record(a, 9999) == CounterResult::counted, "later bucket record accepted");
    check(counter.count(a, 9999) == 4, "old and new buckets are summed");
    check(counter.record(a, 10000) == CounterResult::counted, "rotation record accepted");
    check(counter.count(a, 10000) == 2, "rotation drops only the expired bucket");
    check(counter.count(a, 19999) == 1 && counter.count(a, 20000) == 0,
          "newer bucket expires after the exact remaining lifetime");
    check(counter.record(a, 10000) == CounterResult::counted, "equal timestamp accepted");
    check(counter.count(a, 10000) == 3, "same-bucket increment accumulates");
    check(counter.record(a, 9999) == CounterResult::clock_regression,
          "earlier millisecond rejected after a record");
    check(counter.count(a, 10000) == 3, "regressed record does not change counts");
    check(counter.record(a, 10001) == CounterResult::counted, "forward time accepted after refusal");
    check(counter.count(a, 10001) == 4, "event in same bucket increments after equal-time record");

    CounterConfig precision_config;
    precision_config.max_entries = 4;
    precision_config.window_ms = 4000;
    precision_config.buckets = 4;
    TrafficCounterTable precision(precision_config);
    const auto c = addr(3);
    check(precision.record(c, 3999) == CounterResult::counted, "late-bucket event recorded");
    check(precision.count(c, 6999) == 1, "late-bucket event retained until bucket rotation");
    check(precision.count(c, 7000) == 0,
          "bucket quantization expires late-bucket event on rotation before the full window");
    check(precision.record(c, 4000) == CounterResult::counted, "next bucket start recorded");
    check(precision.count(c, 7999) == 1 && precision.count(c, 8000) == 0,
          "bucket-aligned event expires after the full window");
}

void expiry_and_clock() {
    CounterConfig config;
    config.max_entries = 4;
    TrafficCounterTable table(config);
    const auto a = addr(1);
    const auto b = addr(2);
    check(table.record(a, 0) == CounterResult::counted, "first key recorded");
    check(table.record(b, 1000) == CounterResult::counted, "second key recorded");
    check(table.count(a, 9999) == 1 && table.count(b, 9999) == 1,
          "keys count independently in the window");
    check(table.expire(9999) == 0 && table.size() == 2,
          "no entry removed before its bucket expires");
    check(table.expire(10000) == 1 && table.size() == 1,
          "oldest entry removed at exact expiry boundary");
    check(table.count(a, 10000) == 0 && table.count(b, 10000) == 1,
          "only expired entry disappears");
    check(table.expire(11000) == 1 && table.size() == 0, "remaining entry expires exactly");
    check(table.record(a, 11000) == CounterResult::counted && table.size() == 1,
          "expired slot is reusable");
    bool threw = false;
    try { table.expire(10999); }
    catch (const std::invalid_argument&) { threw = true; }
    check(threw, "expire rejects backward time");
    check(table.size() == 1 && table.count(a, 11000) == 1, "failed expire leaves state intact");

    TrafficCounterTable monotonic(config);
    check(monotonic.record(a, 1000) == CounterResult::counted, "monotonic clock starts");
    check(monotonic.record(b, 999) == CounterResult::clock_regression,
          "record rejects an earlier millisecond");
    check(monotonic.size() == 1 && monotonic.count(b, 999) == 0,
          "regressed record creates no entry");
    check(monotonic.record(b, 1000) == CounterResult::counted && monotonic.size() == 2,
          "equal timestamp accepted for another key");
    check(monotonic.count(a, 50000) == 0, "lookup far in the future returns zero");
    check(monotonic.count(a, 1000) == 1, "future lookup did not advance entry state");
    check(monotonic.record(a, 1500) == CounterResult::counted,
          "count lookup did not advance the global clock");

    TrafficCounterTable empty_table(config);
    check(empty_table.expire(500) == 0 && empty_table.size() == 0, "expire on empty table");
    check(empty_table.record(a, 499) == CounterResult::clock_regression,
          "expire advances the global clock");
    check(empty_table.record(a, 500) == CounterResult::counted,
          "record at expire timestamp accepted");
}

void ring_wrap_and_capacity() {
    CounterConfig config;
    config.max_entries = 2;
    config.window_ms = 3000;
    config.buckets = 3;
    TrafficCounterTable table(config);
    const auto a = addr(1);
    const auto b = addr(2);
    const auto c = addr(3);
    check(table.record(a, 0) == CounterResult::counted, "bucket zero recorded");
    check(table.record(a, 1500) == CounterResult::counted, "bucket one recorded");
    check(table.record(a, 2500) == CounterResult::counted, "bucket two recorded");
    check(table.count(a, 2500) == 3, "three buckets summed");
    check(table.record(a, 3000) == CounterResult::counted, "ring wraps to bucket three");
    check(table.count(a, 3000) == 3, "oldest bucket cleared during ring wrap");
    check(table.record(a, 3500) == CounterResult::counted, "same wrapped bucket incremented");
    check(table.count(a, 3500) == 4, "all retained buckets summed after wrap");
    check(table.count(a, 4000) == 3 && table.count(a, 5000) == 2 && table.count(a, 6000) == 0,
          "wrapped buckets expire successively at exact boundaries");

    check(table.record(b, 3500) == CounterResult::counted && table.size() == 2,
          "second key admitted to capacity");
    check(table.record(c, 3500) == CounterResult::full && table.size() == 2,
          "new key refused when table is full");
    check(table.count(c, 3500) == 0, "refused key has no count");
    check(table.record(a, 3500) == CounterResult::counted, "existing key still records when full");
    check(table.count(a, 3500) == 5, "existing key increments when full");
    check(table.expire(6000) == 2 && table.size() == 0,
          "expiry removes all expired entries after ring wrap");
    check(table.record(c, 6000) == CounterResult::counted && table.size() == 1,
          "expired slots are reusable by a new key");

    config.max_entries = 0;
    TrafficCounterTable disabled(config);
    check(disabled.record(a, 0) == CounterResult::full && disabled.size() == 0 &&
          disabled.count(a, 0) == 0, "zero capacity refuses all counters");
    check(disabled.expire(0) == 0, "zero-capacity table expires nothing");

    config.max_entries = 1;
    config.window_ms = 10000;
    config.buckets = 10;
    TrafficCounterTable full(config);
    check(full.record(a, 1000) == CounterResult::counted, "single entry recorded");
    check(full.record(b, 2000) == CounterResult::full, "second key refused at capacity");
    check(full.record(a, 1500) == CounterResult::clock_regression,
          "refused full record still advances observed clock");
    check(full.record(a, 2000) == CounterResult::counted, "existing key records after refusal");
    check(full.count(a, 2000) == 2, "existing key retained both bucket events");
}
} // namespace

int main() {
    config_validation();
    window_boundaries();
    expiry_and_clock();
    ring_wrap_and_capacity();
    return failures == 0 ? 0 : 1;
}
