#include "nfqueue_connection.hpp"

#include <cerrno>
#include <iostream>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace {
int failures = 0;
int open_error = 0;
bool fail_open = false;
bool fail_close = false;
int close_error = 0;
int tokens[32]{};
unsigned next_token = 0;
std::vector<nfq_handle*> closed;

void check(bool condition, const char* name) {
    if (!condition) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
} // namespace

// Linker wrapping replaces just these two C calls; no sockets or privileges.
extern "C" nfq_handle* __wrap_nfq_open() {
    if (fail_open) {
        errno = open_error;
        return nullptr;
    }
    return reinterpret_cast<nfq_handle*>(&tokens[next_token++]);
}

extern "C" int __wrap_nfq_close(nfq_handle* handle) {
    closed.push_back(handle);
    if (fail_close) {
        errno = close_error;
        return -1;
    }
    return 0;
}

int main() {
    using sentinel::NfqueueConnection;
    static_assert(!std::is_copy_constructible_v<NfqueueConnection>);
    static_assert(!std::is_copy_assignable_v<NfqueueConnection>);
    static_assert(std::is_nothrow_move_constructible_v<NfqueueConnection>);
    static_assert(std::is_nothrow_move_assignable_v<NfqueueConnection>);
    closed.reserve(32);

    nfq_handle* first = nullptr;
    {
        NfqueueConnection connection;
        first = connection.native_handle();
        check(first != nullptr, "successful open owns a handle");
        check(closed.empty(), "handle remains open while owned");
    }
    check(closed.size() == 1 && closed.back() == first, "destructor closes owned handle once");

    const auto before_move = closed.size();
    {
        NfqueueConnection source;
        const auto* original = source.native_handle();
        NfqueueConnection destination(std::move(source));
        check(source.native_handle() == nullptr, "move construction empties source");
        check(destination.native_handle() == original, "move construction transfers handle");
        check(!source.close(), "closing moved-from object succeeds");
        check(closed.size() == before_move, "moved-from close does not close live handle");
        check(!destination.close(), "explicit close succeeds");
        check(destination.native_handle() == nullptr, "explicit close empties owner");
        check(!destination.close(), "repeated close succeeds");
    }
    check(closed.size() == before_move + 1, "move and repeated close do not double close");

    const auto before_assignment = closed.size();
    {
        NfqueueConnection source;
        NfqueueConnection destination;
        const auto* transferred = source.native_handle();
        const auto* replaced = destination.native_handle();
        destination = std::move(source);
        check(closed.size() == before_assignment + 1 && closed.back() == replaced,
              "move assignment releases previous destination handle");
        check(source.native_handle() == nullptr && destination.native_handle() == transferred,
              "move assignment transfers ownership");
    }
    check(closed.size() == before_assignment + 2, "assigned handle released once at scope exit");

    for (int error : {EPERM, EMFILE, 0}) {
        fail_open = true;
        open_error = error;
        const auto before = closed.size();
        try {
            NfqueueConnection connection;
            check(false, "failed open must throw");
        } catch (const std::system_error& exception) {
            check(exception.code().value() == (error ? error : EIO), "open error preserved or fallback supplied");
            check(std::string(exception.what()).find("nfq_open") != std::string::npos,
                  "open diagnostic names failed operation");
        }
        check(closed.size() == before, "failed open does not close null handle");
    }
    fail_open = false;

    for (int error : {EIO, 0}) {
        const auto before = closed.size();
        {
            NfqueueConnection connection;
            fail_close = true;
            close_error = error;
            check(connection.close().value() == EIO, "close failure reported with fallback if needed");
            check(connection.native_handle() == nullptr, "failed close relinquishes consumed handle");
            check(!connection.close(), "failed close is not retried");
        }
        check(closed.size() == before + 1, "no double close after close failure");
        fail_close = false;
    }

    const auto before_unwind = closed.size();
    try {
        NfqueueConnection connection;
        throw 1;
    } catch (int) {
    }
    check(closed.size() == before_unwind + 1, "exception unwinding releases connection");
    return failures == 0 ? 0 : 1;
}
