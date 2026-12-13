#include "nfqueue_binding.hpp"

#include <cerrno>
#include <iostream>
#include <stdint.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <string_view>

namespace {

int failures = 0;
int connection_token;
int queue_token;
auto* const connection = reinterpret_cast<nfq_handle*>(&connection_token);
auto* const queue = reinterpret_cast<nfq_q_handle*>(&queue_token);
std::uint16_t bound_number;
nfq_callback* bound_callback;
void* bound_context;
bool reject_bind = false;
int bind_error = EBUSY;
bool reject_unbind = false;
char operations[16];
std::size_t operation_count = 0;

void check(bool condition, const char* message) {
    if (!condition) {
        std::cerr << message << '\n';
        ++failures;
    }
}

std::string_view trace() {
    return {operations, operation_count};
}

int test_callback(nfq_q_handle*, nfgenmsg*, nfq_data*, void*) {
    return 0;
}

} // namespace

extern "C" nfq_handle* __wrap_nfq_open() {
    operations[operation_count++] = 'o';
    return connection;
}

extern "C" int __wrap_nfq_close(nfq_handle* handle) {
    check(handle == connection, "close received the wrong connection");
    operations[operation_count++] = 'c';
    return 0;
}

extern "C" nfq_q_handle* __wrap_nfq_create_queue(
    nfq_handle* handle, std::uint16_t number, nfq_callback* callback, void* context) {
    check(handle == connection, "bind received the wrong connection");
    bound_number = number;
    bound_callback = callback;
    bound_context = context;
    operations[operation_count++] = 'b';
    if (reject_bind) {
        errno = bind_error;
        return nullptr;
    }
    return queue;
}

extern "C" int __wrap_nfq_destroy_queue(nfq_q_handle* handle) {
    check(handle == queue, "unbind received the wrong queue");
    operations[operation_count++] = 'u';
    if (reject_unbind) {
        errno = EINTR;
        return -1;
    }
    return 0;
}

int main() {
    using sentinel::NfqueueBinding;
    {
        NfqueueBinding binding(0);
        check(bound_number == 0, "queue zero was not passed through");
    }
    check(trace() == "obuc", "destructor must unbind before closing the connection");

    operation_count = 0;
    {
        int callback_context = 0;
        NfqueueBinding binding(UINT16_MAX, test_callback, &callback_context);
        check(bound_number == UINT16_MAX, "maximum queue number was not passed through");
        check(bound_callback == test_callback && bound_context == &callback_context,
              "bind did not preserve the callback and context");
        reject_unbind = true;
        check(binding.close().value() == EINTR, "unbind error was not reported");
        check(trace() == "obu", "failed unbind must retain its connection for retry");
        reject_unbind = false;
        check(!binding.close(), "unbind retry failed");
        check(!binding.close(), "repeated close failed");
    }
    check(trace() == "obuuc", "successful retry must release both resources once");

    reject_bind = true;
    for (int error : {EBUSY, EPERM, 0}) {
        operation_count = 0;
        bind_error = error;
        try {
            NfqueueBinding binding(42);
            check(false, "bind failure did not throw");
        } catch (const std::system_error& exception) {
            check(exception.code().value() == (error ? error : EIO), "wrong bind error");
            check(std::string_view(exception.what()).find("queue 42") != std::string_view::npos,
                  "setup error is missing the queue number");
        }
        check(trace() == "obc", "bind failure must close the connection without unbinding");
    }
    return failures != 0;
}
