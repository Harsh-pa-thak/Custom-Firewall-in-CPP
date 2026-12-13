#include "nfqueue_binding.hpp"

#include <cerrno>
#include <stdint.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <string>

namespace sentinel {

NfqueueBinding::NfqueueBinding(std::uint16_t queue_number, Callback* callback, void* context) {
    errno = 0;
    queue_ = nfq_create_queue(connection_.native_handle(), queue_number, callback, context);
    if (!queue_) {
        const int error = errno ? errno : EIO;
        throw std::system_error(error, std::generic_category(),
                                "nfq_create_queue: cannot bind queue " + std::to_string(queue_number));
    }
}

NfqueueBinding::~NfqueueBinding() {
    (void)close();
}

std::error_code NfqueueBinding::close() noexcept {
    if (queue_) {
        errno = 0;
        if (nfq_destroy_queue(queue_) != 0) {
            return {errno ? errno : EIO, std::generic_category()};
        }
        queue_ = nullptr;
    }
    return connection_.close();
}

} // namespace sentinel
