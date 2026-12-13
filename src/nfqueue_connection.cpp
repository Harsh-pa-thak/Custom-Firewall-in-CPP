#include "nfqueue_connection.hpp"

#include <cerrno>
#include <stdint.h>
#include <libnetfilter_queue/libnetfilter_queue.h>

namespace sentinel {
namespace {
std::error_code last_error() noexcept {
    return {errno != 0 ? errno : EIO, std::generic_category()};
}
} // namespace

NfqueueConnection::NfqueueConnection() {
    errno = 0;
    handle_.reset(nfq_open());
    if (!handle_) {
        throw std::system_error(last_error(), "nfq_open: cannot open NFQUEUE connection");
    }
}

void NfqueueConnection::Closer::operator()(nfq_handle* handle) const noexcept {
    (void)nfq_close(handle);
}

std::error_code NfqueueConnection::close() noexcept {
    auto* handle = handle_.release();
    if (!handle) {
        return {};
    }
    errno = 0;
    if (nfq_close(handle) != 0) {
        return last_error();
    }
    return {};
}

} // namespace sentinel
