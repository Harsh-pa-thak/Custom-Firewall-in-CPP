#pragma once

#include <memory>
#include <system_error>

struct nfq_handle;

namespace sentinel {

// Owns only a library/Netlink connection. Does not bind a queue or install rules.
class NfqueueConnection {
public:
    // Throws std::system_error if nfq_open fails.
    NfqueueConnection();
    ~NfqueueConnection() = default;
    NfqueueConnection(const NfqueueConnection&) = delete;
    NfqueueConnection& operator=(const NfqueueConnection&) = delete;
    NfqueueConnection(NfqueueConnection&&) noexcept = default;
    NfqueueConnection& operator=(NfqueueConnection&&) noexcept = default;

    // Borrowed handle; never close it directly. Null after close or move-from.
    [[nodiscard]] nfq_handle* native_handle() const noexcept { return handle_.get(); }

    // Releases ownership even on error. Repeated close is a successful no-op.
    // Call explicitly when cleanup errors matter; destructor cleanup is best effort.
    [[nodiscard]] std::error_code close() noexcept;

private:
    struct Closer {
        void operator()(nfq_handle* handle) const noexcept;
    };
    std::unique_ptr<nfq_handle, Closer> handle_;
};

} // namespace sentinel
