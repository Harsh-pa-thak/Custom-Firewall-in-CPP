#pragma once

#include "nfqueue_connection.hpp"

#include <cstdint>

struct nfq_q_handle;
struct nfgenmsg;
struct nfq_data;

namespace sentinel {

// Registers a queue number and owns its connection.
class NfqueueBinding {
public:
    using Callback = int(nfq_q_handle*, nfgenmsg*, nfq_data*, void*);

    // Throws std::system_error if the connection cannot be opened or the queue cannot be bound.
    // Callback context, when supplied, must outlive the binding.
    explicit NfqueueBinding(std::uint16_t queue_number, Callback* callback = nullptr,
                            void* context = nullptr);
    ~NfqueueBinding();

    NfqueueBinding(const NfqueueBinding&) = delete;
    NfqueueBinding& operator=(const NfqueueBinding&) = delete;

    // Unbinds before closing the dedicated connection. An unbind error can be retried.
    [[nodiscard]] std::error_code close() noexcept;

    // Borrowed handles for the receive adapter. Ownership stays with this binding.
    [[nodiscard]] nfq_q_handle* native_queue() const noexcept { return queue_; }
    [[nodiscard]] nfq_handle* native_connection() const noexcept { return connection_.native_handle(); }

private:
    NfqueueConnection connection_;
    nfq_q_handle* queue_ = nullptr;
};

} // namespace sentinel
