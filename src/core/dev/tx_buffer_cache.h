/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef XLIO_TX_BUFFER_CACHE_H
#define XLIO_TX_BUFFER_CACHE_H

#include "dev/buffer_pool.h"

// A ring has separate caches for copied TX buffers and zero-copy descriptors.
// The ring TX lock protects the queue and both counters during normal operation.
class tx_buffer_cache {
public:
    // Count all descriptors that the pool transfers, including the rounding surplus.
    // A failed refill leaves the queue and both counters intact.
    uint32_t refill(buffer_pool &pool, ring_slave *owner, uint32_t count, uint32_t lkey,
                    uint32_t &owned_stat)
    {
        const size_t before = buffers.size();
        if (!pool.get_buffers_thread_safe(buffers, owner, count, lkey, UINT32_MAX - owned)) {
            return 0;
        }
        const uint32_t fetched = buffers.size() - before;
        owned += fetched;
        owned_stat = owned;
        return fetched;
    }

    // The cache must have enough descriptors. Count only those handed to the caller.
    mem_buf_desc_t *allocate(pbuf_type type, uint32_t count)
    {
        NOT_IN_USE(type);
        assert(count <= buffers.size());
        allocations_since_return += count;
        mem_buf_desc_t *head = nullptr;
        mem_buf_desc_t **next = &head;
        while (count-- > 0U) {
            mem_buf_desc_t *buffer = buffers.get_and_pop_back();
            if (likely(buffer)) {
                assert(buffer->lwip_pbuf.type == type);
                buffer->lwip_pbuf.ref = 1;
                *next = buffer;
                next = &buffer->p_next_desc;
            }
        }
        *next = nullptr;
        return head;
    }

    // More than half the owned buffers must be free. Half the free count must
    // contain a full batch. This also requires ownership of at least two batches.
    static uint32_t return_count(uint32_t cached, uint32_t owned, uint64_t allocated,
                                 uint32_t batch_mask, uint32_t reuse_factor)
    {
        if (cached <= owned / 2U || cached / 2U <= batch_mask) {
            return 0;
        }

        const uint32_t count = round_down_to_batch(cached / 2U, batch_mask);
        // Widen before multiplying. A zero factor makes every candidate eligible.
        if (allocated < static_cast<uint64_t>(count) * reuse_factor) {
            return 0;
        }
        return count;
    }

    // Update ownership and start the next measurement window only after a transfer.
    void return_excess(buffer_pool &pool, uint32_t reuse_factor, uint32_t &owned_stat)
    {
        const uint32_t count = return_count(buffers.size(), owned, allocations_since_return,
                                            pool.get_batch_mask(), reuse_factor);
        if (unlikely(count)) {
            const size_t returned = pool.put_clean_buffers_thread_safe(buffers, count);
            if (returned) {
                owned -= returned;
                owned_stat = owned;
                allocations_since_return = 0;
            }
        }
    }

    descq_t buffers;
    uint32_t owned = 0;
    uint64_t allocations_since_return = 0;
};

#endif
