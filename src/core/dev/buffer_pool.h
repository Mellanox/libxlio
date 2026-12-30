/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef BUFFER_POOL_H
#define BUFFER_POOL_H

#include "utils/lock_wrapper.h"
#include "util/xlio_stats.h"
#include "proto/mem_buf_desc.h"
#include "dev/xlio_allocator_heap.h"
#include "util/xlio_list.h"
#include "proto/mapping.h"
#include "proto/mem_desc.h"

// Forward declarations
class ib_ctx_handler;

enum buffer_pool_type {
    BUFFER_POOL_RX = 1,
    BUFFER_POOL_TX,
};

inline static void free_lwip_pbuf(struct pbuf *lwip_pbuf)
{
    mem_buf_desc_t *p_desc = reinterpret_cast<mem_buf_desc_t *>(lwip_pbuf);

    if (lwip_pbuf->desc.attr == PBUF_DESC_MDESC) {
        mem_desc *mdesc = reinterpret_cast<mem_desc *>(lwip_pbuf->desc.mdesc);
        mdesc->put();
    }

    if (p_desc->m_flags & mem_buf_desc_t::ZCOPY) {
        p_desc->tx.zc.callback(p_desc);
    }
    p_desc->m_flags = 0;
    lwip_pbuf->flags = 0;
    lwip_pbuf->ref = 0;
    lwip_pbuf->desc.attr = PBUF_DESC_NONE;
}

// The batch size is a power of two. Its mask is the batch size minus one.
inline size_t round_down_to_batch(size_t count, size_t batch_mask)
{
    return count & ~batch_mask;
}

/**
 * All pools use batches. RX uses one descriptor per batch, so only p_prev_desc links RX buffers.
 * Each batch contains exactly m_batch_size descriptors linked by p_next_desc.
 * The last descriptor has a null p_next_desc. Only the head uses p_prev_desc
 * to point to the next batch head. m_batches_head points to the first complete batch.
 *
 * Individual returns from callbacks and teardown accumulate in m_partial_batch_head.
 * Its length is m_n_buffers & m_batch_mask. Only complete batches can be fetched.
 * m_n_buffers includes both lists. The pool lock protects both lists and counts.
 */
class buffer_pool {
public:
    // Use the supplied heaps for payload memory and descriptors.
    // The heap registry must outlive the pool and all borrowed descriptors.
    // The caller manages statistics publication and removes it before destruction.
    buffer_pool(buffer_pool_type type, size_t buf_size, const xlio_allocator_heap &data_allocator,
                const xlio_allocator_heap &metadata_allocator);
    ~buffer_pool();

    void register_memory(ib_ctx_handler *p_ib_ctx_h);
    void print_val_tbl();
    void print_report(vlog_levels_t log_level = VLOG_DEBUG);
    static void print_full_report(vlog_levels_t log_level, bool print_only_critical = false);

    uint32_t find_lkey_by_ib_ctx_thread_safe(ib_ctx_handler *p_ib_ctx_h);

    /**
     * Get buffers from the pool - thread safe
     * @param buffers List to put the buffers.
     * @param desc_owner The new owner of the buffers.
     * @param count Number of buffers required. TX pools round up to a multiple of
     * their batch size; RX pools return exactly count buffers.
     * @param lkey The registered memory lkey.
     * @param max_count Largest transfer that fits the caller's ownership counter.
     * @return False if the entire refill cannot be satisfied, else True.
     * Failure leaves buffers unchanged. A TX refill requires complete batches even
     * when the remainder could otherwise satisfy a smaller, unrounded request.
     * A refill fails if its rounded count exceeds UINT32_MAX.
     * The caller must exclusively own buffers throughout this operation.
     */
    bool get_buffers_thread_safe(descq_t &buffers, ring_slave *desc_owner, size_t count,
                                 uint32_t lkey, uint32_t max_count = UINT32_MAX);

    /**
     * Return buffers to the pool.
     */
    void put_buffers_thread_safe(descq_t *buffers, size_t count);

    /**
     * Return buffers from a queue containing only clean, unreferenced TX buffers,
     * such as a ring's free-buffer cache. Each entry must have p_next_desc == nullptr.
     * Return the number transferred in complete batches. Leave the rest in the cache.
     * The caller must exclusively own the cache (ring TX lock or quiescent teardown).
     */
    size_t put_clean_buffers_thread_safe(descq_t &buffers, size_t count);

    // At ring teardown, also return the final partial batch. The caller owns the cache.
    void drain_clean_buffers_thread_safe(descq_t &buffers);

    void put_buffers_thread_safe(mem_buf_desc_t *buff_list);
    void put_buffers_thread_safe(mem_buf_desc_t **buff_vec, size_t count);
    static void free_rx_lwip_pbuf_custom(struct pbuf *p_buff);
    static void free_tx_lwip_pbuf_custom(struct pbuf *p_buff);

    /**
     * Assume locked owner!!! Return buffers to the pool with ref_count check.
     */
    void put_buffers_after_deref_thread_safe(descq_t *buffers);
    void put_buffer_after_deref_thread_safe(mem_buf_desc_t *buff);

    /**
     * @return Number of free buffers in the pool.
     */
    size_t get_free_count();

    // The batch mask is fixed at construction. Callers can read it without the pool lock.
    uint32_t get_batch_mask() const { return m_batch_mask; }

    /** Read-only access to buffer pool stats for reporting. */
    const bpool_stats_t *get_stats() const { return m_p_bpool_stat; }

    // Supply the local counters to the application statistics publisher.
    bpool_stats_t *get_stats() { return m_p_bpool_stat; }

private:
    friend class buffer_pool_test;

    /**
     * Clean and add one buffer under m_lock (or during unpublished construction).
     * Publish a TX batch when the individual returns fill it.
     */
    inline void put_buffer_helper(mem_buf_desc_t *buff);

    // The caller must hold the pool lock or have exclusive access during construction.
    inline void put_clean_buffer(mem_buf_desc_t *buffer);
    inline void prepend_batches(mem_buf_desc_t *first, mem_buf_desc_t *last);
    inline mem_buf_desc_t *detach_batches(size_t count);
    inline void put_chain(mem_buf_desc_t *head);

    // These helpers only access descriptors that belong to the caller.
    inline void assert_clean_buffer(const mem_buf_desc_t *buffer) const;
    inline mem_buf_desc_t *build_batch(descq_t &buffers) const;

    // Grow the pool by whole batches, including initial allocation.
    bool expand(size_t count);

    void buffersPanic();
    void put_buffers(descq_t &buffers, size_t count);
    inline void put_buffers(mem_buf_desc_t *buff_list);
    inline void put_buffers(mem_buf_desc_t **buff_vec, size_t count);

    lock_spin m_lock;

    size_t m_buf_size;
    size_t m_min_expansion_count;
    size_t m_n_buffers;
    size_t m_n_buffers_created;
    mem_buf_desc_t *m_batches_head;

    // Always a positive power of two. TX uses the validated size. RX uses 1 for exact counts.
    const size_t m_batch_size;
    // The mask is m_batch_size - 1. Use count & m_batch_mask to get the remainder.
    // For a batch size of 1, the mask is 0 and every count is a whole number of batches.
    const uint32_t m_batch_mask;
    mem_buf_desc_t *m_partial_batch_head = nullptr;

    // After an allocation failure, don't try to expand the pool anymore.
    bool m_b_degraded;

    bpool_stats_t *m_p_bpool_stat;
    bpool_stats_t m_bpool_stat_static;
    xlio_allocator_heap m_allocator_data;
    xlio_allocator_heap m_allocator_metadata;
};

extern buffer_pool *g_buffer_pool_rx_ptr;
extern buffer_pool *g_buffer_pool_rx_stride;
extern buffer_pool *g_buffer_pool_rx_rwqe;
extern buffer_pool *g_buffer_pool_tx;
extern buffer_pool *g_buffer_pool_zc;

#endif
