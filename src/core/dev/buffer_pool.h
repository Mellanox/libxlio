/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef BUFFER_POOL_H
#define BUFFER_POOL_H

#include <vector>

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

/**
 * Global free-buffer pool, linked through mem_buf_desc_t::p_next_desc.
 *
 * TX/ZC invariant, with B = m_batch_size and N = m_n_buffers:
 * - m_p_head starts a list of exactly N free buffers. Its first floor(N / B)
 *   batches contain exactly B buffers each; m_batches indexes their head/tail
 *   pointers in the same order as the list.
 * - The full batches are followed by N % B buffers described by m_remainder.
 *   Both remainder pointers are null when N % B == 0; otherwise its tail ends
 *   the list with p_next_desc == nullptr.
 * - Returns insert full batches before the remainder. Fetch removes full batches
 *   from the back of the index, preserving the remainder and the retained prefix.
 * - Index capacity covers floor(m_n_buffers_created / B), including buffers
 *   currently outside the pool. Only expand() grows capacity; fetch never shrinks it.
 *
 * All mutation paths maintain this invariant under m_lock, except construction
 * before the pool is published. Once a fetched chain is detached, the caller owns
 * it exclusively and may initialize its descriptors without m_lock. Return chains
 * may likewise be prepared by their exclusive owner before taking m_lock.
 *
 * RX pools use m_batch_size == 0 and retain their unindexed, exact-count list,
 * leaving m_batches and m_remainder unused.
 */
class buffer_pool {
    struct buffer_batch {
        // Inclusive endpoints of one full batch, or of the final short remainder.
        mem_buf_desc_t *head = nullptr;
        mem_buf_desc_t *tail = nullptr;
    };

public:
    // Reuse heap storage across clean returns from the same ring.
    class return_workspace {
        friend class buffer_pool;
        std::vector<buffer_batch> batches;
        std::vector<mem_buf_desc_t *> remainder;
    };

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
     * @param pDeque List to put the buffers.
     * @param desc_owner The new owner of the buffers.
     * @param count Number of buffers required. TX pools round up to a multiple of
     * their batch size; RX pools return exactly count buffers.
     * @param lkey The registered memory lkey.
     * @return False if the entire refill cannot be satisfied, else True.
     * Failure leaves pDeque unchanged. A TX refill requires complete batches even
     * when the remainder could otherwise satisfy a smaller, unrounded request.
     * A TX refill fails if its rounded count exceeds UINT32_MAX.
     * The caller must exclusively own pDeque throughout this operation.
     */
    bool get_buffers_thread_safe(descq_t &pDeque, ring_slave *desc_owner, size_t count,
                                 uint32_t lkey);

    /**
     * Return buffers to the pool.
     */
    void put_buffers_thread_safe(descq_t *buffers, size_t count);

    /**
     * Return buffers from a queue containing only clean, unreferenced TX buffers,
     * such as a ring's free-buffer cache. Each entry must have p_next_desc == nullptr.
     * The caller must exclusively own the cache and workspace (ring TX lock or quiescent teardown).
     */
    void put_clean_buffers_thread_safe(descq_t *buffers, size_t count, return_workspace &workspace);

    void put_buffers_thread_safe(mem_buf_desc_t *buff_list);
    void put_buffers_thread_safe(mem_buf_desc_t **buff_vec, size_t count);
    static void free_rx_lwip_pbuf_custom(struct pbuf *p_buff);
    static void free_tx_lwip_pbuf_custom(struct pbuf *p_buff);

    /**
     * Assume locked owner!!! Return buffers to the pool with ref_count check.
     */
    void put_buffers_after_deref_thread_safe(descq_t *pDeque);
    void put_buffer_after_deref_thread_safe(mem_buf_desc_t *buff);

    /**
     * @return Number of free buffers in the pool.
     */
    size_t get_free_count();

    /** Read-only access to buffer pool stats for reporting. */
    const bpool_stats_t *get_stats() const { return m_p_bpool_stat; }

    // Supply the local counters to the application statistics publisher.
    bpool_stats_t *get_stats() { return m_p_bpool_stat; }

private:
    friend class buffer_pool_test;

    /**
     * Clean and add one buffer under m_lock (or during unpublished construction).
     * TX/ZC appends to the remainder and indexes it when it reaches B buffers;
     * RX prepends to its free list. Also used by expansion and generic returns.
     */
    inline void put_buffer_helper(mem_buf_desc_t *buff);

    // Allocate and publish more buffers under m_lock, or during construction.
    // Reserve TX/ZC index capacity before publishing any newly created buffers.
    bool expand(size_t count);

    void buffersPanic();
    void put_buffers(descq_t *buffers, size_t count);
    inline void put_buffers(mem_buf_desc_t *buff_list);
    inline void put_buffers(mem_buf_desc_t **buff_vec, size_t count);

    lock_spin m_lock;

    size_t m_buf_size;
    size_t m_compensation_level;
    size_t m_n_buffers;
    size_t m_n_buffers_created;
    mem_buf_desc_t *m_p_head;

    // Fixed for the pool's lifetime: configured TX refill size, or zero for RX.
    const size_t m_batch_size;
    // Full batches in list order; size changes on fetch/return, vector capacity
    // changes only on expand. Used only when m_batch_size>0.
    std::vector<buffer_batch> m_batches;
    // Identifies the list suffix after the last full batch; count is
    // m_n_buffers % m_batch_size. Used only when m_batch_size>0.
    buffer_batch m_remainder;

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
