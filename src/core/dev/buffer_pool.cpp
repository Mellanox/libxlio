/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include <mutex>
#include <vector>
#include "buffer_pool.h"

#include <stdlib.h>

#include "utils/bullseye.h"
#include "vlogger/vlogger.h"
#include "util/sys_vars.h"
#include "util/utils.h"
#include "proto/mem_buf_desc.h"

#define MODULE_NAME "bpool"

// A pointer to differentiate between g_buffer_pool_rx_stride and g_buffer_pool_rx_rwqe
// and create an abstraction to the layers above device layer for cases when Striding RQ is on/off.
// When Striding RQ is on, it points to g_buffer_pool_rx_stride since the upper layers work with
// strides. When Striding RQ is off, it points to g_buffer_pool_rx_rwqe since the upper layers work
// with RWQEs buffers themselves.
buffer_pool *g_buffer_pool_rx_ptr = nullptr;

// This buffer-pool holds buffer descriptors which represent strides in strided RWQEs.
// These buffers descriptos do not actually own a buffer.
// Each such descriptor points into a portion of a buffer of a g_buffer_pool_rx_rwqe descriptor.
buffer_pool *g_buffer_pool_rx_stride = nullptr;

// This buffer-pool holds the actual buffers for receive WQEs.
buffer_pool *g_buffer_pool_rx_rwqe = nullptr;

// This buffer-pool holds the actual buffers for send WQEs.
buffer_pool *g_buffer_pool_tx = nullptr;

// This buffer-pool holds buffer descriptors for zero copy TX.
// These buffer descriptors do not actually own a buffer.
buffer_pool *g_buffer_pool_zc = nullptr;

// Splice complete batches into the pool. The caller updates both free counts.
inline void buffer_pool::prepend_batches(mem_buf_desc_t *first, mem_buf_desc_t *last)
{
    last->p_prev_desc = m_batches_head;
    m_batches_head = first;
}

// Insert one clean descriptor. Publish the partial batch as soon as it is complete.
inline void buffer_pool::put_clean_buffer(mem_buf_desc_t *buffer)
{
    buffer->p_next_desc = m_partial_batch_head;
    buffer->p_prev_desc = nullptr;
    m_partial_batch_head = buffer;
    ++m_n_buffers;
    ++m_p_bpool_stat->n_buffer_pool_size;

    if ((m_n_buffers & m_batch_mask) == 0U) {
        prepend_batches(m_partial_batch_head, m_partial_batch_head);
        m_partial_batch_head = nullptr;
    }
}

// Release the stride reference and run any callbacks before setting the pool links.
inline void buffer_pool::put_buffer_helper(mem_buf_desc_t *buff)
{
#if VLIST_DEBUG
    if (buff->buffer_node.is_list_member()) {
        __log_info_warn("Buffer is already a member in a list! id=[%s]",
                        buff->buffer_node.list_id());
    }
#endif

    if (buff->lwip_pbuf.desc.attr == PBUF_DESC_STRIDE) {
        mem_buf_desc_t *rwqe = reinterpret_cast<mem_buf_desc_t *>(buff->lwip_pbuf.desc.mdesc);
        if (buff->rx.strides_num == rwqe->add_ref_count(-buff->rx.strides_num)) { // Is last stride.
            g_buffer_pool_rx_rwqe->put_buffers_thread_safe(rwqe);
        }
    }

    assert(buff->lwip_pbuf.type != PBUF_ZEROCOPY || this == g_buffer_pool_zc ||
           g_buffer_pool_zc == NULL);
    free_lwip_pbuf(&buff->lwip_pbuf);
    put_clean_buffer(buff);
}

// The caller checks the largest complete batch count before adding the mask.
static inline size_t round_up_to_batch(size_t count, size_t batch_mask)
{
    return round_down_to_batch(count + batch_mask, batch_mask);
}

// Limit growth to complete batches that fit both allocations and the pool counter.
// The allocator can supply extra space. Apply the same limit to that space.
bool buffer_pool::expand(size_t count)
{
    size_t limit = std::min(SIZE_MAX - m_n_buffers_created,
                            SIZE_MAX / std::max(m_buf_size, sizeof(mem_buf_desc_t)));
    limit = round_down_to_batch(limit, m_batch_mask);
    if (count > limit) {
        return false;
    }
    count = round_up_to_batch(count, m_batch_mask);
    size_t size = m_buf_size * count;
    uint8_t *data_ptr = nullptr;
    uint8_t *desc_ptr;

    __log_info_dbg("Expanding %s%s pool", m_buf_size ? "" : "zcopy ",
                   m_p_bpool_stat->is_rx ? "Rx" : "Tx");

    if (size) {
        data_ptr = (uint8_t *)m_allocator_data.alloc(size);
        if (!data_ptr) {
            return false;
        }
        // Allocator can allocate more than requested.
        count = std::min(size / m_buf_size, limit);
    }

    size = count * sizeof(mem_buf_desc_t);
    desc_ptr = (uint8_t *)m_allocator_metadata.alloc(size);
    if (!desc_ptr) {
        return false;
    }
    if (!data_ptr) {
        // Utilize all allocated memory for zerocopy descriptors.
        count = std::min(size / sizeof(mem_buf_desc_t), limit);
    }

    // New descriptors have no references or callbacks to release.
    count = round_down_to_batch(count, m_batch_mask);
    const pbuf_type type = (m_buf_size == 0 && m_p_bpool_stat->is_tx) ? PBUF_ZEROCOPY : PBUF_RAM;
    for (size_t i = 0; i < count; ++i) {
        mem_buf_desc_t *desc = new (desc_ptr) mem_buf_desc_t(data_ptr, m_buf_size, type);
        put_clean_buffer(desc);
        desc_ptr += sizeof(mem_buf_desc_t);
        if (data_ptr) {
            data_ptr += m_buf_size;
        }
    }
    m_n_buffers_created += count;
    m_p_bpool_stat->n_buffer_pool_created = m_n_buffers_created;
    return true;
}

/**
 * Free-callback function to free a 'struct pbuf_custom_ref', called by pbuf_free.
 */
void buffer_pool::free_rx_lwip_pbuf_custom(struct pbuf *p_buff)
{
    buffer_pool *pool = (p_buff->type == PBUF_ZEROCOPY) ? g_buffer_pool_zc : g_buffer_pool_rx_ptr;
    pool->put_buffers_thread_safe((mem_buf_desc_t *)p_buff);
}

void buffer_pool::free_tx_lwip_pbuf_custom(struct pbuf *p_buff)
{
    buffer_pool *pool = (p_buff->type == PBUF_ZEROCOPY) ? g_buffer_pool_zc : g_buffer_pool_tx;
    pool->put_buffers_thread_safe((mem_buf_desc_t *)p_buff);
}

// Copy the heap handles and initialize the local counters and free list.
// TX and zero-copy pools use the configured batch size. RX pools use exact counts.
// The caller cannot access the pool during construction. Expansion needs no lock.
// The zero-copy pool starts empty and expands on its first buffer request.
buffer_pool::buffer_pool(buffer_pool_type type, size_t buf_size,
                         const xlio_allocator_heap &data_allocator,
                         const xlio_allocator_heap &metadata_allocator)
    : m_lock("buffer_pool")
    , m_buf_size((buf_size + MCE_ALIGNMENT) & (~MCE_ALIGNMENT))
    , m_n_buffers(0)
    , m_n_buffers_created(0)
    , m_batches_head(nullptr)
    , m_batch_size(type == BUFFER_POOL_TX ? safe_mce_sys().ring_tx_bufs_compensate : 1U)
    , m_batch_mask(m_batch_size - 1U)
    , m_b_degraded(false)
    , m_allocator_data(data_allocator)
    , m_allocator_metadata(metadata_allocator)
{
    assert(m_batch_size > 0U && is_ilog2(m_batch_size));
    size_t initial_pool_size;

    m_p_bpool_stat = &m_bpool_stat_static;
    memset(m_p_bpool_stat, 0, sizeof(*m_p_bpool_stat));
    m_p_bpool_stat->is_rx = type == BUFFER_POOL_RX;
    m_p_bpool_stat->is_tx = type == BUFFER_POOL_TX;

    if (type == BUFFER_POOL_RX) {
        m_min_expansion_count =
            buf_size ? safe_mce_sys().rx_num_wr : safe_mce_sys().strq_strides_compensation_level;
        initial_pool_size = m_min_expansion_count * 2;
    } else {
        // Allow to create 1024 connections with a batch.
        m_min_expansion_count = static_cast<size_t>(safe_mce_sys().tx_bufs_batch_tcp) * 1024U;
        initial_pool_size = buf_size ? m_min_expansion_count : 0;
    }

    if (initial_pool_size) {
        if (!expand(initial_pool_size)) {
            vlog_printf(
                VLOG_WARNING,
                "Insufficient memory to initialize %s%s buffer pool. Increase XLIO_MEMORY_LIMIT.\n",
                m_buf_size ? "" : "zcopy ", type == BUFFER_POOL_RX ? "Rx" : "Tx");
            errno = ENOMEM;
            throw_xlio_exception("Failed to allocate buffers");
        }
    }
    print_val_tbl();
}

// Report outstanding descriptors. The heap registry owns the backing memory.
// The caller must remove statistics publication before the destructor runs.
buffer_pool::~buffer_pool()
{
    __log_info_dbg("count %lu, missing %lu", m_n_buffers, m_n_buffers_created - m_n_buffers);
}

void buffer_pool::register_memory(ib_ctx_handler *p_ib_ctx_h)
{
    if (!m_allocator_data.register_memory(p_ib_ctx_h)) {
        __log_info_err("Failed to register memory for p_ib_ctx_h=%p", p_ib_ctx_h);
    }
}

void buffer_pool::print_val_tbl()
{
    __log_info_dbg("pool %p size: %zu buffers: %lu", this, m_buf_size * m_n_buffers_created,
                   m_n_buffers);
}

void buffer_pool::print_report(vlog_levels_t log_level /*=VLOG_DEBUG*/)
{
    char str1[64];
    char str2[64];

    vlog_printf(log_level, "Buffer pool %p (%s%s):\n", this, m_p_bpool_stat->is_rx ? "Rx" : "Tx",
                m_buf_size ? "" : ", zcopy");
    vlog_printf(log_level, "  Buffers: %zu created, %zu free\n", m_n_buffers_created, m_n_buffers);
    vlog_printf(log_level, "  Memory consumption: %s (%s per buffer), expanded %u times\n",
                option_size::to_str(m_buf_size * m_n_buffers_created, str1, sizeof(str1)),
                option_size::to_str(m_buf_size, str2, sizeof(str2)),
                m_p_bpool_stat->n_buffer_pool_expands);
    vlog_printf(log_level, "  Requests: %u unsatisfied buffer requests\n",
                m_p_bpool_stat->n_buffer_pool_no_bufs);
}

/* static */
void buffer_pool::print_full_report(vlog_levels_t log_level, bool print_only_critical /*=false*/)
{
    std::vector<buffer_pool *> pools = {g_buffer_pool_rx_rwqe, g_buffer_pool_rx_stride,
                                        g_buffer_pool_tx, g_buffer_pool_zc};
    bool is_error = false;

    for (auto &pool : pools) {
        if (pool != nullptr) {
            is_error = is_error || pool->m_p_bpool_stat->n_buffer_pool_no_bufs;
            if (!print_only_critical) {
                pool->print_report(log_level);
            }
        }
    }

    if (is_error) {
        vlog_printf(log_level,
                    "XLIO detected insufficient memory. Increasing XLIO_MEMORY_LIMIT can improve "
                    "performance.\n");
    }
}

// Detach a nonempty prefix under the pool lock. Count descriptors, but visit only batch heads.
inline mem_buf_desc_t *buffer_pool::detach_batches(size_t count)
{
    assert(count && !(count & m_batch_mask) && count <= m_n_buffers);
    mem_buf_desc_t *first = m_batches_head;
    mem_buf_desc_t *last = first;
    for (size_t i = m_batch_size; i < count; i += m_batch_size) {
        last = last->p_prev_desc;
    }
    m_batches_head = last->p_prev_desc;
    last->p_prev_desc = nullptr;
    return first;
}

// Round before locking. Detach complete batches under the lock. The caller
// exclusively owns the destination queue throughout the refill.
bool buffer_pool::get_buffers_thread_safe(descq_t &buffers, ring_slave *desc_owner, size_t count,
                                          uint32_t lkey, uint32_t max_count)
{
    if (!count) {
        return true;
    }
    // Ring counters must be able to represent the rounded refill.
    if (unlikely(count > round_down_to_batch(max_count, m_batch_mask))) {
        std::lock_guard<decltype(m_lock)> lock(m_lock);
        ++m_p_bpool_stat->n_buffer_pool_no_bufs;
        return false;
    }
    count = round_up_to_batch(count, m_batch_mask);

    mem_buf_desc_t *batch;
    {
        std::lock_guard<decltype(m_lock)> lock(m_lock);
        __log_info_funcall("requested %lu, present %lu, created %lu", count, m_n_buffers,
                           m_n_buffers_created);

        // Only complete batches can satisfy the rounded request.
        if (unlikely(m_n_buffers < count) && !m_b_degraded) {
            bool result = expand(std::max(m_min_expansion_count, count));
            m_b_degraded = !result;
            m_p_bpool_stat->n_buffer_pool_expands += !!result;
        }
        if (unlikely(m_n_buffers < count)) {
            __log_info_dbg("ERROR! not enough buffers in the pool (requested: %zu, "
                           "have: %zu, created: %zu, Buffer pool type: %s)",
                           count, m_n_buffers, m_n_buffers_created,
                           m_p_bpool_stat->is_rx ? "Rx" : "Tx");
            ++m_p_bpool_stat->n_buffer_pool_no_bufs;
            return false;
        }

        batch = detach_batches(count);
        m_n_buffers -= count;
        m_p_bpool_stat->n_buffer_pool_size -= count;
    }

    // Clear both links, initialize each descriptor and enqueue it in the same pass.
    while (batch) {
        mem_buf_desc_t *head = batch;
        batch = head->p_prev_desc;
        head->p_prev_desc = nullptr;
        while (head) {
            mem_buf_desc_t *next = head->p_next_desc;
            head->p_next_desc = nullptr;
            head->lkey = lkey;
            head->p_desc_owner = desc_owner;
            buffers.push_back(head);
            head = next;
        }
    }
    return true;
}

uint32_t buffer_pool::find_lkey_by_ib_ctx_thread_safe(ib_ctx_handler *p_ib_ctx_h)
{
    std::lock_guard<decltype(m_lock)> lock(m_lock);
    return m_allocator_data.find_lkey_by_ib_ctx(p_ib_ctx_h);
}

#if _BullseyeCoverage
#pragma BullseyeCoverage off
#endif

/*
 * this function is minimal C version of Floyd's cycle-finding algorithm
 * just for determining whether a circle exists or not.
 * Complexity is O(n)
 * see: http://en.wikipedia.org/wiki/Cycle_detection#Tortoise_and_hare
 */
using desc_link = mem_buf_desc_t *mem_buf_desc_t::*;

static bool isCircle(mem_buf_desc_t *pNode, desc_link link)
{
    if (!pNode) {
        return false;
    }

    mem_buf_desc_t *p1 = pNode;
    mem_buf_desc_t *p2 = pNode;

    while (p2->*link && (p2->*link)->*link) {
        p1 = p1->*link;
        p2 = (p2->*link)->*link;
        if (p1 == p2) {
            return true;
        }
    }
    return false;
}

typedef mem_buf_desc_t *Node;

// full version of Floyd's cycle-finding algorithm
// see: http://en.wikipedia.org/wiki/Cycle_detection#Tortoise_and_hare
static void Floyd_LogCircleInfo(Node x0, desc_link link)
{
    auto f = [link](Node node) { return node->*link; };

    // The main phase of the algorithm, finding a repetition x_mu = x_2mu
    // The hare moves twice as quickly as the tortoise
    Node tortoise = f(x0); // f(x0) is the element/node next to x0.
    Node hare = f(f(x0));
    while (tortoise != hare) {
        tortoise = f(tortoise);
        hare = f(f(hare));
    }

    // at this point tortoise position is equvi-distant from x0
    // and current hare position (which is the same as tortoise position).  This is
    // true because tortoise moved exactly half of the hare way.
    // so hare (set to tortoise-current position and move at tortoise speed) moving in
    // circle and tortoise (set to x0 ) moving towards circle, must meet at
    // current hare position (== current turtle position).  Realize that they move
    // in same speed, the first intersection will be the beginning of the circle.
    //

    // Find the position of the first repetition of length mu
    // The hare and tortoise move at the same speeds
    int mu = 0; // first index that starts the circle
    hare = tortoise;
    tortoise = x0;
    const int MAX_STEPS = 1 << 24; // = 16M
    while (tortoise != hare) {
        tortoise = f(tortoise);
        hare = f(hare);
        mu++;
        if (mu > MAX_STEPS) {
            break; // extra safety; not really needed
        }
    }

    // Find the length of the shortest cycle starting from x_mu
    // The hare moves while the tortoise stays still
    int lambda = 1; // circle length
    hare = f(tortoise);
    while (tortoise != hare) {
        hare = f(hare);
        lambda++;
        if (lambda > MAX_STEPS) {
            break; // extra safety; not really needed
        }
    }
    vlog_printf(VLOG_ERROR, "circle first index (mu) = %d, circle length (lambda) = %d\n", mu,
                lambda);
}

void buffer_pool::buffersPanic()
{
    // Check the batch heads first so that a cycle cannot trap the inner-list scan.
    auto report_cycle = [this](mem_buf_desc_t *head, desc_link link) {
        if (!isCircle(head, link)) {
            return false;
        }
        __log_info_err("Circle was found in buffer_pool");
        Floyd_LogCircleInfo(head, link);
        return true;
    };
    bool cycle = report_cycle(m_batches_head, &mem_buf_desc_t::p_prev_desc);
    for (mem_buf_desc_t *head = m_batches_head; head && !cycle; head = head->p_prev_desc) {
        cycle = report_cycle(head, &mem_buf_desc_t::p_next_desc);
    }
    if (!cycle && !report_cycle(m_partial_batch_head, &mem_buf_desc_t::p_next_desc)) {
        __log_info_info("no circle was found in buffer_pool");
    }

    // log backtrace
    const int MAX_BACKTRACE = 25;
    char **symbols;
    void *addresses[MAX_BACKTRACE];
    int count = backtrace(addresses, MAX_BACKTRACE);
    symbols = backtrace_symbols(addresses, count);
    for (int i = 0; i < count; ++i) {
        vlog_printf(VLOG_ERROR, "   %2d  %s\n", i, symbols[i]);
    }

    __log_info_panic("m_n_buffers(%lu) > m_n_buffers_created(%lu)", m_n_buffers,
                     m_n_buffers_created);
}

#if _BullseyeCoverage
#pragma BullseyeCoverage on
#endif

// Save the incoming link before cleanup reuses it for the pool.
inline void buffer_pool::put_chain(mem_buf_desc_t *head)
{
    while (head) {
        mem_buf_desc_t *next = head->p_next_desc;
        put_buffer_helper(head);
        head = next;
    }
}

inline void buffer_pool::put_buffers(mem_buf_desc_t *buff_list)
{
    __log_info_funcall("returning list, present %lu, created %lu", m_n_buffers,
                       m_n_buffers_created);
    put_chain(buff_list);

    if (unlikely(m_n_buffers > m_n_buffers_created)) {
        buffersPanic();
    }
}

inline void buffer_pool::put_buffers(mem_buf_desc_t **buff_vec, size_t count)
{
    __log_info_funcall("returning vector, present %zu, created %zu, returned %zu", m_n_buffers,
                       m_n_buffers_created, count);
    while (count-- > 0U) {
        put_buffer_helper(buff_vec[count]);
    }

    if (unlikely(m_n_buffers > m_n_buffers_created)) {
        buffersPanic();
    }
}

void buffer_pool::put_buffers_thread_safe(mem_buf_desc_t *buff_list)
{
    std::lock_guard<decltype(m_lock)> lock(m_lock);
    put_buffers(buff_list);
}

void buffer_pool::put_buffers_thread_safe(mem_buf_desc_t **buff_vec, size_t count)
{
    std::lock_guard<decltype(m_lock)> lock(m_lock);
    put_buffers(buff_vec, count);
}

// A queue entry can own a chain of descriptors. Return each chain once.
void buffer_pool::put_buffers(descq_t &buffers, size_t count)
{
    __log_info_funcall("returning %lu, present %lu, created %lu", count, m_n_buffers,
                       m_n_buffers_created);
    for (size_t amount = std::min(count, buffers.size()); amount > 0; --amount) {
        put_chain(buffers.get_and_pop_back());
    }

    if (unlikely(m_n_buffers > m_n_buffers_created)) {
        buffersPanic();
    }
}

void buffer_pool::put_buffers_thread_safe(descq_t *buffers, size_t count)
{
    std::lock_guard<decltype(m_lock)> lock(m_lock);
    put_buffers(*buffers, count);
}

// A clean cache entry must have released its references and completion callback.
inline void buffer_pool::assert_clean_buffer(const mem_buf_desc_t *buffer) const
{
    NOT_IN_USE(buffer);
    assert(buffer->p_next_desc == nullptr);
    assert(buffer->lwip_pbuf.ref == 0);
    assert(buffer->lwip_pbuf.flags == 0);
    assert(buffer->lwip_pbuf.desc.attr == PBUF_DESC_NONE);
    assert(buffer->m_flags == 0);
    assert(buffer->lwip_pbuf.type != PBUF_ZEROCOPY || this == g_buffer_pool_zc ||
           g_buffer_pool_zc == nullptr);
}

// Consume exactly one batch from the caller's cache. Check and link each descriptor as it leaves.
inline mem_buf_desc_t *buffer_pool::build_batch(descq_t &buffers) const
{
    mem_buf_desc_t *head = nullptr;
    size_t remaining = m_batch_size;
    do {
        mem_buf_desc_t *buffer = buffers.get_and_pop_back();
        // The caller checked the cache size. Never publish an incomplete batch.
        if (unlikely(!buffer)) {
            __log_info_panic("TX buffer cache is missing %zu descriptors from a batch of %zu",
                             remaining, m_batch_size);
        }
        assert_clean_buffer(buffer);
        buffer->p_prev_desc = nullptr;
        buffer->p_next_desc = head;
        head = buffer;
    } while (--remaining);
    return head;
}

// The caller exclusively owns a ring cache of clean, unreferenced descriptors.
// Build complete batches in one pass. Publish them with one splice under the lock.
size_t buffer_pool::put_clean_buffers_thread_safe(descq_t &buffers, size_t count)
{
    assert(m_p_bpool_stat->is_tx);
    const size_t amount = round_down_to_batch(std::min(count, buffers.size()), m_batch_mask);
    if (!amount) {
        return 0;
    }

    mem_buf_desc_t *last = build_batch(buffers);
    mem_buf_desc_t *first = last;
    for (size_t offset = m_batch_size; offset < amount; offset += m_batch_size) {
        mem_buf_desc_t *batch = build_batch(buffers);
        batch->p_prev_desc = first;
        first = batch;
    }

    std::lock_guard<decltype(m_lock)> lock(m_lock);
    prepend_batches(first, last);
    m_n_buffers += amount;
    m_p_bpool_stat->n_buffer_pool_size += amount;
    if (unlikely(m_n_buffers > m_n_buffers_created)) {
        buffersPanic();
    }
    return amount;
}

// At teardown, the caller must give up every descriptor. Only the remaining
// entries go through the individual return path.
void buffer_pool::drain_clean_buffers_thread_safe(descq_t &buffers)
{
    put_clean_buffers_thread_safe(buffers, buffers.size());
    if (!buffers.empty()) {
        put_buffers_thread_safe(&buffers, buffers.size());
    }
}

void buffer_pool::put_buffers_after_deref_thread_safe(descq_t *buffers)
{
    std::lock_guard<decltype(m_lock)> lock(m_lock);
    while (!buffers->empty()) {
        mem_buf_desc_t *list = buffers->get_and_pop_front();
        if (likely(list) && list->dec_ref_count() <= 1 && (list->lwip_pbuf.ref-- <= 1)) {
            put_buffers(list);
        }
    }
}

void buffer_pool::put_buffer_after_deref_thread_safe(mem_buf_desc_t *buff)
{
    if (buff->dec_ref_count() <= 1 && (buff->lwip_pbuf.ref-- <= 1)) {
        std::lock_guard<decltype(m_lock)> lock(m_lock);
        put_buffers(buff);
    }
}

size_t buffer_pool::get_free_count()
{
    return m_n_buffers;
}
