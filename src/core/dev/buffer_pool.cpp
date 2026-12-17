/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include <mutex>
#include "buffer_pool.h"

#include <stdlib.h>

#include "utils/bullseye.h"
#include "vlogger/vlogger.h"
#include "util/sys_vars.h"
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

// Clean and publish one descriptor, updating the free count and TX/ZC batch index.
// Caller holds m_lock, except during construction before the pool is published.
// Generic returns and expansion use this helper, so they preserve the same list
// layout as clean cache returns. RX keeps its existing prepend behavior.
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

    buff->p_next_desc = m_batch_size ? nullptr : m_p_head;
    assert(buff->lwip_pbuf.type != PBUF_ZEROCOPY || this == g_buffer_pool_zc ||
           g_buffer_pool_zc == NULL);
    free_lwip_pbuf(&buff->lwip_pbuf);
    if (m_batch_size) {
        // Extend the short suffix without disturbing any indexed batch.
        if (m_remainder.tail) {
            m_remainder.tail->p_next_desc = buff;
        } else {
            if (m_batches.empty()) {
                m_p_head = buff;
            } else {
                m_batches.back().tail->p_next_desc = buff;
            }
            m_remainder.head = buff;
        }
        m_remainder.tail = buff;
        // The count still excludes buff. Promote the suffix exactly when it fills B.
        if (m_n_buffers % m_batch_size == m_batch_size - 1) {
            assert(m_batches.size() < m_batches.capacity());
            m_batches.push_back(m_remainder);
            m_remainder = {};
        }
    } else {
        m_p_head = buff;
    }
    m_n_buffers++;
    m_p_bpool_stat->n_buffer_pool_size++;
}

// Allocate at least the requested buffers; heap allocation may round the count up.
// Under m_lock (or unpublished construction), reserve the index for the new total
// ownership before constructing/publishing descriptors. Failure publishes none.
// This is the only path that may grow the TX/ZC batch vector's capacity.
bool buffer_pool::expand(size_t count)
{
    mem_buf_desc_t *desc;
    size_t size = m_buf_size * count;
    uint8_t *data_ptr = nullptr;
    uint8_t *desc_ptr;

    __log_info_dbg("Expanding %s%s pool", m_buf_size ? "" : "zcopy ",
                   m_p_bpool_stat->is_rx ? "Rx" : "Tx");

    if (size && m_buf_size) {
        data_ptr = (uint8_t *)m_allocator_data.alloc(size);
        if (!data_ptr) {
            return false;
        }
        // Allocator can allocate more than requested.
        count = size / m_buf_size;
    }

    size = count * sizeof(mem_buf_desc_t);
    desc_ptr = (uint8_t *)m_allocator_metadata.alloc(size);
    if (!desc_ptr) {
        return false;
    }
    if (!data_ptr) {
        // Utilize all allocated memory for zerocopy descriptors.
        count = size / sizeof(mem_buf_desc_t);
    }

    if (m_batch_size) {
        // Reserve for every buffer the pool owns, including those currently in
        // rings. Returns must never reallocate the index while holding m_lock.
        if (count > SIZE_MAX - m_n_buffers_created ||
            (m_n_buffers_created + count) / m_batch_size > m_batches.max_size()) {
            return false;
        }
        try {
            m_batches.reserve((m_n_buffers_created + count) / m_batch_size);
        } catch (const std::bad_alloc &) {
            return false;
        }
    }

    // The ordinary insertion helper also forms batches from newly allocated buffers,
    // including any partial remainder left by earlier returns or expansion.
    for (size_t i = 0; i < count; ++i) {
        pbuf_type type = (m_buf_size == 0 && m_p_bpool_stat->is_tx) ? PBUF_ZEROCOPY : PBUF_RAM;
        desc = new (desc_ptr) mem_buf_desc_t(data_ptr, m_buf_size, type);
        put_buffer_helper(desc);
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
// TX and zero-copy pools use the configured batch size. RX pools disable indexing.
// The caller cannot access the pool during construction. Expansion needs no lock.
// The zero-copy pool starts empty and expands on its first buffer request.
buffer_pool::buffer_pool(buffer_pool_type type, size_t buf_size,
                         const xlio_allocator_heap &data_allocator,
                         const xlio_allocator_heap &metadata_allocator)
    : m_lock("buffer_pool")
    , m_buf_size((buf_size + MCE_ALIGNMENT) & (~MCE_ALIGNMENT))
    , m_n_buffers(0)
    , m_n_buffers_created(0)
    , m_p_head(nullptr)
    , m_batch_size(type == BUFFER_POOL_TX ? safe_mce_sys().ring_tx_bufs_compensate : 0)
    , m_b_degraded(false)
    , m_allocator_data(data_allocator)
    , m_allocator_metadata(metadata_allocator)
{
    size_t initial_pool_size;

    m_p_bpool_stat = &m_bpool_stat_static;
    memset(m_p_bpool_stat, 0, sizeof(*m_p_bpool_stat));
    m_p_bpool_stat->is_rx = type == BUFFER_POOL_RX;
    m_p_bpool_stat->is_tx = type == BUFFER_POOL_TX;

    if (type == BUFFER_POOL_RX) {
        m_compensation_level =
            buf_size ? safe_mce_sys().rx_num_wr : safe_mce_sys().strq_strides_compensation_level;
        initial_pool_size = m_compensation_level * 2;
    } else {
        // Allow to create 1024 connections with a batch.
        m_compensation_level = safe_mce_sys().tx_bufs_batch_tcp * 1024;
        initial_pool_size = buf_size ? m_compensation_level : 0;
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

// Fetch an entire refill or leave pDeque unchanged. TX/ZC rounds up to full batches,
// detaches a suffix of indexed batches under m_lock, then initializes descriptors
// after unlocking. RX keeps exact counts and its locked list walk. The caller must
// exclusively own pDeque throughout; its size delta is the actual refill count.
bool buffer_pool::get_buffers_thread_safe(descq_t &pDeque, ring_slave *desc_owner, size_t count,
                                          uint32_t lkey)
{
    // Acquire the lock explicitly for Coverity. Constructor acquisition causes
    // a false warning about uninitialized unique_lock state at unlock().
    std::unique_lock<decltype(m_lock)> lock(m_lock, std::defer_lock);
    lock.lock();

    mem_buf_desc_t *head;

    if (m_batch_size) {
        const size_t remainder = count % m_batch_size;
        const size_t extra = remainder ? m_batch_size - remainder : 0U;
        // TX callers account for fetched buffers with uint32_t counters.
        // Check count before subtraction, including requests that need no rounding.
        if (count > UINT32_MAX || extra > UINT32_MAX - static_cast<uint32_t>(count)) {
            m_p_bpool_stat->n_buffer_pool_no_bufs++;
            return false;
        }
        count += extra;
    }

    __log_info_funcall("requested %lu, present %lu, created %lu", count, m_n_buffers,
                       m_n_buffers_created);

    // Test the rounded count: the short remainder stays in the global pool.
    // Expansion, when needed, still runs under m_lock.
    if (unlikely(m_n_buffers < count) && !m_b_degraded) {
        bool result = expand(std::max<size_t>(m_compensation_level, count));
        m_b_degraded = !result;
        m_p_bpool_stat->n_buffer_pool_expands += !!result;
    }
    if (unlikely(m_n_buffers < count)) {
        __log_info_dbg("ERROR! not enough buffers in the pool (requested: %zu, "
                       "have: %zu, created: %zu, Buffer pool type: %s)",
                       count, m_n_buffers, m_n_buffers_created,
                       m_p_bpool_stat->is_rx ? "Rx" : "Tx");
        m_p_bpool_stat->n_buffer_pool_no_bufs++;
        return false;
    }

    if (m_batch_size && count) {
        // The index gives both endpoints without traversing descriptors. Detach the
        // newest full batches and reconnect the retained prefix to the remainder.
        const size_t remaining_batches = m_batches.size() - count / m_batch_size;
        head = m_batches[remaining_batches].head;
        m_batches.back().tail->p_next_desc = nullptr;
        m_batches.resize(remaining_batches); // Retain capacity for subsequent returns.
        if (m_batches.empty()) {
            m_p_head = m_remainder.head;
        } else {
            m_batches.back().tail->p_next_desc = m_remainder.head;
        }
    } else {
        head = m_p_head;
    }
    // Account for the refill before releasing the global lock.
    m_n_buffers -= count;
    m_p_bpool_stat->n_buffer_pool_size -= count;
    if (m_batch_size) {
        lock.unlock();
    }

    // TX buffers are detached as complete batches; their initialization needs
    // only the caller's cache lock. RX retains the existing locked list walk.
    for (size_t i = 0; i < count; ++i) {
        mem_buf_desc_t *next = head->p_next_desc;
        if (!m_batch_size) {
            m_p_head = next;
        }
        head->p_next_desc = nullptr;

        // Init
        head->lkey = lkey;
        head->p_desc_owner = desc_owner;

        // Push to queue
        pDeque.push_back(head);
        head = next;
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
bool isCircle(mem_buf_desc_t *pNode)
{
    if (!pNode) {
        return false;
    }

    mem_buf_desc_t *p1 = pNode;
    mem_buf_desc_t *p2 = pNode;

    while (p2->p_next_desc && p2->p_next_desc->p_next_desc) {
        p1 = p1->p_next_desc;
        p2 = p2->p_next_desc->p_next_desc;
        if (p1 == p2) {
            return true;
        }
    }
    return false;
}

typedef mem_buf_desc_t *Node;

static inline Node f(Node x)
{
    // NOTE: after we determined we have a circle, no need to check for nullity
    return x->p_next_desc;
}

// full version of Floyd's cycle-finding algorithm
// see: http://en.wikipedia.org/wiki/Cycle_detection#Tortoise_and_hare
void Floyd_LogCircleInfo(Node x0)
{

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
    if (isCircle(m_p_head)) {
        __log_info_err("Circle was found in buffer_pool");

        // print mu & lambda of circle
        Floyd_LogCircleInfo(m_p_head);
    } else {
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

inline void buffer_pool::put_buffers(mem_buf_desc_t *buff_list)
{
    mem_buf_desc_t *next;
    __log_info_funcall("returning list, present %lu, created %lu", m_n_buffers,
                       m_n_buffers_created);
    while (buff_list) {
        next = buff_list->p_next_desc;
        put_buffer_helper(buff_list);
        buff_list = next;
    }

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

void buffer_pool::put_buffers(descq_t *buffers, size_t count)
{
    mem_buf_desc_t *buff_list, *next;
    __log_info_funcall("returning %lu, present %lu, created %lu", count, m_n_buffers,
                       m_n_buffers_created);
    for (size_t amount = std::min(count, buffers->size()); amount > 0; amount--) {
        buff_list = buffers->get_and_pop_back();
        while (buff_list) {
            next = buff_list->p_next_desc;
            put_buffer_helper(buff_list);
            buff_list = next;
        }
    }

    if (unlikely(m_n_buffers > m_n_buffers_created)) {
        buffersPanic();
    }
}

void buffer_pool::put_buffers_thread_safe(descq_t *buffers, size_t count)
{
    std::lock_guard<decltype(m_lock)> lock(m_lock);
    put_buffers(buffers, count);
}

// 'buffers' must contain only clean, unreferenced buffers, such as those in a ring's
// free TX/ZC cache. References and callbacks have already been handled, flags are
// cleared, and each entry has p_next_desc == nullptr. The caller exclusively owns
// 'buffers' throughout. Prepare full batches and an indexed remainder in one pass
// outside m_lock. Under m_lock, insert O(K) batch metadata and merge remainders in O(1).
// The normal path performs no cleanup; allocation failure falls back to generic
// locked insertion, whose cleanup is a no-op for these already-clean descriptors.
void buffer_pool::put_clean_buffers_thread_safe(descq_t *buffers, size_t count,
                                                return_workspace &workspace)
{
    assert(m_batch_size);
    const size_t amount = std::min(count, buffers->size());
    if (!amount) {
        return;
    }

    auto &batches = workspace.batches;
    auto &remainder = workspace.remainder;
    try {
        // Grow the workspace if needed before removing buffers or taking m_lock.
        batches.resize(amount / m_batch_size);
        remainder.resize(amount % m_batch_size);
    } catch (const std::bad_alloc &) {
        // Preserve ownership/accounting even if temporary metadata allocation
        // fails. The generic return maintains the same index, one buffer at a time.
        put_buffers_thread_safe(buffers, amount);
        return;
    }

    const size_t full_count = amount - remainder.size();
    mem_buf_desc_t *tail = nullptr;

    // Build one chain of full batches followed by the incoming remainder, recording
    // boundaries as we go. The caller protects the cache; pop resets buffer_node.
    for (size_t i = 0; i < amount; ++i) {
        mem_buf_desc_t *buff = buffers->get_and_pop_back();
        assert(buff->p_next_desc == nullptr);
        assert(buff->lwip_pbuf.ref == 0);
        assert(buff->lwip_pbuf.flags == 0);
        assert(buff->lwip_pbuf.desc.attr == PBUF_DESC_NONE);
        assert(buff->m_flags == 0);
        assert(buff->lwip_pbuf.type != PBUF_ZEROCOPY || this == g_buffer_pool_zc ||
               g_buffer_pool_zc == nullptr);

        if (tail) {
            tail->p_next_desc = buff;
        }
        tail = buff;
        if (i < full_count) {
            buffer_batch &batch = batches[i / m_batch_size];
            if (i % m_batch_size == 0) {
                batch.head = buff;
            }
            batch.tail = buff;
        } else {
            // Needed to split two merged remainders in O(1) under m_lock.
            remainder[i - full_count] = buff;
        }
    }

    std::lock_guard<decltype(m_lock)> lock(m_lock);
    __log_info_funcall("returning %zu cached buffers, present %zu, created %zu", amount,
                       m_n_buffers, m_n_buffers_created);
    assert(m_batches.capacity() >= (m_n_buffers + amount) / m_batch_size);
    if (!batches.empty()) {
        // Insert the incoming full batches between the old full-batch prefix and
        // the old remainder, keeping the vector in the same order as the list.
        if (m_batches.empty()) {
            m_p_head = batches.front().head;
        } else {
            m_batches.back().tail->p_next_desc = batches.front().head;
        }
        batches.back().tail->p_next_desc = m_remainder.head;
        m_batches.insert(m_batches.end(), batches.begin(), batches.end());
    }

    if (!remainder.empty()) {
        // Append the incoming short suffix to the old one using their endpoints.
        // The old count is still available because m_n_buffers has not changed yet.
        const size_t old_remainder_count = m_n_buffers % m_batch_size;
        if (m_remainder.tail) {
            m_remainder.tail->p_next_desc = remainder.front();
        } else {
            if (m_batches.empty()) {
                m_p_head = remainder.front();
            } else {
                m_batches.back().tail->p_next_desc = remainder.front();
            }
            m_remainder.head = remainder.front();
        }
        m_remainder.tail = remainder.back();

        if (old_remainder_count + remainder.size() >= m_batch_size) {
            // Each remainder is shorter than B, so their sum forms at most one
            // full batch. Its last buffer is incoming[B - old_count - 1]; the
            // recorded pointers locate the split without walking either remainder.
            buffer_batch batch;
            batch.head = m_remainder.head;
            batch.tail = remainder[m_batch_size - old_remainder_count - 1];
            m_batches.push_back(batch);
            m_remainder.head = batch.tail->p_next_desc;
            if (!m_remainder.head) {
                m_remainder.tail = nullptr;
            }
        }
    }
    m_n_buffers += amount;
    m_p_bpool_stat->n_buffer_pool_size += amount;
    assert(m_batches.size() == m_n_buffers / m_batch_size);

    if (unlikely(m_n_buffers > m_n_buffers_created)) {
        buffersPanic();
    }
}

void buffer_pool::put_buffers_after_deref_thread_safe(descq_t *pDeque)
{
    std::lock_guard<decltype(m_lock)> lock(m_lock);
    while (!pDeque->empty()) {
        mem_buf_desc_t *list = pDeque->get_and_pop_front();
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
