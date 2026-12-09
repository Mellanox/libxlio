/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "xlio_heap_test.h"
#include "core/dev/buffer_pool.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

// Use real heaps, descriptors, and cache queues. The fixture observes the pool
// only when all workers have stopped. Each worker has exclusive cache ownership.
class buffer_pool_test : public xlio_heap_test {
protected:
    // Control failures and count backing-allocation attempts for each heap.
    struct allocation_control {
        // Refuse new payload backing-memory requests when this flag is true.
        bool fail_data = false;
        // Refuse new descriptor backing-memory requests when this flag is true.
        bool fail_metadata = false;
        // Count payload backing-allocation attempts, including failures.
        size_t data_requests = 0;
        // Count descriptor backing-allocation attempts, including failures.
        size_t metadata_requests = 0;
    };

    // Observe the public reference interface without a memory-registration backend.
    class attachment : public mem_desc {
    public:
        // Add one reference to the attached memory.
        void get() override { ++references; }
        // Release one reference and record the call without deleting this object.
        void put() override
        {
            --references;
            ++releases;
        }
        // Start with one reference for the descriptor that attaches this object.
        size_t references = 1;
        // Count put() calls to detect duplicate releases.
        size_t releases = 0;
    };

    // Initialize the heap fixture. Save configuration and global pool pointers
    // before selecting small pool sizes for the tests.
    void SetUp() override;

    // Destroy the pool before finalizing its heaps. Restore the saved configuration
    // and global pool pointers.
    void TearDown() override;

    // Access the shared state that the C-style allocation callbacks use.
    static allocation_control &control();

    // Count a payload backing-allocation attempt. Allocate real memory or fail
    // as requested by fail_data.
    static void *allocate_data(size_t size);

    // Count a descriptor backing-allocation attempt. Allocate real memory or fail
    // as requested by fail_metadata.
    static void *allocate_metadata(size_t size);

    // Increment the completion counter that buffer->tx.zc.ctx points to.
    static void complete_buffer(mem_buf_desc_t *buffer);

    // Copy descriptor pointers in queue order without changing queue membership.
    static std::vector<mem_buf_desc_t *> entries(const descq_t &queue);

    // Replace the current pool with the requested pool type and sizes.
    // Use separate ordinary heaps for payload memory and descriptors.
    void create_pool(buffer_pool_type type = BUFFER_POOL_TX, size_t payload = 128,
                     size_t batch_size = 7);

    // Return all tracked borrowed descriptors and delete the pool.
    // The heap registry retains the backing memory.
    void release_pool();

    // Check free-list structure, batch boundaries, counters, and descriptor ownership.
    // Call only when no worker can change the pool or the queues.
    void check_invariant();

    // Move every descriptor into held through the public fetch and return APIs.
    void drain_to_held();

    // Copy the global free-list pointers in list order. Report a cycle if one exists.
    std::vector<mem_buf_desc_t *> free_list();

    // Get the number of batch records the index can store without reallocation.
    size_t index_capacity() const;

    // Get the batch-index storage address to detect reallocation across operations.
    const void *index_storage() const;

    // Report whether an allocation failure disabled further pool expansion.
    bool degraded() const;

    // Own the pool under test. The separate heap registry owns its backing memory.
    std::unique_ptr<buffer_pool> pool;

    // Model a ring cache with the same queue type that production rings use.
    descq_t cache;

    // Reuse return metadata across operations on the fixture caches.
    buffer_pool::return_workspace workspace;

    // Keep borrowed descriptors outside the pool to control its free count.
    descq_t held;

    // Track borrowed descriptors with no cache membership. Generic return tests
    // use these descriptors as linked lists or pointer vectors.
    std::vector<mem_buf_desc_t *> loose;

    // Count completion callbacks to detect duplicate buffer cleanup.
    size_t completions = 0;

    // Observe attached-memory releases. Keep this object alive through pool teardown.
    attachment attached_memory;

private:
    // Save tx_bufs_batch_tcp for restoration after the test.
    uint32_t m_tx_batch;

    // Save ring_tx_bufs_compensate for restoration after the test.
    uint32_t m_refill_batch;

    // Save rx_num_wr for restoration after the test.
    uint32_t m_rx_wr;

    // Save strq_strides_compensation_level for restoration after the test.
    uint32_t m_stride_compensation;

    // Save global pointers in this order: RX alias, RX stride, RX RWQE, TX, zero-copy.
    // Restore them before the fixture releases its heaps.
    std::array<buffer_pool *, 5> m_saved_pools;

    // Record every descriptor seen in the current pool. Detect descriptors that
    // later operations lose or replace without a corresponding pool expansion.
    std::unordered_set<mem_buf_desc_t *> m_known;
};

void buffer_pool_test::SetUp()
{
    xlio_heap_test::SetUp();
    auto &config = mce_sys_var::safe_instance_non_const();
    m_tx_batch = config.tx_bufs_batch_tcp;
    m_refill_batch = config.ring_tx_bufs_compensate;
    m_rx_wr = config.rx_num_wr;
    m_stride_compensation = config.strq_strides_compensation_level;
    config.tx_bufs_batch_tcp = 1;
    config.rx_num_wr = 8;
    config.strq_strides_compensation_level = 8;
    m_saved_pools = {{g_buffer_pool_rx_ptr, g_buffer_pool_rx_stride, g_buffer_pool_rx_rwqe,
                      g_buffer_pool_tx, g_buffer_pool_zc}};
    g_buffer_pool_rx_ptr = nullptr;
    g_buffer_pool_rx_stride = nullptr;
    g_buffer_pool_rx_rwqe = nullptr;
    g_buffer_pool_tx = nullptr;
    g_buffer_pool_zc = nullptr;
    control() = {};
}

void buffer_pool_test::TearDown()
{
    release_pool();
    g_buffer_pool_rx_ptr = m_saved_pools[0];
    g_buffer_pool_rx_stride = m_saved_pools[1];
    g_buffer_pool_rx_rwqe = m_saved_pools[2];
    g_buffer_pool_tx = m_saved_pools[3];
    g_buffer_pool_zc = m_saved_pools[4];
    auto &config = mce_sys_var::safe_instance_non_const();
    config.tx_bufs_batch_tcp = m_tx_batch;
    config.ring_tx_bufs_compensate = m_refill_batch;
    config.rx_num_wr = m_rx_wr;
    config.strq_strides_compensation_level = m_stride_compensation;
    xlio_heap_test::TearDown();
}

buffer_pool_test::allocation_control &buffer_pool_test::control()
{
    static allocation_control value;
    return value;
}

void *buffer_pool_test::allocate_data(size_t size)
{
    ++control().data_requests;
    return control().fail_data ? nullptr : allocate_memory(size);
}

void *buffer_pool_test::allocate_metadata(size_t size)
{
    ++control().metadata_requests;
    return control().fail_metadata ? nullptr : allocate_memory(size);
}

void buffer_pool_test::complete_buffer(mem_buf_desc_t *buffer)
{
    ++*static_cast<size_t *>(buffer->tx.zc.ctx);
}

std::vector<mem_buf_desc_t *> buffer_pool_test::entries(const descq_t &queue)
{
    std::vector<mem_buf_desc_t *> result;
    for (auto *buffer = queue.front(); buffer; buffer = queue.next(buffer)) {
        result.push_back(buffer);
    }
    return result;
}

// Create the payload handle first. Different callbacks give the two heaps
// independent allocation-failure controls. Both heaps use ordinary memory.
void buffer_pool_test::create_pool(buffer_pool_type type, size_t payload, size_t batch_size)
{
    release_pool();
    mce_sys_var::safe_instance_non_const().ring_tx_bufs_compensate = batch_size;
    xlio_allocator_heap data_allocator(allocate_data, free_memory);
    xlio_allocator_heap metadata_allocator(allocate_metadata, free_memory);
    pool.reset(new buffer_pool(type, payload, data_allocator, metadata_allocator));
    if (type == BUFFER_POOL_TX) {
        (payload ? g_buffer_pool_tx : g_buffer_pool_zc) = pool.get();
    } else {
        (payload ? g_buffer_pool_rx_rwqe : g_buffer_pool_rx_stride) = pool.get();
        g_buffer_pool_rx_ptr = pool.get();
    }
    check_invariant();
}

// Return every descriptor before deleting the pool. Heap finalization follows
// pool destruction in TearDown. All queues must be empty before finalization.
void buffer_pool_test::release_pool()
{
    if (pool) {
        pool->put_buffers_thread_safe(&cache, cache.size());
        pool->put_buffers_thread_safe(&held, held.size());
        for (auto *buffer : loose) {
            buffer->p_next_desc = nullptr;
            pool->put_buffers_thread_safe(buffer);
        }
        loose.clear();
        check_invariant();
        EXPECT_EQ(pool->get_stats()->n_buffer_pool_created, pool->get_free_count());
        pool.reset();
    }
    g_buffer_pool_rx_ptr = nullptr;
    g_buffer_pool_rx_stride = nullptr;
    g_buffer_pool_rx_rwqe = nullptr;
    g_buffer_pool_tx = nullptr;
    g_buffer_pool_zc = nullptr;
    m_known.clear();
}

std::vector<mem_buf_desc_t *> buffer_pool_test::free_list()
{
    std::vector<mem_buf_desc_t *> result;
    std::unordered_set<mem_buf_desc_t *> seen;
    for (auto *buffer = pool->m_p_head; buffer; buffer = buffer->p_next_desc) {
        if (!seen.insert(buffer).second) {
            ADD_FAILURE() << "Cycle in the free list";
            break;
        }
        result.push_back(buffer);
    }
    return result;
}

// Check the complete free list against the index and the ownership ledger.
// GTest subclasses call this helper through the fixture's friendship.
void buffer_pool_test::check_invariant()
{
    const auto available = free_list();
    ASSERT_EQ(pool->m_n_buffers, available.size());
    EXPECT_EQ(available.size(), pool->get_stats()->n_buffer_pool_size);
    EXPECT_EQ(pool->m_n_buffers_created, pool->get_stats()->n_buffer_pool_created);
    std::unordered_set<mem_buf_desc_t *> seen;
    for (auto *buffer : available) {
        ASSERT_TRUE(seen.insert(buffer).second);
        EXPECT_FALSE(buffer->buffer_node.is_list_member());
        EXPECT_EQ(0U, buffer->lwip_pbuf.ref);
        EXPECT_EQ(0U, buffer->lwip_pbuf.flags);
        EXPECT_EQ(PBUF_DESC_NONE, buffer->lwip_pbuf.desc.attr);
        EXPECT_EQ(0, buffer->m_flags);
    }
    for (auto *queue : {&cache, &held}) {
        for (auto *head : entries(*queue)) {
            EXPECT_TRUE(head->buffer_node.is_list_member());
            for (auto *buffer = head; buffer; buffer = buffer->p_next_desc) {
                ASSERT_TRUE(seen.insert(buffer).second) << "Duplicate descriptor ownership";
            }
        }
    }
    for (auto *buffer : loose) {
        ASSERT_TRUE(seen.insert(buffer).second) << "Duplicate detached descriptor";
        EXPECT_FALSE(buffer->buffer_node.is_list_member());
    }
    EXPECT_EQ(pool->m_n_buffers_created, seen.size());
    m_known.insert(seen.begin(), seen.end());
    EXPECT_EQ(pool->m_n_buffers_created, m_known.size());
    EXPECT_EQ(m_known, seen);

    const size_t batch = pool->m_batch_size;
    if (!batch) {
        EXPECT_TRUE(pool->m_batches.empty());
        EXPECT_EQ(nullptr, pool->m_remainder.head);
        EXPECT_EQ(nullptr, pool->m_remainder.tail);
        return;
    }
    ASSERT_EQ(available.size() / batch, pool->m_batches.size());
    EXPECT_GE(pool->m_batches.capacity(), pool->m_n_buffers_created / batch);
    for (size_t i = 0; i < pool->m_batches.size(); ++i) {
        EXPECT_EQ(available[i * batch], pool->m_batches[i].head);
        EXPECT_EQ(available[(i + 1U) * batch - 1U], pool->m_batches[i].tail);
    }
    if (available.size() % batch) {
        EXPECT_EQ(available[available.size() / batch * batch], pool->m_remainder.head);
        EXPECT_EQ(available.back(), pool->m_remainder.tail);
        EXPECT_EQ(nullptr, pool->m_remainder.tail->p_next_desc);
    } else {
        EXPECT_EQ(nullptr, pool->m_remainder.head);
        EXPECT_EQ(nullptr, pool->m_remainder.tail);
    }
}

// Transfer all descriptors to held through public APIs. Complete a short global
// remainder with borrowed buffers, then fetch that full batch too.
void buffer_pool_test::drain_to_held()
{
    const size_t batch = pool->m_batch_size;
    ASSERT_GT(batch, 0U);
    pool->put_clean_buffers_thread_safe(&cache, cache.size(), workspace);
    const size_t full = pool->get_free_count() / batch * batch;
    ASSERT_TRUE(pool->get_buffers_thread_safe(held, nullptr, full, 0));
    if (pool->get_free_count()) {
        const size_t needed = batch - pool->get_free_count();
        ASSERT_GE(held.size(), needed);
        pool->put_clean_buffers_thread_safe(&held, needed, workspace);
        ASSERT_TRUE(pool->get_buffers_thread_safe(held, nullptr, batch, 0));
    }
    ASSERT_EQ(0U, pool->get_free_count());
    check_invariant();
}

size_t buffer_pool_test::index_capacity() const
{
    return pool->m_batches.capacity();
}

const void *buffer_pool_test::index_storage() const
{
    return pool->m_batches.data();
}

bool buffer_pool_test::degraded() const
{
    return pool->m_b_degraded;
}

TEST_F(buffer_pool_test, zero_copy_pool_starts_empty_and_expands_on_fetch)
{
    // Check that construction creates no zero-copy descriptors.
    create_pool(BUFFER_POOL_TX, 0);
    EXPECT_EQ(0U, pool->get_free_count());
    EXPECT_EQ(0U, pool->get_stats()->n_buffer_pool_created);

    // Request one descriptor. The first fetch must expand the pool and return
    // a complete batch of seven descriptors with no payload memory.
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 1, 42));
    EXPECT_EQ(7U, cache.size());
    EXPECT_EQ(1U, pool->get_stats()->n_buffer_pool_expands);
    for (auto *buffer : entries(cache)) {
        EXPECT_EQ(nullptr, buffer->p_buffer);
        EXPECT_EQ(0U, buffer->sz_buffer);
        EXPECT_EQ(PBUF_ZEROCOPY, buffer->lwip_pbuf.type);
    }
    check_invariant();

    // Return the clean cache and check the global list and batch index again.
    pool->put_clean_buffers_thread_safe(&cache, cache.size(), workspace);
    check_invariant();
}

TEST_F(buffer_pool_test, tx_fetch_rounds_requests_to_complete_batches)
{
    // Test small batch sizes and the production default. Include empty requests
    // and requests below, at, and above a batch boundary.
    for (size_t batch : {1U, 7U, MCE_DEFAULT_RING_TX_BUFS_COMPENSATE}) {
        SCOPED_TRACE(batch);
        create_pool(BUFFER_POOL_TX, 128, batch);
        for (size_t count : {size_t {0}, size_t {1}, batch - 1U, batch, batch + 1U, batch * 3U}) {
            SCOPED_TRACE(count);
            const size_t before = pool->get_free_count();
            const size_t expected = (count + batch - 1U) / batch * batch;
            ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, count, 123));
            ASSERT_EQ(expected, cache.size());
            EXPECT_EQ(before - expected, pool->get_free_count());

            // Check that fetch detaches each descriptor and initializes its owner
            // and lkey. Payload descriptors must retain their allocated memory.
            for (auto *buffer : entries(cache)) {
                EXPECT_EQ(nullptr, buffer->p_next_desc);
                EXPECT_EQ(nullptr, buffer->p_desc_owner);
                EXPECT_EQ(123U, buffer->lkey);
                EXPECT_EQ(PBUF_RAM, buffer->lwip_pbuf.type);
                EXPECT_NE(nullptr, buffer->p_buffer);
                EXPECT_GE(buffer->sz_buffer, 128U);
            }
            check_invariant();

            // Restore all buffers before the next request size.
            pool->put_clean_buffers_thread_safe(&cache, cache.size(), workspace);
            check_invariant();
        }
    }
}

TEST_F(buffer_pool_test, tx_fetch_rejects_counts_that_exceed_ring_accounting)
{
    const size_t max_count = UINT32_MAX;
    for (size_t batch : {1U, 7U, MCE_DEFAULT_RING_TX_BUFS_COMPENSATE}) {
        SCOPED_TRACE(batch);
        create_pool(BUFFER_POOL_TX, 128, batch);
        ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, batch, 123));
        const auto borrowed = entries(cache);
        const auto available = free_list();

        // Reject aligned and unaligned oversized requests before pool expansion.
        // Allocation failures protect the test from large backing allocations.
        control().fail_data = true;
        control().fail_metadata = true;
        std::vector<size_t> requests = {max_count + 1U, max_count + batch, SIZE_MAX};
        if (batch > 1U) {
            // This count fits before rounding, but its complete batches do not.
            requests.push_back(max_count);
        }
        for (size_t count : requests) {
            SCOPED_TRACE(count);
            const auto stats = *pool->get_stats();
            const size_t data_requests = control().data_requests;
            const size_t metadata_requests = control().metadata_requests;
            EXPECT_FALSE(pool->get_buffers_thread_safe(cache, nullptr, count, 456));
            EXPECT_FALSE(degraded());
            EXPECT_EQ(data_requests, control().data_requests);
            EXPECT_EQ(metadata_requests, control().metadata_requests);
            EXPECT_EQ(stats.n_buffer_pool_no_bufs + 1U, pool->get_stats()->n_buffer_pool_no_bufs);
            EXPECT_EQ(stats.n_buffer_pool_expands, pool->get_stats()->n_buffer_pool_expands);
            EXPECT_EQ(borrowed, entries(cache));
            EXPECT_EQ(available, free_list());
            check_invariant();
        }

        // A rejected request must leave the pool usable for an ordinary refill.
        control().fail_data = false;
        control().fail_metadata = false;
        ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, batch, 123));
        check_invariant();
    }
}

TEST_F(buffer_pool_test, rx_fetch_uses_exact_counts_and_no_batch_index)
{
    // Check exact RX counts across the configured TX batch boundary of seven.
    // The invariant check also requires an empty RX batch index.
    create_pool(BUFFER_POOL_RX);
    for (size_t count : {0U, 1U, 6U, 7U, 8U, 21U}) {
        ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, count, 321));
        ASSERT_EQ(count, cache.size());
        check_invariant();

        // Use the generic return path for RX and check the restored pool.
        pool->put_buffers_thread_safe(&cache, count);
        check_invariant();
    }
}

TEST_F(buffer_pool_test, rx_strides_return_the_backing_buffer_after_the_last_reference)
{
    // Create separate pools for stride descriptors and their backing RWQE buffers.
    create_pool(BUFFER_POOL_RX, 0);
    xlio_allocator_heap data_allocator(allocate_data, free_memory);
    xlio_allocator_heap metadata_allocator(allocate_metadata, free_memory);
    buffer_pool rwqe_pool(BUFFER_POOL_RX, 128, data_allocator, metadata_allocator);
    descq_t rwqes;
    const size_t rwqe_count = rwqe_pool.get_free_count();

    // Attach two descriptors to one backing buffer. They represent two strides
    // and one stride, respectively, for a total of three backing references.
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 2, 0));
    ASSERT_TRUE(rwqe_pool.get_buffers_thread_safe(rwqes, nullptr, 1, 0));
    auto *backing = rwqes.get_and_pop_front();
    backing->set_ref_count(3);
    g_buffer_pool_rx_rwqe = &rwqe_pool;
    for (auto *stride : entries(cache)) {
        EXPECT_EQ(nullptr, stride->p_buffer);
        EXPECT_EQ(PBUF_RAM, stride->lwip_pbuf.type);
        stride->lwip_pbuf.desc.attr = PBUF_DESC_STRIDE;
        stride->lwip_pbuf.desc.mdesc = backing;
    }
    cache.back()->rx.strides_num = 2;
    cache.front()->rx.strides_num = 1;

    // Return the two-stride descriptor. One reference must keep the backing
    // buffer outside the RWQE pool.
    pool->put_buffers_thread_safe(&cache, 1);
    EXPECT_EQ(1, backing->get_ref_count());
    EXPECT_EQ(rwqe_count - 1U, rwqe_pool.get_free_count());
    check_invariant();

    // Return the last stride through the RX callback. Both descriptors and the
    // backing buffer must now belong to their respective pools.
    auto *last = cache.get_and_pop_front();
    buffer_pool::free_rx_lwip_pbuf_custom(&last->lwip_pbuf);
    EXPECT_EQ(0, backing->get_ref_count());
    EXPECT_EQ(rwqe_count, rwqe_pool.get_free_count());
    check_invariant();
    g_buffer_pool_rx_rwqe = nullptr;
}

TEST_F(buffer_pool_test, clean_return_limits_the_count_to_the_cache_size)
{
    // Start each case with three cached batches. Request empty, partial, complete,
    // and excessive returns for each batch size.
    for (size_t batch : {1U, 7U, MCE_DEFAULT_RING_TX_BUFS_COMPENSATE}) {
        create_pool(BUFFER_POOL_TX, 128, batch);
        for (size_t count : {size_t {0}, size_t {1}, batch - 1U, batch, batch + 1U, batch * 4U}) {
            ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, batch * 3U, 0));
            const size_t before = pool->get_free_count();
            const size_t returned = std::min(count, cache.size());

            // Check that the return removes at most the available cache entries.
            pool->put_clean_buffers_thread_safe(&cache, count, workspace);
            EXPECT_EQ(before + returned, pool->get_free_count());
            EXPECT_EQ(batch * 3U - returned, cache.size());
            check_invariant();

            // Return any remaining entries before starting the next case.
            pool->put_clean_buffers_thread_safe(&cache, cache.size(), workspace);
        }
    }
}

TEST_F(buffer_pool_test, remainder_merges_preserve_list_order_and_batch_boundaries)
{
    // Exhaust all remainder sizes for small batches. For the default batch size,
    // use values whose sums fall below, at, and above a complete batch.
    for (size_t batch : {1U, 7U, MCE_DEFAULT_RING_TX_BUFS_COMPENSATE}) {
        create_pool(BUFFER_POOL_TX, 128, batch);
        std::vector<size_t> remainders;
        if (batch <= 7U) {
            for (size_t i = 0; i < batch; ++i) {
                remainders.push_back(i);
            }
        } else {
            remainders = {0, 1, batch / 2U, batch - 1U};
        }

        // Test each remainder pair with and without existing full batches.
        // Also vary whether the return includes a full batch.
        for (size_t prefix : {0U, 1U}) {
            for (size_t incoming_batches : {0U, 1U}) {
                for (size_t old_count : remainders) {
                    for (size_t new_count : remainders) {
                        SCOPED_TRACE(::testing::Message()
                                     << batch << ',' << prefix << ',' << incoming_batches << ','
                                     << old_count << ',' << new_count);

                        // Empty the pool, then construct its initial prefix and remainder.
                        drain_to_held();
                        pool->put_clean_buffers_thread_safe(&held, prefix * batch + old_count,
                                                            workspace);
                        const auto before = free_list();

                        // Prepare a separate cache with the full batches and short remainder
                        // that this case will return.
                        const size_t incoming = incoming_batches * batch + new_count;
                        ASSERT_GE(held.size(), incoming);
                        for (size_t i = 0; i < incoming; ++i) {
                            cache.push_back(held.get_and_pop_front());
                        }

                        // Cache returns pop from the back. The expected global order is:
                        // old batches, returned batches, old remainder, returned remainder.
                        auto returned = entries(cache);
                        std::reverse(returned.begin(), returned.end());
                        std::vector<mem_buf_desc_t *> expected(before.begin(),
                                                               before.begin() + prefix * batch);
                        expected.insert(expected.end(), returned.begin(),
                                        returned.begin() + incoming_batches * batch);
                        expected.insert(expected.end(), before.begin() + prefix * batch,
                                        before.end());
                        expected.insert(expected.end(), returned.begin() + incoming_batches * batch,
                                        returned.end());

                        // Compare the complete pointer sequence and all indexed boundaries.
                        pool->put_clean_buffers_thread_safe(&cache, incoming, workspace);
                        EXPECT_EQ(expected, free_list());
                        check_invariant();
                    }
                }
            }
        }
    }
}

TEST_F(buffer_pool_test, fetch_removes_the_last_full_batches_and_keeps_the_remainder)
{
    // A request for eight buffers requires two seven-buffer batches.
    // Capture the list before fetch to identify the exact batches it must remove.
    create_pool();
    const auto before = free_list();
    const size_t full_count = before.size() / 7U * 7U;
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 8, 77));
    const std::vector<mem_buf_desc_t *> expected(before.begin() + full_count - 14U,
                                                 before.begin() + full_count);
    EXPECT_EQ(expected, entries(cache));

    // Check that the earlier batches and the short remainder stay in the pool.
    auto retained = before;
    retained.erase(retained.begin() + full_count - 14U, retained.begin() + full_count);
    EXPECT_EQ(retained, free_list());
    check_invariant();

    // Return and fetch the same two batches. Cache removal reverses their order.
    // The second fetch must also replace the lkey in every descriptor.
    pool->put_clean_buffers_thread_safe(&cache, 14, workspace);
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 14, 88));
    auto returned_order = expected;
    std::reverse(returned_order.begin(), returned_order.end());
    EXPECT_EQ(returned_order, entries(cache));
    for (auto *buffer : entries(cache)) {
        EXPECT_EQ(88U, buffer->lkey);
    }
    check_invariant();
}

TEST_F(buffer_pool_test, generic_queue_list_and_vector_returns_maintain_the_index)
{
    // Borrow four batches and return three individual cache entries.
    // This creates a partial return before the other return methods run.
    create_pool();
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 28, 0));
    pool->put_buffers_thread_safe(&cache, 3);
    check_invariant();

    // Remove nine entries from the cache and return them as a p_next_desc chain.
    for (size_t i = 0; i < 9; ++i) {
        loose.push_back(cache.get_and_pop_front());
    }
    for (size_t i = 1; i < loose.size(); ++i) {
        loose[i - 1U]->p_next_desc = loose[i];
    }
    pool->put_buffers_thread_safe(loose.front());
    loose.clear();
    check_invariant();

    // Return eight more entries through the pointer-vector overload.
    for (size_t i = 0; i < 8; ++i) {
        loose.push_back(cache.get_and_pop_front());
    }
    pool->put_buffers_thread_safe(loose.data(), loose.size());
    loose.clear();
    check_invariant();

    // Return the remaining clean entries. Fetch four batches again to check
    // that all return methods leave the pool usable.
    pool->put_clean_buffers_thread_safe(&cache, cache.size(), workspace);
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 28, 0));
    check_invariant();
}

TEST_F(buffer_pool_test, generic_queue_return_includes_attached_descriptor_chains)
{
    // Represent three borrowed descriptors with one cache entry and its chain.
    create_pool();
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 7, 0));
    auto *head = cache.get_and_pop_front();
    auto *next = cache.get_and_pop_front();
    head->p_next_desc = next;
    next->p_next_desc = cache.get_and_pop_front();
    cache.push_back(head);

    // Returning one cache entry must return all three descriptors in its chain.
    // The other four cache entries must remain borrowed.
    const size_t before = pool->get_free_count();
    pool->put_buffers_thread_safe(&cache, 1);
    EXPECT_EQ(before + 3U, pool->get_free_count());
    EXPECT_EQ(4U, cache.size());
    check_invariant();
}

TEST_F(buffer_pool_test, cleanup_calls_completion_once_before_clean_cache_returns)
{
    // Give one borrowed descriptor a completion callback and nonzero pbuf state.
    create_pool();
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 7, 0));
    auto *buffer = cache.back();
    buffer->m_flags = mem_buf_desc_t::ZCOPY;
    buffer->tx.zc.ctx = &completions;
    buffer->tx.zc.callback = complete_buffer;
    buffer->lwip_pbuf.ref = 1;
    buffer->lwip_pbuf.flags = 1;

    // Generic return must invoke the callback once and clear the descriptor state.
    pool->put_buffers_thread_safe(&cache, 1);
    EXPECT_EQ(1U, completions);

    // Fetch every descriptor again, including the descriptor with the callback.
    // A subsequent clean return must not repeat its completion.
    pool->put_buffers_thread_safe(&cache, cache.size());
    drain_to_held();
    ASSERT_EQ(1U, completions);
    pool->put_clean_buffers_thread_safe(&held, held.size(), workspace);
    EXPECT_EQ(1U, completions);
    check_invariant();
}

TEST_F(buffer_pool_test, generic_return_releases_attached_memory_once)
{
    // Attach a reference-counted memory descriptor to one borrowed buffer.
    create_pool();
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 7, 0));
    cache.back()->lwip_pbuf.desc.attr = PBUF_DESC_MDESC;
    cache.back()->lwip_pbuf.desc.mdesc = &attached_memory;

    // Generic return must release the attachment's only reference.
    pool->put_buffers_thread_safe(&cache, 1);
    EXPECT_EQ(0U, attached_memory.references);
    EXPECT_EQ(1U, attached_memory.releases);

    // Fetch and return every buffer through the clean path. The attachment
    // must receive no additional release calls.
    pool->put_buffers_thread_safe(&cache, cache.size());
    drain_to_held();
    pool->put_clean_buffers_thread_safe(&held, held.size(), workspace);
    EXPECT_EQ(1U, attached_memory.releases);
    check_invariant();
}

TEST_F(buffer_pool_test, pbuf_callbacks_return_descriptors_to_the_correct_global_pool)
{
    // Exercise both callback entry points with payload and zero-copy descriptors.
    for (buffer_pool_type type : {BUFFER_POOL_TX, BUFFER_POOL_RX}) {
        for (size_t payload : {0U, 128U}) {
            // Zero-copy descriptors use the TX pool even through the RX callback.
            create_pool(payload ? type : BUFFER_POOL_TX, payload);
            ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 1, 0));
            const size_t before = pool->get_free_count();
            auto *buffer = cache.get_and_pop_front();

            // Call the selected callback after removing the descriptor from the cache.
            if (type == BUFFER_POOL_TX) {
                buffer_pool::free_tx_lwip_pbuf_custom(&buffer->lwip_pbuf);
            } else {
                buffer_pool::free_rx_lwip_pbuf_custom(&buffer->lwip_pbuf);
            }

            // Check that exactly one descriptor reaches the expected global pool.
            EXPECT_EQ(before + 1U, pool->get_free_count());
            check_invariant();
        }
    }
}

TEST_F(buffer_pool_test, reference_counted_returns_wait_for_both_references)
{
    // Borrow a descriptor with separate descriptor and pbuf reference counts.
    create_pool();
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 7, 0));
    auto *buffer = cache.get_and_pop_front();
    loose.push_back(buffer);
    buffer->set_ref_count(2);
    buffer->lwip_pbuf.ref = 2;
    const size_t before = pool->get_free_count();

    // The first call decrements only the descriptor count. The second call
    // also decrements the pbuf count but must still keep the buffer outside the pool.
    pool->put_buffer_after_deref_thread_safe(buffer);
    EXPECT_EQ(before, pool->get_free_count());
    EXPECT_EQ(2U, buffer->lwip_pbuf.ref);
    pool->put_buffer_after_deref_thread_safe(buffer);
    EXPECT_EQ(before, pool->get_free_count());
    EXPECT_EQ(1U, buffer->lwip_pbuf.ref);

    // The next call satisfies both reference checks and returns the descriptor.
    pool->put_buffer_after_deref_thread_safe(buffer);
    loose.clear();
    EXPECT_EQ(before + 1U, pool->get_free_count());

    // Exercise the queue overload with one remaining reference of each type.
    for (auto *item : entries(cache)) {
        item->set_ref_count(1);
        item->lwip_pbuf.ref = 1;
    }
    pool->put_buffers_after_deref_thread_safe(&cache);
    EXPECT_TRUE(cache.empty());
    check_invariant();
}

TEST_F(buffer_pool_test, index_capacity_covers_outstanding_buffers_after_expansion)
{
    // Keep all original buffers outside the pool and force a further expansion.
    create_pool();
    drain_to_held();
    const size_t original_created = pool->get_stats()->n_buffer_pool_created;
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, original_created + 7U, 0));
    EXPECT_GT(pool->get_stats()->n_buffer_pool_created, original_created);
    check_invariant();

    // Return both the old and new buffers. The index must already have enough
    // capacity for every descriptor, including those borrowed before expansion.
    const size_t capacity = index_capacity();
    const void *storage = index_storage();
    pool->put_clean_buffers_thread_safe(&held, held.size(), workspace);
    pool->put_clean_buffers_thread_safe(&cache, cache.size(), workspace);
    check_invariant();

    // Vary fetch sizes across repeated transfers. Check that the index retains
    // its capacity and storage address without another expansion.
    for (size_t i = 0; i < 30; ++i) {
        ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, i * 7U + 1U, 0));
        pool->put_clean_buffers_thread_safe(&cache, cache.size(), workspace);
        EXPECT_EQ(capacity, index_capacity());
        EXPECT_EQ(storage, index_storage());
        check_invariant();
    }
}

TEST_F(buffer_pool_test, data_allocation_failure_keeps_buffers_and_stops_expansion_retries)
{
    // Capture a nonempty cache, the global free list, and the pool counters.
    create_pool();
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 7, 0));
    const auto borrowed = entries(cache);
    const auto available = free_list();
    const auto stats = *pool->get_stats();

    // Force payload allocation to fail on a request that needs pool expansion.
    // The failure must preserve both lists and record an unsatisfied request.
    control().fail_data = true;
    const size_t request = stats.n_buffer_pool_created + 7U;
    EXPECT_FALSE(pool->get_buffers_thread_safe(cache, nullptr, request, 0));
    EXPECT_TRUE(degraded());
    EXPECT_EQ(borrowed, entries(cache));
    EXPECT_EQ(available, free_list());
    EXPECT_EQ(stats.n_buffer_pool_created, pool->get_stats()->n_buffer_pool_created);
    EXPECT_EQ(stats.n_buffer_pool_expands, pool->get_stats()->n_buffer_pool_expands);
    EXPECT_EQ(stats.n_buffer_pool_no_bufs + 1U, pool->get_stats()->n_buffer_pool_no_bufs);

    // Allow allocation again. The degraded pool must not retry expansion,
    // but it must still satisfy a smaller request from existing free buffers.
    control().fail_data = false;
    const size_t attempts = control().data_requests;
    EXPECT_FALSE(pool->get_buffers_thread_safe(cache, nullptr, request, 0));
    EXPECT_EQ(attempts, control().data_requests);
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 7, 0));
    check_invariant();
}

TEST_F(buffer_pool_test, metadata_failure_after_data_allocation_publishes_no_descriptors)
{
    // Capture existing buffers and the allocation-attempt counters for both heaps.
    create_pool();
    ASSERT_TRUE(pool->get_buffers_thread_safe(cache, nullptr, 7, 0));
    const auto available = free_list();
    const auto borrowed = entries(cache);
    const auto stats = *pool->get_stats();
    const size_t data_requests = control().data_requests;
    const size_t metadata_requests = control().metadata_requests;

    // Let payload allocation succeed, then fail descriptor-memory allocation.
    // Each heap must receive one new allocation attempt.
    control().fail_metadata = true;
    EXPECT_FALSE(
        pool->get_buffers_thread_safe(cache, nullptr, stats.n_buffer_pool_created + 7U, 0));
    EXPECT_EQ(data_requests + 1U, control().data_requests);
    EXPECT_EQ(metadata_requests + 1U, control().metadata_requests);

    // Partial allocation must publish no descriptors or successful expansion.
    // The append-only data heap can retain its allocation for later finalization.
    EXPECT_EQ(available, free_list());
    EXPECT_EQ(borrowed, entries(cache));
    EXPECT_EQ(stats.n_buffer_pool_created, pool->get_stats()->n_buffer_pool_created);
    EXPECT_EQ(stats.n_buffer_pool_expands, pool->get_stats()->n_buffer_pool_expands);
    EXPECT_TRUE(degraded());
    control().fail_metadata = false;
    check_invariant();
}

TEST_F(buffer_pool_test, initial_expansion_failure_leaves_the_supplied_heaps_usable)
{
    // Create the heaps successfully, then fail metadata allocation during
    // the pool's initial expansion. Construction must throw.
    xlio_allocator_heap data_allocator(allocate_data, free_memory);
    xlio_allocator_heap metadata_allocator(allocate_metadata, free_memory);
    control().fail_metadata = true;
    EXPECT_THROW(buffer_pool(BUFFER_POOL_TX, 128, data_allocator, metadata_allocator),
                 xlio_exception);

    // Reuse the same heap handles after removing the failure condition.
    // A new pool must construct successfully and own a consistent free list.
    control().fail_metadata = false;
    pool.reset(new buffer_pool(BUFFER_POOL_TX, 128, data_allocator, metadata_allocator));
    EXPECT_GT(pool->get_free_count(), 0U);
    check_invariant();
}

// Exercise the real fetch and clean-return lock sequences for five seconds.
// Atomic markers track descriptor ownership without an extra shared mutex.
// Each thread keeps some buffers across calls and checks their contents later.
TEST_F(buffer_pool_test, ten_ring_caches_fetch_and_return_for_five_seconds)
{
    // Preallocate enough buffers for all ten workers. Record the population and
    // index storage to detect unexpected expansion or reallocation after the run.
    constexpr size_t workers = 10;
    const size_t batch = MCE_DEFAULT_RING_TX_BUFS_COMPENSATE;
    mce_sys_var::safe_instance_non_const().tx_bufs_batch_tcp = 16;
    create_pool(BUFFER_POOL_TX, 128, batch);
    const size_t created = pool->get_stats()->n_buffer_pool_created;
    const size_t capacity = index_capacity();
    const void *storage = index_storage();

    // Assign one atomic ownership marker to every descriptor. Zero marks no
    // test-thread owner. Values one through ten identify the workers.
    std::unordered_map<mem_buf_desc_t *, size_t> slots;
    const auto descriptors = free_list();
    for (size_t i = 0; i < descriptors.size(); ++i) {
        slots.emplace(descriptors[i], i);
    }
    const auto &owner_slots = slots;
    std::vector<std::atomic<unsigned>> owners(created);
    for (auto &owner : owners) {
        owner.store(0);
    }

    // Reject unknown descriptors and ownership changes from an unexpected owner.
    // The pointer lookup remains immutable during the concurrent run.
    auto change_owner = [&](mem_buf_desc_t *buffer, unsigned previous, unsigned next) {
        const auto found = owner_slots.find(buffer);
        return found != owner_slots.end() &&
            owners[found->second].compare_exchange_strong(previous, next);
    };

    // Prepare a common start gate, a shared deadline, and separate error bits.
    std::mutex gate;
    std::condition_variable condition;
    size_t ready = 0;
    bool start = false;
    std::chrono::steady_clock::time_point deadline;
    enum error : unsigned {
        fetch_failed = 1,
        duplicate_owner = 2,
        bad_descriptor = 4,
        data_changed = 8,
        wrong_return_owner = 16
    };
    std::atomic<unsigned> errors {0};
    std::array<size_t, workers> fetches {};
    std::array<size_t, workers> returns {};

    // Give each worker its own ring-cache queue and expected payload patterns.
    // Only that worker accesses its cache and pattern map.
    std::vector<std::thread> threads;
    for (size_t worker = 0; worker < workers; ++worker) {
        threads.emplace_back([&, worker] {
            const auto owner_id = static_cast<unsigned>(worker + 1U);
            descq_t local_cache;
            buffer_pool::return_workspace local_workspace;
            std::unordered_map<mem_buf_desc_t *, unsigned char> patterns;
            uint32_t random = owner_id;

            // Wait for the common start signal before entering the pool.
            {
                std::unique_lock<std::mutex> lock(gate);
                ++ready;
                condition.notify_all();
                condition.wait(lock, [&] { return start; });
            }

            // Record data corruption through an atomic error flag.
            auto check_data = [&](mem_buf_desc_t *buffer) {
                const auto expected = patterns.find(buffer);
                if (expected == patterns.end() ||
                    !std::all_of(buffer->p_buffer, buffer->p_buffer + buffer->sz_buffer,
                                 [&](unsigned char value) { return value == expected->second; })) {
                    errors.fetch_or(data_changed);
                }
            };
            do {
                // Vary requests across batch boundaries and append the fetched
                // descriptors to this worker's existing cache.
                random = random * 1664525U + 1013904223U;
                const size_t request = random % (batch * 2U + 1U) + 1U;
                auto *previous_tail = local_cache.back();
                if (!pool->get_buffers_thread_safe(local_cache, nullptr, request, owner_id)) {
                    errors.fetch_or(fetch_failed);
                    break;
                }
                ++fetches[worker];
                auto *first = previous_tail ? local_cache.next(previous_tail) : local_cache.front();

                // Check only retained data here. The latest fetch separates these
                // reads from the writes in the previous iteration.
                for (auto *buffer = local_cache.front(); buffer != first;
                     buffer = local_cache.next(buffer)) {
                    check_data(buffer);
                }

                // Claim each new descriptor and check fetch initialization.
                // Write a pattern for the worker to check after later pool operations.
                for (auto *buffer = first; buffer; buffer = local_cache.next(buffer)) {
                    if (!change_owner(buffer, 0, owner_id)) {
                        errors.fetch_or(duplicate_owner);
                        break;
                    }
                    if (buffer->p_next_desc || buffer->lkey != owner_id) {
                        errors.fetch_or(bad_descriptor);
                    }
                    const auto pattern = static_cast<unsigned char>(random + worker);
                    patterns[buffer] = pattern;
                    std::memset(buffer->p_buffer, pattern, buffer->sz_buffer);
                }

                // Keep a varying cache population and return the rest. Release
                // ownership markers before another worker can fetch the returned buffers.
                const size_t keep = random % (batch * 2U + 1U);
                const size_t count = local_cache.size() > keep ? local_cache.size() - keep : 1U;
                auto *buffer = local_cache.back();
                for (size_t i = 0; i < count; ++i) {
                    if (!buffer || !change_owner(buffer, owner_id, 0) ||
                        patterns.erase(buffer) != 1U) {
                        errors.fetch_or(wrong_return_owner);
                        break;
                    }
                    buffer = local_cache.prev(buffer);
                }
                pool->put_clean_buffers_thread_safe(&local_cache, count, local_workspace);
                ++returns[worker];
            } while (!errors.load() && std::chrono::steady_clock::now() < deadline);

            // Check and return the final cached buffers before this worker exits.
            for (auto *buffer : entries(local_cache)) {
                check_data(buffer);
                if (!change_owner(buffer, owner_id, 0)) {
                    errors.fetch_or(wrong_return_owner);
                }
            }
            pool->put_clean_buffers_thread_safe(&local_cache, local_cache.size(), local_workspace);
        });
    }

    // Start the five-second interval only after all workers reach the gate.
    {
        std::unique_lock<std::mutex> lock(gate);
        condition.wait(lock, [&] { return ready == workers; });
        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        start = true;
        condition.notify_all();
    }

    // Join every worker before inspecting shared pool state without its lock.
    for (auto &thread : threads) {
        thread.join();
    }

    // Require valid ownership, unchanged data, and work from every thread.
    // No descriptor may retain a test-thread owner after the workers finish.
    EXPECT_EQ(0U, errors.load())
        << "Error bits: fetch=1, duplicate=2, descriptor=4, data=8, return=16";
    for (const auto &owner : owners) {
        EXPECT_EQ(0U, owner.load());
    }
    for (size_t worker = 0; worker < workers; ++worker) {
        EXPECT_GT(fetches[worker], 0U);
        EXPECT_GT(returns[worker], 0U);
    }

    // Check complete buffer conservation and the global batch invariant.
    // Fetch and return must not grow the pool or reallocate its index in this run.
    EXPECT_EQ(created, pool->get_stats()->n_buffer_pool_created);
    EXPECT_EQ(created, pool->get_free_count());
    EXPECT_EQ(capacity, index_capacity());
    EXPECT_EQ(storage, index_storage());
    check_invariant();
}
