/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "xlio_heap_test.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include "core/util/vtypes.h"
#include "core/util/xlio_exception.h"

xlio_heap_test::allocation_state &xlio_heap_test::state()
{
    static allocation_state value;
    return value;
}

void xlio_heap_test::SetUp()
{
    const auto &config = mce_sys_var::safe_instance();
    m_was_frozen = config.unfreeze();
    m_alloc_type = config.mem_alloc_type;
    m_metadata_block = config.heap_metadata_block;
    m_memory_limit = config.memory_limit;
    m_memory_limit_user = config.memory_limit_user;
    long system_page_size = sysconf(_SC_PAGESIZE);
    ASSERT_GT(system_page_size, 0);
    page_size = static_cast<size_t>(system_page_size);
    block_size = page_size * 4U;
    auto &mutable_config = mce_sys_var::safe_instance_non_const();
    mutable_config.mem_alloc_type = option_alloc_type::ANON;
    mutable_config.heap_metadata_block = block_size;
    mutable_config.memory_limit = block_size;
    mutable_config.memory_limit_user = 0;
    state() = {};
    state().alignment = page_size;
    xlio_heap::initialize();
}

void xlio_heap_test::TearDown()
{
    // The registry owns the blocks, so release it before restoring configuration
    // or clearing callback state. Test-local handles have already been destroyed.
    xlio_heap::finalize();
    EXPECT_EQ(state().blocks.size(), state().frees);
    for (const auto &block : state().blocks) {
        EXPECT_TRUE(block.freed);
    }
    state() = {};
    mce_sys_var::safe_instance().unfreeze();
    auto &config = mce_sys_var::safe_instance_non_const();
    config.mem_alloc_type = m_alloc_type;
    config.heap_metadata_block = m_metadata_block;
    config.memory_limit = m_memory_limit;
    config.memory_limit_user = m_memory_limit_user;
    if (m_was_frozen) {
        config.freeze();
    }
}

void *xlio_heap_test::allocate_memory(size_t size)
{
    state().requests.push_back(size);
    if (state().fail) {
        return nullptr;
    }
    void *memory = nullptr;
    if (posix_memalign(&memory, state().alignment, size) != 0) {
        return nullptr;
    }
    state().blocks.push_back({memory, size, false});
    return memory;
}

void *xlio_heap_test::allocate_other_memory(size_t size)
{
    return allocate_memory(size);
}

void xlio_heap_test::free_memory(void *memory)
{
    auto &blocks = state().blocks;
    auto found = std::find_if(blocks.begin(), blocks.end(), [memory](const backing_block &block) {
        return block.address == memory && !block.freed;
    });
    ASSERT_NE(blocks.end(), found) << "Free of unknown or already-freed backing block";
    found->freed = true;
    ++state().frees;
    std::free(memory);
}

void xlio_heap_test::free_other_memory(void *memory)
{
    free_memory(memory);
}

// Explicit test operations exercise heap dispatch and error handling. They do
// not register an MR: all allocations are made by the real ordinary allocator.
xlio_allocator *xlio_heap_test::create_block(alloc_t alloc_func, free_t free_func)
{
    ++state().creations;
    return state().create_success ? new xlio_allocator(alloc_func, free_func) : nullptr;
}

bool xlio_heap_test::register_block(xlio_allocator *block, ib_ctx_handler *context)
{
    ++state().registrations;
    state().registered_block = block;
    state().registered_context = context;
    EXPECT_NE(nullptr, block->data());
    EXPECT_NE(0U, block->size());
    return state().register_success;
}

uint32_t xlio_heap_test::find_lkey(const xlio_allocator *block, ib_ctx_handler *context)
{
    ++state().lookups;
    EXPECT_EQ(state().registered_block, block);
    EXPECT_EQ(state().registered_context, context);
    return 1234U;
}

const xlio_heap::hw_ops xlio_heap_test::operations = {create_block, register_block, find_lkey};

TEST_F(xlio_heap_test, ordinary_heap_works_without_external_callbacks)
{
    auto *heap = xlio_heap::get(nullptr, nullptr);
    ASSERT_NE(nullptr, heap);
    EXPECT_FALSE(heap->is_hw());
    size_t size = 1U;
    auto *memory = heap->alloc(size);
    ASSERT_NE(nullptr, memory);
    EXPECT_EQ(page_size, size);
    EXPECT_EQ(0U, reinterpret_cast<uintptr_t>(memory) % page_size);
    EXPECT_FALSE(heap->register_memory(nullptr));
    EXPECT_EQ(LKEY_ERROR, heap->find_lkey_by_ib_ctx(nullptr));
}

TEST_F(xlio_heap_test, rounds_sizes_and_advances_within_one_backing_block)
{
    auto *heap = xlio_heap::get(allocate_memory, free_memory);
    ASSERT_EQ(1U, state().blocks.size());
    auto *base = static_cast<unsigned char *>(state().blocks[0].address);
    size_t offset = 0U;
    for (size_t requested : {size_t {1U}, page_size - 1U, page_size + 1U}) {
        size_t size = requested;
        EXPECT_EQ(base + offset, heap->alloc(size));
        size_t rounded = ((requested + page_size - 1U) / page_size) * page_size;
        EXPECT_EQ(rounded, size);
        offset += rounded;
    }
    EXPECT_EQ(block_size, offset);
    EXPECT_EQ(1U, state().requests.size());
}

TEST_F(xlio_heap_test, exact_fit_is_followed_by_a_new_backing_block)
{
    auto *heap = xlio_heap::get(allocate_memory, free_memory);
    size_t size = block_size;
    ASSERT_EQ(state().blocks[0].address, heap->alloc(size));
    size = 1U;
    void *next = heap->alloc(size);
    ASSERT_EQ(2U, state().blocks.size());
    EXPECT_EQ(state().blocks[1].address, next);
    EXPECT_EQ(page_size, size);
    EXPECT_EQ(block_size, state().requests[1]);
}

TEST_F(xlio_heap_test, expands_to_fit_requests_larger_than_the_standard_block)
{
    auto *heap = xlio_heap::get(allocate_memory, free_memory);
    size_t size = block_size + 1U;
    void *memory = heap->alloc(size);
    ASSERT_NE(nullptr, memory);
    ASSERT_EQ(2U, state().blocks.size());
    EXPECT_EQ(block_size + page_size, size);
    EXPECT_EQ(size, state().requests[1]);
    EXPECT_EQ(state().blocks[1].address, memory);
}

TEST_F(xlio_heap_test, does_not_revisit_unused_tails_after_expansion)
{
    auto *heap = xlio_heap::get(allocate_memory, free_memory);
    size_t size = page_size * 3U;
    ASSERT_NE(nullptr, heap->alloc(size));
    size = page_size * 2U;
    ASSERT_NE(nullptr, heap->alloc(size));
    ASSERT_EQ(2U, state().blocks.size());
    auto *latest = static_cast<unsigned char *>(state().blocks[1].address);
    size = page_size;
    EXPECT_EQ(latest + page_size * 2U, heap->alloc(size));
    EXPECT_EQ(2U, state().requests.size());
}

TEST_F(xlio_heap_test, segments_remain_disjoint_and_intact_across_expansion)
{
    struct segment {
        unsigned char *memory;
        size_t size;
        unsigned char pattern;
    };
    std::vector<segment> segments;
    auto *heap = xlio_heap::get(allocate_memory, free_memory);
    const size_t sizes[] = {1U, page_size - 1U, page_size, page_size + 1U, block_size + 1U};
    for (size_t i = 0; i < 40U; ++i) {
        size_t size = sizes[i % 5U];
        auto *memory = static_cast<unsigned char *>(heap->alloc(size));
        ASSERT_NE(nullptr, memory);
        uintptr_t begin = reinterpret_cast<uintptr_t>(memory);
        bool contained = false;
        for (const auto &block : state().blocks) {
            uintptr_t block_begin = reinterpret_cast<uintptr_t>(block.address);
            if (begin >= block_begin && begin - block_begin <= block.size &&
                size <= block.size - (begin - block_begin)) {
                contained = true;
            }
        }
        ASSERT_TRUE(contained);
        for (const auto &previous : segments) {
            uintptr_t other = reinterpret_cast<uintptr_t>(previous.memory);
            ASSERT_TRUE(begin < other ? size <= other - begin : previous.size <= begin - other);
        }
        unsigned char pattern = static_cast<unsigned char>(i + 1U);
        std::memset(memory, pattern, size);
        segments.push_back({memory, size, pattern});
    }
    // Check after all intervening allocations and writes, not immediately after memset.
    ASSERT_GT(state().blocks.size(), 1U);
    for (const auto &segment : segments) {
        EXPECT_TRUE(
            std::all_of(segment.memory, segment.memory + segment.size,
                        [&segment](unsigned char value) { return value == segment.pattern; }));
    }
}

TEST_F(xlio_heap_test, registry_shares_identical_keys_and_separates_callback_pairs)
{
    auto *heap = xlio_heap::get(allocate_memory, free_memory);
    EXPECT_EQ(heap, xlio_heap::get(allocate_memory, free_memory));
    EXPECT_NE(heap, xlio_heap::get(allocate_other_memory, free_memory));
    EXPECT_NE(heap, xlio_heap::get(allocate_memory, free_other_memory));
    EXPECT_EQ(3U, state().blocks.size());
}

TEST_F(xlio_heap_test, ignores_free_callback_without_an_allocation_callback)
{
    auto *heap = xlio_heap::get(nullptr, nullptr);
    EXPECT_EQ(heap, xlio_heap::get(nullptr, free_memory));
}

TEST_F(xlio_heap_test, failed_expansion_preserves_data_size_and_allows_retry)
{
    auto *heap = xlio_heap::get(allocate_memory, free_memory);
    const size_t used_size = block_size - page_size;
    size_t size = used_size;
    auto *memory = static_cast<unsigned char *>(heap->alloc(size));
    ASSERT_NE(nullptr, memory);
    std::memset(memory, 0x5a, size);
    state().fail = true;
    size = page_size + 1U;
    EXPECT_EQ(nullptr, heap->alloc(size));
    EXPECT_EQ(page_size + 1U, size);
    EXPECT_EQ(1U, state().blocks.size());
    EXPECT_EQ(0U, state().frees);
    // Failure must not consume the unused tail of the existing backing block.
    size = 1U;
    EXPECT_EQ(memory + used_size, heap->alloc(size));
    EXPECT_EQ(page_size, size);
    EXPECT_EQ(2U, state().requests.size());
    state().fail = false;
    size = page_size + 1U;
    ASSERT_NE(nullptr, heap->alloc(size));
    EXPECT_EQ(page_size * 2U, size);
    EXPECT_EQ(3U, state().requests.size());
    EXPECT_TRUE(
        std::all_of(memory, memory + used_size, [](unsigned char value) { return value == 0x5a; }));
}

TEST_F(xlio_heap_test, failed_initial_allocation_does_not_publish_a_heap)
{
    state().fail = true;
    EXPECT_THROW(xlio_heap::get(allocate_memory, free_memory), xlio_exception);
    EXPECT_TRUE(state().blocks.empty());
    state().fail = false;
    auto *heap = xlio_heap::get(allocate_memory, free_memory);
    EXPECT_EQ(heap, xlio_heap::get(allocate_memory, free_memory));
    EXPECT_EQ(2U, state().requests.size());
    EXPECT_EQ(1U, state().blocks.size());
}

TEST_F(xlio_heap_test, finalize_releases_all_blocks_once_and_allows_reinitialization)
{
    auto *heap = xlio_heap::get(allocate_memory, free_memory);
    for (size_t i = 0; i < 3U; ++i) {
        size_t size = block_size;
        ASSERT_NE(nullptr, heap->alloc(size));
    }
    EXPECT_EQ(0U, state().frees);
    xlio_heap::finalize();
    EXPECT_EQ(3U, state().frees);
    xlio_heap::finalize();
    EXPECT_EQ(3U, state().frees);
    xlio_heap::initialize();
    heap = xlio_heap::get(allocate_memory, free_memory);
    size_t size = block_size;
    ASSERT_NE(nullptr, heap->alloc(size));
    EXPECT_EQ(4U, state().blocks.size());
}

TEST_F(xlio_heap_test, supplied_operations_register_look_up_and_limit_growth)
{
    auto *heap = xlio_heap::get(allocate_memory, free_memory, &operations);
    EXPECT_TRUE(heap->is_hw());
    EXPECT_EQ(1U, state().creations);
    EXPECT_EQ(1U, state().registrations);
    EXPECT_EQ(nullptr, state().registered_context);
    EXPECT_EQ(1234U, heap->find_lkey_by_ib_ctx(nullptr));
    EXPECT_EQ(1U, state().lookups);
    EXPECT_TRUE(heap->register_memory(nullptr));
    EXPECT_EQ(2U, state().registrations);
    size_t size = block_size;
    ASSERT_EQ(state().blocks[0].address, heap->alloc(size));
    size = 1U;
    EXPECT_EQ(nullptr, heap->alloc(size));
    EXPECT_EQ(1U, size);
    EXPECT_EQ(1U, state().requests.size());
    EXPECT_EQ(1U, state().creations);
}

TEST_F(xlio_heap_test, supplied_operations_honor_user_memory_limit)
{
    mce_sys_var::safe_instance_non_const().memory_limit_user = page_size * 2U;
    auto *heap = xlio_heap::get(allocate_memory, free_memory, &operations);
    ASSERT_EQ(1U, state().requests.size());
    EXPECT_EQ(page_size * 2U, state().requests[0]);
    size_t size = page_size * 2U;
    ASSERT_NE(nullptr, heap->alloc(size));
    size = 1U;
    EXPECT_EQ(nullptr, heap->alloc(size));
}

TEST_F(xlio_heap_test, operations_identity_separates_heaps)
{
    static const xlio_heap::hw_ops other_operations = operations;
    auto *ordinary = xlio_heap::get(allocate_memory, free_memory);
    auto *first = xlio_heap::get(allocate_memory, free_memory, &operations);
    EXPECT_NE(ordinary, first);
    EXPECT_EQ(first, xlio_heap::get(allocate_memory, free_memory, &operations));
    EXPECT_NE(first, xlio_heap::get(allocate_memory, free_memory, &other_operations));
    EXPECT_EQ(3U, state().blocks.size());
}

TEST_F(xlio_heap_test, registration_failure_frees_memory_and_allows_retry)
{
    state().register_success = false;
    EXPECT_THROW(xlio_heap::get(allocate_memory, free_memory, &operations), xlio_exception);
    EXPECT_EQ(1U, state().frees);
    state().register_success = true;
    ASSERT_NE(nullptr, xlio_heap::get(allocate_memory, free_memory, &operations));
    EXPECT_EQ(2U, state().creations);
    EXPECT_EQ(2U, state().registrations);
}

TEST_F(xlio_heap_test, factory_failure_does_not_allocate_or_register)
{
    state().create_success = false;
    EXPECT_THROW(xlio_heap::get(allocate_memory, free_memory, &operations), xlio_exception);
    EXPECT_TRUE(state().requests.empty());
    EXPECT_EQ(0U, state().registrations);
}

TEST_F(xlio_heap_test, rejects_incomplete_operations_before_allocating)
{
    xlio_heap::hw_ops incomplete = operations;
    incomplete.create_block = nullptr;
    EXPECT_THROW(xlio_heap::get(allocate_memory, free_memory, &incomplete), xlio_exception);
    incomplete = operations;
    incomplete.register_memory = nullptr;
    EXPECT_THROW(xlio_heap::get(allocate_memory, free_memory, &incomplete), xlio_exception);
    incomplete = operations;
    incomplete.find_lkey = nullptr;
    EXPECT_THROW(xlio_heap::get(allocate_memory, free_memory, &incomplete), xlio_exception);
    EXPECT_EQ(0U, state().creations);
    EXPECT_TRUE(state().requests.empty());
}
