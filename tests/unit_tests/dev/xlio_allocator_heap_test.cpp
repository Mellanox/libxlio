/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "xlio_heap_test.h"
#include "core/dev/xlio_allocator_heap.h"
#include "core/util/vtypes.h"

#include <algorithm>
#include <cstring>

class xlio_allocator_heap_test : public xlio_heap_test {};

TEST_F(xlio_allocator_heap_test, handles_share_allocations_and_outlive_each_other)
{
    xlio_allocator_heap survivor(allocate_memory, free_memory);
    unsigned char *memory;
    {
        xlio_allocator_heap temporary(allocate_memory, free_memory);
        size_t size = 1U;
        memory = static_cast<unsigned char *>(temporary.alloc(size));
        ASSERT_NE(nullptr, memory);
        EXPECT_EQ(page_size, size);
        std::memset(memory, 0x6b, size);
    }
    EXPECT_EQ(0U, state().frees);
    size_t size = 1U;
    EXPECT_EQ(memory + page_size, survivor.alloc(size));
    EXPECT_EQ(1U, state().requests.size());
    EXPECT_TRUE(
        std::all_of(memory, memory + page_size, [](unsigned char value) { return value == 0x6b; }));
}

TEST_F(xlio_allocator_heap_test, copied_handle_does_not_own_backing_blocks)
{
    {
        xlio_allocator_heap first(allocate_memory, free_memory);
        xlio_allocator_heap copy = first;
        size_t size = page_size;
        auto *memory = static_cast<unsigned char *>(first.alloc(size));
        ASSERT_NE(nullptr, memory);
        EXPECT_EQ(memory + page_size, copy.alloc(size));
    }
    EXPECT_EQ(0U, state().frees);
    xlio_heap::finalize();
    EXPECT_EQ(1U, state().frees);
}

TEST_F(xlio_allocator_heap_test,
       ordinary_handle_rejects_hardware_operations_without_consuming_space)
{
    xlio_allocator_heap allocator(allocate_memory, free_memory);
    EXPECT_FALSE(allocator.register_memory(nullptr));
    EXPECT_EQ(LKEY_ERROR, allocator.find_lkey_by_ib_ctx(nullptr));
    size_t size = 1U;
    EXPECT_EQ(nullptr, allocator.alloc_and_reg_mr(size, nullptr));
    EXPECT_EQ(1U, size);
    ASSERT_EQ(1U, state().blocks.size());
    size = block_size;
    EXPECT_EQ(state().blocks[0].address, allocator.alloc(size));
    EXPECT_EQ(1U, state().requests.size());
}

TEST_F(xlio_allocator_heap_test, default_handle_uses_the_ordinary_shared_heap)
{
    auto *heap = xlio_heap::get(nullptr, nullptr);
    size_t size = page_size;
    auto *memory = static_cast<unsigned char *>(heap->alloc(size));
    ASSERT_NE(nullptr, memory);
    xlio_allocator_heap allocator;
    EXPECT_EQ(memory + page_size, allocator.alloc(size));
    EXPECT_FALSE(allocator.register_memory(nullptr));
}

TEST_F(xlio_allocator_heap_test, supplied_operations_are_forwarded_by_the_handle)
{
    xlio_allocator_heap allocator(allocate_memory, free_memory, &operations);
    EXPECT_TRUE(allocator.register_memory(nullptr));
    EXPECT_EQ(1234U, allocator.find_lkey_by_ib_ctx(nullptr));
    size_t size = 1U;
    ASSERT_NE(nullptr, allocator.alloc_and_reg_mr(size, nullptr));
    EXPECT_EQ(page_size, size);
    EXPECT_EQ(1U, state().creations);
    EXPECT_EQ(2U, state().registrations);
    EXPECT_EQ(1U, state().lookups);
}
