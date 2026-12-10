/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "core/dev/xlio_allocator.h"

#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>

namespace {

// These are ordinary allocation callbacks passed through the production API.
// Allocate real memory and record ownership transitions, including forced failure.
struct callback_state {
    unsigned allocations = 0;
    unsigned frees = 0;
    size_t requested_size = 0;
    void *allocated = nullptr;
    void *freed = nullptr;
    bool fail = false;
};

callback_state callbacks;

void *allocate_memory(size_t size)
{
    ++callbacks.allocations;
    callbacks.requested_size = size;
    callbacks.allocated = callbacks.fail ? nullptr : std::malloc(size);
    return callbacks.allocated;
}

void free_memory(void *memory)
{
    ++callbacks.frees;
    callbacks.freed = memory;
    std::free(memory);
}

} // namespace

// Select ordinary pages through the real singleton, restoring the runner's settings.
class xlio_allocator_test : public testing::Test {
protected:
    void SetUp() override
    {
        const auto &config = mce_sys_var::safe_instance();
        m_was_frozen = config.unfreeze();
        m_alloc_type = config.mem_alloc_type;
        mce_sys_var::safe_instance_non_const().mem_alloc_type = option_alloc_type::ANON;
        callbacks = {};
    }

    void TearDown() override
    {
        mce_sys_var::safe_instance().unfreeze();
        auto &config = mce_sys_var::safe_instance_non_const();
        config.mem_alloc_type = m_alloc_type;
        if (m_was_frozen) {
            config.freeze();
        }
    }

private:
    option_alloc_type::mode_t m_alloc_type;
    bool m_was_frozen;
};

TEST_F(xlio_allocator_test, ordinary_allocation_provides_writable_memory)
{
    xlio_allocator allocator;
    constexpr size_t size = 12345U;
    auto *memory = static_cast<unsigned char *>(allocator.alloc(size));
    ASSERT_NE(nullptr, memory);
    EXPECT_EQ(memory, allocator.data());
    EXPECT_EQ(size, allocator.size());
    std::memset(memory, 0x5a, size);
}

TEST_F(xlio_allocator_test, aligned_allocation_honors_requested_alignment)
{
    xlio_allocator allocator;
    constexpr size_t size = 4107U;
    constexpr size_t alignment = 4096U;
    auto *memory = static_cast<unsigned char *>(allocator.alloc_aligned(size, alignment));
    ASSERT_NE(nullptr, memory);
    EXPECT_EQ(0U, reinterpret_cast<uintptr_t>(memory) % alignment);
    EXPECT_EQ(memory, allocator.data());
    EXPECT_EQ(size, allocator.size());
    std::memset(memory, 0xa5, size);
}

TEST_F(xlio_allocator_test, second_allocation_preserves_outstanding_memory)
{
    xlio_allocator allocator;
    auto *memory = static_cast<unsigned char *>(allocator.alloc(128U));
    ASSERT_NE(nullptr, memory);
    std::memset(memory, 0x36, 128U);

    EXPECT_EQ(nullptr, allocator.alloc(256U));
    EXPECT_EQ(nullptr, allocator.alloc_aligned(256U, 64U));
    EXPECT_EQ(memory, allocator.data());
    EXPECT_EQ(128U, allocator.size());
    EXPECT_EQ(0x36, memory[127]);
}

TEST_F(xlio_allocator_test, deallocation_allows_reuse)
{
    xlio_allocator allocator;
    ASSERT_NE(nullptr, allocator.alloc(128U));
    allocator.dealloc();
    EXPECT_EQ(nullptr, allocator.data());
    allocator.dealloc();

    auto *memory = static_cast<unsigned char *>(allocator.alloc(256U));
    ASSERT_NE(nullptr, memory);
    EXPECT_EQ(256U, allocator.size());
    std::memset(memory, 0x7c, 256U);
}

TEST_F(xlio_allocator_test, invalid_alignment_leaves_allocator_reusable)
{
    xlio_allocator allocator;
    EXPECT_EQ(nullptr, allocator.alloc_aligned(128U, 3U));
    EXPECT_EQ(nullptr, allocator.data());
    void *memory = allocator.alloc_aligned(128U, 64U);
    ASSERT_NE(nullptr, memory);
    EXPECT_EQ(0U, reinterpret_cast<uintptr_t>(memory) % 64U);
}

TEST_F(xlio_allocator_test, destructor_releases_external_allocation)
{
    {
        xlio_allocator allocator(allocate_memory, free_memory);
        void *memory = allocator.alloc(123U);
        ASSERT_NE(nullptr, memory);
        EXPECT_EQ(callbacks.allocated, memory);
        EXPECT_EQ(123U, callbacks.requested_size);
        EXPECT_EQ(123U, allocator.size());
        EXPECT_EQ(1U, callbacks.allocations);
        EXPECT_EQ(0U, callbacks.frees);
        std::memset(memory, 0x42, 123U);
    }
    EXPECT_EQ(1U, callbacks.frees);
    EXPECT_EQ(callbacks.allocated, callbacks.freed);
}

TEST_F(xlio_allocator_test, explicit_deallocation_releases_external_memory_only_once)
{
    {
        xlio_allocator allocator(allocate_memory, free_memory);
        ASSERT_NE(nullptr, allocator.alloc(97U));
        allocator.dealloc();
        EXPECT_EQ(nullptr, allocator.data());
        EXPECT_EQ(1U, callbacks.frees);
        EXPECT_EQ(callbacks.allocated, callbacks.freed);
        allocator.dealloc();
        EXPECT_EQ(1U, callbacks.frees);
    }
    EXPECT_EQ(1U, callbacks.frees);
}

TEST_F(xlio_allocator_test, external_allocation_failure_does_not_fall_back)
{
    callbacks.fail = true;
    {
        xlio_allocator allocator(allocate_memory, free_memory);
        EXPECT_EQ(nullptr, allocator.alloc(113U));
        EXPECT_EQ(nullptr, allocator.data());
        EXPECT_EQ(1U, callbacks.allocations);
        EXPECT_EQ(113U, callbacks.requested_size);
    }
    EXPECT_EQ(0U, callbacks.frees);
}

TEST_F(xlio_allocator_test, external_allocation_can_retry_after_failure)
{
    {
        xlio_allocator allocator(allocate_memory, free_memory);
        callbacks.fail = true;
        ASSERT_EQ(nullptr, allocator.alloc(31U));
        callbacks.fail = false;
        void *memory = allocator.alloc(47U);
        ASSERT_NE(nullptr, memory);
        EXPECT_EQ(memory, allocator.data());
        EXPECT_EQ(47U, allocator.size());
        EXPECT_EQ(2U, callbacks.allocations);
        EXPECT_EQ(0U, callbacks.frees);
    }
    EXPECT_EQ(1U, callbacks.frees);
    EXPECT_EQ(callbacks.allocated, callbacks.freed);
}
