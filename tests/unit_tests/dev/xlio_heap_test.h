/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef XLIO_HEAP_TEST_H
#define XLIO_HEAP_TEST_H

#include <gtest/gtest.h>
#include <vector>
#include "core/dev/xlio_allocator.h"
#include "core/dev/xlio_heap.h"

// Shared fixture for the heap and its non-owning wrapper. All tracked blocks
// contain real memory; callbacks only observe backing requests or refuse one.
class xlio_heap_test : public testing::Test {
protected:
    struct backing_block {
        void *address;
        size_t size;
        bool freed;
    };

    struct allocation_state {
        std::vector<size_t> requests;
        std::vector<backing_block> blocks;
        bool fail = false;
        size_t alignment = 0;
        size_t frees = 0;
        size_t creations = 0;
        size_t registrations = 0;
        size_t lookups = 0;
        bool create_success = true;
        bool register_success = true;
        xlio_allocator *registered_block = nullptr;
        ib_ctx_handler *registered_context = nullptr;
    };

    void SetUp() override;
    void TearDown() override;
    static allocation_state &state();
    static void *allocate_memory(size_t size);
    static void *allocate_other_memory(size_t size);
    static void free_memory(void *memory);
    static void free_other_memory(void *memory);
    static xlio_allocator *create_block(alloc_t alloc_func, free_t free_func);
    static bool register_block(xlio_allocator *block, ib_ctx_handler *context);
    static uint32_t find_lkey(const xlio_allocator *block, ib_ctx_handler *context);
    static const xlio_heap::hw_ops operations;
    size_t page_size = 0;
    size_t block_size = 0;

private:
    option_alloc_type::mode_t m_alloc_type;
    size_t m_metadata_block;
    size_t m_memory_limit;
    size_t m_memory_limit_user;
    bool m_was_frozen;
};

#endif // XLIO_HEAP_TEST_H
