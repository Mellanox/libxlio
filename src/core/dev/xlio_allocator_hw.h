/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef _XLIO_DEV_XLIO_ALLOCATOR_HW_H_
#define _XLIO_DEV_XLIO_ALLOCATOR_HW_H_

#include "xlio_allocator.h"
#include "xlio_registrator.h"
#include "xlio_heap.h"

class xlio_allocator_hw : public xlio_allocator, public xlio_registrator {
public:
    xlio_allocator_hw();
    xlio_allocator_hw(alloc_mode_t preferable_type);
    xlio_allocator_hw(alloc_t alloc_func, free_t free_func);
    virtual ~xlio_allocator_hw();

    void *alloc_and_reg_mr(size_t size, ib_ctx_handler *p_ib_ctx_h, uint64_t access);
    void *alloc_and_reg_mr(size_t size, ib_ctx_handler *p_ib_ctx_h);
    bool register_memory(ib_ctx_handler *p_ib_ctx_h);

    // Stable factory/registration operations for the process-wide hardware heaps.
    static const xlio_heap::hw_ops &heap_operations();

private:
    static xlio_allocator *create_heap_block(alloc_t alloc_func, free_t free_func);
    static bool register_heap_block(xlio_allocator *block, ib_ctx_handler *p_ib_ctx_h);
    static uint32_t find_heap_lkey(const xlio_allocator *block, ib_ctx_handler *p_ib_ctx_h);
};

#endif /* _XLIO_DEV_XLIO_ALLOCATOR_HW_H_ */
