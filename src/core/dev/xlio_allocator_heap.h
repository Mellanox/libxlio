/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef _XLIO_DEV_XLIO_ALLOCATOR_HEAP_H_
#define _XLIO_DEV_XLIO_ALLOCATOR_HEAP_H_

#include <stddef.h>
#include <stdint.h>

#include "xlio_heap.h"

class ib_ctx_handler;

class xlio_allocator_heap {
public:
    // Non-owning handle: callbacks/backend identify a heap owned by the registry.
    xlio_allocator_heap(alloc_t alloc_func, free_t free_func,
                        const xlio_heap::hw_ops *hardware = nullptr);
    xlio_allocator_heap();
    ~xlio_allocator_heap();

    void *alloc(size_t &size);
    void *alloc_and_reg_mr(size_t &size, ib_ctx_handler *p_ib_ctx_h);
    bool register_memory(ib_ctx_handler *p_ib_ctx_h);
    uint32_t find_lkey_by_ib_ctx(ib_ctx_handler *p_ib_ctx_h) const;

private:
    xlio_heap *m_p_heap;
    /* Currently we don't support free, so no need to track allocated blocks */
};

#endif /* _XLIO_DEV_XLIO_ALLOCATOR_HEAP_H_ */
