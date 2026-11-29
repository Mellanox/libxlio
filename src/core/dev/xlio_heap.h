/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef _XLIO_DEV_XLIO_HEAP_H_
#define _XLIO_DEV_XLIO_HEAP_H_

#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "utils/lock_wrapper.h"
#include "util/sys_vars.h" // alloc_t, free_t

class ib_ctx_handler;
class xlio_allocator_hw;

class xlio_heap {
public:
    static xlio_heap *get(alloc_t alloc_func, free_t free_func, bool hw);
    static void initialize();
    static void finalize();

    void *alloc(size_t &size);
    bool register_memory(ib_ctx_handler *p_ib_ctx_h);
    uint32_t find_lkey_by_ib_ctx(ib_ctx_handler *p_ib_ctx_h) const;

    bool is_hw() const { return m_b_hw; }

private:
    xlio_heap(alloc_t alloc_func, free_t free_func, bool hw);
    ~xlio_heap();
    bool expand(size_t size = 0);

    lock_mutex m_lock;
    std::vector<xlio_allocator_hw *> m_blocks;
    unsigned long m_latest_offset;

    bool m_b_hw;
    alloc_t m_p_alloc_func;
    free_t m_p_free_func;
};

#endif /* _XLIO_DEV_XLIO_HEAP_H_ */
