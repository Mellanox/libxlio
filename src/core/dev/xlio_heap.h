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
class xlio_allocator;

class xlio_heap {
public:
    // Optional hardware operations, supplied together with their matching factory.
    // All functions must be valid. The immutable table must outlive its heaps;
    // its address is part of their registry key. A null table selects an ordinary,
    // growable heap. A supplied table selects a registered, fixed-size heap.
    struct hw_ops {
        xlio_allocator *(*create_block)(alloc_t, free_t);
        bool (*register_memory)(xlio_allocator *, ib_ctx_handler *);
        uint32_t (*find_lkey)(const xlio_allocator *, ib_ctx_handler *);
    };

    // Get the shared heap for this callback pair and operations-table identity.
    static xlio_heap *get(alloc_t alloc_func, free_t free_func, const hw_ops *hardware = nullptr);
    static void initialize();
    static void finalize();

    void *alloc(size_t &size);
    bool register_memory(ib_ctx_handler *p_ib_ctx_h);
    uint32_t find_lkey_by_ib_ctx(ib_ctx_handler *p_ib_ctx_h) const;

    bool is_hw() const { return m_hardware != nullptr; }

private:
    xlio_heap(alloc_t alloc_func, free_t free_func, const hw_ops *hardware);
    ~xlio_heap();
    bool expand(size_t size = 0);

    lock_mutex m_lock;
    // Own each backing block until heap finalization. Virtual destruction also
    // releases registration when the factory supplied a hardware allocator.
    std::vector<xlio_allocator *> m_blocks;
    unsigned long m_latest_offset;

    const hw_ops *const m_hardware;
    alloc_t m_p_alloc_func;
    free_t m_p_free_func;
};

#endif /* _XLIO_DEV_XLIO_HEAP_H_ */
