/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "xlio_allocator_heap.h"
#include "xlio_heap.h"

#include "util/vtypes.h"
#include "vlogger/vlogger.h"

#define MODULE_NAME "allocator"

// Obtain the shared heap without depending on any concrete hardware allocator.
xlio_allocator_heap::xlio_allocator_heap(alloc_t alloc_func, free_t free_func,
                                         const xlio_heap::hw_ops *hardware)
{
    m_p_heap = xlio_heap::get(alloc_func, free_func, hardware);

    if (!m_p_heap) {
        throw_xlio_exception("Couldn't create XLIO heap.");
    }
}

// Default handles use the ordinary, growable metadata heap.
xlio_allocator_heap::xlio_allocator_heap()
    : xlio_allocator_heap(nullptr, nullptr)
{
}

xlio_allocator_heap::~xlio_allocator_heap()
{
}

void *xlio_allocator_heap::alloc(size_t &size)
{
    return m_p_heap->alloc(size);
}

void *xlio_allocator_heap::alloc_and_reg_mr(size_t &size, ib_ctx_handler *p_ib_ctx_h)
{
    NOT_IN_USE(p_ib_ctx_h);
    return m_p_heap->is_hw() ? alloc(size) : nullptr;
}

bool xlio_allocator_heap::register_memory(ib_ctx_handler *p_ib_ctx_h)
{
    return m_p_heap->register_memory(p_ib_ctx_h);
}

uint32_t xlio_allocator_heap::find_lkey_by_ib_ctx(ib_ctx_handler *p_ib_ctx_h) const
{
    return m_p_heap->find_lkey_by_ib_ctx(p_ib_ctx_h);
}
