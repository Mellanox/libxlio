/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "xlio_allocator_hw.h"

#include "ib/base/verbs_extra.h"

xlio_allocator_hw::xlio_allocator_hw()
    : xlio_allocator()
    , xlio_registrator()
{
}

xlio_allocator_hw::xlio_allocator_hw(alloc_mode_t preferable_type)
    : xlio_allocator(preferable_type)
    , xlio_registrator()
{
}

xlio_allocator_hw::xlio_allocator_hw(alloc_t alloc_func, free_t free_func)
    : xlio_allocator(alloc_func, free_func)
    , xlio_registrator()
{
}

/*virtual*/
xlio_allocator_hw::~xlio_allocator_hw()
{
}

void *xlio_allocator_hw::alloc_and_reg_mr(size_t size, ib_ctx_handler *p_ib_ctx_h, uint64_t access)
{
    m_data = alloc(size);
    if (!m_data) {
        return nullptr;
    }

    if (!xlio_registrator::register_memory(m_data, m_size, p_ib_ctx_h, access)) {
        dealloc();
    }
    return m_data;
}

void *xlio_allocator_hw::alloc_and_reg_mr(size_t size, ib_ctx_handler *p_ib_ctx_h)
{
    return alloc_and_reg_mr(size, p_ib_ctx_h, XLIO_IBV_ACCESS_LOCAL_WRITE);
}

bool xlio_allocator_hw::register_memory(ib_ctx_handler *p_ib_ctx_h)
{
    return m_data && xlio_registrator::register_memory(m_data, m_size, p_ib_ctx_h);
}

// Return one immutable table whose address also identifies hardware heaps in
// the registry. Its callbacks always operate on blocks created by this factory.
const xlio_heap::hw_ops &xlio_allocator_hw::heap_operations()
{
    static const xlio_heap::hw_ops operations = {create_heap_block, register_heap_block,
                                                 find_heap_lkey};
    return operations;
}

// Construct the existing registered allocator; allocation follows in xlio_heap.
xlio_allocator *xlio_allocator_hw::create_heap_block(alloc_t alloc_func, free_t free_func)
{
    return new xlio_allocator_hw(alloc_func, free_func);
}

// Forward registration using the concrete type paired with create_heap_block.
bool xlio_allocator_hw::register_heap_block(xlio_allocator *block, ib_ctx_handler *p_ib_ctx_h)
{
    return static_cast<xlio_allocator_hw *>(block)->register_memory(p_ib_ctx_h);
}

// Forward lkey lookup without exposing registration dependencies to xlio_heap.
uint32_t xlio_allocator_hw::find_heap_lkey(const xlio_allocator *block, ib_ctx_handler *p_ib_ctx_h)
{
    return static_cast<const xlio_allocator_hw *>(block)->find_lkey_by_ib_ctx(p_ib_ctx_h);
}
