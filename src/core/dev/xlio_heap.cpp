/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "xlio_heap.h"
#include "xlio_allocator_hw.h"

#include <algorithm>
#include <mutex>
#include <unordered_map>
#include <unistd.h>

#include "util/vtypes.h"
#include "vlogger/vlogger.h"
#include "xlio.h"

#define MODULE_NAME "allocator"

// See description at the xlio_memory_cb_t definition.
xlio_memory_cb_t g_user_memory_cb = nullptr;

/*
 * xlio_heap implementation
 */

struct heap_key {
    alloc_t alloc_func;
    free_t free_func;
    bool hw;

    bool operator==(const heap_key &key) const
    {
        return key.alloc_func == alloc_func && key.free_func == free_func && key.hw == hw;
    }
};

namespace std {
template <> class hash<heap_key> {
public:
    size_t operator()(const heap_key &key) const
    {
        return ((size_t)key.alloc_func ^ (size_t)key.free_func ^ key.hw);
    }
};
} // namespace std

static std::unordered_map<heap_key, xlio_heap *> s_heap_map;
static lock_mutex s_heap_lock;
static size_t s_pagesize;

/*static*/
xlio_heap *xlio_heap::get(alloc_t alloc_func, free_t free_func, bool hw)
{
    std::lock_guard<decltype(s_heap_lock)> lock(s_heap_lock);

    if (!alloc_func) {
        // Free is pointless without allocation function. Reset it for the key.
        free_func = nullptr;
    }

    heap_key key = {.alloc_func = alloc_func, .free_func = free_func, .hw = hw};
    auto item = s_heap_map.find(key);
    xlio_heap *heap = (item == s_heap_map.end()) ? nullptr : item->second;

    if (!heap) {
        heap = new xlio_heap(alloc_func, free_func, hw);
        s_heap_map[key] = heap;
    }
    return heap;
}

/*static*/
void xlio_heap::initialize()
{
    // Cache pagesize to align allocation requests.
    s_pagesize = (size_t)sysconf(_SC_PAGESIZE) ?: 4096U;
    // Support re-initialization after fork().
    s_heap_map.clear();
}

/*static*/
void xlio_heap::finalize()
{
    std::lock_guard<decltype(s_heap_lock)> lock(s_heap_lock);

    for (auto &item : s_heap_map) {
        delete item.second;
    }
    s_heap_map.clear();
}

xlio_heap::xlio_heap(alloc_t alloc_func, free_t free_func, bool hw)
    : m_latest_offset(0)
    , m_b_hw(hw)
    , m_p_alloc_func(alloc_func)
    , m_p_free_func(free_func)
{
    if (!expand()) {
        throw_xlio_exception("Couldn't allocate or register memory for XLIO heap.");
    }
}

xlio_heap::~xlio_heap()
{
    for (auto &block : m_blocks) {
        delete block;
    }
    m_blocks.clear();
}

bool xlio_heap::expand(size_t size /*=0*/)
{
    void *data;
    xlio_allocator_hw *block;

    if (!size && m_b_hw) {
        size = (m_p_alloc_func && safe_mce_sys().memory_limit_user)
            ? safe_mce_sys().memory_limit_user
            : safe_mce_sys().memory_limit;
    }
    size = size ?: safe_mce_sys().heap_metadata_block;

    if (!m_p_alloc_func && !m_b_hw) {
        block = new xlio_allocator_hw(ALLOC_TYPE_PREFER_HUGE);
    } else {
        block = new xlio_allocator_hw(m_p_alloc_func, m_p_free_func);
    }

    data = block ? block->alloc(size) : nullptr;
    if (m_b_hw && data) {
        if (!block->register_memory(nullptr)) {
            data = nullptr;
        }
    }
    if (!data) {
        goto error;
    }

    m_blocks.push_back(block);
    m_latest_offset = 0;

    if (m_b_hw && g_user_memory_cb) {
        g_user_memory_cb(data, size, block->page_size());
    }

    return true;

error:
    if (block) {
        delete block;
    }
    return false;
}

void *xlio_heap::alloc(size_t &size)
{
    std::lock_guard<decltype(m_lock)> lock(m_lock);

    size_t actual_size = (size + s_pagesize - 1) & ~(s_pagesize - 1U);
    void *data = nullptr;

repeat:
    if (actual_size + m_latest_offset <= m_blocks.back()->size()) {
        data = (void *)((uintptr_t)m_blocks.back()->data() + m_latest_offset);
        m_latest_offset += actual_size;
    } else if (!m_b_hw) {
        if (expand(std::max(safe_mce_sys().heap_metadata_block, actual_size))) {
            goto repeat;
        }
    }

    if (data) {
        size = actual_size;
    }
    return data;
}

bool xlio_heap::register_memory(ib_ctx_handler *p_ib_ctx_h)
{
    std::lock_guard<decltype(m_lock)> lock(m_lock);

    return m_b_hw && m_blocks.size() ? m_blocks.back()->register_memory(p_ib_ctx_h) : false;
}

uint32_t xlio_heap::find_lkey_by_ib_ctx(ib_ctx_handler *p_ib_ctx_h) const
{
    // Current implementation doesn't support runtime registrations, lock is not necessary.
    return m_b_hw && m_blocks.size() ? m_blocks.back()->find_lkey_by_ib_ctx(p_ib_ctx_h)
                                     : LKEY_ERROR;
}
