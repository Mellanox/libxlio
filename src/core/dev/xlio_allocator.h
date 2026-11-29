/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef _XLIO_DEV_XLIO_ALLOCATOR_H_
#define _XLIO_DEV_XLIO_ALLOCATOR_H_

#include <stddef.h>

#include "util/sys_vars.h" // alloc_mode_t, alloc_t, free_t

class xlio_allocator {
public:
    xlio_allocator();
    xlio_allocator(alloc_mode_t preferable_type);
    xlio_allocator(alloc_t alloc_func, free_t free_func);
    virtual ~xlio_allocator();

    void *alloc(size_t size);
    void *alloc_aligned(size_t size, size_t align);

    void *alloc_huge(size_t size);
    void *alloc_posix_memalign(size_t size, size_t align);
    void *alloc_malloc(size_t size);

    void dealloc();

    size_t size() { return m_size; }
    size_t page_size() { return m_page_size; }
    void *data() { return m_data; }

private:
    void print_hugepages_warning(size_t requested_size);

protected:
    alloc_mode_t m_type;
    void *m_data;
    size_t m_size;
    size_t m_page_size;

private:
    alloc_t m_memalloc;
    free_t m_memfree;
};

#endif /* _XLIO_DEV_XLIO_ALLOCATOR_H_ */
