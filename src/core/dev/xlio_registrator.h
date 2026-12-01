/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef _XLIO_DEV_XLIO_REGISTRATOR_H_
#define _XLIO_DEV_XLIO_REGISTRATOR_H_

#include <stddef.h>
#include <stdint.h>
#include <unordered_map>

class ib_ctx_handler;

class xlio_registrator {
public:
    xlio_registrator();
    virtual ~xlio_registrator();

    bool register_memory(void *data, size_t size, ib_ctx_handler *p_ib_ctx_h, uint64_t access);
    bool register_memory(void *data, size_t size, ib_ctx_handler *p_ib_ctx_h);
    void deregister_memory();

    uint32_t find_lkey_by_ib_ctx(ib_ctx_handler *p_ib_ctx_h) const;

private:
    uint32_t register_memory_single(void *data, size_t size, ib_ctx_handler *p_ib_ctx_h,
                                    uint64_t access);

    std::unordered_map<ib_ctx_handler *, uint32_t> m_lkey_map_ib_ctx;
};

#endif /* _XLIO_DEV_XLIO_REGISTRATOR_H_ */
