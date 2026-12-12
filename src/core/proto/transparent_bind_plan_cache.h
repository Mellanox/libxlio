/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TRANSPARENT_BIND_PLAN_CACHE_H
#define XLIO_TRANSPARENT_BIND_PLAN_CACHE_H

#include "transparent_bind_plan.h"
#include <atomic>
#include <functional>
#include <mutex>

enum class transparent_bind_plan_source { disabled, automatic, manual, unreadable_file };

class transparent_bind_plan_cache {
public:
    transparent_bind_plan_cache(bool enabled, const char *manual_file);
    const transparent_bind_plan *get_plan(const std::function<transparent_bind_plan()> &scan,
                                          void (*report)(const transparent_bind_plan &) = nullptr);
    const transparent_bind_plan *snapshot() const
    {
        return m_published.load(std::memory_order_acquire);
    }
    transparent_bind_plan_source source() const { return m_source; }

private:
    // Source selected at initialization. It distinguishes disabled capture, automatic
    // discovery, and a manual file or file error. Only automatic mode can start a scan.
    transparent_bind_plan_source m_source;
    // Coordinates the first automatic scan. Concurrent listeners wait here for its result,
    // including an empty plan or a failure.
    std::once_flag m_scan_once;
    // Storage for the process plan. The manual reader or the first automatic scan fills it
    // once. Listeners can read it for the lifetime of this cache.
    transparent_bind_plan m_plan;
    // Pointer to the completed plan. A null pointer means no result is available. Reports can
    // check it without starting a scan or waiting for one.
    std::atomic<const transparent_bind_plan *> m_published {nullptr};
};
#endif
