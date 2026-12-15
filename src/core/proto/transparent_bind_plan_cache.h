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

// Identify how the cache obtains its plan. An unreadable manual file has its own state so
// reports can distinguish the file error from automatic discovery.
enum class transparent_bind_plan_source { disabled, automatic, manual, unreadable_file };

// Own the process plan and publish it once it is ready. Concurrent listeners share the
// result, including an empty plan or a scan failure.
class transparent_bind_plan_cache {
public:
    // Select the source at initialization. When enabled with a manual file, read and validate
    // the file now. An empty path defers automatic discovery until a listener requests it.
    transparent_bind_plan_cache(bool enabled, const char *manual_file);

    // Return the published plan, or null if disabled. In automatic mode, call scan once,
    // validate its result, and call the optional report function before publication. Other
    // listeners wait for that first scan and receive the same result.
    const transparent_bind_plan *get_plan(const std::function<transparent_bind_plan()> &scan,
                                          void (*report)(const transparent_bind_plan &) = nullptr);

    // Inspect the published plan without starting a scan or waiting for one. Return null
    // until a result is available. The pointer stays valid for the lifetime of this cache.
    const transparent_bind_plan *snapshot() const
    {
        return m_ready.load(std::memory_order_acquire) ? &m_plan : nullptr;
    }

    // Return the source selected at initialization. Callers can distinguish a manual file
    // read error from an automatic scan that has not yet run.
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

    // The manual reader or the scanner sets this flag after it finishes writing m_plan.
    // A reader that sees true can read the complete result, including any error details.
    // While the flag is false, snapshot() returns immediately without reading m_plan.
    std::atomic<bool> m_ready {false};
};
#endif
