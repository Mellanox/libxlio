/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "tcp_bind_plan_cache.h"
#include "core/netlink/tcp_bind_plan_discovery.h"
#include "core/util/sys_vars.h"
#include "vlogger/vlogger.h"
#include <algorithm>

namespace {
// Constant initialization keeps startup independent of ELF C++ constructor order.
std::once_flag init_once;
std::atomic<tcp_bind_plan_cache *> process_cache {nullptr};

// xlio_exit prints the final report in the DSO's default-priority destructor. Release
// the process snapshot afterwards, including in static builds and on an actual dlclose.
void __attribute__((destructor(101))) release_tcp_bind_plan()
{
    delete process_cache.exchange(nullptr);
}
} //namespace

void init_tcp_bind_plan()
{
    std::call_once(init_once, [] {
        const auto &config = safe_mce_sys();
        auto *cache =
            new tcp_bind_plan_cache(config.tcp_transparent_enable, config.tcp_bind_plan_file);
        process_cache.store(cache, std::memory_order_release);
        if (cache->source() == tcp_bind_source::unreadable_file ||
            cache->source() == tcp_bind_source::invalid_file) {
            vlog_printf(
                cache->source() == tcp_bind_source::unreadable_file ? VLOG_WARNING : VLOG_ERROR,
                "TCP bind plan %s: %s\n", config.tcp_bind_plan_file,
                cache->snapshot()->diagnostic.c_str());
        }
    });
}

const tcp_bind_plan *get_tcp_bind_plan()
{
    init_tcp_bind_plan();
    auto *cache = process_cache.load(std::memory_order_acquire);
    return cache->get([] {
        auto plan = discover_tcp_bind_plan();
        const auto level = plan.status == tcp_bind_status::complete ? VLOG_DEBUG : VLOG_WARNING;
        vlog_printf(level, "TCP bind plan discovery: entries=%zu status=%s\n", plan.entries.size(),
                    tcp_bind_status_name(plan.status));
        // The logger has a fixed-size buffer. Leave room for its timestamp and process fields.
        // Long table names or several conflicts must not hide the second rule in a warning.
        constexpr size_t chunk_size = VLOGGER_STR_SIZE / 2;
        const auto &detail = plan.diagnostic;
        for (size_t pos = 0; pos < detail.size();) {
            const size_t end = std::min(detail.find('\n', pos), detail.size());
            const size_t length = std::min(chunk_size, end - pos);
            vlog_printf(level, "TCP bind plan discovery: %.*s\n", static_cast<int>(length),
                        detail.data() + pos);
            pos += length;
            if (pos == end) {
                ++pos;
            }
        }
        return plan;
    });
}

const tcp_bind_plan *peek_tcp_bind_plan()
{
    auto *cache = process_cache.load(std::memory_order_acquire);
    return cache ? cache->snapshot() : nullptr;
}
