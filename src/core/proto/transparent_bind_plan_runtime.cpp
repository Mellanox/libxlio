/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

// Keep the process-wide cache and its startup and shutdown code in this file.
// Unit tests can then link the bind plan and cache without initializing XLIO
// or linking its configuration and logging code.

#include "transparent_bind_plan_cache.h"
#include "core/netlink/transparent_bind_plan_discovery.h"
#include "core/util/sys_vars.h"
#include "vlogger/vlogger.h"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <stdexcept>

namespace {
// XLIO startup creates the cache before listeners can request a plan. Later calls to
// xlio_init() reuse the cache so all listeners in the process see the same snapshot.
transparent_bind_plan_cache *process_cache = nullptr;

// xlio_exit prints the final report in the DSO's default-priority destructor. Release
// the process snapshot afterwards, including in static builds and on an actual dlclose.
void __attribute__((destructor(101))) release_transparent_bind_plan()
{
    delete process_cache;
    process_cache = nullptr;
}
} //namespace

void init_transparent_bind_plan()
{
    if (process_cache) {
        return;
    }
    const auto &config = safe_mce_sys();
    try {
        process_cache = new transparent_bind_plan_cache(config.m_tcp_transparent_enable,
                                                        config.m_transparent_bind_plan_file);
        if (process_cache->source() == transparent_bind_plan_source::unreadable_file) {
            vlog_printf(VLOG_WARNING, "Transparent bind plan %s: %s\n",
                        config.m_transparent_bind_plan_file,
                        process_cache->snapshot()->m_diagnostic.c_str());
        }
    } catch (const std::invalid_argument &err) {
        vlog_printf(VLOG_ERROR, "Invalid transparent bind plan %s: %s\n",
                    config.m_transparent_bind_plan_file, err.what());
        std::exit(EXIT_FAILURE);
    } catch (const std::exception &err) {
        vlog_printf(VLOG_ERROR, "Cannot initialize the transparent bind plan cache: %s\n",
                    err.what());
        std::exit(EXIT_FAILURE);
    }
}

const transparent_bind_plan *get_transparent_bind_plan()
{
    return process_cache->get_plan(
        [] { return discover_transparent_bind_plan(); },
        [](const transparent_bind_plan &plan) {
            const auto level = plan.m_scan_error                          ? VLOG_ERROR
                : plan.m_status == transparent_bind_plan_status::complete ? VLOG_DEBUG
                                                                          : VLOG_WARNING;
            vlog_printf(level, "Transparent bind plan discovery: entries=%zu status=%s\n",
                        plan.entry_count(), transparent_bind_plan_status_name(plan.m_status));
            // The logger has a fixed-size buffer. Leave room for its timestamp and
            // process fields. Long table names or several conflicts must not hide the
            // second rule in a warning.
            constexpr size_t chunk_size = VLOGGER_STR_SIZE / 2;
            const auto &detail = plan.m_diagnostic;
            for (size_t pos = 0; pos < detail.size();) {
                const size_t end = std::min(detail.find('\n', pos), detail.size());
                const size_t length = std::min(chunk_size, end - pos);
                vlog_printf(level, "Transparent bind plan discovery: %.*s\n",
                            static_cast<int>(length), detail.data() + pos);
                pos += length;
                if (pos == end) {
                    ++pos;
                }
            }
            if (plan.m_scan_error) {
                vlog_printf(VLOG_ERROR, "Transparent listen failed during firewall discovery: %s\n",
                            strerror(plan.m_scan_error));
            }
        });
}

const transparent_bind_plan *peek_transparent_bind_plan()
{
    return process_cache ? process_cache->snapshot() : nullptr;
}
