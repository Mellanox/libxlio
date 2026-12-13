/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "transparent_bind_plan_cache.h"
#include "core/netlink/transparent_bind_plan_discovery.h"
#include "core/util/sys_vars.h"
#include "vlogger/vlogger.h"
#include <algorithm>
#include <cstdlib>
#include <stdexcept>

namespace {
// Constant initialization keeps startup independent of ELF C++ constructor order.
std::once_flag init_once;
std::atomic<transparent_bind_plan_cache *> process_cache {nullptr};

// xlio_exit prints the final report in the DSO's default-priority destructor. Release
// the process snapshot afterwards, including in static builds and on an actual dlclose.
void __attribute__((destructor(101))) release_transparent_bind_plan()
{
    delete process_cache.exchange(nullptr);
}
} //namespace

void init_transparent_bind_plan()
{
    std::call_once(init_once, [] {
        const auto &config = safe_mce_sys();
        try {
            auto *cache = new transparent_bind_plan_cache(config.tcp_transparent_enable,
                                                          config.transparent_bind_plan_file);
            process_cache.store(cache, std::memory_order_release);
            if (cache->source() == transparent_bind_plan_source::unreadable_file) {
                vlog_printf(VLOG_WARNING, "Transparent bind plan %s: %s\n",
                            config.transparent_bind_plan_file,
                            cache->snapshot()->m_diagnostic.c_str());
            }
        } catch (const std::invalid_argument &err) {
            vlog_printf(VLOG_ERROR, "Invalid transparent bind plan %s: %s\n",
                        config.transparent_bind_plan_file, err.what());
            std::exit(EXIT_FAILURE);
        }
    });
}

const transparent_bind_plan *get_transparent_bind_plan()
{
    init_transparent_bind_plan();
    auto *cache = process_cache.load(std::memory_order_acquire);
    return cache->get_plan(
        [] { return discover_transparent_bind_plan(); },
        [](const transparent_bind_plan &plan) {
            const bool denied = plan.m_status == transparent_bind_plan_status::denied;
            const auto level = denied                                     ? VLOG_ERROR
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
            if (denied) {
                vlog_printf(VLOG_ERROR,
                            "Automatic transparent bind plan discovery requires permission to read "
                            "the firewall policy. Terminating the process.\n");
                std::_Exit(EXIT_FAILURE);
            }
        });
}

const transparent_bind_plan *peek_transparent_bind_plan()
{
    auto *cache = process_cache.load(std::memory_order_acquire);
    return cache ? cache->snapshot() : nullptr;
}
