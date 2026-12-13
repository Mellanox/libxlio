/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "dev/l4_rx_steering.h"
#include "proto/transparent_bind_plan.h"
#include "core/tuning_report_printer.h"
#include "vlogger/vlogger.h"
#include <algorithm>

void l4_rx_device_selection::select(const sock_addr &bound)
{
    const auto *plan = get_transparent_bind_plan();
    if (!plan) {
        return;
    }
    const auto ip = bound.get_ip_addr().get_in_addr();
    const auto port = ntohs(bound.get_in_port());
    for (const auto &target_listener : plan->m_listeners) {
        for (const auto &entry : target_listener.m_entries) {
            uint16_t wire_port;
            if (plan->match_wire_port(target_listener, entry, ip, port, wire_port)) {
                if (entry.m_ifname == "*") {
                    m_any_device = true;
                } else {
                    m_required.insert(entry.m_ifname);
                }
            }
        }
    }
    m_bind_fallback = plan->has_auto_fallback() && !m_any_device && m_required.empty() && !ip;
}

bool l4_rx_device_selection::includes(const std::string &device, in_port_t bound_port) const
{
    if (m_any_device || m_required.count(device)) {
        return true;
    }
    const auto *plan = m_bind_fallback ? peek_transparent_bind_plan() : nullptr;
    return plan && plan->allows_fallback(device, ntohs(bound_port));
}

bool l4_rx_device_selection::covered_by(const std::set<std::string> &devices) const
{
    return (!m_any_device || !devices.empty()) &&
        std::includes(devices.begin(), devices.end(), m_required.begin(), m_required.end());
}

void l4_rx_device_selection::report_failure(int fd, bool unsupported_ring)
{
    g_tuning_report_counters.transparent_install_failures.fetch_add(1, std::memory_order_relaxed);
    if (unsupported_ring) {
        vlog_printf(VLOG_WARNING,
                    "Transparent bind plan needs simple receive rings for listener fd %d\n", fd);
    } else {
        vlog_printf(VLOG_WARNING,
                    "Transparent bind plan installation incomplete for listener fd %d\n", fd);
    }
}
