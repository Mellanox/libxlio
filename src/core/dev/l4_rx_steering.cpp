/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "dev/l4_rx_steering.h"
#include "dev/net_device_table_mgr.h"
#include "proto/transparent_bind_plan.h"
#include "core/tuning_report_printer.h"
#include "vlogger/vlogger.h"
#include <algorithm>
#include <cerrno>

int l4_rx_device_selection::prepare()
{
    const auto *plan = get_transparent_bind_plan();
    if (plan && plan->m_scan_error) {
        errno = plan->m_scan_error;
        return -1;
    }
    return 0;
}

void l4_rx_device_selection::select(const sock_addr &bound)
{
    const auto *plan = peek_transparent_bind_plan();
    if (!plan) {
        return;
    }
    const auto ip = bound.get_ip_addr().get_in_addr();
    const auto port = ntohs(bound.get_in_port());
    const auto *device = ip
        ? g_p_net_device_table_mgr->get_net_device_val(ip_addr(bound.get_ip_addr(), AF_INET))
        : nullptr;
    for (const auto &target_listener : plan->m_listeners) {
        for (const auto &entry : target_listener.m_entries) {
            // Entries for another device do not participate in this listener's installation.
            if (ip &&
                (!device || (entry.m_ifname != "*" && entry.m_ifname != device->get_ifname()))) {
                continue;
            }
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
    if (!has_additional_rules()) {
        vlog_printf(VLOG_WARNING,
                    "No matching transparent bind plan entry for listener %s. "
                    "Only ordinary local bind rules will be installed.\n",
                    bound.to_str_ip_port(true).c_str());
    }
}

bool l4_rx_device_selection::includes(const std::string &device) const
{
    return m_any_device || m_required.count(device);
}

bool l4_rx_device_selection::covered_by(const std::set<std::string> &devices) const
{
    return (!m_any_device || !devices.empty()) &&
        std::includes(devices.begin(), devices.end(), m_required.begin(), m_required.end());
}

void l4_rx_device_selection::report_failure(int fd, bool unsupported_ring)
{
    g_tuning_report_counters.m_transparent_install_failures.fetch_add(1, std::memory_order_relaxed);
    if (unsupported_ring) {
        vlog_printf(VLOG_WARNING,
                    "Transparent bind plan needs simple receive rings for listener fd %d\n", fd);
    } else {
        vlog_printf(VLOG_WARNING,
                    "Transparent bind plan installation incomplete for listener fd %d\n", fd);
    }
}
