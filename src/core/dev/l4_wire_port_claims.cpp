/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "dev/l4_wire_port_claims.h"
#include "vlogger/vlogger.h"

bool l4_wire_port_claims::acquire(in_port_t wire_port, const sock_addr &bound, int ifindex)
{
    std::lock_guard<std::mutex> guard(m_mutex);
    auto it = m_ports.find(wire_port);
    if (it == m_ports.end()) {
        m_ports.emplace(wire_port, claim {bound, 1});
        return true;
    }
    if (!(it->second.m_bound == bound)) {
        vlog_printf(VLOG_WARNING,
                    "Conflicting Transparent bind plan owners on ifindex=%d port=%u owner=%s "
                    "requested=%s\n",
                    ifindex, ntohs(wire_port), it->second.m_bound.to_str_ip_port(true).c_str(),
                    bound.to_str_ip_port(true).c_str());
        return false;
    }
    ++it->second.m_registrations;
    return true;
}

void l4_wire_port_claims::withdraw(in_port_t wire_port)
{
    std::lock_guard<std::mutex> guard(m_mutex);
    auto it = m_ports.find(wire_port);
    if (it == m_ports.end()) {
        vlog_printf(VLOG_WARNING, "Cannot withdraw unregistered wire port %u\n", ntohs(wire_port));
        return;
    }
    if (--it->second.m_registrations == 0) {
        m_ports.erase(it);
    }
}
