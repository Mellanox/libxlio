/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "dev/tcp_listener_claims.h"
#include "vlogger/vlogger.h"

bool tcp_listener_claims::acquire(in_port_t wire_port, const sock_addr &bound, int ifindex)
{
    std::lock_guard<std::mutex> guard(m_mutex);
    auto it = m_ports.find(wire_port);
    if (it == m_ports.end()) {
        m_ports.emplace(wire_port, claim {bound, 1});
        return true;
    }
    if (!(it->second.bound == bound)) {
        vlog_printf(
            VLOG_WARNING,
            "Conflicting TCP bind plan owners on ifindex=%d port=%u owner=%s requested=%s\n",
            ifindex, ntohs(wire_port), it->second.bound.to_str_ip_port(true).c_str(),
            bound.to_str_ip_port(true).c_str());
        return false;
    }
    ++it->second.registrations;
    return true;
}

void tcp_listener_claims::withdraw(in_port_t wire_port)
{
    std::lock_guard<std::mutex> guard(m_mutex);
    auto it = m_ports.find(wire_port);
    if (--it->second.registrations == 0) {
        m_ports.erase(it);
    }
}
