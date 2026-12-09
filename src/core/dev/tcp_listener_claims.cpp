/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "dev/tcp_listener_claims.h"
#include "dev/rfs_uc.h"
#include "core/sock/sockinfo_tcp.h"
#include "dev/ring_simple.h"
#include <algorithm>

namespace {
bool intersect(in_addr_t a, in_addr_t b, uint8_t prefix)
{
    return !prefix || (ntohl(a ^ b) >> (32 - prefix)) == 0;
}
} //namespace

bool tcp_listener_claims::match::competes_with(const match &other) const
{
    const auto p = destination.get_in_port();
    const auto q = other.destination.get_in_port();
    return ring != other.ring && (!p || !q || p == q) &&
        !((scope.worker_value ^ other.scope.worker_value) & scope.worker_mask &
          other.scope.worker_mask) &&
        intersect(scope.source, other.scope.source,
                  std::min(scope.source_prefix, other.scope.source_prefix)) &&
        intersect(destination.get_ip_addr().get_in_addr(),
                  other.destination.get_ip_addr().get_in_addr(),
                  std::min(scope.destination_prefix, other.scope.destination_prefix));
}

bool tcp_listener_claims::match::ensure_active_rule()
{
    if (active_rule) {
        return true;
    }
    tcp_rule_scope live = scope;
    live.priority = scope.priority == tcp_base_local
        ? tcp_live_local
        : (scope.priority == tcp_base_fixed ? tcp_live_fixed : tcp_live_any);
    flow_tuple flow(destination.get_ip_addr(), destination.get_in_port(), ip_address::any_addr(), 0,
                    PROTO_TCP, AF_INET);
    rfs_uc builder(&flow, ring, nullptr, FLOW_TAG_MASK);
    active_rule = builder.create_listener_rule(live, destination);
    if (active_rule) {
        vlog_printf(VLOG_DEBUG, "TCP listener overlap installed ring=%p rule=%p priority=%u\n",
                    ring, active_rule, live.priority);
    }
    return active_rule != nullptr;
}

void tcp_listener_claims::match::clear_active_rule()
{
    if (active_rule) {
        ring->destroy_listener_rule(active_rule);
        active_rule = nullptr;
    }
}

bool tcp_listener_claims::acquire(rfs_rule *physical, ring_slave *ring, const sock_addr &bound,
                                  const tcp_rule_scope &scope, const sock_addr &destination,
                                  sockinfo_tcp *listener)
{
    std::lock_guard<std::mutex> guard(m_mutex);
    for (const auto &row : m_matches) {
        const auto &m = row.second;
        if (scope.priority != tcp_base_local && !m.listeners.empty() &&
            m.scope.priority == scope.priority &&
            m.destination.get_in_port() == destination.get_in_port() && !(m.bound == bound)) {
            vlog_printf(VLOG_WARNING, "Conflicting TCP bind plan owners on ifindex=%d port=%u\n",
                        ring->get_if_index(), ntohs(destination.get_in_port()));
            return false;
        }
    }
    auto result = m_matches.emplace(physical, match {ring, bound, scope, destination, {listener}});
    auto &m = result.first->second;
    if (!result.second) {
        const bool dormant = m.listeners.empty();
        m.listeners.push_back(listener);
        try {
            if (dormant && m.contenders && !m.ensure_active_rule()) {
                m.listeners.pop_back();
                return false;
            }
        } catch (...) {
            m.listeners.pop_back();
            throw;
        }
        m.bound = bound;
        return true;
    }
    // Arm both live routes at attach. Closing may then expose a lower-ranked listener
    // on a different queue by deleting a rule, even if a child retains the old match.
    bool ok = true;
    try {
        for (auto &row : m_matches) {
            auto &other = row.second;
            if (m.competes_with(other)) {
                ++m.contenders;
                if (!other.listeners.empty() && !other.ensure_active_rule()) {
                    ok = false;
                    break;
                }
            }
        }
        if (ok && m.contenders) {
            ok = m.ensure_active_rule();
        }
    } catch (const std::bad_alloc &) {
        ok = false;
    }
    if (!ok) {
        for (auto &row : m_matches) {
            if (!row.second.contenders) {
                row.second.clear_active_rule();
            }
        }
        m.clear_active_rule();
        m_matches.erase(result.first);
        return false;
    }
    for (auto &row : m_matches) {
        if (m.competes_with(row.second)) {
            ++row.second.contenders;
        }
    }
    m_overlaps.fetch_add(m.contenders, std::memory_order_release);
    return true;
}

void tcp_listener_claims::withdraw(rfs_rule *physical, sockinfo_tcp *listener)
{
    std::lock_guard<std::mutex> guard(m_mutex);
    auto &m = m_matches.at(physical);
    auto it = std::find(m.listeners.begin(), m.listeners.end(), listener);
    if (it == m.listeners.end()) {
        return;
    }
    m.listeners.erase(it);
    if (m.listeners.empty()) {
        m.clear_active_rule();
    }
}

void tcp_listener_claims::forget(rfs_rule *physical)
{
    std::lock_guard<std::mutex> guard(m_mutex);
    auto it = m_matches.find(physical);
    if (it == m_matches.end()) {
        return;
    }
    for (auto &row : m_matches) {
        if (it->second.competes_with(row.second) && !--row.second.contenders) {
            row.second.clear_active_rule();
        }
    }
    m_overlaps.fetch_sub(it->second.contenders, std::memory_order_release);
    it->second.clear_active_rule();
    m_matches.erase(it);
}

bool tcp_listener_claims::admits_syn(ring_slave *ingress, const sock_addr &src,
                                     const sock_addr &dst)
{
    // A descriptor alias may change the kernel flag through libc without entering XLIO.
    // Recheck only competing matches for this new SYN. Established and pending tuples
    // already selected their exact RFS before reaching this point.
    std::lock_guard<std::mutex> guard(m_mutex);
    unsigned best = UINT16_MAX;
    bool here = true;
    for (auto &row : m_matches) {
        auto &m = row.second;
        if (!m.contenders ||
            (m.destination.get_in_port() && m.destination.get_in_port() != dst.get_in_port()) ||
            (ntohs(src.get_in_port()) & m.scope.worker_mask) != m.scope.worker_value ||
            !intersect(src.get_ip_addr().get_in_addr(), m.scope.source, m.scope.source_prefix) ||
            !intersect(dst.get_ip_addr().get_in_addr(), m.destination.get_ip_addr().get_in_addr(),
                       m.scope.destination_prefix)) {
            continue;
        }
        bool live = std::any_of(m.listeners.begin(), m.listeners.end(), [&](sockinfo_tcp *socket) {
            return socket->tcp_rules_ready() &&
                (m.scope.priority == tcp_base_local || socket->refresh_ip_transparent());
        });
        if (!live) {
            m.clear_active_rule();
            continue;
        }
        try {
            if (!m.ensure_active_rule()) {
                return false;
            }
        } catch (const std::bad_alloc &) {
            return false;
        }
        if (m.scope.priority < best) {
            best = m.scope.priority;
            here = m.ring == ingress;
        } else if (m.scope.priority == best && m.ring == ingress) {
            here = true;
        }
    }
    // If hardware used the former winner, the SYN retransmission reaches the new queue.
    return here;
}
