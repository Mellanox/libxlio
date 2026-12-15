/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "rfs_tcp_conn.h"
#include "tcp_rx_log.h"
#include "core/sock/sockinfo_tcp.h"

rfs_tcp_conn::rfs_tcp_conn(flow_tuple &flow, shared_match &match,
                           const tcp_syn_admission &admission, sockinfo_tcp *child)
    : rfs_uc(&flow, admission.m_ring, nullptr, FLOW_TAG_MASK)
    , m_additional(admission.m_additional)
    , m_owner(child)
    , m_pending_listener(admission.m_listener)
    , m_shared_match(&match)
    , m_registration_id(admission.m_registration)
    , m_worker(admission.m_worker)
{
    if (admission.m_additional) {
        vlog_printf(VLOG_DEBUG,
                    "capture-syn client=%s original=%s registration=%lu ifindex=%d "
                    "worker=%d rx_queue=%p\n",
                    tcp_rx_log::peer(flow).c_str(), tcp_rx_log::service(flow).c_str(),
                    admission.m_registration, admission.m_ring->get_if_index(), admission.m_worker,
                    static_cast<ring_simple *>(admission.m_ring)->get_hw_rx_queue());
    }
    // Acquire the reference after all constructor work that can throw. Destruction
    // balances this increment even when the ring cannot publish the exact tuple.
    ++m_shared_match->m_rule.counter;
}

rfs_tcp_conn *rfs_tcp_conn::registered_child(rfs *flow)
{
    auto *connection = dynamic_cast<rfs_tcp_conn *>(flow);
    return connection && connection->m_owner ? connection : nullptr;
}

void rfs_tcp_conn::log_exact(const char *action) const
{
    if (m_additional) {
        vlog_printf(VLOG_DEBUG,
                    "capture-exact action=%s client=%s original=%s rule=%p rx_queue=%p priority=%u "
                    "src_mask=%#x dst_mask=%#x src_port_mask=%u dst_port_mask=%u\n",
                    action, tcp_rx_log::peer(m_flow_tuple).c_str(),
                    tcp_rx_log::service(m_flow_tuple).c_str(), m_rfs_flow,
                    static_cast<ring_simple *>(m_p_ring)->get_hw_rx_queue(), m_priority,
                    m_match_mask.src.ipv4, m_match_mask.dst.ipv4, m_match_mask.src_port,
                    m_match_mask.dst_port);
    }
}

void rfs_tcp_conn::retire()
{
    if (m_owner && m_owner->get_rfs_ptr() == this) {
        m_owner->set_rfs_ptr(nullptr);
    }
    release_gro();
    release_dispatch();
}

void rfs_tcp_conn::release_dispatch()
{
    if (!--m_dispatch_refs) {
        delete this;
    }
}

rfs_tcp_conn::~rfs_tcp_conn()
{
    if (m_rfs_flow) {
        log_exact("release");
    }
    if (m_shared_match) {
        m_p_ring->release_listener_match(*m_shared_match);
    }
}

bool rfs_tcp_conn::promote()
{
    if (!m_pending_listener) {
        return true;
    }
    if (!add_sink(m_owner)) {
        return false;
    }
    if (!safe_mce_sys().tcp_3t_rules) {
        bool created;
        try {
            created = create_flow();
        } catch (const std::bad_alloc &) {
            // If debug formatting failed after create_flow published the rule, keep it.
            created = m_rfs_flow != nullptr;
        }
        if (!created) {
            del_sink(m_owner);
            return false;
        }
        m_p_ring->release_listener_match(*m_shared_match);
        m_shared_match = nullptr;
        log_exact("install");
    }
    m_pending_listener = nullptr;
    m_owner->set_rfs_ptr(this);
    if (m_additional) {
        vlog_printf(VLOG_DEBUG,
                    "capture-promote client=%s original=%s registration=%lu fd=%d "
                    "worker=%d rx_queue=%p steering=%s\n",
                    tcp_rx_log::peer(m_flow_tuple).c_str(),
                    tcp_rx_log::service(m_flow_tuple).c_str(), m_registration_id, m_owner->get_fd(),
                    m_worker, static_cast<ring_simple *>(m_p_ring)->get_hw_rx_queue(),
                    m_shared_match ? "3t" : "5t");
    }
    return true;
}

bool rfs_tcp_conn::rx_dispatch_packet(mem_buf_desc_t *packet, void *ready)
{
    // A child in TIME_WAIT can receive a new SYN after the application closes its listener.
    // The lwIP reuse callback would then use pcb->listen_sock to access the listener object.
    // XLIO may already have deleted that object.
    // Drop the SYN if the original registration is gone. This keeps the callback from using
    // a dangling pointer. A replacement listener misses the SYN, so a client that reuses
    // the same tuple can time out while the old child remains in TIME_WAIT.
    // This is better than a seg fault.
    if (unlikely(packet->rx.tcp.p_tcp_h->syn) && m_owner && !m_pending_listener &&
        !m_p_ring->has_tcp_registration(m_registration_id)) {
        return false;
    }
    if (m_additional && m_owner && !m_pending_listener && packet->rx.sz_payload) {
        vlog_printf(VLOG_DEBUG, "capture-rx client=%s original=%s fd=%d bytes=%zu\n",
                    tcp_rx_log::peer(m_flow_tuple).c_str(),
                    tcp_rx_log::service(m_flow_tuple).c_str(), m_owner->get_fd(),
                    static_cast<size_t>(packet->rx.sz_payload));
    }
    retain_dispatch();
    bool keep;
    if (!m_pending_listener) {
        keep = dispatch_established(packet, ready);
    } else {
        packet->reset_ref_count();
        keep = m_pending_listener->rx_input_cb(packet, ready);
    }
    // A terminal handshake error can retire this RFS inside the callback.
    release_dispatch();
    return keep;
}

bool rfs_tcp_conn::dispatch_established(mem_buf_desc_t *packet, void *ready)
{
    return rfs_uc::rx_dispatch_packet(packet, ready);
}
