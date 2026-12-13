/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "rfs_tcp_connection.h"
#include "tcp_rx_log.h"
#include "core/sock/sockinfo_tcp.h"

rfs_tcp_connection::rfs_tcp_connection(flow_tuple &flow, tcp_shared_match &match,
                                       const tcp_syn_admission &admission, sockinfo_tcp *child)
    : rfs_uc(&flow, admission.ring, nullptr, FLOW_TAG_MASK)
    , m_additional(admission.additional)
    , owner(child)
    , m_pending_listener(admission.listener)
    , m_shared_match(&match)
    , m_registration_id(admission.registration)
    , m_worker(admission.worker)
{
    if (admission.additional) {
        vlog_printf(VLOG_DEBUG,
                    "capture-syn client=%s original=%s registration=%lu ifindex=%d "
                    "worker=%d rx_queue=%p\n",
                    tcp_rx_log::peer(flow).c_str(), tcp_rx_log::service(flow).c_str(),
                    admission.registration, admission.ring->get_if_index(), admission.worker,
                    static_cast<ring_simple *>(admission.ring)->get_hw_rx_queue());
    }
    // Acquire the reference after all constructor work that can throw. Destruction
    // balances this increment even when the ring cannot publish the exact tuple.
    ++m_shared_match->m_rule.counter;
}

void rfs_tcp_connection::log_exact(const char *action) const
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

void rfs_tcp_connection::retire()
{
    if (owner->get_rfs_ptr() == this) {
        owner->set_rfs_ptr(nullptr);
    }
    release_gro();
    release_dispatch();
}

void rfs_tcp_connection::release_dispatch()
{
    if (!--m_dispatch_refs) {
        delete this;
    }
}

rfs_tcp_connection::~rfs_tcp_connection()
{
    if (m_rfs_flow) {
        log_exact("release");
    }
    if (m_shared_match) {
        m_p_ring->release_listener_match(*m_shared_match);
    }
}

bool rfs_tcp_connection::promote()
{
    if (!m_pending_listener) {
        return true;
    }
    if (!add_sink(owner)) {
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
            del_sink(owner);
            return false;
        }
        m_p_ring->release_listener_match(*m_shared_match);
        m_shared_match = nullptr;
        log_exact("install");
    }
    m_pending_listener = nullptr;
    owner->set_rfs_ptr(this);
    if (m_additional) {
        vlog_printf(VLOG_DEBUG,
                    "capture-promote client=%s original=%s registration=%lu fd=%d "
                    "worker=%d rx_queue=%p steering=%s\n",
                    tcp_rx_log::peer(m_flow_tuple).c_str(),
                    tcp_rx_log::service(m_flow_tuple).c_str(), m_registration_id, owner->get_fd(),
                    m_worker, static_cast<ring_simple *>(m_p_ring)->get_hw_rx_queue(),
                    m_shared_match ? "3t" : "5t");
    }
    return true;
}

bool rfs_tcp_connection::rx_dispatch_packet(mem_buf_desc_t *packet, void *ready)
{
    // TIME_WAIT reuse passes the original listener to lwIP. A withdrawn registration
    // no longer holds that listener on this ring.
    if (unlikely(packet->rx.tcp.p_tcp_h->syn) && !m_pending_listener &&
        !m_p_ring->has_tcp_registration(m_registration_id)) {
        return false;
    }
    if (!m_pending_listener && m_additional && packet->rx.sz_payload) {
        vlog_printf(VLOG_DEBUG, "capture-rx client=%s original=%s fd=%d bytes=%zu\n",
                    tcp_rx_log::peer(m_flow_tuple).c_str(),
                    tcp_rx_log::service(m_flow_tuple).c_str(), owner->get_fd(),
                    static_cast<size_t>(packet->rx.sz_payload));
    }
    ++m_dispatch_refs;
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

bool rfs_tcp_connection::dispatch_established(mem_buf_desc_t *packet, void *ready)
{
    packet->reset_ref_count();
    return owner->rx_input_cb(packet, ready);
}
