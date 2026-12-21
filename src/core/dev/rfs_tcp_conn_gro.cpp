/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "rfs_tcp_conn_gro.h"
#include "tcp_rx_log.h"
#include "core/sock/sockinfo_tcp.h"
#include <mutex>

bool rfs_tcp_conn_gro::s_is_gro_enabled = false;

rfs_tcp_conn_gro::rfs_tcp_conn_gro(flow_tuple &flow, shared_match &match,
                                   const tcp_syn_admission &admission, sockinfo_tcp *child)
    // Let the RFS constructor apply the same worker restrictions as for a flow-based
    // child. Only promote() can install this tag. The pending child uses the listener rule.
    : rfs_uc_tcp_gro(&flow, admission.m_ring, nullptr,
                     safe_mce_sys().tcp_3t_rules
                         ? FLOW_TAG_MASK
                         : admission.m_ring->get_flow_tag(child->get_flow_tag_val()))
    , m_pending_listener(admission.m_listener)
    , m_shared_match(&match)
    , m_registration_id(admission.m_registration)
{
    static std::once_flag gro_once;
    std::call_once(gro_once, [] { s_is_gro_enabled = safe_mce_sys().gro_streams_max != 0; });

    if (!add_sink(child)) {
        throw std::bad_alloc();
    }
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

void rfs_tcp_conn_gro::log_exact(const char *action) const
{
    vlog_printf(VLOG_DEBUG,
                "tcp-exact action=%s registration=%lu rule=%p priority=%u "
                "src_mask=%#x dst_mask=%#x src_port_mask=%u dst_port_mask=%u\n",
                action, m_registration_id, m_rfs_flow, m_priority, m_match_mask.src.ipv4,
                m_match_mask.dst.ipv4, m_match_mask.src_port, m_match_mask.dst_port);
}

void rfs_tcp_conn_gro::retire()
{
    if (get_owner()->get_rfs_ptr() == this) {
        get_owner()->set_rfs_ptr(nullptr);
    }
    release_gro();
    release_dispatch();
}

void rfs_tcp_conn_gro::release_dispatch()
{
    if (!--m_dispatch_refs) {
        delete this;
    }
}

rfs_tcp_conn_gro::~rfs_tcp_conn_gro()
{
    if (m_rfs_flow) {
        log_exact("release");
    }
    if (m_shared_match) {
        m_p_ring->release_listener_match(*m_shared_match);
    }
}

bool rfs_tcp_conn_gro::promote()
{
    if (!m_pending_listener) {
        return true;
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
            return false;
        }
        m_p_ring->release_listener_match(*m_shared_match);
        m_shared_match = nullptr;
        log_exact("install");
    }
    // The receive lock prevents dispatch until the rule and the socket pointer are ready.
    // A failed installation leaves the pending child attached to the listener.
    m_pending_listener = nullptr;
    get_owner()->set_rfs_ptr(this);
    vlog_printf(VLOG_DEBUG, "tcp-promote registration=%lu fd=%d steering=%s\n", m_registration_id,
                get_owner()->get_fd(), m_shared_match ? "3t" : "5t");
    return true;
}

bool rfs_tcp_conn_gro::rx_dispatch_packet(mem_buf_desc_t *packet, void *ready)
{
    // A child in TIME_WAIT can receive a new SYN after the application closes its listener.
    // The lwIP reuse callback would then use pcb->listen_sock to access the listener object.
    // XLIO may already have deleted that object.
    // Drop the SYN if the original registration is gone. This keeps the callback from using
    // a dangling pointer. A replacement listener misses the SYN, so a client that reuses
    // the same tuple can time out while the old child remains in TIME_WAIT.
    // This is better than a seg fault.
    if (unlikely(packet->rx.tcp.p_tcp_h->syn) && !m_pending_listener &&
        !m_p_ring->has_tcp_registration(m_registration_id)) {
        return false;
    }
    retain_dispatch();
    bool keep;
    if (!m_pending_listener) {
        keep = s_is_gro_enabled ? rfs_uc_tcp_gro::rx_dispatch_packet(packet, ready)
                                : rfs_uc::rx_dispatch_packet(packet, ready);
    } else {
        packet->reset_ref_count();
        keep = m_pending_listener->rx_input_cb(packet, ready);
    }
    // The application can detach the child during the receive callback.
    release_dispatch();
    return keep;
}

void rfs_tcp_conn_gro::flush(void *ready)
{
    retain_dispatch();
    rfs_uc_tcp_gro::flush(ready);
    release_dispatch();
}
