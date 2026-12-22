/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "tcp_rx_steering.h"
#include "ring_slave.h"
#include "tcp_rx_log.h"
#include "core/proto/transparent_bind_plan.h"
#include "core/sock/sockinfo_tcp.h"

void tcp_syn_admission::log_pending_attach_failure(const flow_tuple &flow, int child_fd,
                                                   const char *reason,
                                                   const void *other_rx_ring) const
{
    vlog_printf(VLOG_DEBUG,
                "capture-pending-attach-failed reason=%s client=%s original=%s listener_fd=%d "
                "child_fd=%d ifindex=%d worker=%d registration=%lu rule_port=%u priority=%u "
                "rx_ring=%p other_rx_ring=%p\n",
                reason, tcp_rx_log::peer(flow).c_str(), tcp_rx_log::service(flow).c_str(),
                m_listener->get_fd(), child_fd, m_ring->get_if_index(), m_worker, m_registration,
                ntohs(m_destination.get_in_port()), m_scope.m_priority, static_cast<void *>(m_ring),
                other_rx_ring);
}

void log_tcp_listener_steering(sockinfo_tcp &listener, int parent_fd, int worker_id)
{
    const auto *plan = peek_transparent_bind_plan();
    sock_addr bound;
    socklen_t len = bound.get_socklen();
    if (plan && listener.getsockname(bound.get_p_sa(), &len) == 0) {
        const int fd = listener.get_fd();
        vlog_printf(VLOG_DEBUG, "%s local=%s fd=%d parent_fd=%d worker=%d entries=%zu\n",
                    fd == parent_fd ? "capture-worker-listener" : "capture-worker-copy",
                    bound.to_str_ip_port(true).c_str(), fd, parent_fd, worker_id,
                    plan->entry_count());
    }
}
