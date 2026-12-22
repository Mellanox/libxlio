/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "tcp_syn_admission.h"
#include "ring_slave.h"
#include "tcp_rx_log.h"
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
