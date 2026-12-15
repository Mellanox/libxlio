/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TCP_RX_STEERING_H
#define XLIO_TCP_RX_STEERING_H

#include "l4_rx_steering.h"

// The tuple identifies the two wire endpoints when a child cannot attach its receive rule.
class flow_tuple;

// The receive ring owns the registration. The child returns to it to attach its wire tuple.
class ring_slave;

// The listening socket receives the SYN and processes the handshake for the pending child.
class sockinfo_tcp;

void log_tcp_listener_steering(sockinfo_tcp &listener, int parent_fd, int worker_id);

// The ring stores one admission record per listener registration. Receive dispatch copies
// the selected record to the callback stack. The ring checks the registration ID again
// before it uses the two keys to give the pending child its own hardware reference.
struct tcp_syn_admission {
    // Receive ring that owns this registration. A pending child uses this ring to publish
    // its exact tuple and to release the hardware match that admitted its SYN.
    ring_slave *m_ring;

    // Listening socket that receives the initial SYN and the packets for a pending child.
    // The child keeps the pointer until promotion, then sends packets to its own socket.
    sockinfo_tcp *m_listener;

    // Outer key of the hardware rule that admitted this SYN. The ring combines this copy
    // with the destination key when it attaches a pending child. The child then holds
    // the match directly and can release its reference after the listener closes.
    l4_rule_scope m_scope;

    // Inner hardware key with the IPv4 destination network and wire port. Port zero identifies
    // an all-port rule, even when the child's exact wire tuple has a nonzero port.
    sock_addr m_destination;

    // Local IPv4 address used for this registration's receive resources. The child uses it
    // to reserve the same ingress path when its original service address is non-local.
    ip_address m_local_if;

    // Identifier of this installed registration. Before publishing a pending child, the ring
    // checks that the listener still owns the same registration when the SYN callback attaches
    // the child.
    uint64_t m_registration;

    // Envoy worker number recorded at attach, or -1 outside an Envoy worker. Diagnostics use
    // it to associate SYN admission and child promotion with the receiving worker.
    int m_worker;

    // A rule from the transparent bind plan sets this flag. The ring accepts only an initial
    // SYN through that rule. A rule from the local bind leaves the flag clear.
    bool m_additional;

    // Log the failed child attachment with its wire endpoints, listener and admitting rule.
    // Include both ring addresses if the reservation selected a different receive ring.
    // Two receive rings can use the same interface index.
    void log_pending_attach_failure(const flow_tuple &flow, int child_fd, const char *reason,
                                    const void *other_rx_ring = nullptr) const;
};
#endif
