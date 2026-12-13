/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TCP_RX_STEERING_H
#define XLIO_TCP_RX_STEERING_H

#include "l4_rx_steering.h"

class flow_tuple;
class ring_slave;
class sockinfo_tcp;
class rfs_rule;

void log_tcp_listener_steering(sockinfo_tcp &listener, int parent_fd, int worker_id);

// The listener stores one admission record per registration. Receive dispatch copies
// the selected record to the callback stack. The ring checks the registration ID again
// before it uses the two keys to give the pending child its own hardware reference.
struct tcp_syn_admission {
    // Receive ring that owns this registration. A pending child uses this ring to publish
    // its exact tuple and to release the hardware match that admitted its SYN.
    ring_slave *ring;
    // Listening socket that receives the initial SYN and the packets for a pending child.
    // The child keeps the pointer until promotion, then sends packets to its own socket.
    sockinfo_tcp *listener;
    // Outer key of the hardware rule that admitted this SYN. The ring combines this copy
    // with the destination key when it attaches a pending child. The child then holds
    // the match directly and can release its reference after the listener closes.
    l4_rule_scope scope;
    // Inner hardware key with the IPv4 destination network and wire port. Port zero identifies
    // an all-port rule, even when the child's exact wire tuple has a nonzero port.
    sock_addr destination;
    // Local IPv4 address used for this registration's receive resources. The child uses it
    // to reserve the same ingress path when its original service address is non-local.
    ip_address local_if;
    // Identifier of this installed registration. Before publishing a pending child, the ring
    // checks that the listener still owns the same registration after the SYN callback.
    uint64_t registration;
    // Envoy worker number recorded at attach, or -1 outside an Envoy worker. Diagnostics use
    // it to associate SYN admission and child promotion with the receiving worker.
    int worker;
    // True for a transparent bind plan or automatic fallback registration. Admission then requires
    // a fresh SYN and a transparent listener. A local bind uses ordinary listener admission.
    bool additional;

    // If the device reservation selected a different ring, record its address as well.
    // Two receive rings can use the same interface index.
    void log_pending_attach_failure(const flow_tuple &flow, int child_fd, const char *reason,
                                    const void *other_rx_ring = nullptr) const;
};
#endif
