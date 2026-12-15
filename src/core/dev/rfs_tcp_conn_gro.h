/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef XLIO_RFS_TCP_CONN_GRO_H
#define XLIO_RFS_TCP_CONN_GRO_H

#include "dev/rfs_uc_tcp_gro.h"
#include "dev/tcp_rx_steering.h"

// Deliver packets for a connection admitted by a listener registration. The base
// class processes established packets when the ring enables GRO.
class rfs_tcp_conn_gro final : public rfs_uc_tcp_gro {
    // True if the SYN arrived through an additional transparent rule. Keep this flag
    // for diagnostic messages after a 5T child releases its shared rule.
    bool m_additional = false;

public:
    // Hold the registered flow while a socket callback consumes the batch.
    void flush(void *ready) override;

    // Create the software flow for a pending child on the ring that admitted its SYN.
    // Hold one reference to the shared hardware rule and direct handshake packets to the listener.
    rfs_tcp_conn_gro(flow_tuple &flow, shared_match &match, const tcp_syn_admission &admission,
                     sockinfo_tcp *child);

    // Release any shared rule that the connection still uses. The base class releases
    // the exact NIC rule if promotion installed one.
    ~rfs_tcp_conn_gro() override;

    // Switch packet delivery to the child after the handshake. In 5-tuple mode, install
    // the exact rule first. Return false if the child sink or its rule cannot be installed.
    bool promote();

    // Clear the socket reference to this flow, flush any GRO stream and release the map
    // reference. An active receive callback can still hold the flow until it returns.
    void retire();

    // Send handshake packets to the listener and established packets to the child sink.
    // Hold a reference during delivery because the callback can remove this flow.
    bool rx_dispatch_packet(mem_buf_desc_t *packet, void *ready) override;

    // Child socket for this exact wire tuple. The ring checks the owner before promotion or
    // removal. After promotion the child receives packets directly.
    sockinfo_tcp *m_owner = nullptr;

private:
    // Hold the flow across a receive callback. The callback can remove the exact tuple
    // from the ring and release the reference that the map held.
    void retain_dispatch() { ++m_dispatch_refs; }

    // Release one map or callback reference. Delete the flow when the last reference is released.
    void release_dispatch();

    // The listener receives handshake packets while this pointer is set. Promotion
    // clears it after the child sink and any required exact hardware rule are ready.
    sockinfo_tcp *m_pending_listener = nullptr;

    // The ring owns this match. A non-null pointer holds one hardware reference.
    // A 3T child keeps it until destruction. A 5T child releases it after its exact
    // rule is ready. Listener withdrawal can then proceed independently of the child.
    shared_match *m_shared_match = nullptr;

    // Identifies the listener registration that admitted the SYN. On a later SYN the
    // ring checks this ID even if another listener now uses the same hardware match.
    uint64_t m_registration_id = 0;

    // Identifies the Envoy worker that admitted this connection. The promotion log
    // uses this value after the listener has finished the handshake. Other callers use -1.
    int m_worker = -1;

    // The exact map holds one reference. Each active receive callback holds another.
    // Removing the entry releases the map reference. The last callback can then delete the RFS.
    unsigned m_dispatch_refs = 1;

    // Log installation or release of an exact NIC rule for a transparent connection.
    // Include the wire endpoints, queue and masks so the rule can be identified.
    void log_exact(const char *action) const;
};

#endif
