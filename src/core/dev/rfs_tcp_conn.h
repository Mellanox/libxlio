/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef XLIO_RFS_TCP_CONN_H
#define XLIO_RFS_TCP_CONN_H

#include "dev/rfs_uc.h"
#include "dev/tcp_rx_steering.h"

// A flow-based TCP attachment uses the inherited sink list. For a connection admitted
// through a listener registration, the ring creates this object for the exact wire tuple.
// It delivers handshake packets to the listener and established packets to the child.
// It holds a reference to the shared hardware rule for as long as the child uses it.
class rfs_tcp_conn : public rfs_uc {
    // True if the SYN arrived through an additional transparent rule. Keep this flag
    // for diagnostic messages after a 5T child releases its shared rule.
    bool m_additional = false;

public:
    using rfs_uc::rfs_uc;
    // Return the connection only if a listener registration admitted its owner.
    static rfs_tcp_conn *registered_child(rfs *flow);
    rfs_tcp_conn(flow_tuple &flow, shared_match &match, const tcp_syn_admission &admission,
                 sockinfo_tcp *child);
    ~rfs_tcp_conn() override;
    bool promote();
    void retire();
    bool rx_dispatch_packet(mem_buf_desc_t *packet, void *ready) override;
    // Child socket for this exact wire tuple. The ring checks the owner before promotion or
    // removal. After promotion the child receives packets directly. Flow-based attachments
    // have no registered owner and use the ordinary sink list.
    sockinfo_tcp *owner = nullptr;

protected:
    void retain_dispatch() { ++m_dispatch_refs; }
    void release_dispatch();

private:
    virtual bool dispatch_established(mem_buf_desc_t *packet, void *ready);
    virtual void release_gro() {}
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
    void log_exact(const char *action) const;
};

#endif
