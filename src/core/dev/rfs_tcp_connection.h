/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef XLIO_RFS_TCP_CONNECTION_H
#define XLIO_RFS_TCP_CONNECTION_H

#include "dev/rfs_uc.h"
#include "dev/tcp_rx_steering.h"
#include <memory>

class rfs_tcp_connection : public rfs_uc {
public:
    rfs_tcp_connection(flow_tuple &flow, std::unique_ptr<rfs_rule_filter> filter,
                       const tcp_syn_admission &admission, sockinfo_tcp *child);
    ~rfs_tcp_connection() override;
    bool promote();
    void retire();
    bool rx_dispatch_packet(mem_buf_desc_t *packet, void *ready) override;
    // Child socket for this exact wire tuple. The ring checks the owner before promotion or
    // removal. After promotion the child receives packets directly.
    sockinfo_tcp *owner;

private:
    virtual bool dispatch_established(mem_buf_desc_t *packet, void *ready);
    virtual void release_gro() {}
    // Copy of the registration that admitted the SYN. Pending packets go to its listener.
    // The child uses its ring and rule keys to release the shared match on promotion or close.
    tcp_syn_admission m_admission;
    // Identifier assigned when the child receives its exact map entry. The SYN and promotion
    // logs use it to trace one handshake across the change from listener to child dispatch.
    uint64_t m_handshake;
    // False while the listener processes this child's handshake. Promotion sets it to true
    // after installing the child sink and, in 5T mode, the exact hardware rule.
    bool m_established = false;
    // The exact map holds one reference. Each active receive callback holds another.
    // Removing the entry releases the map reference. The last callback can then delete the RFS.
    unsigned m_dispatch_refs = 1;
    void release_dispatch();
    void log_exact(const char *action) const;
};

#endif
