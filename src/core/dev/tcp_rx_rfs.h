/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TCP_RX_RFS_H
#define XLIO_TCP_RX_RFS_H
#include "dev/rfs_uc_tcp_gro.h"
#include <memory>

class tcp_shared_rfs : public rfs_uc {
public:
    using rfs_uc::rfs_uc;
    // Listener registrations under one software destination key. Each element identifies one
    // socket, ingress address and physical match. Dispatch selects a matching registration
    // and copies it before passing the packet to the socket.
    std::vector<tcp_syn_admission> registrations;
    const tcp_syn_admission *select(const mem_buf_desc_t *packet) const;
    ~tcp_shared_rfs() override;
};

class tcp_connection_rfs : public rfs_uc_tcp_gro {
public:
    tcp_connection_rfs(flow_tuple &flow, std::unique_ptr<rfs_rule_filter> filter,
                       const tcp_syn_admission &admission, sockinfo_tcp *child);
    ~tcp_connection_rfs() override;
    bool promote();
    void retire();
    bool rx_dispatch_packet(mem_buf_desc_t *packet, void *ready) override;
    // Child socket for this exact wire tuple. The ring checks the owner before promotion or
    // removal. After promotion the child receives packets directly.
    sockinfo_tcp *owner;

private:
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
