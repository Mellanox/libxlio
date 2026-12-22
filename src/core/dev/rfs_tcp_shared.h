/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef XLIO_RFS_TCP_SHARED_H
#define XLIO_RFS_TCP_SHARED_H

#include "dev/rfs_uc.h"
#include "dev/tcp_syn_admission.h"
#include <vector>

// Group the listeners that share one software destination key on a receive ring.
// Each registration describes the narrower hardware match used to admit a packet.
class rfs_tcp_shared : public rfs_uc {
public:
    // Initialize the unicast flow for this destination key. The ring adds listener
    // registrations as it installs their hardware matches.
    using rfs_uc::rfs_uc;

    // Listener registrations under one software destination key. Each element identifies one
    // socket, ingress address and physical match. Dispatch selects a matching registration
    // and copies it before passing the packet to the socket.
    std::vector<tcp_syn_admission> m_registrations;

    // Start at next and advance it past the matching registration. If the listener is full,
    // the caller can resume the search at the next registration under the same key.
    // Additional rules accept only an initial SYN. Return null when no more entries match.
    const tcp_syn_admission *select_next(const mem_buf_desc_t *packet, size_t &next) const;

    // Withdraw each remaining registration from its ring to release its hardware reference
    // and any wire-port claim.
    ~rfs_tcp_shared() override;
};

#endif
