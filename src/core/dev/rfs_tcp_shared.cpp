/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "rfs_tcp_shared.h"
#include "core/sock/sockinfo_tcp.h"

namespace {
bool matches_prefix(in_addr_t address, in_addr_t network, uint8_t length)
{
    return !length || ((ntohl(address ^ network) >> (32 - length)) == 0);
}
} // namespace

const tcp_syn_admission *rfs_tcp_shared::select(const mem_buf_desc_t *packet) const
{
    for (const auto &r : registrations) {
        const auto &src = packet->rx.src;
        const auto &dst = packet->rx.dst;
        if (r.listener->tcp_rules_ready() &&
            (ntohs(src.get_in_port()) & r.scope.worker_mask) == r.scope.worker_value &&
            matches_prefix(src.get_ip_addr().get_in_addr(), r.scope.source,
                           r.scope.source_prefix) &&
            matches_prefix(dst.get_ip_addr().get_in_addr(),
                           r.destination.get_ip_addr().get_in_addr(), r.scope.destination_prefix) &&
            (!r.additional ||
             (packet->rx.tcp.p_tcp_h->syn && !packet->rx.tcp.p_tcp_h->ack &&
              !packet->rx.tcp.p_tcp_h->rst))) {
            return &r;
        }
    }
    return nullptr;
}

rfs_tcp_shared::~rfs_tcp_shared()
{
    for (const auto &r : registrations) {
        r.ring->release_listener_match(r.scope, r.destination, true);
    }
}
