/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "rfs_tcp_shared.h"

namespace {
bool matches_prefix(in_addr_t address, in_addr_t network, uint8_t length)
{
    return !length || ((ntohl(address ^ network) >> (32 - length)) == 0);
}
} // namespace

const tcp_syn_admission *rfs_tcp_shared::select_next(const mem_buf_desc_t *packet,
                                                     size_t &next) const
{
    while (next < m_registrations.size()) {
        const tcp_syn_admission &r = m_registrations[next++];
        const auto &src = packet->rx.src;
        const auto &dst = packet->rx.dst;
        if ((ntohs(src.get_in_port()) & r.m_scope.m_worker_mask) == r.m_scope.m_worker_value &&
            matches_prefix(src.get_ip_addr().get_in_addr(), r.m_scope.m_source,
                           r.m_scope.m_source_prefix) &&
            matches_prefix(dst.get_ip_addr().get_in_addr(),
                           r.m_destination.get_ip_addr().get_in_addr(),
                           r.m_scope.m_destination_prefix) &&
            (!r.m_additional ||
             (packet->rx.tcp.p_tcp_h->syn && !packet->rx.tcp.p_tcp_h->ack &&
              !packet->rx.tcp.p_tcp_h->rst))) {
            return &r;
        }
    }
    return nullptr;
}

rfs_tcp_shared::~rfs_tcp_shared()
{
    for (const auto &r : m_registrations) {
        r.m_ring->withdraw_tcp_registration(r);
    }
}
