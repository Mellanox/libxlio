/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "dev/rfs_uc_tcp_gro.h"

rfs_uc_tcp_gro::rfs_uc_tcp_gro(flow_tuple *flow, ring_slave *ring, rfs_rule_filter *filter,
                               uint32_t flow_tag_id, int steering_index)
    : rfs_uc(flow, ring, filter, flow_tag_id, steering_index)
    , m_stream(*this)
{
}

bool rfs_uc_tcp_gro::rx_dispatch_packet(mem_buf_desc_t *packet, void *ready)
{
    return m_stream.rx_dispatch_packet(packet, ready);
}
