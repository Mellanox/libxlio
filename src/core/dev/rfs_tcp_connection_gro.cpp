/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "dev/rfs_tcp_connection_gro.h"

bool rfs_tcp_connection_gro::dispatch_established(mem_buf_desc_t *packet, void *ready)
{
    return m_stream.rx_dispatch_packet(packet, ready);
}

void rfs_tcp_connection_gro::release_gro()
{
    m_stream.release();
}
