/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef XLIO_RFS_TCP_CHILD_GRO_H
#define XLIO_RFS_TCP_CHILD_GRO_H

#include "dev/rfs_tcp_child.h"
#include "dev/tcp_gro_stream.h"

class rfs_tcp_child_gro final : public rfs_tcp_child {
public:
    using rfs_tcp_child::rfs_tcp_child;

private:
    bool dispatch_established(mem_buf_desc_t *packet, void *ready) override;
    void release_gro() override;
    // Pending packets go to the listener. Only established child traffic enters this stream.
    tcp_gro_stream m_stream {*this};
};

#endif
