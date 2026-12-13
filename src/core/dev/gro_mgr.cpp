/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "dev/gro_mgr.h"
#include "dev/tcp_gro_stream.h"
#include "utils/bullseye.h"
#include "vlogger/vlogger.h"

#define MODULE_NAME "gro_mgr"

gro_mgr::gro_mgr(uint32_t flow_max, uint32_t buf_max)
    : m_n_flow_max(flow_max)
    , m_n_buf_max(buf_max)
    , m_n_flow_count(0)
{
    m_streams = new tcp_gro_stream *[flow_max];
    BULLSEYE_EXCLUDE_BLOCK_START
    if (!m_streams) {
        __log_panic("could not allocate memory");
    }
    BULLSEYE_EXCLUDE_BLOCK_END
}

gro_mgr::~gro_mgr()
{
    delete[] m_streams;
}

bool gro_mgr::reserve_stream(tcp_gro_stream *stream)
{
    if (is_stream_max()) {
        return false;
    }

    m_streams[m_n_flow_count] = stream;
    m_n_flow_count++;
    return true;
}

bool gro_mgr::is_stream_max()
{
    return (m_n_flow_count >= m_n_flow_max);
}

void gro_mgr::remove_stream(tcp_gro_stream *stream)
{
    for (uint32_t i = 0; i < m_n_flow_count; ++i) {
        if (m_streams[i] == stream) {
            m_streams[i] = nullptr;
            stream->flush(nullptr);
            return;
        }
    }
}

void gro_mgr::flush_all(void *pv_fd_ready_array)
{
    for (uint32_t i = 0; i < m_n_flow_count; i++) {
        auto *stream = m_streams[i];
        m_streams[i] = nullptr;
        if (stream) {
            stream->flush(pv_fd_ready_array);
        }
    }
    m_n_flow_count = 0;
}
