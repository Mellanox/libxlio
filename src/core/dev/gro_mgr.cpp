/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "dev/gro_mgr.h"
#include "dev/rfs_tcp_conn_gro.h"
#include "utils/bullseye.h"
#include "vlogger/vlogger.h"

#define MODULE_NAME "gro_mgr"

gro_mgr::gro_mgr(uint32_t flow_max, uint32_t buf_max)
    : m_n_flow_max(flow_max)
    , m_n_buf_max(buf_max)
    , m_n_flow_count(0)
{
    m_p_rfs_arr = new rfs_tcp_conn_gro *[flow_max];
    BULLSEYE_EXCLUDE_BLOCK_START
    if (!m_p_rfs_arr) {
        __log_panic("could not allocate memory");
    }
    BULLSEYE_EXCLUDE_BLOCK_END
}

gro_mgr::~gro_mgr()
{
    delete[] m_p_rfs_arr;
}

bool gro_mgr::reserve_stream(rfs_tcp_conn_gro *rfs_tcp_conn_gro)
{
    if (is_stream_max()) {
        return false;
    }

    m_p_rfs_arr[m_n_flow_count] = rfs_tcp_conn_gro;
    m_n_flow_count++;
    return true;
}

bool gro_mgr::is_stream_max()
{
    return (m_n_flow_count >= m_n_flow_max);
}

void gro_mgr::remove_stream(rfs_tcp_conn_gro *rfs_tcp_conn_gro)
{
    for (uint32_t i = 0; i < m_n_flow_count; ++i) {
        if (m_p_rfs_arr[i] == rfs_tcp_conn_gro) {
            m_p_rfs_arr[i] = nullptr;
            rfs_tcp_conn_gro->flush(nullptr);
            return;
        }
    }
}

void gro_mgr::flush_all(void *pv_fd_ready_array)
{
    for (uint32_t i = 0; i < m_n_flow_count; i++) {
        auto *rfs_tcp_conn_gro = m_p_rfs_arr[i];
        m_p_rfs_arr[i] = nullptr;
        if (rfs_tcp_conn_gro) {
            rfs_tcp_conn_gro->flush(pv_fd_ready_array);
        }
    }
    m_n_flow_count = 0;
}
