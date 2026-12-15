/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef GRO_MGR_H_
#define GRO_MGR_H_

#include <stdint.h>

#define MAX_AGGR_BYTE_PER_STREAM 0xFFFF
#define MAX_GRO_BUFS             32

// Each receiver collects TCP data for one flow. The manager keeps a pointer to the
// receiver so it can flush that data at the end of a receive batch.
class rfs_tcp_conn_gro;

class gro_mgr {
public:
    gro_mgr(uint32_t flow_max, uint32_t buf_max);

    // Add the stream to the current receive batch so flush_all() can deliver its packets.
    // Return false if all stream slots are reserved.
    bool reserve_stream(rfs_tcp_conn_gro *rfs_tcp_conn_gro);
    bool is_stream_max();
    inline bool has_active_streams() const { return m_n_flow_count > 0; }
    inline uint32_t get_buf_max() { return m_n_buf_max; }
    inline uint32_t get_byte_max() { return MAX_AGGR_BYTE_PER_STREAM; }
    void flush_all(void *pv_fd_ready_array);

    // Clear this stream from the batch and flush its buffered packets. Clear the slot first
    // because the receive callback can retire the same stream during the flush.
    void remove_stream(rfs_tcp_conn_gro *rfs_tcp_conn_gro);
    virtual ~gro_mgr();

private:
    const uint32_t m_n_flow_max;
    const uint32_t m_n_buf_max;

    // Number of array slots reserved in this receive batch. Removing a GRO RFS leaves
    // its slot empty. flush_all() skips empty slots and resets the count after the batch.
    uint32_t m_n_flow_count;

    // Pointers to the GRO RFS objects that reserved a slot in this batch. The manager
    // clears each slot before calling flush() because the receive callback can retire
    // the RFS object.
    rfs_tcp_conn_gro **m_p_rfs_arr;
};

#endif /* GRO_MGR_H_ */
