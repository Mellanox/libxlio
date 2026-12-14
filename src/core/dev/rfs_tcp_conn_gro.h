/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef RFS_TCP_CONN_GRO_H
#define RFS_TCP_CONN_GRO_H

#include "dev/rfs_tcp_conn.h"
#include "dev/ring_simple.h"
#include <netinet/tcp.h>

#define IP_H_LEN_NO_OPTIONS    5
#define IP6_H_LEN_BYTES_NO_EXT 40

// ip_tot_len:
//     For IPv4, includes the header len and payload.
//     For IPv6, includes only the payload.
struct gro_mem_buf_desc {
    mem_buf_desc_t *p_first;
    mem_buf_desc_t *p_last;
    tcphdr *p_tcp_h;
    uint32_t buf_count;
    uint32_t next_seq;
    uint32_t ack;
    uint32_t ts_present;
    uint32_t tsval;
    uint32_t tsecr;
    uint16_t ip_tot_len;
    uint16_t wnd;
} typedef gro_mem_buf_desc_t;

/**
 * @class rfs_tcp_conn_gro
 *
 * Object to manages the sink list of a UC TCP GRO flow
 * This object is used for maintaining the sink list and dispatching packets
 *
 */
class rfs_tcp_conn_gro final : public rfs_tcp_conn {
public:
    using rfs_tcp_conn::rfs_tcp_conn;

    void flush(void *pv_fd_ready_array);

private:
    bool dispatch_established(mem_buf_desc_t *p_rx_wc_buf_desc, void *pv_fd_ready_array) override;
    void release_gro() override;
    inline void flush_gro_desc(void *pv_fd_ready_array);
    inline bool add_packet(mem_buf_desc_t *mem_buf_desc, void *payload_ptr, tcphdr *p_tcp_h);
    inline void init_gro_desc(mem_buf_desc_t *mem_buf_desc, uint16_t ip_tot_len_pkt,
                              tcphdr *p_tcp_h);
    inline bool tcp_check(mem_buf_desc_t *mem_buf_desc, tcphdr *p_tcp_h);
    inline bool timestamp_check(tcphdr *p_tcp_h);

    bool m_b_active = false;
    bool m_b_reserved = false;
    struct gro_mem_buf_desc m_gro_desc {};
    uint32_t m_n_buf_max = get_ring_simple()->m_gro_mgr.get_buf_max();
    uint32_t m_n_byte_max =
        get_ring_simple()->m_gro_mgr.get_byte_max() - get_ring_simple()->get_mtu();
    struct tcp_pcb *m_pcb = nullptr;
};

#endif /* RFS_TCP_CONN_GRO_H */
