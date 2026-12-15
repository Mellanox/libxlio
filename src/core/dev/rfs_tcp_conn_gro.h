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

// Combine consecutive TCP data segments from one connection before delivery to the socket.
// The base connection handles the handshake. Only established traffic enters the GRO stream.
class rfs_tcp_conn_gro final : public rfs_tcp_conn {
public:
    // Use the connection constructors for ordinary flows and for children of registered
    // listeners. Each GRO stream uses the limits of its own receive ring.
    using rfs_tcp_conn::rfs_tcp_conn;

    // End the batch reservation and deliver buffered segments. Keep the flow alive while
    // the socket callback runs because it can retire this connection.
    void flush(void *pv_fd_ready_array);

private:
    // Append an eligible packet to the current aggregate or start a new aggregate. Flush
    // buffered data before sending an ineligible packet to the socket to preserve order.
    bool dispatch_established(mem_buf_desc_t *p_rx_wc_buf_desc, void *pv_fd_ready_array) override;

    // Remove the batch reservation during retirement. The GRO manager flushes the stream
    // before the last reference to the connection is released.
    void release_gro() override;

    // Set the headers and lengths for the aggregate, then send it to the socket. Return
    // the buffers to the ring if the socket does not retain them.
    inline void flush_gro_desc(void *pv_fd_ready_array);

    // Append this payload buffer and advance the expected TCP sequence number. Return false
    // without appending if the resulting aggregate would reach the byte limit.
    inline bool add_packet(mem_buf_desc_t *mem_buf_desc, void *payload_ptr, tcphdr *p_tcp_h);

    // Start an aggregate with this packet. Save its header, sequence range, length and
    // timestamp fields for use when the next segment arrives.
    inline void init_gro_desc(mem_buf_desc_t *mem_buf_desc, uint16_t ip_tot_len_pkt,
                              tcphdr *p_tcp_h);

    // Check the TCP flags, payload and option length before aggregation. Use the socket
    // receive sequence to exclude segments that it has already received in full.
    inline bool tcp_check(mem_buf_desc_t *mem_buf_desc, tcphdr *p_tcp_h);

    // Check the option layout and echoed timestamp before appending a segment with TCP
    // timestamps. Segments without a timestamp option pass this check.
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
