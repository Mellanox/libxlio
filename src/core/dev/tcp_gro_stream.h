/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef XLIO_TCP_GRO_STREAM_H
#define XLIO_TCP_GRO_STREAM_H

#include <stdint.h>
#include <netinet/tcp.h>

class mem_buf_desc_t;
class rfs_uc;
class ring_simple;

// A unicast TCP flow embeds one stream when software Generic Receive Offload (GRO) is enabled.
// The flow passes received packets to the stream. An accepted child starts doing this after
// the handshake completes. The stream joins consecutive TCP data segments from that flow and
// delivers the chain to its socket through the normal unicast receive path. It also uses this
// path to deliver packets that it cannot aggregate.
//
// The ring's GRO manager records the stream when it starts a batch. The manager flushes the
// remaining packets at the end of the receive poll. A child that retires earlier calls release()
// to remove its stream and flush its packets while its socket can still receive them.
class tcp_gro_stream {
public:
    explicit tcp_gro_stream(rfs_uc &flow) noexcept;
    bool rx_dispatch_packet(mem_buf_desc_t *packet, void *ready);
    void flush(void *ready);
    void release();

private:
    inline void flush_gro_desc(void *pv_fd_ready_array);
    inline bool add_packet(mem_buf_desc_t *mem_buf_desc, void *payload_ptr, tcphdr *p_tcp_h);
    inline void init_gro_desc(mem_buf_desc_t *mem_buf_desc, uint16_t ip_tot_len_pkt,
                              tcphdr *p_tcp_h);
    inline bool tcp_check(mem_buf_desc_t *mem_buf_desc, tcphdr *p_tcp_h);
    inline bool timestamp_check(tcphdr *p_tcp_h);

    // The unicast flow owns this stream. Use its sinks for final delivery after aggregation.
    rfs_uc &m_flow;
    // The receive ring supplies the GRO manager, queue statistics and buffer reclamation.
    ring_simple &m_ring;
    // True when m_gro_desc holds a packet chain for delivery. Flush clears this flag before
    // it calls the receiving socket, which can retire the stream during delivery.
    bool m_b_active;
    // True when this stream has a slot in the GRO manager's current batch. A retiring child
    // removes its slot and flushes its packets before releasing its receive steering object.
    bool m_b_reserved;
    // Packet chain and TCP header values for the current aggregate.
    struct {
        // First and last buffers of the packet chain.
        mem_buf_desc_t *m_first;
        mem_buf_desc_t *m_last;
        // Header in the first buffer. Flush updates it to describe the entire chain.
        tcphdr *m_tcp_header;
        // Number of buffers in the chain and sequence number required for the next segment.
        uint32_t m_buf_count;
        uint32_t m_next_seq;
        // Latest acknowledgement and TCP timestamp information for the merged header.
        uint32_t m_ack;
        uint32_t m_ts_present;
        uint32_t m_tsval;
        uint32_t m_tsecr;
        // IPv4 counts the IP header and payload. IPv6 counts only the payload.
        uint16_t m_ip_tot_len;
        // Copy the window from the most recent segment into the merged header.
        uint16_t m_wnd;
    } m_gro_desc;
    // Flush the stream when it reaches this many buffers.
    uint32_t m_n_buf_max;
    // Limit the aggregate length so one more MTU cannot overflow an IP packet.
    uint32_t m_n_byte_max;
    // Cache the first sink's TCP control block to exclude data it has already received.
    struct tcp_pcb *m_pcb;
};

#endif
