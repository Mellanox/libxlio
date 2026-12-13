/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "utils/bullseye.h"
#include "dev/tcp_gro_stream.h"
#include "dev/rfs_uc.h"
#include "dev/gro_mgr.h"
#include "dev/ring_simple.h"
#include <netinet/ip6.h>
#include <sock/sockinfo_tcp.h>
#include <proto/tls.h>

#define MODULE_NAME "tcp_gro_stream"

#define IP_H_LEN_NO_OPTIONS    5
#define IP6_H_LEN_BYTES_NO_EXT 40

#define TCP_H_LEN_NO_OPTIONS 5
#define TCP_H_LEN_TIMESTAMP  8

inline uint32_t ipv6_get_flowid(const struct ip6_hdr &p_ip6_h)
{
    const uint8_t *raw = reinterpret_cast<const uint8_t *>(&(p_ip6_h.ip6_flow));
    return ((static_cast<uint32_t>(raw[1] & 0xf) << 16) | (static_cast<uint32_t>(raw[2]) << 8) |
            static_cast<uint32_t>(raw[3]));
}

inline bool ipv4_check(const struct iphdr &p_ip_h)
{
    return (p_ip_h.ihl == IP_H_LEN_NO_OPTIONS);
}

inline bool ipv6_check(const struct ip6_hdr &p_ip6_h)
{
    return (likely(0U == ipv6_get_flowid(p_ip6_h)) && likely(p_ip6_h.ip6_nxt == IPPROTO_TCP));
}

tcp_gro_stream::tcp_gro_stream(rfs_uc &flow) noexcept
    : m_flow(flow)
    , m_b_active(false)
    , m_b_reserved(false)
    , m_gro_desc {}
    , m_n_buf_max(flow.get_ring_simple()->m_gro_mgr.get_buf_max())
    , m_n_byte_max(flow.get_ring_simple()->m_gro_mgr.get_byte_max() -
                   flow.get_ring_simple()->get_mtu())
    , m_pcb(nullptr)
{
}

bool tcp_gro_stream::rx_dispatch_packet(mem_buf_desc_t *p_rx_pkt_mem_buf_desc_info,
                                        void *pv_fd_ready_array /* = NULL */)
{
    auto *ring = m_flow.get_ring_simple();
    struct iphdr *p_ip_h = p_rx_pkt_mem_buf_desc_info->rx.tcp.p_ip4_h;
    struct ip6_hdr *p_ip6_h = p_rx_pkt_mem_buf_desc_info->rx.tcp.p_ip6_h;
    struct tcphdr *p_tcp_h = p_rx_pkt_mem_buf_desc_info->rx.tcp.p_tcp_h;
    uint16_t explicit_hdr_len; // L3 header size is not included in IPv6 payload field.
    uint16_t tot_len;

#ifdef DEFINED_UTLS
    /* Do not allow packets with HW TLS RX Resync into GRO.
     * To avoid the need to propagate that information to the socket.
     * The resync flag could be on any packet inside a big GRO.
     */
    if (p_rx_pkt_mem_buf_desc_info->rx.tls_decrypted == TLS_RX_RESYNC) {
        goto out;
    }
#endif

    if (!m_b_active) {
        if (!m_b_reserved && ring->m_gro_mgr.is_stream_max()) {
            goto out;
        }
    }

    if (p_ip_h->version == 4) {
        if (unlikely(!ipv4_check(*p_ip_h))) {
            goto out;
        }

        // For IPv4 the header len is included in the tot_len.
        explicit_hdr_len = 0U;

        // For IPv4 we keep tracking in GRO the tot-len including the header size.
        tot_len = ntohs(p_ip_h->tot_len);
    } else {
        if (unlikely(!ipv6_check(*p_ip6_h))) {
            goto out;
        }

        // For IPv6 the header len is NOT included in the ip6_plen.
        explicit_hdr_len = IP6_H_LEN_BYTES_NO_EXT;

        // For IPv6 we keep tracking in GRO the tot-len without the header size.
        tot_len = ntohs(p_ip6_h->ip6_plen);
    }

    if (unlikely(!tcp_check(p_rx_pkt_mem_buf_desc_info, p_tcp_h))) {
        goto out;
    }

    if (unlikely(!m_b_active)) {
        if (!m_b_reserved) {
            m_b_reserved = ring->m_gro_mgr.reserve_stream(this);
        }
        init_gro_desc(p_rx_pkt_mem_buf_desc_info, tot_len, p_tcp_h);
        m_b_active = true;
    } else {
        if ((ntohl(p_tcp_h->seq) != m_gro_desc.m_next_seq) || !timestamp_check(p_tcp_h)) {
            goto out;
        }

        void *payload_ptr = reinterpret_cast<u8_t *>(p_rx_pkt_mem_buf_desc_info->p_buffer) +
            p_rx_pkt_mem_buf_desc_info->rx.n_transport_header_len + explicit_hdr_len + tot_len -
            p_rx_pkt_mem_buf_desc_info->rx.sz_payload;

        if (!add_packet(p_rx_pkt_mem_buf_desc_info, payload_ptr, p_tcp_h)) {
            goto out;
        }

        // Flush GRO packet immediately in case total number of aggregated packets exceeds limit
        if (m_gro_desc.m_buf_count >= m_n_buf_max) {
            flush_gro_desc(pv_fd_ready_array);
        }
    }

    return true;

out:
    if (likely(m_b_active)) {
        flush_gro_desc(pv_fd_ready_array);
    }

    cq_stats_t &cq_stats = *ring->m_p_cq_mgr_rx->m_p_cq_stat;
    cq_stats.n_rx_gro_packets++;
    cq_stats.n_rx_gro_frags += 1;
    cq_stats.n_rx_gro_bytes += p_rx_pkt_mem_buf_desc_info->lwip_pbuf.tot_len;

    return m_flow.rfs_uc::rx_dispatch_packet(p_rx_pkt_mem_buf_desc_info, pv_fd_ready_array);
}

bool tcp_gro_stream::add_packet(mem_buf_desc_t *mem_buf_desc, void *payload_ptr, tcphdr *p_tcp_h)
{
    uint32_t ip_tot_len = m_gro_desc.m_ip_tot_len + mem_buf_desc->rx.sz_payload;

    /* Do not aggregate packet if total payload exceeds ip_tot_len maximum value */
    if (ip_tot_len >= m_n_byte_max) {
        return false;
    }

    m_gro_desc.m_buf_count++;
    m_gro_desc.m_ip_tot_len = (uint16_t)ip_tot_len;
    m_gro_desc.m_next_seq += mem_buf_desc->rx.sz_payload;
    m_gro_desc.m_wnd = p_tcp_h->window;
    m_gro_desc.m_ack = p_tcp_h->ack_seq;

    uint32_t *topt;
    if (m_gro_desc.m_ts_present) {
        topt = (uint32_t *)(p_tcp_h + 1);
        m_gro_desc.m_tsecr = *(topt + 2);
    }

    mem_buf_desc->reset_ref_count();

    mem_buf_desc->lwip_pbuf.len = mem_buf_desc->lwip_pbuf.tot_len = mem_buf_desc->rx.sz_payload;
    mem_buf_desc->lwip_pbuf.ref = 1;
    mem_buf_desc->lwip_pbuf.next = nullptr;
    mem_buf_desc->lwip_pbuf.payload = payload_ptr;

    m_gro_desc.m_last->lwip_pbuf.next = &mem_buf_desc->lwip_pbuf;
    m_gro_desc.m_last->p_next_desc = nullptr;
    mem_buf_desc->p_prev_desc = m_gro_desc.m_last;
    m_gro_desc.m_last = mem_buf_desc;

    return true;
}

void tcp_gro_stream::release()
{
    if (m_b_reserved) {
        m_flow.get_ring_simple()->m_gro_mgr.remove_stream(this);
    }
}

void tcp_gro_stream::flush(void *pv_fd_ready_array)
{
    m_b_reserved = false;
    flush_gro_desc(pv_fd_ready_array);
}

struct __attribute__((packed)) tcphdr_ts {
    // Fixed TCP header followed by the three option words used by the timestamp layout.
    tcphdr m_header;
    uint32_t m_options[3];
};

void tcp_gro_stream::flush_gro_desc(void *pv_fd_ready_array)
{
    if (!m_b_active) {
        return;
    }

    // Delivery can retire the flow. Keep the ring available to reclaim an unused buffer.
    auto *ring = m_flow.get_ring_simple();
    if (m_gro_desc.m_buf_count > 1) {
        if (m_gro_desc.m_first->rx.tcp.p_ip4_h->version == 4) {
            m_gro_desc.m_first->rx.tcp.p_ip4_h->tot_len = htons(m_gro_desc.m_ip_tot_len);
        } else {
            m_gro_desc.m_first->rx.tcp.p_ip6_h->ip6_plen = htons(m_gro_desc.m_ip_tot_len);
        }
        m_gro_desc.m_tcp_header->ack_seq = m_gro_desc.m_ack;
        m_gro_desc.m_tcp_header->window = m_gro_desc.m_wnd;

        if (m_gro_desc.m_ts_present) {
            tcphdr_ts *p_tcp_ts_h = (tcphdr_ts *)m_gro_desc.m_tcp_header;
            p_tcp_ts_h->m_options[2] = m_gro_desc.m_tsecr;
        }

        m_gro_desc.m_first->lwip_pbuf.gro = 1;

        m_gro_desc.m_first->lwip_pbuf.tot_len = m_gro_desc.m_first->lwip_pbuf.len =
            (m_gro_desc.m_first->sz_data - m_gro_desc.m_first->rx.n_transport_header_len);
        m_gro_desc.m_first->lwip_pbuf.ref = 1;
        m_gro_desc.m_first->lwip_pbuf.payload =
            (u8_t *)(m_gro_desc.m_first->p_buffer + m_gro_desc.m_first->rx.n_transport_header_len);

        for (mem_buf_desc_t *p_desc = m_gro_desc.m_last; p_desc != m_gro_desc.m_first;
             p_desc = p_desc->p_prev_desc) {
            p_desc->p_prev_desc->lwip_pbuf.tot_len += p_desc->lwip_pbuf.tot_len;
        }
    }

    __log_func("Rx LRO TCP segment info: src_port=%d, dst_port=%d, flags='%s%s%s%s%s%s' seq=%u, "
               "ack=%u, win=%u, ip_tot_len=%u, num_bufs=%u",
               ntohs(m_gro_desc.m_tcp_header->source), ntohs(m_gro_desc.m_tcp_header->dest),
               m_gro_desc.m_tcp_header->urg ? "U" : "", m_gro_desc.m_tcp_header->ack ? "A" : "",
               m_gro_desc.m_tcp_header->psh ? "P" : "", m_gro_desc.m_tcp_header->rst ? "R" : "",
               m_gro_desc.m_tcp_header->syn ? "S" : "", m_gro_desc.m_tcp_header->fin ? "F" : "",
               ntohl(m_gro_desc.m_tcp_header->seq), ntohl(m_gro_desc.m_tcp_header->ack_seq),
               ntohs(m_gro_desc.m_tcp_header->window), m_gro_desc.m_ip_tot_len,
               m_gro_desc.m_buf_count);

    cq_stats_t &cq_stats = *ring->m_p_cq_mgr_rx->m_p_cq_stat;
    cq_stats.n_rx_gro_packets++;
    cq_stats.n_rx_gro_frags += m_gro_desc.m_buf_count;
    cq_stats.n_rx_gro_bytes += m_gro_desc.m_first->lwip_pbuf.tot_len;

    auto *first = m_gro_desc.m_first;
    m_b_active = false;
    if (!m_flow.rfs_uc::rx_dispatch_packet(first, pv_fd_ready_array)) {
        ring->reclaim_recv_buffers_no_lock(first);
    }
}

void tcp_gro_stream::init_gro_desc(mem_buf_desc_t *mem_buf_desc, uint16_t ip_tot_len_pkt,
                                   tcphdr *p_tcp_h)
{
    m_gro_desc.m_first = m_gro_desc.m_last = mem_buf_desc;
    m_gro_desc.m_buf_count = 1;
    m_gro_desc.m_tcp_header = p_tcp_h;
    m_gro_desc.m_ip_tot_len = ip_tot_len_pkt;
    m_gro_desc.m_ack = p_tcp_h->ack_seq;
    m_gro_desc.m_next_seq = ntohl(p_tcp_h->seq) + mem_buf_desc->rx.sz_payload;
    m_gro_desc.m_wnd = p_tcp_h->window;
    m_gro_desc.m_ts_present = 0;
    if (p_tcp_h->doff == TCP_H_LEN_TIMESTAMP) {
        uint32_t *topt = (uint32_t *)(p_tcp_h + 1);
        m_gro_desc.m_ts_present = 1;
        m_gro_desc.m_tsval = *(topt + 1);
        m_gro_desc.m_tsecr = *(topt + 2);
    }
}

bool tcp_gro_stream::tcp_check(mem_buf_desc_t *mem_buf_desc, tcphdr *p_tcp_h)
{
    if (mem_buf_desc->rx.sz_payload == 0) {
        return false;
    }

    if (p_tcp_h->urg || !p_tcp_h->ack || p_tcp_h->rst || p_tcp_h->syn || p_tcp_h->fin) {
        return false;
    }

    if (p_tcp_h->doff != TCP_H_LEN_NO_OPTIONS && p_tcp_h->doff != TCP_H_LEN_TIMESTAMP) {
        return false;
    }

    // Set PCB once here since in constructor we don't have sockinfo yet
    if (unlikely(!m_pcb)) {
        sockinfo_tcp *sock = dynamic_cast<sockinfo_tcp *>(m_flow.get_first_sink());
        if (unlikely(!sock)) {
            __log_err("sockinfo_tcp is null, can't check for already received packets");
            return true;
        }
        m_pcb = sock->get_pcb();
    }

    // Dont accumulate packets that already received before
    if (TCP_SEQ_LT(ntohl(p_tcp_h->seq) + mem_buf_desc->rx.sz_payload - 1, m_pcb->rcv_nxt)) {
        return false;
    }

    return true;
}

bool tcp_gro_stream::timestamp_check(tcphdr *p_tcp_h)
{
    if (p_tcp_h->doff == TCP_H_LEN_TIMESTAMP) {
        uint32_t *topt = (uint32_t *)(p_tcp_h + 1);
        if (*topt !=
            htonl((TCPOPT_NOP << 24) | (TCPOPT_NOP << 16) | (TCPOPT_TIMESTAMP << 8) |
                  TCPOLEN_TIMESTAMP)) {
            return false;
        }

        topt++;

        if (ntohl(*topt) < ntohl(m_gro_desc.m_tsval)) {
        }

        topt++;

        if (*topt == 0) {
            return false;
        }
    }
    return true;
}
