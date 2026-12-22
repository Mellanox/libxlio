/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include <gtest/gtest.h>
#include <arpa/inet.h>
#include <cstring>
#include <vector>

#include "core/dev/tcp_syn_admission.h"
#include "core/lwip/tcp.h"
#include "core/lwip/tcp_impl.h"
#include "core/lwip/tcp_rto.h"
#include "core/proto/xlio_time.h"

/* ACK-side RTO integration tests through L3_level_tcp_input(). */

namespace {

struct test_segment_storage {
    tcp_seg seg {};
    pbuf p {};
    unsigned char bytes[TCP_HLEN + 16] {};
};

static int g_ip_output_calls;

struct ack_packet {
    u32_t ackno;
    u16_t flags;
    u32_t len;
    u16_t src_port;
    u16_t dst_port;
};

struct ack_tx_buffer {
    pbuf p {};
    unsigned char bytes[TCP_HLEN + 40] {};
};

static ack_tx_buffer g_ack_tx_buffers[8];
static unsigned g_ack_tx_next;
static std::vector<ack_packet> g_ack_packets;
static std::vector<u16_t> g_ack_flags_at_alloc;

static struct pbuf *alloc_ack_tx_pbuf(void *p_conn, pbuf_type type, pbuf_desc *desc,
                                      struct pbuf *p_buff)
{
    (void)type;
    (void)desc;
    (void)p_buff;
    if (g_ack_tx_next >= sizeof(g_ack_tx_buffers) / sizeof(g_ack_tx_buffers[0])) {
        return nullptr;
    }
    g_ack_flags_at_alloc.push_back(static_cast<tcp_pcb *>(p_conn)->flags);
    ack_tx_buffer &buffer = g_ack_tx_buffers[g_ack_tx_next++];
    buffer.p = {};
    std::memset(buffer.bytes, 0, sizeof(buffer.bytes));
    buffer.p.payload = buffer.bytes + TCP_HLEN;
    return &buffer.p;
}

static err_t capture_ack_output(struct pbuf *p, struct tcp_seg *seg, void *pcb, u16_t flags)
{
    (void)seg;
    (void)pcb;
    (void)flags;
    const tcp_hdr *th = static_cast<const tcp_hdr *>(p->payload);
    g_ack_packets.push_back({ntohl(th->ackno), static_cast<u16_t>(TCPH_FLAGS(th)), p->tot_len,
                             ntohs(th->src), ntohs(th->dest)});
    return ERR_OK;
}

static void enable_ack_output(tcp_pcb &pcb)
{
    g_ack_tx_next = 0;
    g_ack_packets.clear();
    g_ack_flags_at_alloc.clear();
    register_tcp_tx_pbuf_alloc(alloc_ack_tx_pbuf);
    pcb.ip_output = capture_ack_output;
}

static err_t count_and_succeed(struct pbuf *p, struct tcp_seg *seg, void *pcb, u16_t flags)
{
    (void)p;
    (void)seg;
    (void)pcb;
    (void)flags;
    ++g_ip_output_calls;
    return ERR_OK;
}

/* Test segments use stack storage and require no-op free hooks. */
static void noop_seg_free(void *p_conn, struct tcp_seg *seg)
{
    (void)p_conn;
    (void)seg;
}

static void noop_tx_pbuf_free(void *p_conn, struct pbuf *p)
{
    (void)p_conn;
    (void)p;
}

static void noop_state_observer(void *p_conn, enum tcp_state state)
{
    (void)p_conn;
    (void)state;
}

static u16_t noop_route_mtu(struct tcp_pcb *pcb)
{
    (void)pcb;
    return 0;
}

static struct pbuf *fail_tx_pbuf_alloc(void *p_conn, pbuf_type type, pbuf_desc *desc,
                                       struct pbuf *p_buff)
{
    (void)p_conn;
    (void)type;
    (void)desc;
    (void)p_buff;
    return nullptr;
}

/* Provide spare segments for RX-triggered tcp_output(). */
static tcp_seg g_spare_segs[8];
static unsigned g_spare_seg_next;

static struct tcp_seg *test_seg_alloc(void *p_conn)
{
    (void)p_conn;
    if (g_spare_seg_next >= sizeof(g_spare_segs) / sizeof(g_spare_segs[0])) {
        return nullptr;
    }
    g_spare_segs[g_spare_seg_next] = {};
    return &g_spare_segs[g_spare_seg_next++];
}

static void register_noop_free_hooks()
{
    register_tcp_seg_free(noop_seg_free);
    register_tcp_tx_pbuf_free(noop_tx_pbuf_free);
    register_tcp_tx_pbuf_alloc(fail_tx_pbuf_alloc);
    register_tcp_seg_alloc(test_seg_alloc);
    register_tcp_state_observer(noop_state_observer);
    register_ip_route_mtu(noop_route_mtu);
    g_spare_seg_next = 0;
}

static void init_established_pcb(tcp_pcb &pcb)
{
    std::memset(&pcb, 0, sizeof(pcb));
    tcp_rto_pcb_seed(&pcb);
    pcb.private_state = ESTABLISHED;
    pcb.cc_algo = &none_cc_algo;
    pcb.rtime = -1;
    pcb.ticks_since_data_sent = -1;
    pcb.mss = 1460;
    pcb.cwnd = 1460;
    pcb.ssthresh = TCP_INITIAL_SSTHRESH;
    pcb.snd_wnd = 65535;
    pcb.snd_wnd_max = 65535;
    pcb.rcv_wnd = 65535;
    pcb.rcv_ann_wnd = 65535;
    pcb.rcv_wnd_max = 65535;
    pcb.rcv_nxt = 5000;
    pcb.rcv_ann_right_edge = 5000 + 65535;
    pcb.lastack = 1000;
    pcb.snd_nxt = 1000;
    pcb.snd_lbb = 1000;
    pcb.snd_wl1 = 5000 - 1;
    pcb.snd_wl2 = 1000;
    pcb.ip_output = count_and_succeed;
}

static void init_segment(test_segment_storage &storage, uint32_t seqno, uint32_t len)
{
    storage.seg = {};
    storage.p = {};
    std::memset(storage.bytes, 0, sizeof(storage.bytes));
    storage.p.payload = storage.bytes;
    storage.p.len = TCP_HLEN + len;
    storage.p.tot_len = TCP_HLEN + len;
    storage.p.type = PBUF_RAM;
    storage.p.ref = 1;

    storage.seg.p = &storage.p;
    storage.seg.len = len;
    storage.seg.seqno = seqno;
    storage.seg.tcphdr = reinterpret_cast<tcp_hdr *>(storage.bytes);
    storage.seg.tcphdr->seqno = htonl(seqno);
    TCPH_HDRLEN_FLAGS_SET(storage.seg.tcphdr, TCP_HLEN / 4, TCP_ACK);
}

static void attach_unacked_segment(tcp_pcb &pcb, test_segment_storage &storage, uint32_t seqno,
                                   uint32_t len)
{
    init_segment(storage, seqno, len);
    pcb.unacked = &storage.seg;
    pcb.last_unacked = &storage.seg;
    pcb.snd_nxt = seqno + len;
    pcb.snd_lbb = seqno + len;
}

static void attach_two_unacked_segments(tcp_pcb &pcb, test_segment_storage &first,
                                        test_segment_storage &second, uint32_t seqno, uint32_t len)
{
    init_segment(first, seqno, len);
    init_segment(second, seqno + len, len);
    first.seg.next = &second.seg;
    pcb.unacked = &first.seg;
    pcb.last_unacked = &second.seg;
    pcb.snd_nxt = seqno + 2 * len;
    pcb.snd_lbb = seqno + 2 * len;
}

/* One IPv4 (20 B, no options) + TCP (20 B, no options) frame. */
struct test_rx_packet {
    pbuf p {};
    unsigned char bytes[20 + TCP_HLEN] {};
};

/* Inject a pure ACK; ref=2 retains the test-owned pbuf. */
static void inject_ack(tcp_pcb &pcb, test_rx_packet &pkt, uint32_t ackno, uint32_t seqno,
                       uint16_t wnd = 65535, uint8_t flags = TCP_ACK,
                       const tcp_syn_admission *admission = nullptr)
{
    pkt.p = {};
    std::memset(pkt.bytes, 0, sizeof(pkt.bytes));
    unsigned char *b = pkt.bytes;

    /* IPv4 header: version 4, IHL 5, total length = 40. */
    b[0] = 0x45;
    b[2] = 0;
    b[3] = 40;

    struct tcp_hdr *th = reinterpret_cast<tcp_hdr *>(&b[20]);
    th->src = htons(50001);
    th->dest = htons(50002);
    th->seqno = htonl(seqno);
    th->ackno = htonl(ackno);
    TCPH_HDRLEN_FLAGS_SET(th, TCP_HLEN / 4, flags);
    th->wnd = htons(wnd);

    pkt.p.payload = pkt.bytes;
    pkt.p.len = sizeof(pkt.bytes);
    pkt.p.tot_len = sizeof(pkt.bytes);
    pkt.p.type = PBUF_RAM;
    pkt.p.ref = 2;

    L3_level_tcp_input_admitted(&pkt.p, &pcb, admission);
}

static err_t receive_data(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    (void)pcb;
    (void)err;
    *static_cast<u32_t *>(arg) += p->tot_len;
    return ERR_OK;
}

/* A second pbuf models software coalescing; a single large pbuf models LRO. */
static void inject_data(tcp_pcb &pcb, u32_t first_len, u32_t second_len = 0)
{
    std::vector<unsigned char> bytes(20 + TCP_HLEN + first_len, 0);
    std::vector<unsigned char> trailing_bytes(second_len, 0);
    bytes[0] = 0x45; /* IPv4, 20-byte header. */
    const uint16_t ip_len = htons(static_cast<uint16_t>(bytes.size() + second_len));
    std::memcpy(&bytes[2], &ip_len, sizeof(ip_len));

    tcp_hdr *th = reinterpret_cast<tcp_hdr *>(&bytes[20]);
    th->src = htons(50001);
    th->dest = htons(50002);
    th->seqno = htonl(pcb.rcv_nxt);
    th->ackno = htonl(pcb.snd_nxt);
    TCPH_HDRLEN_FLAGS_SET(th, TCP_HLEN / 4, TCP_ACK);
    th->wnd = htons(65535);

    pbuf packet {};
    packet.payload = bytes.data();
    packet.len = bytes.size();
    packet.tot_len = bytes.size() + second_len;
    packet.type = PBUF_RAM;
    packet.ref = 2; /* The test owns the packet storage. */
    pbuf trailing {};
    if (second_len) {
        trailing.payload = trailing_bytes.data();
        trailing.len = second_len;
        trailing.tot_len = second_len;
        trailing.type = PBUF_RAM;
        trailing.ref = 2;
        packet.next = &trailing;
    }
    L3_level_tcp_input(&packet, &pcb);
}

static void init_ack_test_pcb(tcp_pcb &pcb, u32_t &received)
{
    register_noop_free_hooks();
    init_established_pcb(pcb);
    received = 0;
    pcb.recv = receive_data;
    pcb.callback_arg = &received;
    pcb.quickack = 0;
    pcb.advtsd_mss = pcb.mss;
    enable_ack_output(pcb);
}

} // namespace

static void check_passive_open(err_t result)
{
    register_noop_free_hooks();
    // Keep the child PCB and the admission pointer available after the listener callbacks
    // return. The test uses both to check the result of processing one SYN.
    struct observation {
        // The clone callback gives lwIP this PCB. The test reads its ports and state after
        // injecting the SYN and checks that the listener kept its own port.
        tcp_pcb m_child {};

        // Return ERR_OK to send a SYN-ACK or ERR_ABRT to stop after admission.
        err_t m_result = ERR_ABRT;

        // The SYN callback saves the admission pointer it received. The test compares it with
        // the pointer passed into the receive path for this packet.
        const tcp_syn_admission *m_selected = nullptr;
    } seen;
    seen.m_result = result;
    init_established_pcb(seen.m_child);
    seen.m_child.private_state = CLOSED;
    enable_ack_output(seen.m_child);
    tcp_pcb listener {};
    tcp_syn_admission admission {};
    listener.private_state = LISTEN;
    listener.local_port = 15001;
    listener.callback_arg = &seen;
    listener.clone_conn = [](void *arg, tcp_pcb **pcb) -> err_t {
        *pcb = &static_cast<observation *>(arg)->m_child;
        return ERR_OK;
    };
    listener.syn_handled_cb = [](void *arg, tcp_pcb *, const tcp_syn_admission *match) -> err_t {
        observation *state = static_cast<observation *>(arg);
        state->m_selected = match;
        return state->m_result;
    };

    test_rx_packet packet;
    inject_ack(listener, packet, 0, 1000, 65535, TCP_SYN, &admission);

    EXPECT_EQ(15001, listener.local_port);
    EXPECT_EQ(50002, seen.m_child.local_port);
    EXPECT_EQ(50001, seen.m_child.remote_port);
    EXPECT_EQ(SYN_RCVD, get_tcp_state(&seen.m_child));
    EXPECT_EQ(&admission, seen.m_selected);
}

TEST(tcp_in, passive_open_preserves_wire_port_and_selecting_registration)
{
    check_passive_open(ERR_ABRT);
    EXPECT_TRUE(g_ack_packets.empty());
}

TEST(tcp_in, admitted_syn_sends_syn_ack_from_wire_port)
{
    check_passive_open(ERR_OK);
    ASSERT_EQ(1U, g_ack_packets.size());
    const ack_packet &reply = g_ack_packets.front();
    EXPECT_EQ(TCP_SYN | TCP_ACK, reply.flags);
    EXPECT_EQ(50002, reply.src_port);
    EXPECT_EQ(50001, reply.dst_port);
    EXPECT_EQ(1001U, reply.ackno);
}

TEST(tcp_in, eligible_time_wait_syn_reuses_closed_child_and_sends_syn_ack)
{
    register_noop_free_hooks();
    tcp_pcb child {};
    init_established_pcb(child);
    enable_ack_output(child);
    child.private_state = TIME_WAIT;
    unsigned reuses = 0;
    child.listen_sock = &reuses;
    child.syn_tw_handled_cb = [](void *listener, tcp_pcb *reused) -> err_t {
        EXPECT_EQ(SYN_RCVD, get_tcp_state(reused));
        ++*static_cast<unsigned *>(listener);
        return ERR_OK;
    };

    test_rx_packet old_syn;
    inject_ack(child, old_syn, 0, child.rcv_nxt - 1, 65535, TCP_SYN);
    EXPECT_EQ(TIME_WAIT, get_tcp_state(&child));
    EXPECT_EQ(0U, reuses);
    EXPECT_TRUE(g_ack_packets.empty());

    test_rx_packet new_syn;
    const auto seq = child.rcv_nxt + 1;
    inject_ack(child, new_syn, 0, seq, 65535, TCP_SYN);
    EXPECT_EQ(1U, reuses);
    ASSERT_EQ(1U, g_ack_packets.size());
    EXPECT_EQ(TCP_SYN | TCP_ACK, g_ack_packets.front().flags);
    EXPECT_EQ(seq + 1, g_ack_packets.front().ackno);
}

TEST(tcp_in, one_data_segment_sends_ack_on_fast_timer)
{
    tcp_pcb pcb;
    u32_t received;
    init_ack_test_pcb(pcb, received);
    const u32_t initial_rcv_nxt = pcb.rcv_nxt;

    inject_data(pcb, pcb.advtsd_mss);

    EXPECT_EQ(pcb.advtsd_mss, received);
    EXPECT_TRUE(g_ack_packets.empty());
    EXPECT_TRUE(pcb.flags & TF_ACK_DELAY);
    tcp_fasttmr(&pcb);
    ASSERT_EQ(1U, g_ack_packets.size());
    EXPECT_EQ(initial_rcv_nxt + received, g_ack_packets[0].ackno);
    EXPECT_EQ(TCP_ACK, g_ack_packets[0].flags);
    EXPECT_EQ(static_cast<u32_t>(TCP_HLEN), g_ack_packets[0].len);
    tcp_fasttmr(&pcb);
    EXPECT_EQ(1U, g_ack_packets.size());
}

TEST(tcp_in, second_data_segment_sends_immediate_ack)
{
    tcp_pcb pcb;
    u32_t received;
    init_ack_test_pcb(pcb, received);
    const u32_t initial_rcv_nxt = pcb.rcv_nxt;

    inject_data(pcb, pcb.advtsd_mss);
    EXPECT_TRUE(g_ack_packets.empty());
    inject_data(pcb, pcb.advtsd_mss);

    EXPECT_EQ(2U * pcb.advtsd_mss, received);
    ASSERT_EQ(1U, g_ack_packets.size());
    EXPECT_EQ(initial_rcv_nxt + received, g_ack_packets[0].ackno);
    EXPECT_EQ(TCP_ACK, g_ack_packets[0].flags);
    tcp_fasttmr(&pcb);
    EXPECT_EQ(1U, g_ack_packets.size());
}

/* #5267303: an LRO receive containing two MSS-sized segments needs an immediate ACK. */
TEST(tcp_in, lro_data_sends_immediate_ack)
{
    tcp_pcb pcb;
    u32_t received;
    init_ack_test_pcb(pcb, received);
    const u32_t initial_rcv_nxt = pcb.rcv_nxt;

    inject_data(pcb, 2U * pcb.advtsd_mss);

    EXPECT_EQ(2U * pcb.advtsd_mss, received);
    ASSERT_EQ(1U, g_ack_packets.size());
    ASSERT_EQ(1U, g_ack_flags_at_alloc.size());
    EXPECT_TRUE(g_ack_flags_at_alloc[0] & TF_ACK_NOW);
    EXPECT_FALSE(g_ack_flags_at_alloc[0] & TF_ACK_DELAY);
    EXPECT_EQ(initial_rcv_nxt + received, g_ack_packets[0].ackno);
    EXPECT_EQ(TCP_ACK, g_ack_packets[0].flags);
    EXPECT_EQ(static_cast<u32_t>(TCP_HLEN), g_ack_packets[0].len);
    tcp_fasttmr(&pcb);
    EXPECT_EQ(1U, g_ack_packets.size());
}

TEST(tcp_in, asymmetric_mss_uses_advertised_receive_mss)
{
    tcp_pcb pcb;
    u32_t received;
    init_ack_test_pcb(pcb, received);
    const u32_t initial_rcv_nxt = pcb.rcv_nxt;
    pcb.mss = 536;

    inject_data(pcb, pcb.advtsd_mss);
    EXPECT_TRUE(g_ack_packets.empty());
    tcp_fasttmr(&pcb);
    ASSERT_EQ(1U, g_ack_packets.size());
    EXPECT_EQ(initial_rcv_nxt + pcb.advtsd_mss, g_ack_packets[0].ackno);

    inject_data(pcb, 2U * pcb.advtsd_mss);
    ASSERT_EQ(2U, g_ack_packets.size());
    EXPECT_EQ(initial_rcv_nxt + received, g_ack_packets[1].ackno);
    EXPECT_EQ(TCP_ACK, g_ack_packets[1].flags);
}

TEST(tcp_in, chained_data_sends_immediate_ack)
{
    tcp_pcb pcb;
    u32_t received;
    init_ack_test_pcb(pcb, received);
    const u32_t initial_rcv_nxt = pcb.rcv_nxt;

    inject_data(pcb, pcb.advtsd_mss / 2, pcb.advtsd_mss / 2);

    EXPECT_EQ(pcb.advtsd_mss, received);
    ASSERT_EQ(1U, g_ack_packets.size());
    EXPECT_EQ(initial_rcv_nxt + received, g_ack_packets[0].ackno);
    EXPECT_EQ(TCP_ACK, g_ack_packets[0].flags);
    tcp_fasttmr(&pcb);
    EXPECT_EQ(1U, g_ack_packets.size());
}

/* A clean handshake seed does not initialize data-path variance. */
TEST(tcp_in, clean_handshake_seed_does_not_pollute_estimator_variance)
{
    register_noop_free_hooks();
    const s32_t original_floor_us = tcp_rto_get_floor_us();
    tcp_rto_set_floor_us(2000000);

    tcp_pcb pcb;
    init_established_pcb(pcb);
    pcb.private_state = SYN_SENT;

    test_segment_storage syn;
    attach_unacked_segment(pcb, syn, 1000, 0);
    syn.seg.tcp_flags = TCP_SYN;
    TCPH_SET_FLAG(syn.seg.tcphdr, TCP_SYN);
    pcb.snd_nxt = 1001;
    pcb.snd_lbb = 1001;
    pcb.rttest_us = 1000000;
    pcb.rtseq = 1000;

    g_xlio_tls_now_us = 1000100;
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1001, /*seqno*/ 5000, /*wnd*/ 65535, TCP_SYN | TCP_ACK);
    g_xlio_tls_now_us = 0;

    EXPECT_EQ(ESTABLISHED, pcb.private_state);
    EXPECT_EQ(2000000, pcb.rto_us) << "clean handshake RTO must honor the configured floor";
    EXPECT_EQ(0, pcb.sa_us) << "the data-path SRTT must remain uninitialized";
    EXPECT_EQ(TCP_RTO_INITIAL_US, pcb.sv_us)
        << "clean handshake must not masquerade as conservative SYN-loss variance";

    tcp_rto_set_floor_us(original_floor_us);
}

/* A batch timestamp predating a new sample cannot measure handshake RTT. */
TEST(tcp_in, clean_handshake_discards_causally_stale_rtt_sample)
{
    register_noop_free_hooks();
    const s32_t original_floor_us = tcp_rto_get_floor_us();
    tcp_rto_set_floor_us(TCP_RTO_FLOOR_DEFAULT_US);

    tcp_pcb pcb;
    init_established_pcb(pcb);
    pcb.private_state = SYN_SENT;

    test_segment_storage syn;
    attach_unacked_segment(pcb, syn, 1000, 0);
    syn.seg.tcp_flags = TCP_SYN;
    TCPH_SET_FLAG(syn.seg.tcphdr, TCP_SYN);
    pcb.snd_nxt = 1001;
    pcb.snd_lbb = 1001;

    const int64_t process_now_us = clock_gettime_monotonic_us();
    pcb.rttest_us = process_now_us - 500000;
    pcb.rtseq = 1000;
    g_xlio_tls_now_us = process_now_us - 1000000;

    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1001, /*seqno*/ 5000, /*wnd*/ 65535, TCP_SYN | TCP_ACK);
    g_xlio_tls_now_us = 0;

    EXPECT_EQ(ESTABLISHED, pcb.private_state);
    EXPECT_EQ(tcp_rto_clamp_us(TCP_RTO_INITIAL_US), pcb.rto_us)
        << "an inverted batch timestamp must not seed the handshake RTO";
    EXPECT_EQ(0, pcb.rttest_us) << "the unusable handshake sample must be closed";

    tcp_rto_set_floor_us(original_floor_us);
}

TEST(tcp_in, syn_ack_reuses_batch_time_with_stale_rtt_sample)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);
    pcb.private_state = SYN_SENT;

    test_segment_storage syn;
    test_segment_storage data;
    init_segment(syn, 1000, 0);
    syn.seg.tcp_flags = TCP_SYN;
    TCPH_SET_FLAG(syn.seg.tcphdr, TCP_SYN);
    init_segment(data, 1001, 4);
    syn.seg.next = &data.seg;
    pcb.unacked = &syn.seg;
    pcb.last_unacked = &data.seg;
    pcb.snd_nxt = 1005;
    pcb.snd_lbb = 1005;

    const int64_t process_now_us = clock_gettime_monotonic_us();
    pcb.rttest_us = process_now_us - 500000;
    pcb.rtseq = 1000;
    tcp_rto_timer_start_if_needed(&pcb, pcb.rttest_us);

#ifdef XLIO_TIME_DEBUG_COUNTERS
    xlio_time_debug_counters_reset();
#endif
    const int64_t batch_now_us = process_now_us - 1000000;
    g_xlio_tls_now_us = batch_now_us;
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1001, /*seqno*/ 5000, /*wnd*/ 65535, TCP_SYN | TCP_ACK);
    g_xlio_tls_now_us = 0;

    ASSERT_EQ(ESTABLISHED, pcb.private_state);
    ASSERT_EQ(&data.seg, pcb.unacked);
    ASSERT_EQ(&data.seg, pcb.last_unacked);
    EXPECT_EQ(0, pcb.rttest_us);
    EXPECT_EQ(batch_now_us + pcb.rto_us, pcb.rto_deadline_us)
        << "the RX-batch timestamp must remain the rearm origin";
#ifdef XLIO_TIME_DEBUG_COUNTERS
    const xlio_time_debug_counters_t counters = xlio_time_debug_counters_get();
    EXPECT_EQ(0U, counters.fallback_reads);
#endif
}

TEST(tcp_in, syn_ack_reuses_causal_batch_time_for_residual_flight)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);
    pcb.private_state = SYN_SENT;

    test_segment_storage syn;
    test_segment_storage data;
    init_segment(syn, 1000, 0);
    syn.seg.tcp_flags = TCP_SYN;
    TCPH_SET_FLAG(syn.seg.tcphdr, TCP_SYN);
    init_segment(data, 1001, 4);
    syn.seg.next = &data.seg;
    pcb.unacked = &syn.seg;
    pcb.last_unacked = &data.seg;
    pcb.snd_nxt = 1005;
    pcb.snd_lbb = 1005;

    const int64_t t_ack = clock_gettime_monotonic_us();
    pcb.rttest_us = t_ack - 500000;
    pcb.rtseq = 1000;
    tcp_rto_timer_start_if_needed(&pcb, pcb.rttest_us);

#ifdef XLIO_TIME_DEBUG_COUNTERS
    xlio_time_debug_counters_reset();
#endif
    g_xlio_tls_now_us = t_ack;
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1001, /*seqno*/ 5000, /*wnd*/ 65535, TCP_SYN | TCP_ACK);
    g_xlio_tls_now_us = 0;

    ASSERT_EQ(ESTABLISHED, pcb.private_state);
    ASSERT_EQ(&data.seg, pcb.unacked);
    ASSERT_EQ(&data.seg, pcb.last_unacked);
    EXPECT_EQ(0, pcb.rttest_us);
    EXPECT_EQ(t_ack + pcb.rto_us, pcb.rto_deadline_us);
#ifdef XLIO_TIME_DEBUG_COUNTERS
    const xlio_time_debug_counters_t counters = xlio_time_debug_counters_get();
    EXPECT_EQ(0U, counters.fallback_reads);
#endif
}

#ifdef NDEBUG
TEST(tcp_in, syn_ack_reads_clock_when_batch_timestamp_is_missing)
#else
TEST(tcp_in, syn_ack_rejects_missing_batch_timestamp)
#endif
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);
    pcb.private_state = SYN_SENT;

    test_segment_storage syn;
    test_segment_storage data;
    init_segment(syn, 1000, 0);
    syn.seg.tcp_flags = TCP_SYN;
    TCPH_SET_FLAG(syn.seg.tcphdr, TCP_SYN);
    init_segment(data, 1001, 4);
    syn.seg.next = &data.seg;
    pcb.unacked = &syn.seg;
    pcb.last_unacked = &data.seg;
    pcb.snd_nxt = 1005;
    pcb.snd_lbb = 1005;
    pcb.rttest_us = 0;

#if defined(XLIO_TIME_DEBUG_COUNTERS) && defined(NDEBUG)
    xlio_time_debug_counters_reset();
#endif
    g_xlio_tls_now_us = 0;
#ifdef NDEBUG
    const int64_t before_rearm_us = clock_gettime_monotonic_us();
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1001, /*seqno*/ 5000, /*wnd*/ 65535, TCP_SYN | TCP_ACK);
    const int64_t after_rearm_us = clock_gettime_monotonic_us();

    ASSERT_EQ(ESTABLISHED, pcb.private_state);
    ASSERT_EQ(&data.seg, pcb.unacked);
    ASSERT_EQ(&data.seg, pcb.last_unacked);
    EXPECT_GE(pcb.rto_deadline_us, before_rearm_us + pcb.rto_us);
    EXPECT_LE(pcb.rto_deadline_us, after_rearm_us + pcb.rto_us);
#ifdef XLIO_TIME_DEBUG_COUNTERS
    const xlio_time_debug_counters_t counters = xlio_time_debug_counters_get();
    EXPECT_EQ(1U, counters.fallback_reads);
#endif
#else
    test_rx_packet pkt;
    EXPECT_DEATH(
        { inject_ack(pcb, pkt, /*ackno*/ 1001, /*seqno*/ 5000, /*wnd*/ 65535, TCP_SYN | TCP_ACK); },
        "SYN-SENT rearm reached tcp_process without refreshed RX timestamp");
#endif
}

/* Forward progress resets retry count while a sample-less ACK retains RTO. */
TEST(tcp_in, advancing_ack_resets_retry_count_without_collapsing_rto)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    test_segment_storage storage;
    attach_unacked_segment(pcb, storage, 1000, 4);

    pcb.nrtx = TCP_MAXRTX;
    pcb.rto_us = 400000;
    pcb.rttest_us = 0;
    tcp_rto_timer_start_if_needed(&pcb, 1000000);

    g_xlio_tls_now_us = 2000000;
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1004, /*seqno*/ pcb.rcv_nxt);
    g_xlio_tls_now_us = 0;

    EXPECT_EQ(1004U, pcb.lastack) << "ACK was not processed at all";
    EXPECT_EQ(nullptr, pcb.unacked);
    EXPECT_EQ(0, pcb.nrtx) << "forward progress must start a fresh retry episode";
    EXPECT_EQ(400000, pcb.rto_us) << "backed-off RTO must survive a sample-less ACK";
}

/* A valid RTT sample additionally replaces the backed-off operational RTO
 * with a fresh estimator result. */
TEST(tcp_in, valid_rtt_sample_recomputes_backed_off_rto)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    test_segment_storage storage;
    attach_unacked_segment(pcb, storage, 1000, 4);

    pcb.nrtx = 1;
    pcb.rto_us = 400000;
    /* Fresh (post-episode) segment carries a live RTT sample. */
    pcb.rttest_us = 1999500;
    pcb.rtseq = 1000;
    tcp_rto_timer_start_if_needed(&pcb, 1999500);

    g_xlio_tls_now_us = 2000000; /* sample = 500 us */
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1004, /*seqno*/ pcb.rcv_nxt);
    g_xlio_tls_now_us = 0;

    EXPECT_EQ(1004U, pcb.lastack);
    EXPECT_EQ(0, pcb.nrtx) << "the advancing ACK must reset the retry episode";
    EXPECT_EQ(500 << 3, pcb.sa_us) << "estimator must be seeded from the 500 us sample";
    EXPECT_EQ(0, pcb.rttest_us) << "sample must be closed";
    /* Additive floor: rto = 500 + max(1000, configured floor). */
    EXPECT_EQ(TCP_RTO_FLOOR_DEFAULT_US + 500, pcb.rto_us);
}

/* A cached RX-batch timestamp can predate a sample started while an earlier
 * packet in that batch was processed. Even when the later ACK covers the
 * sampled sequence, the inverted timestamps are not an RTT measurement. */
TEST(tcp_in, advancing_full_ack_discards_causally_stale_rtt_sample)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    test_segment_storage storage;
    attach_unacked_segment(pcb, storage, 1000, 4);

    pcb.sa_us = 8000;
    pcb.sv_us = 2000;
    pcb.rto_us = 700000;
    const int64_t process_now_us = clock_gettime_monotonic_us();
    pcb.rttest_us = process_now_us - 500000;
    pcb.rtseq = 1000;
    tcp_rto_timer_start_if_needed(&pcb, pcb.rttest_us);

#ifdef XLIO_TIME_DEBUG_COUNTERS
    xlio_time_debug_counters_reset();
#endif
    g_xlio_tls_now_us = process_now_us - 1000000;
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1004, /*seqno*/ pcb.rcv_nxt);
    g_xlio_tls_now_us = 0;

    EXPECT_EQ(nullptr, pcb.unacked);
    EXPECT_EQ(0, pcb.rttest_us) << "the unusable sample must be closed";
    EXPECT_EQ(8000, pcb.sa_us) << "an inverted timestamp must not update SRTT";
    EXPECT_EQ(2000, pcb.sv_us) << "an inverted timestamp must not update RTTVAR";
    EXPECT_EQ(700000, pcb.rto_us) << "an inverted timestamp must not update RTO";
}

/* A timestamp before the sampled send cannot form an RTT sample, but remains
 * the timer origin for its receive batch. */
TEST(tcp_in, advancing_partial_ack_discards_causally_stale_rtt_sample)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    test_segment_storage first;
    test_segment_storage second;
    attach_two_unacked_segments(pcb, first, second, 1000, 4);

    pcb.sa_us = 8000;
    pcb.sv_us = 2000;
    pcb.rto_us = 700000;
    const int64_t process_now_us = clock_gettime_monotonic_us();
    pcb.rttest_us = process_now_us - 500000;
    pcb.rtseq = 1000;
    tcp_rto_timer_start_if_needed(&pcb, pcb.rttest_us);

#ifdef XLIO_TIME_DEBUG_COUNTERS
    xlio_time_debug_counters_reset();
#endif
    const int64_t batch_now_us = process_now_us - 1000000;
    g_xlio_tls_now_us = batch_now_us;
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1004, /*seqno*/ pcb.rcv_nxt);
    g_xlio_tls_now_us = 0;

    ASSERT_EQ(&second.seg, pcb.unacked);
    EXPECT_EQ(0, pcb.rttest_us) << "the unusable sample must be closed";
    EXPECT_EQ(8000, pcb.sa_us) << "an inverted timestamp must not update SRTT";
    EXPECT_EQ(2000, pcb.sv_us) << "an inverted timestamp must not update RTTVAR";
    EXPECT_EQ(700000, pcb.rto_us) << "an inverted timestamp must not update RTO";
    EXPECT_EQ(batch_now_us + pcb.rto_us, pcb.rto_deadline_us)
        << "the RX-batch timestamp must remain the rearm origin";
#ifdef XLIO_TIME_DEBUG_COUNTERS
    const xlio_time_debug_counters_t counters = xlio_time_debug_counters_get();
    EXPECT_EQ(0U, counters.fallback_reads);
#endif
}

#ifdef NDEBUG
TEST(tcp_in, partial_ack_reads_clock_when_batch_timestamp_is_missing)
#else
TEST(tcp_in, partial_ack_rejects_missing_batch_timestamp)
#endif
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    test_segment_storage first;
    test_segment_storage second;
    attach_two_unacked_segments(pcb, first, second, 1000, 4);
    pcb.rttest_us = 0;
    tcp_rto_timer_start_if_needed(&pcb, 1000000);

#if defined(XLIO_TIME_DEBUG_COUNTERS) && defined(NDEBUG)
    xlio_time_debug_counters_reset();
#endif
    g_xlio_tls_now_us = 0;
#ifdef NDEBUG
    const int64_t before_rearm_us = clock_gettime_monotonic_us();
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1004, /*seqno*/ pcb.rcv_nxt);
    const int64_t after_rearm_us = clock_gettime_monotonic_us();

    ASSERT_EQ(&second.seg, pcb.unacked);
    ASSERT_EQ(&second.seg, pcb.last_unacked);
    EXPECT_GE(pcb.rto_deadline_us, before_rearm_us + pcb.rto_us);
    EXPECT_LE(pcb.rto_deadline_us, after_rearm_us + pcb.rto_us);
#ifdef XLIO_TIME_DEBUG_COUNTERS
    const xlio_time_debug_counters_t counters = xlio_time_debug_counters_get();
    EXPECT_EQ(1U, counters.fallback_reads);
#endif
#else
    test_rx_packet pkt;
    EXPECT_DEATH({ inject_ack(pcb, pkt, /*ackno*/ 1004, /*seqno*/ pcb.rcv_nxt); },
                 "partial ACK rearm reached tcp_receive without refreshed RX timestamp");
#endif
}

/* Purge clears timing ownership with its queues. */
TEST(tcp_in, pcb_purge_clears_dead_timing_ownership)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    test_segment_storage storage;
    attach_unacked_segment(pcb, storage, 1000, 4);
    pcb.rttest_us = 1000000;
    pcb.rtseq = 1000;
    pcb.is_last_seg_dropped = true;
    tcp_rto_timer_start_if_needed(&pcb, 1000000);

    tcp_pcb_purge(&pcb);

    EXPECT_EQ(nullptr, pcb.unacked);
    EXPECT_EQ(nullptr, pcb.last_unacked);
    EXPECT_EQ(-1, pcb.rtime);
    EXPECT_EQ(-1, pcb.ticks_since_data_sent);
    EXPECT_EQ(0, pcb.rto_deadline_us);
    EXPECT_EQ(0, pcb.rttest_us);
    EXPECT_EQ(0U, pcb.rtseq);
    EXPECT_FALSE(pcb.is_last_seg_dropped);
}

/* ACK re-arm and RTO expiry consequences. */

/* A duplicate ACK does not change the retransmission deadline. An advancing
 * full ACK consumes the flight and stops the timer. */
TEST(tcp_in, duplicate_ack_keeps_deadline_advancing_ack_stops_timer)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    test_segment_storage storage;
    attach_unacked_segment(pcb, storage, 1000, 4);
    tcp_rto_timer_start_if_needed(&pcb, 1000000);
    const int64_t deadline = pcb.rto_deadline_us;

    /* Duplicate ACK: ackno == lastack, no payload, same window. */
    g_xlio_tls_now_us = 3000000;
    test_rx_packet dpkt;
    inject_ack(pcb, dpkt, /*ackno*/ 1000, /*seqno*/ pcb.rcv_nxt);
    g_xlio_tls_now_us = 0;

    EXPECT_EQ(deadline, pcb.rto_deadline_us) << "duplicate ACK must not re-arm the timer";
    EXPECT_EQ(&storage.seg, pcb.unacked) << "duplicate ACK must not consume the segment";

    /* An advancing ACK consumes the whole flight and stops the timer. */
    g_xlio_tls_now_us = 4000000;
    test_rx_packet apkt;
    inject_ack(pcb, apkt, /*ackno*/ 1004, /*seqno*/ pcb.rcv_nxt);
    g_xlio_tls_now_us = 0;

    EXPECT_EQ(0, pcb.rto_deadline_us);
    EXPECT_EQ(nullptr, pcb.unacked);
}

/* The first established-data expiry applies congestion response, whole-queue
 * retransmission, Karn suppression, and exponential backoff. */
TEST(tcp_in, first_data_expiry_applies_congestion_response_and_backoff)
{
    register_noop_free_hooks();
    set_tmr_resolution(10);

    tcp_pcb pcb;
    init_established_pcb(pcb);
    pcb.cc_algo = &lwip_cc_algo;
    pcb.cwnd = 10000;
    pcb.ssthresh = 40000;

    test_segment_storage first;
    test_segment_storage second;
    attach_two_unacked_segments(pcb, first, second, 1000, 4);

    const int64_t t_arm = 1000000;
    tcp_rto_timer_start_if_needed(&pcb, t_arm);
    const s32_t rto_at_fire = pcb.rto_us;

    const int64_t t_fire = pcb.rto_deadline_us + 5;
    g_ip_output_calls = 0;
    tcp_slowtmr(&pcb, t_fire);

    EXPECT_EQ(2, g_ip_output_calls) << "the entire rewound queue must be retransmitted";
    EXPECT_EQ(1, pcb.nrtx);
    EXPECT_EQ((u32_t)pcb.mss, pcb.cwnd) << "RTO must collapse cwnd to 1 MSS";
    EXPECT_EQ(5000U, pcb.ssthresh) << "RTO halves the effective window (10000 / 2)";
    EXPECT_EQ(0, pcb.rttest_us) << "Karn: a retransmission must not carry an RTT sample";
    EXPECT_EQ(rto_at_fire << 1, pcb.rto_us) << "first RTO must double the operational RTO";
    EXPECT_EQ(t_fire + pcb.rto_us, pcb.rto_deadline_us);
    EXPECT_EQ(&first.seg, pcb.unacked);
    EXPECT_EQ(&second.seg, pcb.last_unacked);
    EXPECT_EQ(&second.seg, first.seg.next);
}

/* A partial ACK re-arms the remaining flight from final estimator state. */
TEST(tcp_in, partial_ack_rearm_then_expiry_retransmits_remaining_queue)
{
    register_noop_free_hooks();
    set_tmr_resolution(10);

    tcp_pcb pcb;
    init_established_pcb(pcb);
    pcb.cc_algo = &lwip_cc_algo;
    pcb.cwnd = 10000;
    pcb.ssthresh = 40000;

    test_segment_storage first;
    test_segment_storage second;
    attach_two_unacked_segments(pcb, first, second, 1000, 4);
    pcb.nrtx = 5;
    pcb.rto_us = 400000;
    tcp_rto_timer_start_if_needed(&pcb, 1000000);

#ifdef XLIO_TIME_DEBUG_COUNTERS
    xlio_time_debug_counters_reset();
#endif
    const int64_t t_ack = 1200000;
    g_xlio_tls_now_us = t_ack;
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1004, /*seqno*/ pcb.rcv_nxt);
    g_xlio_tls_now_us = 0;

    ASSERT_EQ(1004U, pcb.lastack);
    ASSERT_EQ(&second.seg, pcb.unacked) << "partial ACK must leave the second segment in flight";
    ASSERT_EQ(&second.seg, pcb.last_unacked);
    ASSERT_EQ(0, pcb.nrtx) << "partial forward progress must reset the retry episode";
    ASSERT_EQ(400000, pcb.rto_us) << "a sample-less ACK must retain the current backoff";
    ASSERT_EQ(t_ack + pcb.rto_us, pcb.rto_deadline_us);
#ifdef XLIO_TIME_DEBUG_COUNTERS
    const xlio_time_debug_counters_t counters = xlio_time_debug_counters_get();
    EXPECT_EQ(0U, counters.fallback_reads);
#endif

    const s32_t rto_at_fire = pcb.rto_us;
    const int64_t t_fire = pcb.rto_deadline_us + 5;
    g_ip_output_calls = 0;
    tcp_slowtmr(&pcb, t_fire);

    EXPECT_EQ(1, g_ip_output_calls) << "remaining flight must be retransmitted";
    EXPECT_EQ(1, pcb.nrtx);
    EXPECT_EQ(rto_at_fire << 1, pcb.rto_us)
        << "the next timeout must double the retained operational RTO";
    EXPECT_EQ((u32_t)pcb.mss, pcb.cwnd) << "expiry retains the congestion response";
    EXPECT_EQ(&second.seg, pcb.unacked) << "the oldest remaining segment must stay in flight";
}

TEST(tcp_in, partial_ack_reuses_batch_timestamp_after_rtt_update)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    test_segment_storage first;
    test_segment_storage second;
    attach_two_unacked_segments(pcb, first, second, 1000, 4);

    const int64_t t_ack = 1200000;
    pcb.rttest_us = t_ack - 500;
    pcb.rtseq = 1000;
    tcp_rto_timer_start_if_needed(&pcb, 1000000);

#ifdef XLIO_TIME_DEBUG_COUNTERS
    xlio_time_debug_counters_reset();
#endif
    g_xlio_tls_now_us = t_ack;
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ 1004, /*seqno*/ pcb.rcv_nxt);
    g_xlio_tls_now_us = 0;

    ASSERT_EQ(&second.seg, pcb.unacked);
    EXPECT_EQ(500 << 3, pcb.sa_us);
    EXPECT_EQ(0, pcb.rttest_us);
    EXPECT_EQ(t_ack + pcb.rto_us, pcb.rto_deadline_us);
#ifdef XLIO_TIME_DEBUG_COUNTERS
    const xlio_time_debug_counters_t counters = xlio_time_debug_counters_get();
    EXPECT_EQ(0U, counters.fallback_reads);
#endif
}

/* A SYN RTO retransmits the SYN and marks its RTT sample as ambiguous. */
TEST(tcp_in, syn_expiry_retransmits_and_sets_syn_rto_flag)
{
    register_noop_free_hooks();
    set_tmr_resolution(10);

    tcp_pcb pcb;
    init_established_pcb(pcb);
    pcb.private_state = SYN_SENT;
    pcb.cc_algo = &lwip_cc_algo;

    test_segment_storage storage;
    attach_unacked_segment(pcb, storage, 1000, 0);
    storage.seg.tcp_flags = TCP_SYN;
    TCPH_SET_FLAG(storage.seg.tcphdr, TCP_SYN);
    pcb.snd_nxt = 1001; /* SYN charges one sequence number */

    const int64_t t_arm = 1000000;
    tcp_rto_timer_start_if_needed(&pcb, t_arm);

    g_ip_output_calls = 0;
    tcp_slowtmr(&pcb, pcb.rto_deadline_us + 5);

    EXPECT_EQ(1, pcb.nrtx) << "SYN expiry must count the retransmission";
    EXPECT_EQ(1, g_ip_output_calls);
    EXPECT_NE(0, pcb.flags & TF_SYN_RTO_REXMITTED);
}

/* A FIN stranded on ->unsent under a closed peer window must not complete the
 * close. The state is LAST_ACK but the FIN never left the send queue, so snd_nxt
 * still points before it. A zero-window-probe reply carrying ackno == snd_nxt must
 * not count as an ack of the FIN; the socket stays in LAST_ACK until the FIN
 * leaves ->unsent. */
TEST(tcp_in, last_ack_unsent_fin_is_not_falsely_acked)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    /* All data is acked; our FIN is queued but unsent because snd_wnd == 0, so
     * snd_nxt stops at the data end and does NOT cover the FIN. */
    const uint32_t snd = 53560;
    pcb.lastack = snd;
    pcb.snd_nxt = snd;
    pcb.snd_lbb = snd;
    pcb.snd_wnd = 0;
    pcb.snd_wnd_max = 65535;
    pcb.rttest_us = 0;

    test_segment_storage fin;
    init_segment(fin, /*seqno*/ snd, /*len*/ 1);
    fin.seg.tcp_flags = TCP_ACK | TCP_FIN;
    TCPH_SET_FLAG(fin.seg.tcphdr, TCP_FIN);
    pcb.unsent = &fin.seg;
    pcb.last_unsent = &fin.seg;
    pcb.flags |= TF_FIN;

    pcb.private_state = LAST_ACK;

    /* Zero-window-probe reply: ackno == snd_nxt, window still closed. */
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ snd, /*seqno*/ pcb.rcv_nxt, /*wnd*/ 0);

    EXPECT_EQ(get_tcp_state(&pcb), LAST_ACK)
        << "an ACK reaching only snd_nxt must not complete the close while the FIN is unsent";
    EXPECT_EQ(&fin.seg, pcb.unsent) << "the unsent FIN must survive, not be purged";
}

/* Control: a normal passive close still completes. The FIN was transmitted
 * (unsent == NULL) and now sits on ->unacked; snd_nxt covers it. An ACK with
 * ackno == snd_nxt reaches CLOSED because ->unsent is already NULL. */
TEST(tcp_in, last_ack_completes_when_fin_was_sent)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    const uint32_t fin_seq = 53560;
    test_segment_storage fin;
    attach_unacked_segment(pcb, fin, /*seqno*/ fin_seq, /*len*/ 0);
    fin.seg.tcp_flags = TCP_ACK | TCP_FIN;
    TCPH_SET_FLAG(fin.seg.tcphdr, TCP_FIN);
    pcb.lastack = fin_seq;
    pcb.snd_nxt = fin_seq + 1; /* the FIN charges one sequence number */
    pcb.snd_lbb = fin_seq + 1;
    pcb.unsent = nullptr;
    pcb.last_unsent = nullptr;
    pcb.flags |= TF_FIN;
    pcb.rttest_us = 0;

    pcb.private_state = LAST_ACK;

    /* The peer ACKs our transmitted FIN. */
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ pcb.snd_nxt, /*seqno*/ pcb.rcv_nxt, /*wnd*/ 65535);

    EXPECT_EQ(get_tcp_state(&pcb), CLOSED)
        << "an ACK covering the transmitted FIN must still complete the close";
}

/* FIN_WAIT_1 -> FIN_WAIT_2 predicate (active close, no simultaneous peer FIN).
 * Our FIN is stranded on ->unsent under a closed peer window, so snd_nxt stops
 * before it. A pure ACK reaching snd_nxt must not advance while the FIN is
 * unsent. */
TEST(tcp_in, fin_wait_1_unsent_fin_is_not_falsely_acked)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    const uint32_t snd = 53560;
    pcb.lastack = snd;
    pcb.snd_nxt = snd;
    pcb.snd_lbb = snd;
    pcb.snd_wnd = 0;
    pcb.snd_wnd_max = 65535;
    pcb.rttest_us = 0;

    test_segment_storage fin;
    init_segment(fin, /*seqno*/ snd, /*len*/ 1);
    fin.seg.tcp_flags = TCP_ACK | TCP_FIN;
    TCPH_SET_FLAG(fin.seg.tcphdr, TCP_FIN);
    pcb.unsent = &fin.seg;
    pcb.last_unsent = &fin.seg;
    pcb.flags |= TF_FIN;

    pcb.private_state = FIN_WAIT_1;

    /* Pure ACK (no peer FIN): drives the FIN_WAIT_1 -> FIN_WAIT_2 predicate. */
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ snd, /*seqno*/ pcb.rcv_nxt, /*wnd*/ 0);

    EXPECT_EQ(get_tcp_state(&pcb), FIN_WAIT_1)
        << "an ACK reaching only snd_nxt must not advance to FIN_WAIT_2 while the FIN is unsent";
    EXPECT_EQ(&fin.seg, pcb.unsent) << "the unsent FIN must survive";
}

/* Control: a normal active close still advances FIN_WAIT_1 -> FIN_WAIT_2. The
 * FIN was transmitted (unsent == NULL) and snd_nxt covers it; an ACK with
 * ackno == snd_nxt advances - with or without the fix. */
TEST(tcp_in, fin_wait_1_completes_when_fin_was_sent)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    const uint32_t fin_seq = 53560;
    test_segment_storage fin;
    attach_unacked_segment(pcb, fin, /*seqno*/ fin_seq, /*len*/ 0);
    fin.seg.tcp_flags = TCP_ACK | TCP_FIN;
    TCPH_SET_FLAG(fin.seg.tcphdr, TCP_FIN);
    pcb.lastack = fin_seq;
    pcb.snd_nxt = fin_seq + 1; /* the FIN charges one sequence number */
    pcb.snd_lbb = fin_seq + 1;
    pcb.unsent = nullptr;
    pcb.last_unsent = nullptr;
    pcb.flags |= TF_FIN;
    pcb.rttest_us = 0;

    pcb.private_state = FIN_WAIT_1;

    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ pcb.snd_nxt, /*seqno*/ pcb.rcv_nxt, /*wnd*/ 65535);

    EXPECT_EQ(get_tcp_state(&pcb), FIN_WAIT_2)
        << "an ACK covering the transmitted FIN must advance FIN_WAIT_1 -> FIN_WAIT_2";
}

/* FIN_WAIT_1 pred-1 (simultaneous close): the peer's FIN arrives with the ACK
 * (TF_GOT_FIN) while our own FIN is still stranded on ->unsent. The socket must
 * not jump to TIME_WAIT; it falls to the CLOSING arm. */
TEST(tcp_in, fin_wait_1_simultaneous_close_unsent_fin_is_not_falsely_acked)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);
    /* tcp_ack_now() on this path makes the L3 consumer call tcp_output(); give
     * it a working tx-pbuf allocator so the emitted ACK does not hit the
     * fail-alloc stub. */
    enable_ack_output(pcb);

    const uint32_t snd = 53560;
    pcb.lastack = snd;
    pcb.snd_nxt = snd;
    pcb.snd_lbb = snd;
    pcb.snd_wnd = 0;
    pcb.snd_wnd_max = 65535;
    pcb.rttest_us = 0;

    test_segment_storage fin;
    init_segment(fin, /*seqno*/ snd, /*len*/ 1);
    fin.seg.tcp_flags = TCP_ACK | TCP_FIN;
    TCPH_SET_FLAG(fin.seg.tcphdr, TCP_FIN);
    pcb.unsent = &fin.seg;
    pcb.last_unsent = &fin.seg;
    pcb.flags |= TF_FIN;

    pcb.private_state = FIN_WAIT_1;

    /* ACK carrying the peer's in-sequence FIN sets TF_GOT_FIN in tcp_receive. */
    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ snd, /*seqno*/ pcb.rcv_nxt, /*wnd*/ 0,
               /*flags*/ TCP_ACK | TCP_FIN);

    EXPECT_EQ(get_tcp_state(&pcb), CLOSING)
        << "a simultaneous close with our FIN still unsent must fall to CLOSING, not TIME_WAIT";
    EXPECT_EQ(&fin.seg, pcb.unsent) << "the unsent FIN must survive";
}

/* CLOSING: our FIN counts as acked only once transmitted. With the FIN stranded
 * on ->unsent (closed peer window), an ACK reaching snd_nxt must not purge the
 * socket into TIME_WAIT. */
TEST(tcp_in, closing_unsent_fin_is_not_falsely_acked)
{
    register_noop_free_hooks();

    tcp_pcb pcb;
    init_established_pcb(pcb);

    const uint32_t snd = 53560;
    pcb.lastack = snd;
    pcb.snd_nxt = snd;
    pcb.snd_lbb = snd;
    pcb.snd_wnd = 0;
    pcb.snd_wnd_max = 65535;
    pcb.rttest_us = 0;

    test_segment_storage fin;
    init_segment(fin, /*seqno*/ snd, /*len*/ 1);
    fin.seg.tcp_flags = TCP_ACK | TCP_FIN;
    TCPH_SET_FLAG(fin.seg.tcphdr, TCP_FIN);
    pcb.unsent = &fin.seg;
    pcb.last_unsent = &fin.seg;
    pcb.flags |= TF_FIN;

    pcb.private_state = CLOSING;

    test_rx_packet pkt;
    inject_ack(pcb, pkt, /*ackno*/ snd, /*seqno*/ pcb.rcv_nxt, /*wnd*/ 0);

    EXPECT_EQ(get_tcp_state(&pcb), CLOSING) << "an ACK reaching only snd_nxt must not purge "
                                               "CLOSING into TIME_WAIT while the FIN is unsent";
    EXPECT_EQ(&fin.seg, pcb.unsent) << "the unsent FIN must survive";
}
