/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef RING_H
#define RING_H

#include <cstdint>
#include <memory>
#include "ib/base/verbs_extra.h"
#include "dev/buffer_pool.h"
#include "dev/xlio_ti.h"
#include "proto/flow_tuple.h"
#include "proto/xlio_lwip.h"
#include "proto/L2_address.h"
#include "util/cached_obj_pool.h"
#include "lwip/tcp_impl.h"

/* Forward declarations */
struct xlio_tls_info;
class sockinfo;
class rfs_rule;
class poll_group;

#define ring_logpanic   __log_info_panic
#define ring_logerr     __log_info_err
#define ring_logwarn    __log_info_warn
#define ring_loginfo    __log_info_info
#define ring_logdbg     __log_info_dbg
#define ring_logfunc    __log_info_func
#define ring_logfuncall __log_info_funcall
#define ring_logfine    __log_info_fine

typedef enum { CQT_RX, CQT_TX } cq_type_t;

typedef size_t ring_user_id_t;

typedef cached_obj_pool<tcp_seg> tcp_seg_pool;
extern tcp_seg_pool *g_tcp_seg_pool;

// Aggregated ring-level traffic counters for tuning report.
// Defined here rather than in a separate header — all consumers already
// include ring.h transitively, so a separate header would provide no
// build isolation benefit.
struct aggregated_ring_stats {
    uint64_t total_rx_packets = 0;
    uint64_t total_rx_bytes = 0;
    // Count transparent SYN admissions across live and closed rings. A handshake can
    // still fail after the ring admits the SYN.
    uint64_t total_transparent_admissions = 0;

    // Count transparent lookups that found no matching registration on the receive ring.
    uint64_t total_transparent_software_misses = 0;

    uint64_t total_tx_packets = 0;
    uint64_t total_tx_bytes = 0;
    uint64_t total_tx_retransmits = 0;
    uint64_t total_tx_dropped_wqes = 0;

    // TSO validation: if tso=enable but these are 0, TSO is misconfigured or unsupported.
    uint64_t total_tx_tso_pkt_count = 0;
    uint64_t total_tx_tso_byte_count = 0;

    // TLS anomaly counters — unconditional here (matching ring_stats_t), output
    // gated by #ifdef DEFINED_UTLS.
    // Uses uint64_t (wider than ring_stats_t's uint32_t) because aggregation
    // sums across all rings — bonded NICs with many slaves could overflow uint32_t.
    uint64_t total_rx_tls_resyncs = 0;
    uint64_t total_tx_tls_resyncs = 0;
    uint64_t total_rx_tls_auth_fail = 0;
};

class ring {
public:
    ring();

    virtual ~ring();

    virtual void print_val();
    virtual uint64_t get_rx_cq_out_of_buffer_drop() = 0;
    virtual void accumulate_ring_stats(aggregated_ring_stats &agg) const = 0;

    virtual bool attach_flow(flow_tuple &flow_spec_5t, sockinfo *sink, bool force_5t = false) = 0;
    virtual bool detach_flow(flow_tuple &flow_spec_5t, sockinfo *sink, rfs_rule **rule_extract) = 0;

    virtual void restart() = 0;

    // Get/Release memory buffer descriptor with a linked data memory buffer
    virtual mem_buf_desc_t *mem_buf_tx_get(ring_user_id_t id, bool b_block, pbuf_type type,
                                           int n_num_mem_bufs = 1, bool tx_skip_poll = false) = 0;
    virtual int mem_buf_tx_release(mem_buf_desc_t *p_mem_buf_desc_list, bool b_accounting,
                                   bool trylock = false) = 0;
    virtual void mem_buf_rx_release(mem_buf_desc_t *p_mem_buf_desc)
    {
        buffer_pool::free_rx_lwip_pbuf_custom(&p_mem_buf_desc->lwip_pbuf);
    }
    virtual void send_ring_buffer(ring_user_id_t id, xlio_ibv_send_wr *p_send_wqe,
                                  xlio_wr_tx_packet_attr attr) = 0;
    virtual int send_lwip_buffer(ring_user_id_t id, xlio_ibv_send_wr *p_send_wqe,
                                 xlio_wr_tx_packet_attr attr, xlio_tis *tis) = 0;

    virtual int get_num_resources() const = 0;
    virtual int *get_rx_channel_fds(size_t &length) const
    {
        length = 1;
        return m_p_n_rx_channel_fds;
    }
    virtual int get_tx_channel_fd() const { return -1; }
    virtual bool request_notification(cq_type_t cq_type) = 0;
    virtual bool reclaim_recv_buffers(descq_t *rx_reuse) = 0;
    virtual bool reclaim_recv_buffers(mem_buf_desc_t *rx_reuse_lst) = 0;
    virtual bool reclaim_recv_buffers_no_lock(mem_buf_desc_t *) { return false; }
    virtual int drain_and_proccess() = 0;
    virtual void ack_cq_events() = 0;
    virtual void wait_for_notification_and_process_element(void *pv_fd_ready_array = nullptr) = 0;

    // @return Zero - Not drained, Positive - Drained with packets, Negative - No packets.
    virtual int poll_and_process_element_rx(void *pv_fd_ready_array = nullptr) = 0;

    // @return Zero - Not drained, Positive - Drained with packets, Negative - No packets.
    virtual int poll_and_process_element_tx() = 0;

    virtual void adapt_cq_moderation() = 0;
    virtual void mem_buf_desc_return_single_to_owner_tx(mem_buf_desc_t *p_mem_buf_desc) = 0;
    virtual void mem_buf_desc_return_single_multi_ref(mem_buf_desc_t *p_mem_buf_desc,
                                                      unsigned ref) = 0;

    virtual void inc_tx_retransmissions_stats(ring_user_id_t id) = 0;
    virtual bool is_member(ring_slave *rng) = 0;
    virtual bool is_active_member(ring_slave *rng, ring_user_id_t id) = 0;
    ring *get_parent() { return m_parent; }
    ring_user_id_t generate_id() { return 0; }
    virtual ring_user_id_t generate_id(const address_t src_mac, const address_t dst_mac,
                                       uint16_t eth_proto, uint16_t encap_proto,
                                       const ip_address &src_ip, const ip_address &dst_ip,
                                       uint16_t src_port, uint16_t dst_port) = 0;
    virtual int modify_ratelimit(struct xlio_rate_limit_t &rate_limit) = 0;
    virtual uint32_t get_tx_user_lkey(void *addr, size_t length) = 0;
    virtual uint32_t get_max_inline_data() = 0;
    virtual uint32_t get_max_send_sge(void) = 0;
    virtual uint32_t get_max_payload_sz(void) = 0;
    virtual uint16_t get_max_header_sz(void) = 0;
    virtual uint32_t get_tx_lkey(ring_user_id_t id) = 0;
    virtual bool is_tso(void) = 0;
    virtual ib_ctx_handler *get_ctx(ring_user_id_t id) = 0;

    inline int get_if_index() { return m_if_index; }

#ifdef DEFINED_UTLS
    virtual bool tls_tx_supported(void) { return false; }
    virtual bool tls_rx_supported(void) { return false; }
    /* Reservation stage: acquire HW objects with firmware commands only, the send queue is not
     * touched. The setup stage only posts configuration WQEs on pre-reserved objects and cannot
     * fail.
     */
    virtual xlio_tis *tls_reserve_tis(const xlio_tls_info *info)
    {
        NOT_IN_USE(info);
        return NULL;
    }
    virtual int tls_reserve_rx_dek(xlio_tir *tir, const xlio_tls_info *info)
    {
        NOT_IN_USE(tir);
        NOT_IN_USE(info);
        return -1;
    }
    virtual void tls_context_setup_tx(const xlio_tls_info *info, xlio_tis *tis)
    {
        NOT_IN_USE(info);
        NOT_IN_USE(tis);
    }
    virtual xlio_tir *tls_create_tir(bool cached)
    {
        NOT_IN_USE(cached);
        return NULL;
    }
    virtual void tls_context_setup_rx(xlio_tir *tir, const xlio_tls_info *info,
                                      uint32_t next_record_tcp_sn, xlio_comp_cb_t callback,
                                      void *callback_arg)
    {
        NOT_IN_USE(tir);
        NOT_IN_USE(info);
        NOT_IN_USE(next_record_tcp_sn);
        NOT_IN_USE(callback);
        NOT_IN_USE(callback_arg);
    }
    virtual rfs_rule *tls_rx_create_rule(const flow_tuple &flow_spec_5t, xlio_tir *tir)
    {
        NOT_IN_USE(flow_spec_5t);
        NOT_IN_USE(tir);
        return NULL;
    }
    virtual void tls_context_resync_tx(const xlio_tls_info *info, xlio_tis *tis, bool skip_static)
    {
        NOT_IN_USE(info);
        NOT_IN_USE(tis);
        NOT_IN_USE(skip_static);
    }
    virtual void tls_resync_rx(xlio_tir *tir, const xlio_tls_info *info, uint32_t hw_resync_tcp_sn)
    {
        NOT_IN_USE(tir);
        NOT_IN_USE(info);
        NOT_IN_USE(hw_resync_tcp_sn);
    }
    virtual void tls_get_progress_params_rx(xlio_tir *tir, mem_buf_desc_t *buf, uint32_t lkey)
    {
        NOT_IN_USE(tir);
        NOT_IN_USE(buf);
        NOT_IN_USE(lkey);
    }
    virtual void tls_release_tis(xlio_tis *tis) { NOT_IN_USE(tis); }
    virtual void tls_release_tir(xlio_tir *tir) { NOT_IN_USE(tir); }
    virtual void tls_tx_post_dump_wqe(xlio_tis *tis, void *addr, uint32_t len, uint32_t lkey,
                                      bool first)
    {
        NOT_IN_USE(tis);
        NOT_IN_USE(addr);
        NOT_IN_USE(len);
        NOT_IN_USE(lkey);
        NOT_IN_USE(first);
    }
#endif /* DEFINED_UTLS */
    virtual std::unique_ptr<xlio_tis> create_tis(uint32_t flag) const
    {
        NOT_IN_USE(flag);
        return nullptr;
    }

    virtual void post_nop_fence(void) {}
    virtual void post_dump_wqe(xlio_tis *tis, void *addr, uint32_t len, uint32_t lkey, bool first)
    {
        NOT_IN_USE(tis);
        NOT_IN_USE(addr);
        NOT_IN_USE(len);
        NOT_IN_USE(lkey);
        NOT_IN_USE(first);
    }

    // TODO Add id argument for bonding
    virtual bool credits_get(unsigned credits)
    {
        NOT_IN_USE(credits);
        return false;
    }
    virtual void credits_return(unsigned credits) { NOT_IN_USE(credits); }

    struct tcp_seg *get_tcp_segs(uint32_t num);
    void put_tcp_segs(struct tcp_seg *seg);

    // XLIO Ultra API
    void set_poll_group(poll_group *p_group) { m_p_group = p_group; }
    poll_group *get_poll_group() const { return m_p_group; }
    bool is_ultra_ring() const { return m_p_group != nullptr; }

protected:
    inline void set_parent(ring *parent) { m_parent = (parent ? parent : this); }
    inline void set_if_index(int if_index) { m_if_index = if_index; }

    int *m_p_n_rx_channel_fds = nullptr;
    ring *m_parent = nullptr;

    struct tcp_seg *m_tcp_seg_list = nullptr;
    uint32_t m_tcp_seg_count = 0U;
    lock_spin_recursive m_tcp_seg_lock;

    // XLIO Ultra API
    poll_group *m_p_group = nullptr;

    int m_if_index = 0; /* Interface index */
};

#endif /* RING_H */
