/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "cq_mgr_rx.h"
#include "dev/rx_layout_sample.h"
#include "cq_mgr_rx_inl.h"
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/ip.h>

#include "utils/bullseye.h"
#include <util/vtypes.h>
#include <util/valgrind.h>
#include "util/instrumentation.h"
#include <sock/sock-redirect.h>
#include <sock/sock-app.h>
#include "ib/base/verbs_extra.h"

#include "buffer_pool.h"
#include "hw_queue_rx.h"
#include "ring_simple.h"

#include "core/dev/net_device_table_mgr.h"

#define MODULE_NAME "cq_mgr_rx"

#define cq_logpanic   __log_info_panic
#define cq_logerr     __log_info_err
#define cq_logwarn    __log_info_warn
#define cq_loginfo    __log_info_info
#define cq_logdbg     __log_info_dbg
#define cq_logfunc    __log_info_func
#define cq_logfuncall __log_info_funcall

#define cq_logdbg_no_funcname(log_fmt, log_args...)                                                \
    do {                                                                                           \
        if (g_vlogger_level >= VLOG_DEBUG)                                                         \
            vlog_printf(VLOG_DEBUG, MODULE_NAME "[%p]:%d: " log_fmt "\n", __INFO__, __LINE__,      \
                        ##log_args);                                                               \
    } while (0)

cq_mgr_rx::cq_mgr_rx(ring_simple *p_ring, ib_ctx_handler *p_ib_ctx_handler, int cq_size,
                     struct ibv_comp_channel *p_comp_event_channel)
    : m_p_ring(p_ring)
    , m_n_sysvar_cq_poll_batch_max(safe_mce_sys().cq_poll_batch_max)
    , m_n_sysvar_progress_engine_wce_max(safe_mce_sys().progress_engine_wce_max)
    , m_p_cq_stat(&m_cq_stat_static) // use local copy of stats by default
    , m_n_sysvar_rx_prefetch_bytes_before_poll(safe_mce_sys().rx_prefetch_bytes_before_poll)
    , m_n_sysvar_rx_prefetch_bytes(safe_mce_sys().rx_prefetch_bytes)
    , m_p_ib_ctx_handler(p_ib_ctx_handler)
    , m_n_sysvar_rx_num_wr_to_post_recv(safe_mce_sys().rx_num_wr_to_post_recv)
    , m_comp_event_channel(p_comp_event_channel)
    , m_n_sysvar_qp_compensation_level(safe_mce_sys().qp_compensation_level)
    , m_rx_lkey(g_buffer_pool_rx_rwqe->find_lkey_by_ib_ctx_thread_safe(m_p_ib_ctx_handler))
    , m_b_sysvar_cq_keep_qp_full(safe_mce_sys().cq_keep_qp_full)
{
    BULLSEYE_EXCLUDE_BLOCK_START
    if (m_rx_lkey == LKEY_ERROR) {
        __log_info_panic("invalid lkey found %u", m_rx_lkey);
    }
    BULLSEYE_EXCLUDE_BLOCK_END

    memset(&m_cq_stat_static, 0, sizeof(m_cq_stat_static));

    m_rx_queue.set_id("cq_mgr_rx (%p) : m_rx_queue", this);
    m_rx_pool.set_id("cq_mgr_rx (%p) : m_rx_pool", this);
    configure(cq_size);
    dpcp::adapter_hca_capabilities caps {};
    auto *adapter = m_p_ib_ctx_handler->get_dpcp_adapter();
    if (adapter && adapter->get_hca_capabilities(caps) == dpcp::DPCP_OK) {
        m_rx_analysis_context.caps_known = 1;
        m_rx_analysis_context.min_mss = caps.lro_min_mss_size;
        m_rx_analysis_context.psh = caps.lro_psh_flag;
        m_rx_analysis_context.timestamp = caps.lro_time_stamp;
        m_rx_analysis_context.max_size_mode = caps.lro_max_msg_sz_mode;
    }
    // Same effective values used by hw_queue_rx::create_tir().
    m_rx_analysis_context.tir_known = 1;
    m_rx_analysis_context.enable_mask =
        m_p_ring->m_lro.cap && m_p_ring->m_lro.max_payload_sz ? 3 : 0;
    m_rx_analysis_context.max_lro_bytes = m_p_ring->m_lro.max_payload_sz;
    m_rx_analysis_context.timeout_us = XLIO_MLX5_PARAMS_LRO_TIMEOUT;

    memset(&m_mlx5_cq, 0, sizeof(m_mlx5_cq));
}

void cq_mgr_rx::register_rx_capture()
{
    xlio_rx_layout::register_gate(m_p_ring->get_rx_layout_capture(), m_rx_capture_gate);
}

void cq_mgr_rx::record_rx_sample(const mem_buf_desc_t *buffer, bool striding,
                                 const xlio_mlx5_cqe *cqe)
{
    xlio_rx_layout::capture_sample(m_p_ring->get_rx_layout_capture(), m_rx_capture_gate,
                                   buffer->p_buffer, buffer->sz_data, striding, cqe,
                                   m_rx_analysis_context);
}

void cq_mgr_rx::configure(int cq_size)
{
    struct ibv_context *context = m_p_ib_ctx_handler->get_ibv_context();
    int comp_vector = 0;
#if defined(DEFINED_NGINX) || defined(DEFINED_ENVOY)
    /*
     * For some scenario with forking usage we may want to distribute CQs across multiple
     * CPUs to improve CPS in case of multiple processes.
     */
    if (safe_mce_sys().app.distribute_cq_interrupts && g_p_app->get_worker_id() >= 0) {
        comp_vector = g_p_app->get_worker_id() % context->num_comp_vectors;
    }
#endif

    struct ibv_cq_init_attr_ex attr = {};
    struct mlx5dv_cq_init_attr dvattr = {};

    attr.cqe = cq_size - 1; // This parameter is incremented by 1 in libibverbs
    attr.cq_context = (void *)this;
    attr.channel = m_comp_event_channel;
    attr.comp_vector = comp_vector;
    attr.wc_flags = IBV_WC_STANDARD_FLAGS;
    attr.comp_mask = IBV_CQ_INIT_ATTR_MASK_FLAGS;
    attr.flags = IBV_CREATE_CQ_ATTR_IGNORE_OVERRUN;

    struct ibv_cq_ex *cq_ex = mlx5dv_create_cq(context, &attr, &dvattr);
    m_p_ibv_cq = ibv_cq_ex_to_cq(cq_ex);
    BULLSEYE_EXCLUDE_BLOCK_START
    if (!m_p_ibv_cq) {
        cq_logerr("Failed to create CQ, this: %p, ctx: %p size: %d compch: %p", this, context,
                  cq_size - 1, m_comp_event_channel);
        throw_xlio_exception("ibv_create_cq failed");
    }
    BULLSEYE_EXCLUDE_BLOCK_END
    VALGRIND_MAKE_MEM_DEFINED(m_p_ibv_cq, sizeof(ibv_cq));

    xlio_stats_instance_create_cq_block(m_p_cq_stat);

    m_b_is_rx_hw_csum_on = xlio_is_rx_hw_csum_supported(m_p_ib_ctx_handler->get_ibv_device_attr());

    cq_logdbg("RX CSUM support = %d", m_b_is_rx_hw_csum_on);

    cq_logdbg("Created CQ as Rx with fd[%d] and of size %d elements (ibv_cq_hndl=%p)",
              get_channel_fd(), cq_size, m_p_ibv_cq);
}

cq_mgr_rx::~cq_mgr_rx()
{
    // Remove this gate from the timer registry before the CQ object is
    // destroyed. If the timer is using the gate, unregister_gate() waits for
    // that timer operation to finish. After this call returns, the timer can
    // no longer access the gate address. The timer does not take a ring lock,
    // so waiting for the registry lock here does not reverse the lock order.
    xlio_rx_layout::unregister_gate(m_rx_capture_gate);
    cq_logdbg("Destroying Rx CQ");

    if (m_rx_queue.size() + m_rx_pool.size()) {
        cq_logdbg("Returning %lu buffers to global Rx pool (ready queue %lu, free pool %lu))",
                  m_rx_queue.size() + m_rx_pool.size(), m_rx_queue.size(), m_rx_pool.size());

        g_buffer_pool_rx_rwqe->put_buffers_thread_safe(&m_rx_queue, m_rx_queue.size());
        m_p_cq_stat->n_rx_sw_queue_len = m_rx_queue.size();

        g_buffer_pool_rx_rwqe->put_buffers_thread_safe(&m_rx_pool, m_rx_pool.size());
        m_p_cq_stat->n_buffer_pool_len = m_rx_pool.size();
    }

    cq_logfunc("destroying ibv_cq");
    IF_VERBS_FAILURE_EX(ibv_destroy_cq(m_p_ibv_cq), EIO)
    {
        cq_logdbg("destroy cq failed (errno=%d %m)", errno);
    }
    ENDIF_VERBS_FAILURE;
    VALGRIND_MAKE_MEM_UNDEFINED(m_p_ibv_cq, sizeof(ibv_cq));

    g_p_net_device_table_mgr->increase_closed_rings_rx_cq_drop_counter(
        m_p_cq_stat->n_rx_hw_pkt_drops);
    statistics_print();
    xlio_stats_instance_remove_cq_block(m_p_cq_stat);

    cq_logdbg("Destroying Rx CQ done");
}

void cq_mgr_rx::statistics_print()
{
    if (m_p_cq_stat->n_rx_sw_pkt_drops || m_p_cq_stat->n_rx_hw_pkt_drops ||
        m_p_cq_stat->n_rx_sw_queue_len || m_p_cq_stat->n_rx_drained_at_once_max ||
        m_p_cq_stat->n_buffer_pool_len) {
        cq_logdbg_no_funcname("Packets dropped: %12llu",
                              (unsigned long long int)m_p_cq_stat->n_rx_sw_pkt_drops);
        cq_logdbg_no_funcname("HW RX Packets dropped: %12llu",
                              (unsigned long long int)m_p_cq_stat->n_rx_hw_pkt_drops);
        cq_logdbg_no_funcname("Drained max: %17u", m_p_cq_stat->n_rx_drained_at_once_max);
        cq_logdbg_no_funcname("CQE errors: %18llu",
                              (unsigned long long int)m_p_cq_stat->n_rx_cqe_error);
    }
}

void cq_mgr_rx::add_hqrx(hw_queue_rx *hqrx_ptr)
{
    m_hqrx_ptr = hqrx_ptr;
    m_hqrx_ptr->m_rq_wqe_counter = 0; // In case of bonded hqrx, wqe_counter must be reset to zero
    m_rx_hot_buffer = nullptr;

    if (0 != xlio_ib_mlx5_get_cq(m_p_ibv_cq, &m_mlx5_cq)) {
        cq_logpanic("xlio_ib_mlx5_get_cq failed (errno=%d %m)", errno);
    }

    VALGRIND_MAKE_MEM_DEFINED(&m_mlx5_cq, sizeof(m_mlx5_cq));
    cq_logfunc("hqrx_ptr=%p m_mlx5_cq.dbrec=%p m_mlx5_cq.cq_buf=%p", hqrx_ptr, m_mlx5_cq.dbrec,
               m_mlx5_cq.cq_buf);

    descq_t temp_desc_list;
    temp_desc_list.set_id("cq_mgr_rx (%p) : temp_desc_list", this);

    m_p_cq_stat->n_rx_drained_at_once_max = 0;

    /* return_extra_buffers(); */ // todo??

    // Initial fill of receiver work requests
    uint32_t hqrx_wr_num = hqrx_ptr->get_rx_max_wr_num();
    cq_logdbg("Trying to push %d WRE to allocated hqrx (%p)", hqrx_wr_num, hqrx_ptr);
    while (hqrx_wr_num) {
        uint32_t n_num_mem_bufs = m_n_sysvar_rx_num_wr_to_post_recv;
        if (n_num_mem_bufs > hqrx_wr_num) {
            n_num_mem_bufs = hqrx_wr_num;
        }
        bool res = g_buffer_pool_rx_rwqe->get_buffers_thread_safe(temp_desc_list, m_p_ring,
                                                                  n_num_mem_bufs, m_rx_lkey);
        if (!res) {
            VLOG_PRINTF_INFO_ONCE_THEN_ALWAYS(
                VLOG_WARNING, VLOG_DEBUG,
                "Out of mem_buf_desc in global RX buffer pool for hqrx initialization (hqrx=%p)",
                hqrx_ptr);
            break;
        }

        hqrx_ptr->post_recv_buffers(&temp_desc_list, temp_desc_list.size());
        if (!temp_desc_list.empty()) {
            cq_logdbg("hqrx_ptr post recv is already full (push=%d, planned=%d)",
                      hqrx_ptr->get_rx_max_wr_num() - hqrx_wr_num, hqrx_ptr->get_rx_max_wr_num());
            g_buffer_pool_rx_rwqe->put_buffers_thread_safe(&temp_desc_list, temp_desc_list.size());
            break;
        }
        hqrx_wr_num -= n_num_mem_bufs;
    }

    cq_logdbg("Successfully post_recv hqrx with %d new Rx buffers (planned=%d)",
              hqrx_ptr->get_rx_max_wr_num() - hqrx_wr_num, hqrx_ptr->get_rx_max_wr_num());

    m_debt = 0;
}

void cq_mgr_rx::del_hqrx(hw_queue_rx *hqrx_ptr)
{
    BULLSEYE_EXCLUDE_BLOCK_START
    if (m_hqrx_ptr != hqrx_ptr) {
        cq_logdbg("wrong hqrx_ptr=%p != m_hqrx_ptr=%p", hqrx_ptr, m_hqrx_ptr);
        return;
    }
    BULLSEYE_EXCLUDE_BLOCK_END
    cq_logdbg("m_hqrx_ptr=%p", m_hqrx_ptr);
    return_extra_buffers();

    clean_cq();
    m_hqrx_ptr = nullptr;
    m_debt = 0;
}

void cq_mgr_rx::lro_update_hdr(struct xlio_mlx5_cqe *cqe, mem_buf_desc_t *p_rx_wc_buf_desc)
{
    struct ethhdr *p_eth_h = (struct ethhdr *)(p_rx_wc_buf_desc->p_buffer);
    struct tcphdr *p_tcp_h;
    size_t transport_header_len = ETH_HDR_LEN;

    if (p_eth_h->h_proto == htons(ETH_P_8021Q)) {
        transport_header_len = ETH_VLAN_HDR_LEN;
    }

    if (0x02 == ((cqe->l4_hdr_type_etc >> 2) & 0x3)) {
        // CQE indicates IPv4 in the l3_hdr_type field
        struct iphdr *p_ip_h = (struct iphdr *)(p_rx_wc_buf_desc->p_buffer + transport_header_len);

        assert(p_ip_h->version == XLIO_IPV4_VERSION);
        assert(p_ip_h->protocol == IPPROTO_TCP);

        p_ip_h->ttl = cqe->lro_min_ttl;
        p_ip_h->tot_len = htons(ntohl(cqe->byte_cnt) - transport_header_len);
        p_ip_h->check = 0; // Ignore.

        p_tcp_h = (struct tcphdr *)((uint8_t *)p_ip_h + (int)(p_ip_h->ihl) * 4);
    } else {
        // Assume LRO can happen for either IPv4 or IPv6 L3 protocol. Skip checking l3_hdr_type.
        struct ip6_hdr *p_ip6_h =
            (struct ip6_hdr *)(p_rx_wc_buf_desc->p_buffer + transport_header_len);

        assert(0x01 == ((cqe->l4_hdr_type_etc >> 2) & 0x3)); // IPv6 L3 header.
        assert(p_ip6_h->ip6_nxt == IPPROTO_TCP);
        assert(ntohl(cqe->byte_cnt) >= transport_header_len + IPV6_HLEN);

        p_ip6_h->ip6_hlim = cqe->lro_min_ttl;
        // Payload length doesn't include main header.
        p_ip6_h->ip6_plen = htons(ntohl(cqe->byte_cnt) - transport_header_len - IPV6_HLEN);

        // LRO doesn't create a session for packets with extension headers, so IPv6 header is 40b.
        p_tcp_h = (struct tcphdr *)((uint8_t *)p_ip6_h + IPV6_HLEN);
    }

    p_tcp_h->psh = !!(cqe->lro_tcppsh_abort_dupack & MLX5_CQE_LRO_TCP_PUSH_MASK);

    /* TCP packet <ACK> flag is set, and packet carries no data or
     * TCP packet <ACK> flag is set, and packet carries data
     */
    if ((0x03 == ((cqe->l4_hdr_type_etc >> 4) & 0x7)) ||
        (0x04 == ((cqe->l4_hdr_type_etc >> 4) & 0x7))) {
        p_tcp_h->ack = 1;
        p_tcp_h->ack_seq = cqe->lro_ack_seq_num;
        p_tcp_h->window = cqe->lro_tcp_win;
        p_tcp_h->check = 0; // Ignore.
    }
}

bool cq_mgr_rx::request_more_buffers()
{
    cq_logfuncall("Allocating additional %d buffers for internal use",
                  m_n_sysvar_qp_compensation_level);

    // Assume locked!
    // Add an additional free buffer descs to RX cq mgr
    bool res = g_buffer_pool_rx_rwqe->get_buffers_thread_safe(
        m_rx_pool, m_p_ring, m_n_sysvar_qp_compensation_level, m_rx_lkey);
    if (!res) {
        cq_logfunc("Out of mem_buf_desc from RX free pool for internal object pool");
        return false;
    };

    m_p_cq_stat->n_buffer_pool_len = m_rx_pool.size();
    return true;
}

void cq_mgr_rx::return_extra_buffers()
{
    if (m_rx_pool.size() < m_n_sysvar_qp_compensation_level * 2) {
        return;
    }
    int buff_to_rel = m_rx_pool.size() - m_n_sysvar_qp_compensation_level;

    cq_logfunc("releasing %d buffers to global rx pool", buff_to_rel);
    g_buffer_pool_rx_rwqe->put_buffers_thread_safe(&m_rx_pool, buff_to_rel);
    m_p_cq_stat->n_buffer_pool_len = m_rx_pool.size();
}

mem_buf_desc_t *cq_mgr_rx::cqe_process_rx(mem_buf_desc_t *p_mem_buf_desc, enum buff_status_e status)
{
    /* Assume locked!!! */
    cq_logfuncall("");

    if (unlikely(status != BS_OK)) {
        m_p_next_rx_desc_poll = nullptr;
        reclaim_recv_buffer_helper(p_mem_buf_desc);
        return nullptr;
    }

    if (m_n_sysvar_rx_prefetch_bytes_before_poll) {
        m_p_next_rx_desc_poll = p_mem_buf_desc->p_prev_desc;
        p_mem_buf_desc->p_prev_desc = nullptr;
    }

    VALGRIND_MAKE_MEM_DEFINED(p_mem_buf_desc->p_buffer, p_mem_buf_desc->sz_data);

    prefetch_range((uint8_t *)p_mem_buf_desc->p_buffer + m_sz_transport_header,
                   std::min(p_mem_buf_desc->sz_data - m_sz_transport_header,
                            (size_t)m_n_sysvar_rx_prefetch_bytes));

    return p_mem_buf_desc;
}

bool cq_mgr_rx::compensate_qp_poll_success(mem_buf_desc_t *buff_cur)
{
    // Assume locked!!!
    // Compensate QP for all completions that we found
    if (m_rx_pool.size() || request_more_buffers()) {
        size_t buffers = std::min<size_t>(m_debt, m_rx_pool.size());
        m_hqrx_ptr->post_recv_buffers(&m_rx_pool, buffers);
        m_debt -= buffers;
        m_p_cq_stat->n_buffer_pool_len = m_rx_pool.size();
    } else if (m_b_sysvar_cq_keep_qp_full || m_debt >= (int)m_hqrx_ptr->m_rx_num_wr) {
        m_p_cq_stat->n_rx_sw_pkt_drops++;
        m_hqrx_ptr->post_recv_buffer(buff_cur);
        --m_debt;
        return true;
    }

    return false;
}

void cq_mgr_rx::compensate_qp_poll_failed()
{
    // Assume locked!!!
    // Compensate QP for all completions debt
    if (m_debt) {
        if (likely(m_rx_pool.size() || request_more_buffers())) {
            size_t buffers = std::min<size_t>(m_debt, m_rx_pool.size());
            m_hqrx_ptr->post_recv_buffers(&m_rx_pool, buffers);
            m_debt -= buffers;
            m_p_cq_stat->n_buffer_pool_len = m_rx_pool.size();
        }
    }
}

void cq_mgr_rx::reclaim_recv_buffer_helper(mem_buf_desc_t *buff)
{
    if (buff->dec_ref_count() <= 1 && (buff->lwip_pbuf.ref-- <= 1)) {
        if (likely(buff->p_desc_owner == m_p_ring)) {
            mem_buf_desc_t *temp = nullptr;
            while (buff) {
                VLIST_DEBUG_CQ_MGR_PRINT_ERROR_IS_MEMBER;
                temp = buff;
                assert(temp->lwip_pbuf.type != PBUF_ZEROCOPY);
                buff = temp->p_next_desc;
                temp->clear_transport_data();
                temp->p_next_desc = nullptr;
                temp->p_prev_desc = nullptr;
                temp->reset_ref_count();
                free_lwip_pbuf(&temp->lwip_pbuf);
                m_rx_pool.push_back(temp);
            }
            m_p_cq_stat->n_buffer_pool_len = m_rx_pool.size();
        } else {
            cq_logfunc("Buffer returned to wrong CQ");
            g_buffer_pool_rx_rwqe->put_buffers_thread_safe(buff);
        }
    }
}

// This method is called when ring release returns unposted buffers.
void cq_mgr_rx::mem_buf_desc_return_to_owner(mem_buf_desc_t *p_mem_buf_desc,
                                             void *pv_fd_ready_array /*=NULL*/)
{
    cq_logfuncall("");
    NOT_IN_USE(pv_fd_ready_array);
    cq_mgr_rx::reclaim_recv_buffer_helper(p_mem_buf_desc);
}

bool cq_mgr_rx::reclaim_recv_buffers(mem_buf_desc_t *rx_reuse_lst)
{
    reclaim_recv_buffer_helper(rx_reuse_lst);
    return_extra_buffers();

    return true;
}

bool cq_mgr_rx::reclaim_recv_buffers_no_lock(mem_buf_desc_t *rx_reuse_lst)
{
    if (likely(rx_reuse_lst)) {
        reclaim_recv_buffer_helper(rx_reuse_lst);
        return true;
    }
    return false;
}

bool cq_mgr_rx::reclaim_recv_buffers(descq_t *rx_reuse)
{
    cq_logfuncall("");
    // Called from outside cq_mgr_rx context which is not locked!!
    while (!rx_reuse->empty()) {
        mem_buf_desc_t *buff = rx_reuse->get_and_pop_front();
        reclaim_recv_buffer_helper(buff);
    }
    return_extra_buffers();

    return true;
}

bool cq_mgr_rx::request_notification()
{
    cq_logfuncall("");

    if (m_b_notification_armed == false) {

        cq_logfunc("arming cq_mgr_rx notification channel");

        // Arm the CQ notification channel
        IF_VERBS_FAILURE(xlio_ib_mlx5_req_notify_cq(&m_mlx5_cq, 0))
        {
            cq_logerr("Failure arming the RX notification channel (errno=%d %m)", errno);
        }
        else
        {
            m_b_notification_armed = true;
        }
        ENDIF_VERBS_FAILURE;
    }

    cq_logfuncall("returning with %d", m_b_notification_armed ? 1 : 0);
    return m_b_notification_armed;
}

bool cq_mgr_rx::ack_cq_events()
{
    cq_logfunc("");
    bool ret = false;

    if (m_b_notification_armed) {
        struct ibv_cq *p_cq_hndl = nullptr;
        void *p = nullptr; // deal with compiler warnings

        IF_VERBS_FAILURE(ibv_get_cq_event(m_comp_event_channel, &p_cq_hndl, &p))
        {
            if (errno == EAGAIN) {
                // EAGAIN is an expected race, not an error. Every epoll instance with a socket
                // on this ring watches the same completion channel fd, so one CQ event wakes
                // all the threads waiting on it. The first thread to take the ring lock
                // consumes the event, and then it or another thread re-arms the CQ before going
                // back to sleep. A thread woken by the consumed event that takes the ring lock
                // only after the re-arm sees the CQ armed but finds the non-blocking channel
                // empty. No event is lost: the CQ stays armed and the next completion raises
                // a new event.
                cq_logdbg("cq_mgr_rx event already consumed by another waiter (errno=%d %m)",
                          errno);
            } else {
                cq_logwarn("waiting on cq_mgr_rx event returned with error (errno=%d %m)", errno);
            }
        }
        else
        {
            get_cq_event();
            cq_mgr_rx *p_cq_mgr_context = (cq_mgr_rx *)p;
            if (p_cq_mgr_context != this) {
                cq_logerr("mismatch with cq_mgr_rx returned from new event (event->cq_mgr_rx->%p)",
                          p_cq_mgr_context);
                // this can be if we are using a single channel for several/all cq_mgrs
                // in this case we need to deliver the event to the correct cq_mgr_rx
            }

            ibv_ack_cq_events(m_p_ibv_cq, 1);

            m_b_notification_armed = false;
            ret = true;
        }
        ENDIF_VERBS_FAILURE;
    }
    return ret;
}

bool cq_mgr_rx::wait_for_notification_and_process_element(void *pv_fd_ready_array)
{
    cq_logfunc("");
    bool ret = false;

    if (ack_cq_events()) {
        poll_and_process_element_rx(pv_fd_ready_array);
        ret = true;
    }
    return ret;
}
