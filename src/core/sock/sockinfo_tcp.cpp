/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <new>
#include <numeric>
#include <set>
#include <stdio.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <linux/netfilter_ipv4.h>
#include "util/if.h"
#include <thread>
#include "utils/bullseye.h"
#include "vlogger/vlogger.h"
#include "utils/lock_wrapper.h"
#include "utils/rdtsc.h"
#include "util/libxlio.h"
#include "util/instrumentation.h"
#include "util/list.h"
#include "util/blocking_wait.h"
#include "util/blocking_wait_sock.h"
#include "sock/blocking_wait_results.h"
#include "event/event_handler_manager.h"
#include "event/event_handler_manager_local.h"
#include "event/poll_group.h"
#include "proto/route_table_mgr.h"
#include "proto/xlio_lwip.h"
#include "proto/xlio_time.h"
#include "core/lwip/tcp_rto.h"
#include "core/dev/ring_simple.h"
#include "core/dev/ring_slave.h"
#include "core/dev/tcp_rx_steering.h"
#include "proto/dst_entry_tcp.h"
#include "iomux/io_mux_call.h"
#include "sock-redirect.h"
#include "fd_collection.h"
#include "sockinfo_tcp.h"
#include "sockinfo_tcp_listen_context.h"
#include "tuning_report_printer.h"
#include "bind_no_port.h"
#include "xlio.h"
#include "event/entity_context_manager.h"

#define UNLOCK_RET(_ret)                                                                           \
    unlock_tcp_con();                                                                              \
    return _ret;
// debugging macros
#define MODULE_NAME "si_tcp"

#undef MODULE_HDR_INFO
#define MODULE_HDR_INFO MODULE_NAME "[fd=%d]:%d:%s() "

#undef __INFO__
#define __INFO__ m_fd

#define si_tcp_logpanic   __log_info_panic
#define si_tcp_logerr     __log_info_err
#define si_tcp_logwarn    __log_info_warn
#define si_tcp_loginfo    __log_info_info
#define si_tcp_logdbg     __log_info_dbg
#define si_tcp_logfunc    __log_info_func
#define si_tcp_logfuncall __log_info_funcall

extern global_stats_t g_global_stat_static;

tcp_timers_collection *g_tcp_timers_collection = nullptr;
thread_local thread_local_tcp_timers g_thread_local_tcp_timers;
bind_no_port *g_bind_no_port = nullptr;

static padded_lock_dummy g_lock_dummy_socket;

// Concurrent listen and close calls wait here when one thread installs rules for their socket.
// Each waiter checks the state of its own socket under its connection lock.
static std::condition_variable_any &listen_install_completed()
{
    static std::condition_variable_any completed;
    return completed;
}

/*
 * The following socket options are inherited by a connected TCP socket from the listening socket:
 * SO_DEBUG, SO_DONTROUTE, SO_KEEPALIVE, SO_LINGER, SO_OOBINLINE, SO_RCVBUF, SO_RCVLOWAT, SO_SNDBUF,
 * SO_SNDLOWAT, TCP_MAXSEG, TCP_NODELAY.
 */
static bool is_inherited_option(int __level, int __optname)
{
    bool ret = false;
    if (__level == SOL_SOCKET) {
        switch (__optname) {
        case SO_DEBUG:
        case SO_DONTROUTE:
        case SO_KEEPALIVE:
        case SO_LINGER:
        case SO_OOBINLINE:
        case SO_RCVBUF:
        case SO_RCVLOWAT:
        case SO_SNDBUF:
        case SO_SNDLOWAT:
        case SO_XLIO_RING_ALLOC_LOGIC:
            ret = true;
        }
    } else if (__level == IPPROTO_TCP) {
        switch (__optname) {
        case TCP_MAXSEG:
        case TCP_NODELAY:
        case TCP_KEEPIDLE:
#if LWIP_TCP_KEEPALIVE
        case TCP_KEEPINTVL:
        case TCP_KEEPCNT:
#endif
        case TCP_USER_TIMEOUT:
            ret = true;
        }
    } else if (__level == IPPROTO_IP) {
        switch (__optname) {
        case IP_TTL:
            ret = true;
        }
    } else if (__level == IPPROTO_IPV6) {
        switch (__optname) {
        case IPV6_V6ONLY:
            ret = true;
        }
    }

    return ret;
}

event_handler_manager *sockinfo_tcp::get_event_mgr()
{
    if (m_p_group) {
        return m_p_group->get_event_handler();
    } else if (safe_mce_sys().tcp_ctl_thread ==
               option_tcp_ctl_thread::CTL_THREAD_DELEGATE_TCP_TIMERS) {
        return &g_event_handler_manager_local;
    } else {
        return g_p_event_handler_manager;
    }
}

tcp_timers_collection *sockinfo_tcp::get_tcp_timer_collection()
{
    if (m_p_group) {
        return m_p_group->get_tcp_timers();
    } else if (safe_mce_sys().tcp_ctl_thread ==
               option_tcp_ctl_thread::CTL_THREAD_DELEGATE_TCP_TIMERS) {
        return &g_thread_local_tcp_timers;
    } else {
        return g_tcp_timers_collection;
    }
}

inline void sockinfo_tcp::lwip_pbuf_init_custom(mem_buf_desc_t *p_desc)
{
    if (!p_desc->lwip_pbuf.gro) {
        p_desc->lwip_pbuf.len = p_desc->lwip_pbuf.tot_len =
            (p_desc->sz_data - p_desc->rx.n_transport_header_len);
        p_desc->lwip_pbuf.ref = 1;
        p_desc->lwip_pbuf.next = nullptr;
        p_desc->lwip_pbuf.payload = (u8_t *)p_desc->p_buffer + p_desc->rx.n_transport_header_len;
    }
    p_desc->lwip_pbuf.gro = 0;
}

/* change default rx_wait impl to flow based one */
inline int sockinfo_tcp::rx_wait(int &poll_count, bool blocking)
{
    int ret_val = 0;
    unlock_tcp_con();
    ret_val = rx_wait_helper(poll_count, blocking);
    lock_tcp_con();
    return ret_val;
}

inline int sockinfo_tcp::rx_wait_lockless(int &poll_count, bool blocking)
{
    return rx_wait_helper(poll_count, blocking);
}

inline void sockinfo_tcp::return_pending_rx_buffs()
{
    // force reuse of buffers especially for avoiding deadlock in case all buffers were taken and we
    // can NOT get new FIN packets that will release buffers
    if (m_sysvar_buffer_batching_mode == BUFFER_BATCHING_NO_RECLAIM ||
        !m_rx_reuse_buff.n_buff_num) {
        return;
    }

    if (m_rx_reuse_buf_pending) {
        if (m_p_rx_ring && m_p_rx_ring->reclaim_recv_buffers(&m_rx_reuse_buff.rx_reuse)) {
        } else {
            g_buffer_pool_rx_ptr->put_buffers_after_deref_thread_safe(&m_rx_reuse_buff.rx_reuse);
        }
        m_rx_reuse_buff.n_buff_num = 0;
        set_rx_reuse_pending(false);
    } else {
        set_rx_reuse_pending(true);
    }
}

inline void sockinfo_tcp::return_pending_tx_buffs()
{
    if (m_sysvar_buffer_batching_mode == BUFFER_BATCHING_NO_RECLAIM || !m_p_connected_dst_entry) {
        return;
    }

    m_p_connected_dst_entry->return_buffers_pool();
}

// todo inline void sockinfo_tcp::return_pending_tcp_segs()

void sockinfo_tcp::reuse_buffer(mem_buf_desc_t *buff)
{
    /* Special case when ZC buffers are used in RX path. */
    if (buff->lwip_pbuf.type == PBUF_ZEROCOPY) {
        dst_entry_tcp *p_dst = (dst_entry_tcp *)(m_p_connected_dst_entry);
        mem_buf_desc_t *underlying = reinterpret_cast<mem_buf_desc_t *>(buff->lwip_pbuf.desc.mdesc);

        buff->lwip_pbuf.desc.mdesc = nullptr;
        if (likely(p_dst)) {
            p_dst->put_zc_buffer(buff);
        } else {
            g_buffer_pool_zc->put_buffers_thread_safe(buff);
        }

        if (underlying->lwip_pbuf.ref > 1) {
            --underlying->lwip_pbuf.ref;
            return;
        }
        /* Continue and release the underlying buffer. */
        buff = underlying;

        buff->lwip_pbuf.ref = 1;
        buff->lwip_pbuf.next = nullptr;
        buff->p_next_desc = nullptr;
    }

    if (safe_mce_sys().buffer_batching_mode == BUFFER_BATCHING_NONE) {
        if (!m_p_rx_ring || !m_p_rx_ring->reclaim_recv_buffers(buff)) {
            g_buffer_pool_rx_ptr->put_buffer_after_deref_thread_safe(buff);
        }
        return;
    }

    set_rx_reuse_pending(false);
    if (likely(m_p_rx_ring)) {
        m_rx_reuse_buff.n_buff_num += buff->rx.n_frags;
        m_rx_reuse_buff.rx_reuse.push_back(buff);
        if (m_rx_reuse_buff.n_buff_num < m_rx_num_buffs_reuse) {
            return;
        }
        if (m_rx_reuse_buff.n_buff_num >= 2 * m_rx_num_buffs_reuse) {
            if (m_p_rx_ring->reclaim_recv_buffers(&m_rx_reuse_buff.rx_reuse)) {
                m_rx_reuse_buff.n_buff_num = 0;
            } else {
                g_buffer_pool_rx_ptr->put_buffers_after_deref_thread_safe(
                    &m_rx_reuse_buff.rx_reuse);
                m_rx_reuse_buff.n_buff_num = 0;
            }
            m_rx_reuse_buf_postponed = false;
        } else {
            m_rx_reuse_buf_postponed = true;
        }
    } else {
        sockinfo::reuse_buffer(buff);
    }
}

static inline bool use_socket_locks()
{
    return (safe_mce_sys().tcp_ctl_thread != option_tcp_ctl_thread::CTL_THREAD_DELEGATE_TCP_TIMERS);
}

static lock_base *get_tcp_lock(bool use_locks)
{
    return use_locks
        ? static_cast<lock_base *>(multilock::create_new_lock(MULTILOCK_RECURSIVE, "tcp_con"))
        : static_cast<lock_base *>(&g_lock_dummy_socket.lock);
}

static lock_base *get_new_tcp_lock()
{
    return get_tcp_lock(use_socket_locks());
}

sockinfo_tcp::sockinfo_tcp(int fd, int domain)
    : sockinfo(fd, domain, use_socket_locks())
    , m_tcp_con_lock(get_new_tcp_lock())
    , m_sysvar_buffer_batching_mode(safe_mce_sys().buffer_batching_mode)
    , m_sysvar_tx_segs_batch_tcp(safe_mce_sys().tx_segs_batch_tcp)
    , m_tcp_seg_list(nullptr)
    , m_sysvar_rx_poll_on_tx_tcp(safe_mce_sys().rx_poll_on_tx_tcp)
{
    si_tcp_logfuncall("");

    m_ops = m_ops_tcp = new sockinfo_tcp_ops(this);
    assert(m_ops != NULL); /* XXX */

    m_b_incoming = false;
    m_b_attached = false; // For socket reuse

    m_accepted_conns.set_id("sockinfo_tcp (%p), fd = %d : m_accepted_conns", this, m_fd);
    m_rx_pkt_ready_list.set_id("sockinfo_tcp (%p), fd = %d : m_rx_pkt_ready_list", this, m_fd);

    m_linger.l_linger = 0;
    m_linger.l_onoff = 0;

    m_protocol = PROTO_TCP;
    IF_STATS(m_p_socket_stats->socket_type = SOCK_STREAM);

    memset(&m_rx_timestamps, 0, sizeof(m_rx_timestamps));

    m_sock_state = TCP_SOCK_INITED;
    m_conn_state = TCP_CONN_INIT;
    m_conn_timeout = CONNECT_DEFAULT_TIMEOUT_MS;
    setPassthrough(false); // by default we try to accelerate
    si_tcp_logdbg("tcp socket created, lock_name=%s", m_tcp_con_lock.to_str());

    tcp_pcb_init(&m_pcb, TCP_PRIO_NORMAL, this);
    m_snd_buf_max = safe_mce_sys().tcp_send_buffer_size;
    m_snd_buf = m_snd_buf_max;

    const tcp_keepalive_info keepalive_info = safe_mce_sys().sysctl_reader.get_tcp_keepalive_info();
    tcp_set_keepalive(&m_pcb, static_cast<u32_t>(1000U * keepalive_info.idle_secs),
                      static_cast<u32_t>(1000U * keepalive_info.interval_secs),
                      static_cast<u32_t>(keepalive_info.num_probes));

    si_tcp_logdbg("new pcb %p pcb state %d", &m_pcb, get_tcp_state(&m_pcb));
    tcp_arg(&m_pcb, this);
    tcp_ip_output(&m_pcb, sockinfo_tcp::ip_output);
    tcp_recv(&m_pcb, sockinfo_tcp::rx_lwip_cb);
    tcp_err(&m_pcb, sockinfo_tcp::err_lwip_cb);
    tcp_acked(&m_pcb, sockinfo_tcp::ack_recvd_lwip_cb);

    m_parent = nullptr;
    m_iomux_ready_fd_array = nullptr;

    /* RCVBUF accounting */
    m_rcvbuff_max = safe_mce_sys().sysctl_reader.get_tcp_rmem()->default_value;
    m_rcvbuff_current = 0;
    m_rcvbuff_non_tcp_recved = 0;
    m_ready_conn_cnt = 0;
    m_backlog = INT_MAX;
    report_connected = false;
    m_error_status = 0;
    m_tcp_seg_count = 0;
    m_tcp_seg_in_use = 0;
    m_tx_consecutive_eagain_count = 0;

    m_listen_ctx = nullptr;
    // Disable Nagle algorithm if XLIO_TCP_NODELAY flag was set.
    if (safe_mce_sys().tcp_nodelay) {
        try {
            int tcp_nodelay = 1;
            setsockopt(IPPROTO_TCP, TCP_NODELAY, &tcp_nodelay, sizeof(tcp_nodelay));
        } catch (xlio_error &) {
            // We should not be here
        }
    }

    // Enable Quickack if XLIO_TCP_QUICKACK flag was set.
    if (safe_mce_sys().tcp_quickack) {
        try {
            int tcp_quickack = 1;
            setsockopt(IPPROTO_TCP, TCP_QUICKACK, &tcp_quickack, sizeof(tcp_quickack));
        } catch (xlio_error &) {
            // We should not be here
        }
    }

    si_tcp_logdbg("TCP PCB FLAGS: 0x%x", m_pcb.flags);
    si_tcp_logfunc("done");
}

void sockinfo_tcp::create_listen_context()
{
    if (m_listen_ctx == nullptr) {
        m_listen_ctx = new sockinfo_tcp_listen_context();
        si_tcp_logdbg("Created listen context for socket fd=%d", m_fd);
    }
}

void sockinfo_tcp::destroy_listen_context()
{
    if (m_listen_ctx != nullptr) {
        delete m_listen_ctx;
        m_listen_ctx = nullptr;
        si_tcp_logdbg("Destroyed listen context for socket fd=%d", m_fd);
    }
}

bool sockinfo_tcp::is_sockinfo_tcp_listen_rss_child()
{
    return m_listen_ctx != nullptr && m_listen_ctx->is_rss_child_listen_socket();
}

void sockinfo_tcp::rx_add_ring_cb(ring *p_ring)
{
    if (m_p_group) {
        m_p_group->add_ring(p_ring, &m_ring_alloc_log_rx);
    }

    sockinfo::rx_add_ring_cb(p_ring);
}

void sockinfo_tcp::set_xlio_socket(const struct xlio_socket_attr *attr)
{
    if (is_shadow_socket_present() && m_rx_epfd != -1) {
        // XLIO Socket API doesn't use per socket epfd
        // Closing it here leads to 2 extra syscalls per connection
        m_sock_wakeup_pipe.wakeup_set_epoll_fd(0);
        SYSCALL(close, m_rx_epfd);
        m_rx_epfd = -1;
    }

    m_xlio_socket_userdata = attr->userdata_sq;
    m_p_group = reinterpret_cast<poll_group *>(attr->group);

    m_ring_alloc_log_rx.set_ring_alloc_logic(RING_LOGIC_PER_USER_ID);
    m_ring_alloc_log_rx.set_user_id_key(reinterpret_cast<uint64_t>(m_p_group));
    m_ring_alloc_log_rx.set_use_locks(!!(m_p_group->get_flags() & XLIO_GROUP_FLAG_SAFE));
    m_ring_alloc_logic_rx = ring_allocation_logic_rx(get_fd(), m_ring_alloc_log_rx);

    m_ring_alloc_log_tx.set_ring_alloc_logic(RING_LOGIC_PER_USER_ID);
    m_ring_alloc_log_tx.set_user_id_key(reinterpret_cast<uint64_t>(m_p_group));
    m_ring_alloc_log_tx.set_use_locks(!!(m_p_group->get_flags() & XLIO_GROUP_FLAG_SAFE));

    m_tcp_con_lock = multilock(get_tcp_lock(!!(m_p_group->get_flags() & XLIO_GROUP_FLAG_SAFE)));

    tcp_recv(&m_pcb, sockinfo_tcp::rx_lwip_cb_xlio_socket);
    tcp_err(&m_pcb, sockinfo_tcp::err_lwip_cb_xlio_socket);
    // We don't track send buffer and unacked length statistics for now.
    tcp_acked(&m_pcb, nullptr);
    set_blocking(false);
    m_is_xlio_socket = true;
}

void sockinfo_tcp::set_entity_context(entity_context *ctx)
{
    m_entity_context = ctx;
    // To reuse Ultra API path, TX completions for instance
    m_p_group = ctx;

    assert(m_ops == m_ops_tcp);
    m_ops_tcp = new sockinfo_tcp_ops_thread(this);
    delete m_ops;
    m_ops = m_ops_tcp;

    bool current_locks = m_ring_alloc_log_rx.get_use_locks();
    bool is_safe_ctx = (m_entity_context->get_flags() & XLIO_GROUP_FLAG_SAFE) != 0;

    m_ring_alloc_log_rx.set_ring_alloc_logic(RING_LOGIC_PER_USER_ID);
    m_ring_alloc_log_rx.set_user_id_key(reinterpret_cast<uint64_t>(m_entity_context));
    m_ring_alloc_log_rx.set_use_locks(current_locks || is_safe_ctx);
    m_ring_alloc_logic_rx = ring_allocation_logic_rx(get_fd(), m_ring_alloc_log_rx);

    m_ring_alloc_log_tx.set_ring_alloc_logic(RING_LOGIC_PER_USER_ID);
    m_ring_alloc_log_tx.set_user_id_key(reinterpret_cast<uint64_t>(m_entity_context));
    m_ring_alloc_log_tx.set_use_locks(current_locks || is_safe_ctx);

    if (m_p_connected_dst_entry) {
        m_p_connected_dst_entry->update_ring_alloc_logic(m_fd, m_tcp_con_lock.get_lock_base(),
                                                         m_ring_alloc_log_tx);
        tcp_recv(&m_pcb, sockinfo_tcp::rx_lwip_cb_entity_context);
    }
}

void sockinfo_tcp::listen_entity_context()
{

    std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);
    sockinfo_tcp_listen_context *parent_listen_context = get_parent_listen_context();
    if (unlikely(!parent_listen_context)) {
        si_tcp_logerr("Parent listen context is NULL");
        return;
    }
    if (!attach_as_uc_receiver(ROLE_TCP_SERVER)) {
        parent_listen_context->increment_error_counter();
        si_tcp_logerr(
            "Unable to attach uc receiver for listen socket rss_child in entity context.");
        return;
    }

    // Set socket state to accept ready
    m_sock_state = TCP_SOCK_ACCEPT_READY;
    parent_listen_context->increment_finish_counter();

    si_tcp_logdbg("Listen socket successfully setup in entity context (sock: %p, backlog: %d)",
                  this, m_backlog);
}

int sockinfo_tcp::harvest_sockinfo_tcp_listen_objects()
{
    assert(m_listen_ctx->get_listen_rss_children_size() == safe_mce_sys().worker_threads);

    size_t num_rss_children = m_listen_ctx->get_listen_rss_children_size();

    // Try to harvest from rss_children using round-robin
    for (size_t i = 0; i < num_rss_children; ++i) {
        size_t rss_child_index = m_listen_ctx->increment_round_robin_index() % num_rss_children;

        if (try_harvest_from_rss_child(rss_child_index)) {
            return 0; // Success
        }
    }

    // No connections found in any rss_child
    errno = EAGAIN;
    return -1;
}

inline bool sockinfo_tcp::try_harvest_from_rss_child(size_t rss_child_index)
{
    sockinfo_tcp *rss_child = m_listen_ctx->get_listen_rss_child(rss_child_index);

    if (rss_child->m_ready_conn_cnt == 0) {
        return false;
    }

    std::lock_guard<decltype(rss_child->m_tcp_con_lock)> lock(rss_child->m_tcp_con_lock);

    if (rss_child->m_ready_conn_cnt == 0) {
        return false;
    }

    assert(rss_child->m_ready_conn_cnt == rss_child->m_accepted_conns.size());

    size_t conn_count = rss_child->m_ready_conn_cnt;

    m_accepted_conns.splice_tail(rss_child->m_accepted_conns);
    m_ready_conn_cnt += conn_count;
    rss_child->m_ready_conn_cnt = 0;

    IF_STATS_O(rss_child,
               rss_child->m_p_socket_stats->listen_counters.n_conn_backlog -= conn_count);
    IF_STATS_O(rss_child,
               rss_child->m_p_socket_stats->listen_counters.n_conn_accepted += conn_count);
    IF_STATS(m_p_socket_stats->listen_counters.n_conn_backlog += conn_count);

    si_tcp_logdbg("Harvested %u connections from rss_child %zu", m_ready_conn_cnt, rss_child_index);
    return true;
}

int sockinfo_tcp::update_xlio_socket(unsigned flags, uintptr_t userdata_sq)
{
    NOT_IN_USE(flags); // Currently unused.
    m_xlio_socket_userdata = userdata_sq;

    return 0;
}

int sockinfo_tcp::detach_xlio_group()
{
    std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);

    // Only connected socket can be detached.
    if (!m_p_group || !m_p_connected_dst_entry || m_rx_flow_map.empty() ||
        get_tcp_state(&m_pcb) != ESTABLISHED) {
        si_tcp_logwarn("Unable to detach socket %p, state %s, group %p, dst_entry %p,"
                       " rx_flow_size %zu. Only connected attached socket can be detached.",
                       this, tcp_state_str[get_tcp_state(&m_pcb)], m_p_group,
                       m_p_connected_dst_entry, m_rx_flow_map.size());
        errno = EINVAL;
        return -1;
    }
    // We rely on the flow tag feature to drop RX packets during 2-step migration.
    if (safe_mce_sys().disable_flow_tag) {
        static bool already_warned = false;
        if (!already_warned) {
            si_tcp_logwarn("Flow tag is disabled in the XLIO configuration. Enable it to use the "
                           "2-step socket migration.");
            already_warned = true;
        }
        errno = ENOTSUP;
        return -1;
    }
    // There are more than 1 RX ring. Not supported and can happen only for listen sockets.
    if (!m_p_rx_ring) {
        errno = ENOTSUP;
        return -1;
    }

    // TODO replace lwip callbacks with drops

    remove_timer();

    // Unregister this receiver from all the rings
    for (auto rx_flow_iter = m_rx_flow_map.begin(); rx_flow_iter != m_rx_flow_map.end();
         rx_flow_iter = m_rx_flow_map.begin()) {
        flow_tuple_with_local_if flow = rx_flow_iter->first;
        m_p_rule_extracted = nullptr;
        bool result = detach_receiver(flow, &m_p_rule_extracted);
        if (!result) {
            si_tcp_logwarn("Detach receiver failed, migration may be spoiled");
            break;
        }
    }
    // TODO SO_BINDTODEVICE support

    delete m_p_connected_dst_entry;
    m_p_connected_dst_entry = nullptr;

    m_p_group->remove_socket(this);
    m_p_group = nullptr;

    return 0;
}

int sockinfo_tcp::attach_xlio_group(poll_group *group)
{
    struct xlio_socket_attr attr = {
        .flags = 0, /* unused */
        .domain = (int)m_family,
        .group = reinterpret_cast<xlio_poll_group_t>(group),
        .userdata_sq = m_xlio_socket_userdata,
    };

    if (m_p_group) {
        si_tcp_logwarn("Cannot attach a non-detached XLIO socket %p, group %p, new-group %p", this,
                       m_p_group, group);
        return -1;
    }

    // TODO reinitialize lwip callbacks

    set_xlio_socket(&attr);
    group->add_socket(this);

    std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);

    create_dst_entry();
    if (!m_p_connected_dst_entry) {
        si_tcp_logwarn("Couldn't create dst_enrty, migration failed");
        errno = ENOMEM;
        return -1;
    }
    bool result = prepare_dst_to_send(is_incoming());
    if (!result) {
        si_tcp_logwarn("Couldn't attach TX, migration failed");
        errno = ENOTCONN;
        return -1;
    }

    result = attach_as_uc_receiver(role_t(NULL), true);
    if (!result) {
        si_tcp_logwarn("Couldn't attach RX, migration failed");
        errno = ECONNABORTED;
        return -1;
    }
    if (m_p_rule_extracted) {
        delete m_p_rule_extracted;
        m_p_rule_extracted = nullptr;
    }

    register_timer();

    return 0;
}

void sockinfo_tcp::add_tx_ring_to_group()
{
    ring *rng = get_tx_ring();
    if (m_p_group && rng) {
        m_p_group->add_ring(rng, &m_ring_alloc_log_tx);
    }
}

void sockinfo_tcp::xlio_socket_event(int event, int value)
{
    // Before accept_cb on accepted children, suppress app events CBs
    if (is_xlio_socket() && is_xlio_app_callbacks_allowed()) {
        /* poll_group::m_socket_event_cb must be always set. */
        m_p_group->m_socket_event_cb(reinterpret_cast<xlio_socket_t>(this), m_xlio_socket_userdata,
                                     event, value);
    }
}

/*static*/
err_t sockinfo_tcp::rx_lwip_cb_xlio_socket(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                                           err_t err)
{
    sockinfo_tcp *conn = (sockinfo_tcp *)arg;

    NOT_IN_USE(pcb);
    assert((uintptr_t)pcb->my_container == (uintptr_t)arg);

    // if is FIN
    if (unlikely(!p)) {
        return conn->handle_fin(pcb, err);
    }

    if (unlikely(err != ERR_OK)) {
        conn->handle_rx_lwip_cb_error(p);
        return err;
    }

    conn->rx_lwip_shrink_rcv_wnd_xlio_socket(p->tot_len);

    if (conn->m_p_group->m_socket_rx_cb) {
        struct pbuf *ptmp = p;

        if (unlikely(conn->m_p_socket_stats)) {
            conn->m_p_socket_stats->counters.n_rx_bytes += p->tot_len;
            conn->m_p_socket_stats->counters.n_rx_data_pkts++;
            // Assume that all chained buffers are GRO packets.
            conn->m_p_socket_stats->counters.n_gro += !!p->next;
        }

        while (ptmp) {
            if (unlikely(conn->m_p_socket_stats)) {
                conn->m_p_socket_stats->counters.n_rx_frags++;
                // The 1st pbuf in the chain is already handled in the rx_input_cb().
                if (ptmp != p) {
                    conn->save_strq_stats(reinterpret_cast<mem_buf_desc_t *>(ptmp)->rx.strides_num);
                }
            }
            conn->m_p_group->m_socket_rx_cb(reinterpret_cast<xlio_socket_t>(conn),
                                            conn->m_xlio_socket_userdata, ptmp->payload, ptmp->len,
                                            mem_buf_desc_t::to_xlio_buf(ptmp));
            ptmp = ptmp->next;
        }
    } else {
        pbuf_free(p);
    }

    return ERR_OK;
}

err_t sockinfo_tcp::rx_lwip_cb_entity_context(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                                              err_t err)
{
    sockinfo_tcp *conn = (sockinfo_tcp *)arg;

    NOT_IN_USE(pcb);
    assert((uintptr_t)pcb->my_container == (uintptr_t)arg);

    // err is always ERR_OK - Need to remove the err arg.
    // Handle FIN
    if (unlikely(!p)) {
        return conn->handle_fin(pcb, err);
    }

    mem_buf_desc_t *buff;
    pbuf *ptmp = p;

    if (unlikely(conn->m_p_socket_stats)) {
        conn->m_p_socket_stats->counters.n_rx_bytes += p->tot_len;
        conn->m_p_socket_stats->counters.n_rx_data_pkts++;
        // Assume that all chained buffers are GRO packets.
        conn->m_p_socket_stats->counters.n_gro += !!p->next;
        update_ready_packets_stats(conn->m_p_socket_stats, p->tot_len);
    }

    while (ptmp) {
        buff = reinterpret_cast<mem_buf_desc_t *>(ptmp);
        if (unlikely(conn->m_p_socket_stats)) {
            conn->m_p_socket_stats->counters.n_rx_frags++;
            // The 1st pbuf in the chain is already handled in the rx_input_cb().
            if (ptmp != p) {
                conn->save_strq_stats(buff->rx.strides_num);
            }
        }

        conn->process_timestamps(buff);

        buff->p_next_desc = buff->p_prev_desc = nullptr;
        conn->m_rx_pkt_ready_list.push_back(buff);
        conn->m_n_rx_pkt_ready_list_count++;
        conn->m_rx_ready_byte_count += ptmp->len;
        buff->rx.sz_payload = ptmp->len; // Must sync rx.sz_payload to pkt size after shrinks.

        ptmp = ptmp->next;
        buff->lwip_pbuf.next = nullptr;
    }

    // Notify on event
    NOTIFY_ON_EVENTS(conn, EPOLLIN);
    io_mux_call::update_fd_array(conn->m_iomux_ready_fd_array, conn->m_fd);

    // Wakeup the APP thread that maybe sleeping on the socket.
    conn->m_sock_wakeup_pipe.do_wakeup();

    return ERR_OK;
}

/*static*/
void sockinfo_tcp::err_lwip_cb_xlio_socket(void *pcb_container, err_t err)
{
    sockinfo_tcp *conn = reinterpret_cast<sockinfo_tcp *>(pcb_container);

    // TODO Reduce copy-paste
    conn->m_conn_state = TCP_CONN_FAILED;
    conn->m_error_status = ECONNABORTED;
    if (err == ERR_TIMEOUT) {
        conn->m_conn_state = TCP_CONN_TIMEOUT;
        conn->m_error_status = ETIMEDOUT;
    } else if (err == ERR_RST) {
        if (conn->m_sock_state == TCP_SOCK_ASYNC_CONNECT) {
            conn->m_conn_state = TCP_CONN_ERROR;
            conn->m_error_status = ECONNREFUSED;
        } else {
            conn->m_conn_state = TCP_CONN_RESETED;
            conn->m_error_status = ECONNRESET;
        }
    }

    // Avoid binding twice in case of calling connect again after previous call failed.
    if (conn->m_sock_state != TCP_SOCK_BOUND) { // TODO: maybe we need to exclude more states?
        conn->m_sock_state = TCP_SOCK_INITED;
    }

    if (conn->m_state != SOCKINFO_CLOSING) {
        conn->xlio_socket_event(XLIO_SOCKET_EVENT_ERROR, conn->m_error_status);
    }
}

/**
 * @brief Destructor for sockinfo_tcp class
 *
 * Cleans up all resources associated with the sockinfo_tcp object
 *
 * @note The coverity[UNCAUGHT_EXCEPT] was added as it's a False Positive
 */
// coverity[UNCAUGHT_EXCEPT]
sockinfo_tcp::~sockinfo_tcp()
{
    si_tcp_logfunc("");
    g_global_stat_static.socket_tcp_destructor_counter.fetch_add(1, std::memory_order_relaxed);
    if (isPassthrough()) {
        g_tuning_report_counters.socket_non_offloaded_destructor_counter.fetch_add(
            1, std::memory_order_relaxed);
    } else {
        g_tuning_report_counters.socket_offloaded_destructor_counter.fetch_add(
            1, std::memory_order_relaxed);
    }

    lock_tcp_con();

    if (!is_closable()) {
        /* Force closing TCP connection
         * tcp state should be as CLOSED after finishing this call
         */
        prepare_to_close(true);
    }

    m_sock_wakeup_pipe.do_wakeup();

    if (m_ops_tcp != m_ops) {
        delete m_ops_tcp;
    }
    delete m_ops;
    m_ops = nullptr;

    if (m_store) {
        m_store->p_desc_owner->mem_buf_tx_release(m_store, true);
        m_store = nullptr;
    }

    // Release unread RX buffers that may have been received before OR during TCP termination
    // handshake
    clear_rx_ready_buffers();
    // Return buffers released in the TLS layer destructor
    m_rx_reuse_buf_postponed = m_rx_reuse_buff.n_buff_num > 0;
    return_reuse_buffers_postponed();

    if (m_bind_no_port) {
        g_bind_no_port->release_port(m_bound, m_connected);
    }

    destructor_helper_tcp();

    if (m_tcp_seg_in_use) {
        si_tcp_logwarn("still %d tcp segs in use!", m_tcp_seg_in_use);
    }
    if (m_tcp_seg_list) {
        g_tcp_seg_pool->put_objs(m_tcp_seg_list);
    }

    while (!m_socket_options_list.empty()) {
        socket_option_t *opt = m_socket_options_list.front();
        m_socket_options_list.pop_front();
        delete (opt);
    }

    if (m_p_rule_extracted) {
        delete m_p_rule_extracted;
        m_p_rule_extracted = nullptr;
    }
    // Clean up listen context if allocated
    destroy_listen_context();

    unlock_tcp_con();

    if (m_n_rx_pkt_ready_list_count || m_rx_ready_byte_count || m_rx_pkt_ready_list.size() ||
        m_rx_ring_map.size() || m_rx_reuse_buff.n_buff_num || m_rx_reuse_buff.rx_reuse.size()) {
        si_tcp_logerr(
            "not all buffers were freed. protocol=TCP. m_n_rx_pkt_ready_list_count=%d, "
            "m_rx_ready_byte_count=%lu, m_rx_pkt_ready_list.size()=%d, m_rx_ring_map.size()=%d, "
            "m_rx_reuse_buff.n_buff_num=%d, m_rx_reuse_buff.rx_reuse.size=%lu",
            m_n_rx_pkt_ready_list_count, m_rx_ready_byte_count, (int)m_rx_pkt_ready_list.size(),
            (int)m_rx_ring_map.size(), m_rx_reuse_buff.n_buff_num, m_rx_reuse_buff.rx_reuse.size());
    }

    si_tcp_logdbg("sock closed");
}

void sockinfo_tcp::destructor_helper_tcp()
{
    // Release preallocated buffers
    tcp_tx_preallocted_buffers_free(&m_pcb);

    destructor_helper();
}

void sockinfo_tcp::clear_rx_ready_buffers()
{
    m_rx_ready_byte_count += m_rx_pkt_ready_offset;
    IF_STATS(m_p_socket_stats->n_rx_ready_byte_count += m_rx_pkt_ready_offset);
    while (m_n_rx_pkt_ready_list_count) {
        // coverity[returned_null : FALSE]
        mem_buf_desc_t *p_rx_pkt_desc = m_rx_pkt_ready_list.get_and_pop_front();
        m_n_rx_pkt_ready_list_count--;
        /* coverity[null_dereference] */
        m_rx_ready_byte_count -= p_rx_pkt_desc->rx.sz_payload;
        if (m_p_socket_stats) {
            m_p_socket_stats->n_rx_ready_pkt_count--;
            m_p_socket_stats->n_rx_ready_byte_count -= p_rx_pkt_desc->rx.sz_payload;
        }
        reuse_buffer(p_rx_pkt_desc);
    }
    m_rx_pkt_ready_offset = 0;
}

void sockinfo_tcp::clean_socket_obj()
{
    lock_tcp_con();

    if (is_cleaned()) {
        return;
    }
    m_is_cleaned = true;

    unlock_tcp_con();

    event_handler_manager *p_event_mgr = get_event_mgr();
    // Poll-group sockets keep their timers in the group collection even in delegate mode.
    // Unregister those timers before deleting the socket so the group cannot retain a stale
    // pointer.
    bool delegated_timers_exit = g_b_exit && !m_p_group &&
        (safe_mce_sys().tcp_ctl_thread == option_tcp_ctl_thread::CTL_THREAD_DELEGATE_TCP_TIMERS);

    if (p_event_mgr->is_running() && !delegated_timers_exit) {
        p_event_mgr->unregister_socket_timer_and_delete(this);
    } else {
        delete this;
    }
}

bool sockinfo_tcp::prepare_listen_to_close()
{
    // assume locked by sockinfo_tcp lock

    // remove the sockets from the accepted connections list
    while (!m_accepted_conns.empty()) {
        sockinfo_tcp *new_sock = m_accepted_conns.get_and_pop_front();
        new_sock->m_sock_state = TCP_SOCK_INITED;
        if (!m_entity_context) {
            // For threads mode listen socket, we removed accepted sockets from syn_received map
            // previously
            remove_received_syn_socket(new_sock);
        }
        m_ready_conn_cnt--;
        new_sock->lock_tcp_con();
        new_sock->m_parent = nullptr;
        new_sock->abort_connection();
        new_sock->unlock_tcp_con();
        close(new_sock->get_fd());
    }

    // remove the sockets from the syn_received connections list
    syn_received_map_t::iterator syn_received_itr;
    for (syn_received_itr = m_syn_received.begin(); syn_received_itr != m_syn_received.end();) {
        sockinfo_tcp *new_sock = (sockinfo_tcp *)(syn_received_itr->second->my_container);
        new_sock->m_sock_state = TCP_SOCK_INITED;
        syn_received_map_t::iterator syn_received_itr_erase = syn_received_itr;
        syn_received_itr++;
        m_syn_received.erase(syn_received_itr_erase);
        new_sock->lock_tcp_con();
        new_sock->m_parent = NULL;
        new_sock->abort_connection();
        new_sock->unlock_tcp_con();
        close(new_sock->get_fd());
    }

    return true;
}

bool sockinfo_tcp::prepare_to_close(bool process_shutdown /* = false */)
{
    si_tcp_logdbg("");

    lock_tcp_con();

    m_state = SOCKINFO_CLOSING;
    if (m_listener_phase.load(std::memory_order_relaxed) == listener_phase::installing ||
        m_listen_waiters) {
        // Ring installation temporarily releases this lock. Keep the listener alive until
        // its bookkeeping is complete, before closing the PCB and detaching resources.
        std::unique_lock<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock, std::adopt_lock);
        listen_install_completed().wait(lock, [this] {
            return m_listener_phase.load(std::memory_order_relaxed) != listener_phase::installing &&
                m_listen_waiters == 0;
        });
        lock.release();
    }
    m_listener_phase.store(listener_phase::inactive, std::memory_order_release);
    bool do_abort = safe_mce_sys().tcp_abort_on_close || m_n_rx_pkt_ready_list_count;
    bool is_listen_socket = is_server() || get_tcp_state(&m_pcb) == LISTEN;

    /*
     * consider process_shutdown:
     * workaround for LBM which does not close the listen sockets properly on process shutdown.
     * as a result they become ready for select, but calling accept return failure.
     * see RM#390019
     */

    // listen, accepted or connected socket
    if ((is_listen_socket && !process_shutdown) || m_sock_state == TCP_SOCK_CONNECTED_RD ||
        m_sock_state == TCP_SOCK_CONNECTED_WR || m_sock_state == TCP_SOCK_CONNECTED_RDWR) {
        m_sock_state = TCP_SOCK_BOUND;
    }

    // Release RX ready buffers to return buffers ASAP to prevent buffer pool exhaustion
    clear_rx_ready_buffers();
    return_reuse_buffers_postponed();

    /* According to "UNIX Network Programming" third edition,
     * setting SO_LINGER with timeout 0 prior to calling close()
     * will cause the normal termination sequence not to be initiated.
     * If l_onoff is nonzero and l_linger is zero, TCP aborts the connection when it is closed.
     * That is, TCP discards any data still remaining in the socket
     * send buffer and sends an RST to the peer, not the normal four-packet connection
     * termination sequence
     * If process_shutdown is set as True do abort() with setting tcp state as CLOSED
     */
    if (!is_listen_socket &&
        (do_abort || process_shutdown || (m_linger.l_onoff && !m_linger.l_linger))) {
        abort_connection();
    } else {
        enum tcp_state prev_state = get_tcp_state(&m_pcb);

        tcp_close(&m_pcb);
        if (unlikely(prev_state == CLOSED) && get_tcp_state(&m_pcb) == CLOSED && is_xlio_socket()) {
            /* Trigger XLIO_SOCKET_EVENT_TERMINATED if destroying already closed socket.
             * This can happen on a failed connect().
             */
            tcp_state_observer(reinterpret_cast<void *>(this), CLOSED);
        }

        if (is_listen_socket) {
            tcp_accept(&m_pcb, nullptr);
            tcp_syn_handled(&m_pcb, nullptr);
            tcp_clone_conn(&m_pcb, nullptr);
            tcp_accepted_pcb(&m_pcb, nullptr);
            prepare_listen_to_close(); // close pending to accept sockets
        } else {
            tcp_recv(&m_pcb, sockinfo_tcp::rx_drop_lwip_cb);
            if (m_linger.l_onoff && m_linger.l_linger) {
                // TODO Should we do this each time we get into prepare_to_close?
                handle_socket_linger();
            }
        }
    }

    NOTIFY_ON_EVENTS(this, EPOLLHUP);
    m_sock_wakeup_pipe.do_wakeup();

    if (has_epoll_context()) {
        m_econtext->fd_closed(m_fd);
    }

    bool is_closable_state = is_closable();
    if (is_closable_state) {
        m_state = SOCKINFO_CLOSED;
        reset_ops();
    } else if (!is_listen_socket) {
        // This solution is good for current Nginx case however,
        // There is still possibility of race in case of multithreded polling.
        // Once we unlock this connection there are still two operations that are racebale:
        // 1. In fd_collection::del_sockfd after this method is done.
        // 2. In handle_close when fd_collection::del_sockfd is finished and we remove the
        //    socket from epfds.
        m_pcb.syn_tw_handled_cb = &sockinfo_tcp::syn_received_timewait_cb;
    }

    unlock_tcp_con();

    return is_closable_state;
}

void sockinfo_tcp::handle_socket_linger()
{
    timeval start, current, elapsed;
    long int linger_time_usec;
    int poll_cnt = 0;

    linger_time_usec =
        (!m_linger.l_onoff /*|| !m_b_blocking */) ? 0 : m_linger.l_linger * USEC_PER_SEC;
    si_tcp_logdbg("Going to linger for max time of %lu usec", linger_time_usec);
    memset(&elapsed, 0, sizeof(elapsed));
    gettime(&start);
    while ((tv_to_usec(&elapsed) <= linger_time_usec) && (m_pcb.unsent || m_pcb.unacked)) {
        rx_wait(poll_cnt, false);
        tcp_output(&m_pcb);
        gettime(&current);
        tv_sub(&current, &start, &elapsed);
    }

    if (m_linger.l_onoff && (m_pcb.unsent || m_pcb.unacked)) {
        if (m_linger.l_linger > 0 /*&& m_b_blocking*/) {
            errno = ERR_WOULDBLOCK;
        }
    }
}

// This method will be on syn received on the passive side of a TCP connection
void sockinfo_tcp::create_dst_entry()
{
    if (!m_p_connected_dst_entry) {
        socket_data data = {m_fd, m_n_uc_ttl_hop_lim, m_pcb.tos, m_pcp};
        m_p_connected_dst_entry =
            new dst_entry_tcp(m_connected, m_bound.get_in_port(), data, m_ring_alloc_log_tx);

        BULLSEYE_EXCLUDE_BLOCK_START
        if (!m_p_connected_dst_entry) {
            si_tcp_logerr("Failed to allocate m_p_connected_dst_entry");
            return;
        }
        BULLSEYE_EXCLUDE_BLOCK_END
        if (!m_bound.is_anyaddr()) {
            m_p_connected_dst_entry->set_bound_addr(m_bound.get_ip_addr());
        }
        if (!m_so_bindtodevice_ip.is_anyaddr()) {
            m_p_connected_dst_entry->set_so_bindtodevice_addr(m_so_bindtodevice_ip);
        }

        m_p_connected_dst_entry->set_src_sel_prefs(m_src_sel_flags);
        m_p_connected_dst_entry->set_external_vlan_tag(m_external_vlan_tag);
    }
}

void sockinfo_tcp::lock_rx_q()
{
    lock_tcp_con();
}

void sockinfo_tcp::unlock_rx_q()
{
    unlock_tcp_con();
}

void sockinfo_tcp::tcp_timer(int64_t timer_now_us)
{
    if (m_state == SOCKINFO_DESTROYING) {
        return;
    }

    tcp_tmr(&m_pcb, timer_now_us);

    return_pending_rx_buffs();
    return_pending_tx_buffs();
}

bool sockinfo_tcp::prepare_dst_to_send(bool is_accepted_socket /* = false */)
{
    bool ret_val = false;

    if (m_p_connected_dst_entry) {
        ret_val = m_p_connected_dst_entry->prepare_to_send(m_so_ratelimit, is_accepted_socket);
        if (ret_val) {
            // Set TSO information.
            auto *ring = m_p_connected_dst_entry->get_ring();
            uint32_t max_tso_sz = std::min(ring->get_max_payload_sz(), safe_mce_sys().max_tso_sz);
            m_pcb.tso.max_buf_sz = std::min(safe_mce_sys().tx_buf_size, max_tso_sz);
            m_pcb.tso.max_payload_sz = max_tso_sz;
            m_pcb.tso.max_header_sz = ring->get_max_header_sz();
            m_pcb.tso.max_send_sge = ring->get_max_send_sge();
        }
    }
    if (ret_val && m_p_group) {
        add_tx_ring_to_group();
    }
    return ret_val;
}

namespace {
// lock_tcp_con / unlock_tcp_con as wait_until's Lock. RX, TX, connect, accept.
struct tcp_con_lock_adapter {
    explicit tcp_con_lock_adapter(sockinfo_tcp &sock)
        : m_sock(sock)
    {
    }
    void lock() { m_sock.lock_tcp_con(); }
    void unlock() { m_sock.unlock_tcp_con(); }
    sockinfo_tcp &m_sock;
};
} // namespace

unsigned sockinfo_tcp::tx_wait(bool blocking)
{
    // Worker-threads blocking: park. Else ring-poll (R2C and non-blocking).
    if (blocking && safe_mce_sys().is_threads_mode()) {
        loops_timer send_timeout(m_loops_timer.get_timeout_msec());
        return tx_wait_threads_mode(send_timeout);
    }
    return tx_wait_poll(blocking);
}

// Entered with the socket lock held (tcp_tx_slow_path). Do not lock again.
unsigned sockinfo_tcp::tx_wait_threads_mode(loops_timer &send_timeout)
{
    const int timeout_ms = send_timeout.time_left_msec();

    tcp_con_lock_adapter lock_adapter(*this);
    blocking_wait_sock_waiter waiter(m_sock_wakeup_pipe, m_rx_epfd);

    // Terminals (!is_rts, exit) must be in pred: producers wake without sndbuf space.
    const blocking_wait::result r = blocking_wait::wait_until(
        lock_adapter, waiter, [this]() { return sndbuf_available() > 0 || g_b_exit || !is_rts(); },
        timeout_ms);

    const unsigned sz = sndbuf_available();
    const tx_wait_outcome outcome = map_tx_wait_result(r, sz > 0, g_b_exit);
    if (outcome.err) {
        errno = outcome.err;
    }
    return outcome.has_space ? sz : 0U;
}

// Entered and returned with the socket lock held.
unsigned sockinfo_tcp::tx_wait_poll(bool blocking)
{
    unsigned sz = sndbuf_available();
    int poll_count = 0;
    si_tcp_logfunc("sz = %u rx_count=%d", sz, m_n_rx_pkt_ready_list_count);
    int err = 0;
    while (is_rts() && (sz = sndbuf_available()) == 0) {
        err = rx_wait(poll_count, blocking);
        // AlexV:Avoid from going to sleep, for the blocked socket of course, since
        // progress engine may consume an arrived credit and it will not wakeup the
        // transmit thread.
        if (unlikely(err < 0)) {
            return 0;
        }
        if (unlikely(g_b_exit)) {
            errno = EINTR;
            return 0;
        }
        if (blocking) {
            /* force out TCP data to avoid spinning in this loop
             * in case data is not seen on rx
             */
            tcp_output(&m_pcb);
            poll_count = 0;
        }
    }
    si_tcp_logfunc("end sz=%u rx_count=%d", sz, m_n_rx_pkt_ready_list_count);
    return sz;
}

ssize_t sockinfo_tcp::tx(xlio_tx_call_attr_t &tx_arg)
{
    return m_ops->tx(tx_arg);
}

#ifdef DEFINED_TCP_TX_WND_AVAILABILITY
#define TCP_WND_UNAVALABLE(pcb, total_iov_len) !tcp_is_wnd_available(&pcb, total_iov_len)
#else
#define TCP_WND_UNAVALABLE(pcb, total_iov_len) false
#endif

static inline bool is_invalid_iovec(const iovec *iov, size_t sz_iov)
{
    return !iov || sz_iov == 0;
}

/**
 * Handles transmission operations on a TCP socket, supporting various user actions such as
 * write, send, sendv, sendmsg, and sendfile. This function operates on both blocking and
 * non-blocking sockets, providing options for zero-copy send operations. When the socket is
 * configured for zero-copy send, it executes a fast-path send for non-blocking operations;
 * otherwise, it falls back to the tcp_tx_slow_path function.
 *
 * @param tx_arg    The TCP transmission arguments and parameters.
 * @return          Returns the number of bytes transmitted, or -1 on error with the errno set.
 */
ssize_t sockinfo_tcp::tcp_tx(xlio_tx_call_attr_t &tx_arg)
{
    iovec *p_iov = tx_arg.attr.iov;
    size_t sz_iov = tx_arg.attr.sz_iov;
    int flags = tx_arg.attr.flags;
    int errno_tmp = errno;
    int ret = 0;
    err_t err;
    void *tx_ptr = nullptr;

    /* Let allow OS to process all invalid scenarios to avoid any
     * inconsistencies in setting errno values
     */
    if (unlikely(m_sock_offload != TCP_SOCK_LWIP) || unlikely(is_invalid_iovec(p_iov, sz_iov))) {
        struct sockaddr *dst = tx_arg.attr.addr;
        socklen_t dstlen = tx_arg.attr.len;
        ret = tx_os(tx_arg.opcode, p_iov, sz_iov, flags, dst, dstlen);
        save_stats_tx_os(ret);
        return ret;
    }

    si_tcp_logfunc("tx: iov=%p niovs=%d", p_iov, sz_iov);

    rx_poll_on_tx_if_needed();

    bool is_blocking = BLOCK_THIS_RUN(m_b_blocking, flags);

    // 1. All blocking sockets (Blocking TLS/plain/sendfile/TLS-sendfile)
    // 2. Non-blocking plain sockets (Copy path).
    // 3. Non-blocking plain sendfile fallback.
    bool is_packet_zerocopy = (flags & MSG_ZEROCOPY) && (tx_arg.opcode == TX_FILE);
    if (unlikely(!is_packet_zerocopy) || unlikely(is_blocking)) {
        return tcp_tx_slow_path(tx_arg);
    }

    // Non blocking plain ZC path.
    // Currently non-blocking plain no-fallback sendfile.

    si_tcp_logfunc("tx: iov=%p niovs=%zu", p_iov, sz_iov);

#ifdef DEFINED_TCP_TX_WND_AVAILABILITY
    size_t total_iov_len =
        std::accumulate(&p_iov[0], &p_iov[sz_iov], 0U,
                        [](size_t sum, const iovec &curr) { return sum + curr.iov_len; });
#endif

    lock_tcp_con();

    if (unlikely(!is_connected_and_ready_to_send())) {
        return tcp_tx_handle_errno_and_unlock(errno);
    }
    if (TCP_WND_UNAVALABLE(m_pcb, total_iov_len)) {
        return tcp_tx_handle_errno_and_unlock(EAGAIN);
    }

    int total_tx = 0;
    for (size_t i = 0; i < sz_iov; i++) {
        si_tcp_logfunc("iov:%d base=%p len=%d", i, p_iov[i].iov_base, p_iov[i].iov_len);
        if (unlikely(!p_iov[i].iov_base)) {
            continue;
        }

        tx_ptr = p_iov[i].iov_base;
        unsigned pos = 0;
        while (pos < p_iov[i].iov_len) {
            unsigned tx_size = sndbuf_available();

            if (tx_size == 0) {
                // force out TCP data before going on wait()
                tcp_output(&m_pcb);
                return tcp_tx_handle_sndbuf_unavailable(total_tx, errno_tmp);
            }

            tx_size = std::min<size_t>(p_iov[i].iov_len - pos, tx_size);

            const struct iovec iov = {.iov_base = tx_ptr, .iov_len = tx_size};
            err = tcp_write_express(&m_pcb, &iov, 1, &tx_arg.priv);
            if (unlikely(err != ERR_OK)) {
                // tcp_write_express() can return only ERR_MEM error.
                return tcp_tx_handle_partial_send_and_unlock(total_tx, EAGAIN, errno_tmp);
            }
            tx_ptr = (void *)((char *)tx_ptr + tx_size);
            pos += tx_size;
            total_tx += tx_size;
            m_snd_buf -= tx_size;
        }
    }

    return tcp_tx_handle_done_and_unlock(total_tx, errno_tmp);
}

int sockinfo_tcp::tcp_tx_prepare_call_ctx(const xlio_tx_call_attr_t &tx_arg, tx_call_ctx &tx_ctx)
{
    if (tx_arg.opcode != TX_SENDMSG || !tx_arg.attr.hdr || tx_arg.attr.hdr->msg_controllen == 0U) {
        return 0;
    }

    if (unlikely(!tx_arg.attr.hdr->msg_control)) {
        stats_update_tx_errors(EFAULT);
        errno = EFAULT;
        return -1;
    }

    try {
        tx_ctx = tx_call_ctx(tx_arg.opcode, tx_arg.attr.flags, tx_arg.attr.hdr->msg_control,
                             tx_arg.attr.hdr->msg_controllen);
    } catch (const std::bad_alloc &) {
        stats_update_tx_errors(ENOMEM);
        errno = ENOMEM;
        return -1;
    }

    return 0;
}

ssize_t sockinfo_tcp::tcp_tx_thread(xlio_tx_call_attr_t &tx_arg)
{
    iovec *p_iov = tx_arg.attr.iov;
    size_t sz_iov = tx_arg.attr.sz_iov;
    ssize_t sent_bytes = 0;
    int errno_tmp = errno;
    tx_call_ctx tx_ctx;
    const bool blocking = BLOCK_THIS_RUN(m_b_blocking, tx_arg.attr.flags);
    loops_timer send_timeout(m_loops_timer.get_timeout_msec());

    int tx_err = EAGAIN;

    // Bytes live in m_store. m_snd_buf is SO_SNDBUF credit; ACK adds it back.
    // One app sender owns m_store. Worker ACK only needs m_tcp_con_lock.
    std::lock_guard<decltype(m_lock_snd)> send_lock(m_lock_snd);

    /* Latch check under m_lock_snd: shutdown() flips the send latch while holding m_lock_snd
     * before posting its SHUTDOWN job, so the check cannot interleave with the flip - either
     * the flip is visible here (EPIPE, no bytes accepted) or every job this send posts
     * precedes the SHUTDOWN job in the worker FIFO. close() during a concurrent send() on
     * the same fd remains an application lifecycle race with no ordering guarantee; its
     * committed jobs drop at the TX gate with a warning.
     */
    if (!is_rts()) {
        std::lock_guard<decltype(m_tcp_con_lock)> _lock(m_tcp_con_lock);
        if (!is_connected_and_ready_to_send()) {
            stats_update_tx_errors(errno);
            return -1;
        }
    }

    if (unlikely(tcp_tx_prepare_call_ctx(tx_arg, tx_ctx) != 0)) {
        return -1;
    }

    size_t bytes_to_send =
        std::accumulate(&p_iov[0], &p_iov[sz_iov], 0U,
                        [](size_t sum, const iovec &curr) { return sum + curr.iov_len; });
    if (bytes_to_send == 0U) {
        return 0;
    }

    // Snapshot under m_lock_snd: a concurrent writer advances m_store_offset, and a stale
    // snapshot would stage this send over the other writer's not-yet-transmitted region.
    uint32_t store_used = m_store_offset;

    size_t iov_i = 0;
    size_t iov_off = 0;
    while (bytes_to_send > 0) {
        // Optimistic grab of remaining request. fetch_sub returns credit before the grab.
        int32_t prev_sndbuf = m_snd_buf.fetch_sub(static_cast<int32_t>(bytes_to_send));
        if (prev_sndbuf <= 0) {
            // Empty/overdrawn. Undo reservation.
            m_snd_buf += static_cast<int32_t>(bytes_to_send);
            if (!blocking) {
                break;
            }
            // Park is still inside the loop, so the after-loop flush would not run.
            // Post the partial store now or the worker never TXes and credit never returns.
            if (m_store && store_used > m_store_offset) {
                m_entity_context->add_job(entity_context::job_desc {
                    entity_context::JOB_TYPE_SOCK_TX, entity_context::JOB_FLAG_TX_LAST_CHUNK, this,
                    m_store, m_store_offset, store_used - m_store_offset, tx_ctx});
                m_store = nullptr;
                m_store_offset = 0;
                store_used = 0;
            }
            lock_tcp_con();
            errno = 0;
            const unsigned available = tx_wait_threads_mode(send_timeout);
            if (available == 0U) {
                if (!is_rts()) {
                    is_connected_and_ready_to_send();
                }
                if (errno != 0) {
                    tx_err = errno;
                }
                unlock_tcp_con();
                break;
            }
            unlock_tcp_con();
            continue;
        }

        size_t remaining_batch;
        if (prev_sndbuf < static_cast<int32_t>(bytes_to_send)) {
            // Partial credit. Undo overshoot; copy only prev_sndbuf this batch.
            m_snd_buf += static_cast<int32_t>(bytes_to_send) - prev_sndbuf;
            remaining_batch = static_cast<size_t>(prev_sndbuf);
        } else {
            remaining_batch = bytes_to_send; // Enough credit for the rest.
        }

        while (remaining_batch > 0 && iov_i < sz_iov) {
            if (iov_off >= p_iov[iov_i].iov_len) {
                ++iov_i;
                iov_off = 0;
                continue;
            }
            if (!m_store) {
                m_store = m_p_connected_dst_entry->get_tx_buffer();
                if (unlikely(!m_store)) {
                    m_snd_buf += static_cast<int32_t>(remaining_batch);
                    break;
                }
                m_store_offset = 0;
                store_used = 0;
                m_store->p_next_desc = nullptr;
            }

            size_t len = std::min(p_iov[iov_i].iov_len - iov_off, m_store->sz_buffer - store_used);
            len = std::min(len, remaining_batch);
            memcpy(m_store->p_buffer + store_used, (uint8_t *)p_iov[iov_i].iov_base + iov_off, len);

            iov_off += len;
            store_used += len;
            sent_bytes += static_cast<ssize_t>(len);
            remaining_batch -= len;
            bytes_to_send -= len;

            if (store_used == m_store->sz_buffer) {
                m_entity_context->add_job(entity_context::job_desc {
                    entity_context::JOB_TYPE_SOCK_TX, entity_context::JOB_FLAG_TX_LAST_CHUNK, this,
                    m_store, m_store_offset, store_used - m_store_offset, tx_ctx});
                m_store = nullptr;
            }
        }
        if (remaining_batch > 0) {
            break;
        }
    }

    if (unlikely(sent_bytes == 0)) {
        errno = tx_err;
        stats_update_tx_errors(errno);
        return -1;
    }

// Complete buffer with <= threshold available bytes left.
#define STORE_FREE_THRESHOLD 64

    if (m_store) {
        bool last_chunk = (m_store->sz_buffer - store_used) <= STORE_FREE_THRESHOLD;

        m_entity_context->add_job(entity_context::job_desc {
            entity_context::JOB_TYPE_SOCK_TX, !!last_chunk * entity_context::JOB_FLAG_TX_LAST_CHUNK,
            this, m_store, m_store_offset, store_used - m_store_offset, tx_ctx});

        m_store_offset = store_used;
        if (last_chunk) {
            m_store = nullptr;
        }
    }

    errno = errno_tmp;
    return sent_bytes;
}

void sockinfo_tcp::tx_thread_commit(mem_buf_desc_t *buf, uint32_t offset, uint32_t size, int flags,
                                    const tx_call_ctx &tx_ctx)
{
    const struct iovec iov = {.iov_base = buf->p_buffer + offset, .iov_len = size};
    int rc;

    // To suppress clang analyzer warning about buf->lkey dereference.
    if (unlikely(!buf)) {
        return;
    }

    /*
     * Reference counting mechanism in the Threads mode.
     * Initially, user thread allocates a big buffer and takes ownership (ref == 1). Further,
     * the buffer is distributed across multiple send operations and each operation increases
     * reference in the XLIO thread. With the last buffer chunk, user thread passes its reference
     * to the XLIO thread. Every TX completion decreases reference and frees the buffer when
     * the counter drops to zero.
     * After initialization, all the reference counting is done within socket's entity context.
     */
    if (!(flags & entity_context::JOB_FLAG_TX_LAST_CHUNK)) {
        ++buf->lwip_pbuf.ref;
    }

#ifdef DEFINED_UTLS
    auto *tls_ops = dynamic_cast<sockinfo_tcp_ops_tls *>(m_ops);
    if (unlikely(tls_ops && tls_ops->is_tls_tx_enabled())) {
        (void)tls_ops->tx_thread_commit(buf, offset, size, tx_ctx);
        return;
    }
#else
    NOT_IN_USE(tx_ctx);
#endif /* DEFINED_UTLS */

    rc = tcp_tx_express(
        &iov, 1, buf->lkey,
        XLIO_EXPRESS_OP_TYPE_DESC | XLIO_EXPRESS_MSG_MORE | XLIO_EXPRESS_TX_COMMITTED, buf);
    if (rc < 0) {
        /* TODO
         * tcp_tx_express() doesn't fail socket properly on ENOMEM. m_sock_state remains connected
         * and is_rts() remains positive. So, repeated TX operations will try to send data and
         * can be successful after discarding previous data due to ENOMEM. Also, is_rtr() remains
         * positive. We need a way to fail the socket, but still perform TCP FIN handshake on
         * close().
         * Need to trigger epoll EPOLLERR event in case of ENOMEM.
         */
        // These bytes were reported to the application as sent, so the drop must be visible.
        // A peer reset discards in-flight send data in kernel TCP too - debug level; any other
        // cause (own FIN sequenced under accepted bytes, ENOMEM) is anomalous - warning.
        if (errno == ECONNRESET) {
            si_tcp_logdbg("dropping %u accepted TX bytes (errno=%d, tcp_state=%d, conn_state=%d)",
                          size, errno, get_tcp_state(&m_pcb), m_conn_state);
        } else {
            si_tcp_logwarn("dropping %u accepted TX bytes (errno=%d, tcp_state=%d, conn_state=%d)",
                           size, errno, get_tcp_state(&m_pcb), m_conn_state);
        }
        // Handles reference of the current operation and buffer release if needed.
        buf->p_desc_owner->mem_buf_tx_release(buf, true);
    } else {
        // tcp_tx_express() doesn't account this counter, but ack_recvd_lwip_cb() does
        IF_STATS(m_p_socket_stats->n_tx_ready_byte_count += size);
    }
}

void sockinfo_tcp::tx_thread_shutdown(int how)
{
    lock_tcp_con();
    const int shut_rx = (how != SHUT_WR);
    const int shut_tx = (how != SHUT_RD);
    if (get_tcp_state(&m_pcb) != LISTEN) {
        if (shut_rx && m_n_rx_pkt_ready_list_count) {
            abort_connection();
        } else {
            tcp_shutdown(&m_pcb, shut_rx, shut_tx);
        }
    }
    unlock_tcp_con();
}

/**
 * Handles transmission operations on a TCP socket similar to tcp_tx.
 * This is a fallback function when the operation is either blocking, not zero-copy, or the socket
 * wasn't configured for zero-copy operations.
 *
 * @param tx_arg    The TCP transmission arguments and parameters.
 * @return          Returns the number of bytes transmitted, or -1 on error with the errno set.
 */
ssize_t sockinfo_tcp::tcp_tx_slow_path(xlio_tx_call_attr_t &tx_arg)
{
    iovec *p_iov = tx_arg.attr.iov;
    size_t sz_iov = tx_arg.attr.sz_iov;
    int flags = tx_arg.attr.flags;
    int errno_tmp = errno;
    int poll_count = 0;
    uint16_t apiflags = 0;
    void *tx_ptr = nullptr;

    if (tx_arg.opcode == TX_FILE) {
        /*
         * TX_FILE is a special operation which reads a single file.
         * Each p_iov item contains pointer to file offset and size
         * to be read. Pointer to the file descriptor is passed via
         * tx_arg.priv.
         */
        apiflags |= XLIO_TX_FILE;
    }

    // 1. Blocking TLS (TLS disguises itself as TX_FILE with MSG_ZEROCOPY)
    // 2. Blocking plain ZC sendfile
    if ((flags & MSG_ZEROCOPY) && (tx_arg.opcode == TX_FILE)) {
        apiflags |= XLIO_TX_PACKET_ZEROCOPY;
    }

    si_tcp_logfunc("tx: iov=%p niovs=%zu", p_iov, sz_iov);

    lock_tcp_con();

    if (unlikely(!is_connected_and_ready_to_send())) {
        return tcp_tx_handle_errno_and_unlock(errno);
    }

    int total_tx = 0;
    off64_t file_offset = 0;
    bool block_this_run = BLOCK_THIS_RUN(m_b_blocking, flags);
    for (size_t i = 0; i < sz_iov; i++) {
        si_tcp_logfunc("iov:%d base=%p len=%d", i, p_iov[i].iov_base, p_iov[i].iov_len);
        if (unlikely(!p_iov[i].iov_base)) {
            continue;
        }

        if ((tx_arg.opcode == TX_FILE) && !(apiflags & XLIO_TX_PACKET_ZEROCOPY)) {
            file_offset = *(off64_t *)p_iov[i].iov_base;
            tx_ptr = &file_offset;
        } else {
            tx_ptr = p_iov[i].iov_base;
        }
        unsigned pos = 0;
        while (pos < p_iov[i].iov_len) {
            auto tx_size = sndbuf_available();

            /* Process a case when space is not available at the sending socket
             * to hold the message to be transmitted
             * Nonblocking socket:
             *    - no data is buffered: return (-1) and EAGAIN
             *    - some data is buffered: return number of bytes ready to be sent
             * Blocking socket:
             *    - block until space is available
             */
            if (tx_size == 0) {
                // force out TCP data before going on wait()
                tcp_output(&m_pcb);

                // non blocking socket should return in order not to tx_wait()
                if (!block_this_run) {
                    return tcp_tx_handle_sndbuf_unavailable(total_tx, errno_tmp);
                }

                if (unlikely(g_b_exit)) {
                    return tcp_tx_handle_partial_send_and_unlock(total_tx, EINTR, errno_tmp);
                }

                tx_size = tx_wait(block_this_run);
                if (unlikely(!is_rts())) {
                    si_tcp_logdbg("TX on disconnected socket");
                    return tcp_tx_handle_errno_and_unlock(ECONNRESET);
                }
            }

            tx_size = std::min<size_t>(p_iov[i].iov_len - pos, tx_size);

            do {
                err_t err;
                if (apiflags & XLIO_TX_PACKET_ZEROCOPY) {
                    const struct iovec iov = {.iov_base = tx_ptr, .iov_len = tx_size};
                    err = tcp_write_express(&m_pcb, &iov, 1, &tx_arg.priv);
                } else {
                    err = tcp_write(&m_pcb, tx_ptr, tx_size, apiflags, &tx_arg.priv);
                }
                if (unlikely(err != ERR_OK)) {
                    if (unlikely(err == ERR_CONN)) { // happens when remote drops during big write
                        si_tcp_logdbg("connection closed: tx'ed = %d", total_tx);
                        shutdown(SHUT_WR);
                        return tcp_tx_handle_partial_send_and_unlock(total_tx, EPIPE, errno_tmp);
                    }
                    if (unlikely(err != ERR_MEM)) {
                        // we should not get here...
                        BULLSEYE_EXCLUDE_BLOCK_START
                        si_tcp_logpanic("tcp_write return: %d", err);
                        BULLSEYE_EXCLUDE_BLOCK_END
                    }
                    /* Set return values for nonblocking socket and finish processing */
                    if (!block_this_run) {
                        if (total_tx > 0) {
                            return tcp_tx_handle_done_and_unlock(total_tx, errno_tmp);
                        } else {
                            return tcp_tx_handle_errno_and_unlock(EAGAIN);
                        }
                    }

                    if (unlikely(g_b_exit)) {
                        return tcp_tx_handle_partial_send_and_unlock(total_tx, EINTR, errno_tmp);
                    }

                    rx_wait(poll_count, true);
                    if (unlikely(!is_rts())) {
                        si_tcp_logdbg("TX on disconnected socket");
                        return tcp_tx_handle_errno_and_unlock(ECONNRESET);
                    }

                    // AlexV:Avoid from going to sleep, for the blocked socket of course, since
                    // progress engine may consume an arrived credit and it will not wakeup the
                    // transmit thread.
                    poll_count = 0;

                    continue;
                }
                break;
            } while (true);
            if (tx_arg.opcode == TX_FILE && !(apiflags & XLIO_TX_PACKET_ZEROCOPY)) {
                // Sendfile fallback path. See sendfile_helper.
                file_offset += tx_size;
            } else {
                tx_ptr = (void *)((char *)tx_ptr + tx_size);
            }
            pos += tx_size;
            total_tx += tx_size;
            m_snd_buf -= tx_size;
        }
    }

    return tcp_tx_handle_done_and_unlock(total_tx, errno_tmp);
}

static bool has_tx_completion_error(const mem_buf_desc_t *mem_buf_desc)
{
    return mem_buf_desc->m_flags & mem_buf_desc_t::HAD_CQE_ERROR;
}

/*
 * TODO Remove 'p' from the interface and use 'seg'.
 * There are multiple places where ip_output() is used without allocating
 * a tcp_seg object. Therefore, 'seg' may be NULL now. However, we can improve
 * those places in such a way:
 * - LwIP will always allocate a tcp_seg even to send a TCP header. The
 *   allocation must be a fast operation.
 * - ip_output() will accept only 'seg' without 'p'.
 * - Segments with empty pbuf list will be supported.
 * - tcp_seg contains a buffer for TCP header. This buffer will be used to hold
 *   TCP header for segments with 0 payload.
 * - The TCP/IP headers will be inlined into WQE.
 */
err_t sockinfo_tcp::ip_output(struct pbuf *p, struct tcp_seg *seg, void *v_p_conn, uint16_t flags)
{
    sockinfo_tcp *p_si_tcp = (sockinfo_tcp *)(((struct tcp_pcb *)v_p_conn)->my_container);
    dst_entry *p_dst = p_si_tcp->m_p_connected_dst_entry;
    int max_count = p_si_tcp->m_pcb.tso.max_send_sge;
    tcp_iovec lwip_iovec[max_count];
    xlio_send_attr attr = {
        (xlio_wr_tx_packet_attr)(flags | (!!p_si_tcp->is_xlio_socket() * XLIO_TX_SKIP_POLL)),
        p_si_tcp->m_pcb.mss, 0, nullptr};
    int count = 0;

    if (unlikely(flags & XLIO_TX_PACKET_REXMIT)) {
        if (unlikely(has_tx_completion_error(reinterpret_cast<const mem_buf_desc_t *>(seg->p)))) {
            return ERR_RST;
        }
    }

    int rc = p_si_tcp->m_ops->postrouting(p, seg, attr);
    if (rc != 0) {
        return rc;
    }

    if (flags & TCP_WRITE_ZEROCOPY) {
        goto zc_fill_iov;
    }

    /* maximum number of sge can not exceed this value */
    while (p && (count < max_count)) {
        lwip_iovec[count].iovec.iov_base = p->payload;
        lwip_iovec[count].iovec.iov_len = p->len;
        lwip_iovec[count].p_desc = (mem_buf_desc_t *)p;
        attr.length += p->len;
        p = p->next;
        count++;
    }
    goto send_iov;

zc_fill_iov:
    /* For zerocopy, 1st pbuf contains pointer to TCP header */
    assert(p->type == PBUF_STACK);
    lwip_iovec[0].tcphdr = p->payload;
    attr.length += p->len;
    p = p->next;
    lwip_iovec[0].iovec.iov_base = p->payload;
    lwip_iovec[0].iovec.iov_len = p->len;
    lwip_iovec[0].p_desc = (mem_buf_desc_t *)p;
    attr.length += p->len;
    p = p->next;
    /*
     * Compact sequential memory buffers.
     * Assume here that ZC buffer doesn't cross huge-pages -> ZC lkey scheme works.
     */
    while (p && (count < max_count)) {
        count++;
        lwip_iovec[count].iovec.iov_base = p->payload;
        lwip_iovec[count].iovec.iov_len = p->len;
        lwip_iovec[count].p_desc = (mem_buf_desc_t *)p;
        attr.length += p->len;
        p = p->next;
    }
    count++;

send_iov:
    /* Sanity check */
    if (unlikely(p)) {
        vlog_printf(VLOG_ERROR, "Number of buffers in request exceed  %d, so silently dropped.\n",
                    max_count);
        return ERR_OK;
    }

    ssize_t ret = likely((p_dst->is_valid()))
        ? p_dst->fast_send((struct iovec *)lwip_iovec, count, attr)
        : p_dst->slow_send((struct iovec *)lwip_iovec, count, attr, p_si_tcp->m_so_ratelimit);

    if (unlikely(g_vlogger_level >= VLOG_DEBUG) && ret >= 0 && seg && seg->len) {
        vlog_printf(VLOG_DEBUG, "xlio tcp-tx local=%s peer=%s fd=%d bytes=%u\n",
                    p_si_tcp->m_bound.to_str_ip_port(true).c_str(),
                    p_si_tcp->m_connected.to_str_ip_port(true).c_str(), p_si_tcp->m_fd, seg->len);
    }
    if (unlikely(g_vlogger_level >= VLOG_DEBUG) && ret >= 0 && seg &&
        (TCPH_FLAGS(seg->tcphdr) & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) &&
        p_si_tcp->is_ip_transparent()) {
        vlog_printf(VLOG_DEBUG, "ip-transparent syn-ack local=%s peer=%s fd=%d\n",
                    p_si_tcp->m_bound.to_str_ip_port(true).c_str(),
                    p_si_tcp->m_connected.to_str_ip_port(true).c_str(), p_si_tcp->m_fd);
    }
    rc = p_si_tcp->m_ops->handle_send_ret(ret, seg);

    if (unlikely(safe_mce_sys().ring_migration_ratio_tx > 0)) { // Condition for cache optimization
        if (p_dst->try_migrate_ring_tx(p_si_tcp->m_tcp_con_lock.get_lock_base())) {
            IF_STATS_O(p_si_tcp, p_si_tcp->m_p_socket_stats->counters.n_tx_migrations++);
        }
    }

    if (unlikely(p_si_tcp->m_p_socket_stats && is_set(attr.flags, XLIO_TX_PACKET_REXMIT) && rc)) {
        p_si_tcp->m_p_socket_stats->counters.n_tx_retransmits++;
    }

    return (ret >= 0 ? ERR_OK : ERR_WOULDBLOCK);
}

err_t sockinfo_tcp::ip_output_syn_ack(struct pbuf *p, struct tcp_seg *seg, void *v_p_conn,
                                      uint16_t flags)
{
    iovec iovec[64];
    struct iovec *p_iovec = iovec;
    tcp_iovec tcp_iovec_temp; // currently we pass p_desc only for 1 size iovec, since for bigger
                              // size we allocate new buffers
    sockinfo_tcp *p_si_tcp = (sockinfo_tcp *)(((struct tcp_pcb *)v_p_conn)->my_container);
    dst_entry *p_dst = p_si_tcp->m_p_connected_dst_entry;
    int count = 1;
    xlio_wr_tx_packet_attr attr;

    NOT_IN_USE(seg);
    // ASSERT_NOT_LOCKED(p_si_tcp->m_tcp_con_lock);

    if (likely(!p->next)) { // We should hit this case 99% of cases
        tcp_iovec_temp.iovec.iov_base = p->payload;
        tcp_iovec_temp.iovec.iov_len = p->len;
        tcp_iovec_temp.p_desc = (mem_buf_desc_t *)p;
        __log_dbg("p_desc=%p,p->len=%d ", p, p->len);
        p_iovec = (struct iovec *)&tcp_iovec_temp;
    } else {
        for (count = 0; count < 64 && p; ++count) {
            iovec[count].iov_base = p->payload;
            iovec[count].iov_len = p->len;
            p = p->next;
        }

        // We don't expect pbuf chain at all
        if (p) {
            vlog_printf(VLOG_ERROR, "pbuf chain size > 64!!! silently dropped.\n");
            return ERR_OK;
        }
    }

    attr = (xlio_wr_tx_packet_attr)flags;
    if (p_si_tcp->m_p_socket_stats && is_set(attr, XLIO_TX_PACKET_REXMIT)) {
        p_si_tcp->m_p_socket_stats->counters.n_tx_retransmits++;
    }

    ((dst_entry_tcp *)p_dst)->slow_send_neigh(p_iovec, count, p_si_tcp->m_so_ratelimit);

    return ERR_OK;
}

/*static*/
void sockinfo_tcp::tcp_state_observer(void *pcb_container, enum tcp_state new_state)
{
    sockinfo_tcp *p_si_tcp = (sockinfo_tcp *)pcb_container;
    IF_STATS_O(p_si_tcp, p_si_tcp->m_p_socket_stats->tcp_state = new_state);
    if (unlikely(g_vlogger_level >= VLOG_DEBUG) && new_state == TIME_WAIT &&
        p_si_tcp->is_incoming() && p_si_tcp->is_ip_transparent()) {
        vlog_printf(VLOG_DEBUG, "capture-timewait client=%s original=%s fd=%d\n",
                    p_si_tcp->m_connected.to_str_ip_port(true).c_str(),
                    p_si_tcp->m_bound.to_str_ip_port(true).c_str(), p_si_tcp->m_fd);
    }
    if (new_state == SYN_SENT) {
        // A new outgoing handshake starts only after the SYN is enqueued.
        // Rejected connect attempts must preserve receive-shutdown state.
        // This is why we reset this flag here and not before.
        p_si_tcp->m_rx_shutdown.store(false, std::memory_order_relaxed);
    }
    if (p_si_tcp->is_xlio_socket()) {
        if (new_state == CLOSE_WAIT) {
            p_si_tcp->xlio_socket_event(XLIO_SOCKET_EVENT_CLOSED, 0);
        }
        if ((new_state == CLOSED || new_state == TIME_WAIT) &&
            p_si_tcp->m_state == SOCKINFO_CLOSING && !p_si_tcp->m_is_xlio_socket_terminated) {
            p_si_tcp->xlio_socket_event(XLIO_SOCKET_EVENT_TERMINATED, 0);
            p_si_tcp->m_is_xlio_socket_terminated = true;
        }
    }
    if (p_si_tcp->m_state == SOCKINFO_CLOSING && (new_state == CLOSED || new_state == TIME_WAIT)) {
        /*
         * We don't need ULP for a closed socket. TLS layer releases
         * TIS/TIR/DEK objects on reset, so we try to do this in
         * the main thread to mitigate ring lock contention.
         */
        p_si_tcp->reset_ops();
    }
}

uint16_t sockinfo_tcp::get_route_mtu(struct tcp_pcb *pcb)
{
    sockinfo_tcp *tcp_sock = (sockinfo_tcp *)pcb->my_container;
    // in case of listen m_p_connected_dst_entry is still NULL
    if (tcp_sock->m_p_connected_dst_entry) {
        return tcp_sock->m_p_connected_dst_entry->get_route_mtu();
    }

    route_result res;
    sa_family_t family = pcb->is_ipv6 ? AF_INET6 : AF_INET;
    const auto &local = reinterpret_cast<const ip_address &>(pcb->local_ip);
    const auto &remote = reinterpret_cast<const ip_address &>(pcb->remote_ip);
    const bool transparent_reply = tcp_sock->is_incoming() && tcp_sock->is_ip_transparent();
    route_rule_table_key rule_key(transparent_reply ? remote : local,
                                  transparent_reply ? local : remote, family, pcb->tos);
    if (g_p_route_table_mgr->route_resolve(rule_key, res)) {
        if (res.mtu) {
            vlog_printf(VLOG_DEBUG, "Using route mtu %u\n", res.mtu);
            return res.mtu;
        }

        net_device_val *ndv = g_p_net_device_table_mgr->get_net_device_val(res.if_index);
        if (ndv && ndv->get_mtu() > 0) {
            return ndv->get_mtu();
        }
    }

    vlog_printf(VLOG_DEBUG, "Could not find device, mtu 0 is used\n");
    return 0;
}

void sockinfo_tcp::err_lwip_cb(void *pcb_container, err_t err)
{
    if (!pcb_container) {
        return;
    }

    sockinfo_tcp *conn = (sockinfo_tcp *)pcb_container;
    __log_dbg("[fd=%d] sock=%p lwip_pcb=%p err=%d", conn->m_fd, conn, &(conn->m_pcb), err);

    if (get_tcp_state(&conn->m_pcb) == LISTEN && err == ERR_RST) {
        vlog_printf(VLOG_ERROR, "listen socket should not receive RST\n");
        return;
    }

    // We got RST/error/timeout before the handshake is complete
    if (conn->m_parent) {
        conn->m_parent->handle_incoming_handshake_failure(conn);
        return;
    }

    ASSERT_LOCKED(conn->m_tcp_con_lock);

    // Report terminal TCP errors to epoll while the PCB is still active.
    if ((conn->m_sock_state == TCP_SOCK_CONNECTED_RD ||
         conn->m_sock_state == TCP_SOCK_CONNECTED_RDWR ||
         conn->m_sock_state == TCP_SOCK_ASYNC_CONNECT ||
         conn->m_conn_state == TCP_CONN_CONNECTING) &&
        PCB_IN_ACTIVE_STATE(&conn->m_pcb)) {
        // RST, timeout and other terminal errors end receive activity even
        // during a handshake, regardless of whether connect() is blocking.
        conn->m_rx_shutdown.store(true, std::memory_order_relaxed);
        uint32_t events = EPOLLIN | EPOLLHUP | EPOLLRDHUP;
        if (err == ERR_RST) {
            events |= EPOLLERR;
            /* TODO what about no route to host type of errors, need to add EPOLLERR in this
             * case ?
             */
        }
        NOTIFY_ON_EVENTS(conn, events);

        io_mux_call::update_fd_array(conn->m_iomux_ready_fd_array, conn->m_fd);
    }

    conn->m_conn_state = TCP_CONN_FAILED;
    if (err == ERR_TIMEOUT) {
        conn->m_conn_state = TCP_CONN_TIMEOUT;
        conn->m_error_status = ETIMEDOUT;
    } else if (err == ERR_RST) {
        if (conn->m_sock_state == TCP_SOCK_ASYNC_CONNECT) {
            conn->m_conn_state = TCP_CONN_ERROR;
            conn->m_error_status = ECONNREFUSED;
        } else {
            conn->m_conn_state = TCP_CONN_RESETED;
        }
    }

    // Avoid binding twice in case of calling connect again after previous call failed.
    if (conn->m_sock_state != TCP_SOCK_BOUND) { // TODO: maybe we need to exclude more states?
        conn->m_sock_state = TCP_SOCK_INITED;
    }

    conn->m_sock_wakeup_pipe.do_wakeup();
}

// Execute TCP timers of this connection
void sockinfo_tcp::handle_timer_expired(int64_t timer_now_us)
{
    si_tcp_logfunc("");
    tcp_timer(timer_now_us);
}

static void update_tcp_timer_skips_high_water(socket_stats_t *socket_stats, uint32_t value)
{
    if (socket_stats && value > socket_stats->n_tcp_timer_consecutive_skips_max) {
        socket_stats->n_tcp_timer_consecutive_skips_max = value;
    }

    uint32_t global_prev =
        g_tuning_report_counters.tcp_timer_consecutive_skips_max.load(std::memory_order_relaxed);
    while (value > global_prev &&
           !g_tuning_report_counters.tcp_timer_consecutive_skips_max.compare_exchange_weak(
               global_prev, value, std::memory_order_relaxed, std::memory_order_relaxed)) {
    }
}

void sockinfo_tcp::note_tcp_timer_attempt_missed()
{
    /* Timer collection serialization makes this streak single-writer. Publish
     * each high-water before teardown can discard socket state. */
    if (m_tcp_timer_consecutive_skips < UINT8_MAX) {
        ++m_tcp_timer_consecutive_skips;
    }
    update_tcp_timer_skips_high_water(m_p_socket_stats, m_tcp_timer_consecutive_skips);
}

void sockinfo_tcp::note_tcp_timer_attempt_acquired()
{
    if (m_tcp_timer_consecutive_skips == 0) {
        return;
    }
    const uint32_t timer_cadence_ms = safe_mce_sys().tcp_timer_resolution_msec;
    const unsigned long long drift_us =
        (unsigned long long)m_tcp_timer_consecutive_skips * timer_cadence_ms * 1000ULL;
    /* Report sustained contention at INFO and isolated misses at DEBUG once
     * per streak. Not using WARN because it fails Ver. group tests */
    if (m_tcp_timer_consecutive_skips >= XLIO_TCP_TIMER_SKIP_WARN_THRESHOLD) {
        si_tcp_loginfo("TCP timer trylock starvation: %u consecutive missed timer visits "
                       "(~%llu us drift at cadence %u ms) [%s -> %s]",
                       m_tcp_timer_consecutive_skips, drift_us, timer_cadence_ms,
                       m_bound.to_str_ip_port(true).c_str(),
                       m_connected.to_str_ip_port(true).c_str());
    } else {
        si_tcp_logdbg("TCP timer trylock skip: %u missed timer visit "
                      "(~%llu us drift at cadence %u ms)",
                      m_tcp_timer_consecutive_skips, drift_us, timer_cadence_ms);
    }
    m_tcp_timer_consecutive_skips = 0;
}

void sockinfo_tcp::abort_connection()
{
    tcp_abort(&(m_pcb));
}

void sockinfo_tcp::handle_incoming_handshake_failure(sockinfo_tcp *child_conn)
{
    child_conn->unlock_tcp_con();

    lock_tcp_con(); // Lock the listen parent socket

    remove_received_syn_socket(child_conn);

    si_tcp_logfunc("Received-RST/internal-error/timeout in SYN_RCVD state");
    if (m_p_socket_stats) {
        m_p_socket_stats->listen_counters.n_rx_fin++;
        m_p_socket_stats->listen_counters.n_conn_dropped++;
    }
    child_conn->m_parent = nullptr;
    unlock_tcp_con(); // Unlock the listen parent socket

    child_conn->lock_tcp_con();

    if (safe_mce_sys().tcp_ctl_thread != option_tcp_ctl_thread::CTL_THREAD_DELEGATE_TCP_TIMERS) {
        // Object destruction is expected to happen in internal thread. Unless XLIO is in late
        // terminating stage, in which case we don't expect to handle packets.
        // Calling close() under lock will prevent internal thread to delete the object before
        // we finish with the current processing.
        XLIO_CALL(close, child_conn->get_fd());
    } else {
        // With delegate mode calling close() will destroy the socket object and cause access
        // after free in the subsequent flows. Instead, we add the socket for postponed close
        // that will be as part of the delegate timer.
        g_event_handler_manager_local.add_close_postponed_socket(child_conn);
    }
}

/*static*/
err_t sockinfo_tcp::ack_recvd_lwip_cb(void *arg, struct tcp_pcb *tpcb, u32_t acked)
{
    sockinfo_tcp *conn = (sockinfo_tcp *)arg;

    NOT_IN_USE(tpcb); /* to suppress warning in case MAX_DEFINED_LOG_LEVEL */
    assert((uintptr_t)tpcb->my_container == (uintptr_t)arg);

    vlog_func_enter();

    ASSERT_LOCKED(conn->m_tcp_con_lock);

    IF_STATS_O(conn, conn->m_p_socket_stats->n_tx_ready_byte_count -= acked);

    conn->m_snd_buf += acked;

    if (conn->sndbuf_available()) {
        // This method can be called for closing socket. In this case there is no epoll context.
        NOTIFY_ON_EVENTS(conn, EPOLLOUT);
        // Owner-gated: R2C has no sleeper on this pipe.
        if (conn->get_entity_context()) {
            conn->m_sock_wakeup_pipe.do_wakeup();
        }
    }
    vlog_func_exit();

    return ERR_OK;
}

void sockinfo_tcp::tcp_shutdown_rx()
{
    /* Call this method under connection lock */

    m_rx_shutdown.store(true, std::memory_order_relaxed);
    NOTIFY_ON_EVENTS(this, EPOLLIN | EPOLLRDHUP);

    io_mux_call::update_fd_array(m_iomux_ready_fd_array, m_fd);
    m_sock_wakeup_pipe.do_wakeup();

    tcp_shutdown(&m_pcb, 1, 0);

    if (is_rts() ||
        ((m_sock_state == TCP_SOCK_ASYNC_CONNECT) && (m_conn_state == TCP_CONN_CONNECTED))) {
        m_sock_state = TCP_SOCK_CONNECTED_WR;
    } else {
        m_sock_state = TCP_SOCK_BOUND;
    }
    /*
     * We got FIN or fatal error, means that we will not receive any new
     * data. Need to remove the callback functions
     */
    tcp_recv(&m_pcb, sockinfo_tcp::rx_drop_lwip_cb);
}

err_t sockinfo_tcp::rx_lwip_cb(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{

    sockinfo_tcp *conn = (sockinfo_tcp *)arg;
    uint32_t bytes_to_tcp_recved;
    int rcv_buffer_space;

    NOT_IN_USE(pcb);
    assert((uintptr_t)pcb->my_container == (uintptr_t)arg);

    vlog_func_enter();

    ASSERT_LOCKED(conn->m_tcp_con_lock);

    // if is FIN
    if (unlikely(!p)) {
        return conn->handle_fin(pcb, err);
    }

    if (unlikely(err != ERR_OK)) {
        conn->handle_rx_lwip_cb_error(p);
        return err;
    }

    vlog_printf(VLOG_DEBUG, "xlio tcp-rx local=%s peer=%s fd=%d bytes=%u\n",
                conn->m_bound.to_str_ip_port(true).c_str(),
                conn->m_connected.to_str_ip_port(true).c_str(), conn->m_fd, p->tot_len);
    conn->rx_lwip_process_chained_pbufs(p);
    conn->save_packet_info_in_ready_list(p);

    // notify io_mux
    NOTIFY_ON_EVENTS(conn, EPOLLIN);
    io_mux_call::update_fd_array(conn->m_iomux_ready_fd_array, conn->m_fd);

    // OLG: Now we should wakeup all threads that are sleeping on this socket.
    conn->m_sock_wakeup_pipe.do_wakeup();

    /*
     * RCVBUFF Accounting: tcp_recved here(stream into the 'internal' buffer) only if the user
     * buffer is not 'filled'
     */
    rcv_buffer_space = std::max(
        0, conn->m_rcvbuff_max - conn->m_rcvbuff_current - (int)conn->m_pcb.rcv_wnd_max_desired);
    bytes_to_tcp_recved = std::min(rcv_buffer_space, (int)p->tot_len);
    conn->m_rcvbuff_current += p->tot_len;

    conn->rx_lwip_shrink_rcv_wnd(p->tot_len, bytes_to_tcp_recved);

    vlog_func_exit();
    return ERR_OK;
}

err_t sockinfo_tcp::handle_fin(struct tcp_pcb *pcb, err_t err)
{
    if (is_server()) {
        vlog_printf(VLOG_ERROR, "listen socket should not receive FIN\n");
        return ERR_OK;
    }

    NOT_IN_USE(pcb);
    NOT_IN_USE(err);
    __log_dbg("[fd=%d] null pbuf sock(%p %p) err=%d", m_fd, &(m_pcb), pcb, err);
    tcp_shutdown_rx();

    return ERR_OK;
}

void sockinfo_tcp::handle_rx_lwip_cb_error(pbuf *p)
{
    // notify io_mux
    NOTIFY_ON_EVENTS(this, EPOLLERR);

    m_sock_wakeup_pipe.do_wakeup();
    vlog_printf(VLOG_ERROR, "%s:%d %s\n", __func__, __LINE__, "recv error!!!");
    pbuf_free(p);
    m_sock_state = TCP_SOCK_INITED;
}

inline void sockinfo_tcp::rx_lwip_process_chained_pbufs(pbuf *p)
{
    mem_buf_desc_t *p_first_desc = reinterpret_cast<mem_buf_desc_t *>(p);
    p_first_desc->rx.sz_payload = p->tot_len;
    p_first_desc->rx.n_frags = 0;

    if (unlikely(m_p_socket_stats)) {
        m_p_socket_stats->counters.n_rx_bytes += p->tot_len;

        // We go over the p_first_desc again, so decrement what we did in rx_input_cb.
        m_p_socket_stats->strq_counters.n_strq_total_strides -=
            static_cast<uint64_t>(p_first_desc->rx.strides_num);
        m_p_socket_stats->counters.n_rx_data_pkts++;
        // Assume that all chained buffers are GRO packets
        m_p_socket_stats->counters.n_gro += !!p->next;
    }

    // To avoid reset ref count for first mem_buf_desc, save it and set after the while
    int head_ref = p_first_desc->get_ref_count();

    for (auto *p_curr_desc = p_first_desc; p_curr_desc;
         p = p->next, p_curr_desc = p_curr_desc->p_next_desc) {
        /* Here we reset ref count for all mem_buf_desc except for the head (p_first_desc).
        Chain of pbufs can contain some pbufs with ref count >=1 like in ooo or flow tag flows.
        While processing Rx packets we may split buffer chains and we increment ref count
        for the new head of the chain after the split. It will cause a wrong ref count,
        and the buffer won't be reclaimed. Resetting it here will migitate the issue.
        TODO: remove ref count for TCP. */
        p_curr_desc->reset_ref_count();

        save_strq_stats(p_curr_desc->rx.strides_num);
        p_first_desc->rx.n_frags++;
        p_curr_desc->rx.frag.iov_base = p->payload;
        p_curr_desc->rx.frag.iov_len = p->len;
        p_curr_desc->p_next_desc = reinterpret_cast<mem_buf_desc_t *>(p->next);
    }

    // To avoid redundant checking for every packet a seperate loop runs
    // only in case timestamps are needed.
    if (m_b_rcvtstamp || m_n_tsing_flags) {
        for (auto *p_curr_desc = p_first_desc; p_curr_desc;
             p_curr_desc = p_curr_desc->p_next_desc) {
            process_timestamps(p_curr_desc);
        }
    }

    p_first_desc->set_ref_count(head_ref);

    IF_STATS(m_p_socket_stats->counters.n_rx_frags += p_first_desc->rx.n_frags);
}

void sockinfo_tcp::update_ready_packets_stats(socket_stats_t *stats, uint64_t bytes)
{
    stats->n_rx_ready_byte_count += bytes;
    ++(stats->n_rx_ready_pkt_count);
    stats->counters.n_rx_ready_pkt_max =
        std::max(stats->n_rx_ready_pkt_count, stats->counters.n_rx_ready_pkt_max);
    stats->counters.n_rx_ready_byte_max = std::max(
        static_cast<uint32_t>(stats->n_rx_ready_byte_count), stats->counters.n_rx_ready_byte_max);
}

inline void sockinfo_tcp::save_packet_info_in_ready_list(pbuf *p)
{
    m_rx_pkt_ready_list.push_back(reinterpret_cast<mem_buf_desc_t *>(p));
    m_n_rx_pkt_ready_list_count++;
    m_rx_ready_byte_count += p->tot_len;
    if (unlikely(m_p_socket_stats)) {
        update_ready_packets_stats(m_p_socket_stats, p->tot_len);
    }
}

inline void sockinfo_tcp::rx_lwip_shrink_rcv_wnd(size_t pbuf_tot_len, int bytes_received)
{
    if (likely(bytes_received > 0)) {
        tcp_recved(&(m_pcb), bytes_received, true);
    }

    int non_tcp_receved_bytes_remaining = pbuf_tot_len - bytes_received;

    if (non_tcp_receved_bytes_remaining > 0) {
        uint32_t bytes_to_shrink = 0;
        if (m_pcb.rcv_wnd_max > m_pcb.rcv_wnd_max_desired) {
            bytes_to_shrink = std::min(m_pcb.rcv_wnd_max - m_pcb.rcv_wnd_max_desired,
                                       static_cast<uint32_t>(non_tcp_receved_bytes_remaining));
            m_pcb.rcv_wnd_max -= bytes_to_shrink;
        }
        m_rcvbuff_non_tcp_recved += non_tcp_receved_bytes_remaining - bytes_to_shrink;
    }
}

inline void sockinfo_tcp::rx_lwip_shrink_rcv_wnd_xlio_socket(size_t pbuf_tot_len)
{
    if (unlikely(m_pcb.rcv_wnd_max > m_pcb.rcv_wnd_max_desired)) {
        const uint32_t bytes_to_shrink = std::min(m_pcb.rcv_wnd_max - m_pcb.rcv_wnd_max_desired,
                                                  static_cast<uint32_t>(pbuf_tot_len));
        m_pcb.rcv_wnd_max -= bytes_to_shrink;
    }

    tcp_recved(&m_pcb, static_cast<uint32_t>(pbuf_tot_len), true);
}

err_t sockinfo_tcp::rx_drop_lwip_cb(void *arg, struct tcp_pcb *tpcb, struct pbuf *p, err_t err)
{
    NOT_IN_USE(tpcb);
    NOT_IN_USE(arg);

    vlog_func_enter();

    if (!p) {
        return ERR_OK;
    }
    if (unlikely(err != ERR_OK)) { // not suppose to get here
        return err;
    }

    return ERR_CONN;
}

int sockinfo_tcp::handle_rx_error(bool blocking)
{
    int ret = -1;

    lock_tcp_con();

    if (g_b_exit) {
        errno = EINTR;
        si_tcp_logdbg("returning with: EINTR");
    } else if (!is_rtr()) {
        if (m_conn_state == TCP_CONN_INIT) {
            si_tcp_logdbg("RX on never connected socket");
            errno = ENOTCONN;
        } else if (m_conn_state == TCP_CONN_CONNECTING) {
            si_tcp_logdbg("RX while async-connect on socket");
            errno = EAGAIN;
        } else if (m_conn_state == TCP_CONN_RESETED) {
            si_tcp_logdbg("RX on reseted socket");
            m_conn_state = TCP_CONN_FAILED;
            errno = ECONNRESET;
        } else if (m_conn_state == TCP_CONN_TIMEOUT) {
            si_tcp_logdbg("RX on timed out socket");
            errno = ETIMEDOUT;
        } else {
            si_tcp_logdbg("RX on disconnected socket - EOF");
            ret = 0;
        }
    }

    if ((errno == EBUSY || errno == EWOULDBLOCK) && !blocking) {
        errno = EAGAIN;
    }

    if (unlikely(m_p_socket_stats) && ret == -1) {
        if (errno == EAGAIN) {
            m_p_socket_stats->counters.n_rx_eagain++;
        } else {
            m_p_socket_stats->counters.n_rx_errors++;
        }
    }

    unlock_tcp_con();

    return ret;
}

//
// FIXME: we should not require lwip lock for rx
//
ssize_t sockinfo_tcp::rx(const rx_call_t call_type, iovec *p_iov, ssize_t sz_iov, int *p_flags,
                         sockaddr *__from, socklen_t *__fromlen, struct msghdr *__msg)
{
    si_tcp_logfuncall("");
    if (unlikely(m_sock_offload != TCP_SOCK_LWIP)) {
        int ret = 0;
        ret = rx_os(call_type, p_iov, sz_iov, *p_flags, __from, __fromlen, __msg);
        save_stats_rx_os(ret);
        return ret;
    }

    // If the socket belongs to an entity_context read packets accordingly.
    if (m_entity_context) {
        return rx_read_ready_packets(p_iov, sz_iov, p_flags, __from, __fromlen, __msg);
    }

    int errno_tmp = errno;
    int total_rx = 0;
    int poll_count = 0;
    int bytes_to_tcp_recved;
    size_t total_iov_sz = 0;
    int out_flags = 0;
    int in_flags = *p_flags;
    bool block_this_run = BLOCK_THIS_RUN(m_b_blocking, in_flags);

    m_loops_timer.start();

    /* In general, without any special flags, socket options, or ioctls being set,
     * a recv call on a blocking TCP socket will return any number of bytes less than
     * or equal to the size being requested. But unless the socket is closed remotely,
     * interrupted by signal, or in an error state,
     * it will block until at least 1 byte is available.
     * With MSG_ERRQUEUE flag user application can request just information from
     * error queue without any income data.
     */
    if (p_iov && (sz_iov > 0)) {
        total_iov_sz = 1;
        if (unlikely((in_flags & MSG_WAITALL) && !(in_flags & MSG_PEEK))) {
            total_iov_sz = 0;
            for (int i = 0; i < sz_iov; i++) {
                total_iov_sz += p_iov[i].iov_len;
            }
            if (total_iov_sz == 0) {
                return 0;
            }
        }
    }

    si_tcp_logfunc("rx: iov=%p niovs=%d", p_iov, sz_iov);

    /* poll rx queue till we have something */
    lock_tcp_con();
    return_reuse_buffers_postponed();
    unlock_tcp_con();

    while (m_rx_ready_byte_count < total_iov_sz) {
        if (unlikely(g_b_exit || !is_rtr() || (m_skip_cq_poll_in_rx && (errno = EAGAIN)) ||
                     (rx_wait_lockless(poll_count, block_this_run) < 0))) {
            int ret = handle_rx_error(block_this_run);
            if (__msg && ret == 0) {
                /* We don't return a control message in this case. */
                __msg->msg_controllen = 0;
            }
            return ret;
        }
    }

    lock_tcp_con();

    si_tcp_logfunc("something in rx queues: %d %p", m_n_rx_pkt_ready_list_count,
                   m_rx_pkt_ready_list.front());

    bool process_cmsg = true;
    if (total_iov_sz > 0) {
#ifdef DEFINED_UTLS
        /*
         * kTLS API doesn't require to set TLS_GET_RECORD_TYPE control
         * message for application data records (type 0x17). However,
         * OpenSSL returns an error if we don't insert 0x17 record type.
         */
        if (__msg && __msg->msg_control) {
            mem_buf_desc_t *pdesc = get_front_m_rx_pkt_ready_list();
            if (pdesc && pdesc->rx.tls_type != 0 &&
                likely(__msg->msg_controllen >= CMSG_SPACE(1))) {
                struct cmsghdr *cmsg = CMSG_FIRSTHDR(__msg);
                cmsg->cmsg_level = SOL_TLS;
                cmsg->cmsg_type = TLS_GET_RECORD_TYPE;
                cmsg->cmsg_len = CMSG_LEN(1);
                *CMSG_DATA(cmsg) = pdesc->rx.tls_type;
                __msg->msg_controllen = CMSG_SPACE(1);
                process_cmsg = false;
            }
        }
#endif /* DEFINED_UTLS */

        total_rx = dequeue_packet(p_iov, sz_iov, __from, __fromlen, in_flags, &out_flags);
        if (total_rx < 0) {
            unlock_tcp_con();
            return total_rx;
        }
    }

    /* Handle all control message requests */
    if (__msg && __msg->msg_control && process_cmsg) {
        handle_cmsg(__msg);
    }

    /*
     * RCVBUFF Accounting: Going 'out' of the internal buffer: if some bytes are not tcp_recved
     * yet - do that. The packet might not be 'acked' (tcp_recved)
     */
    if (!(in_flags & MSG_PEEK)) {
        m_rcvbuff_current -= total_rx;

        // data that was not tcp_recved should do it now.
        if (m_rcvbuff_non_tcp_recved > 0) {
            bytes_to_tcp_recved = std::min(m_rcvbuff_non_tcp_recved, total_rx);
            tcp_recved(&m_pcb, bytes_to_tcp_recved, true);
            m_rcvbuff_non_tcp_recved -= bytes_to_tcp_recved;
        }
    }

    unlock_tcp_con();

    si_tcp_logfunc("rx completed, %d bytes sent", total_rx);

    /* Restore errno on function entry in case success */
    errno = errno_tmp;

    return total_rx;
}

ssize_t sockinfo_tcp::rx_read_ready_packets(iovec *p_iov, ssize_t sz_iov, int *p_flags,
                                            sockaddr *__from, socklen_t *__fromlen,
                                            struct msghdr *__msg)
{
    if (!p_iov || sz_iov <= 0U) {
        return 0;
    }

    const int errno_tmp = errno;
    loops_timer rcv_timeout(m_loops_timer.get_timeout_msec());
    size_t min_ready_bytes = 1U;

    if (unlikely((*p_flags & MSG_WAITALL) != 0)) {
        size_t requested = 0U;
        for (ssize_t i = 0; i < sz_iov; ++i) {
            if (SIZE_MAX - requested < p_iov[i].iov_len) {
                errno = EINVAL;
                return -1;
            }
            requested += p_iov[i].iov_len;
        }
        if (requested == 0U) {
            return 0;
        }
        min_ready_bytes = requested;
    }
    const int rc = rx_wait_for_data(*p_flags, __msg, rcv_timeout, min_ready_bytes);
    if (rc < 1) {
        if (rc == 0) {
            // EOF is a successful return: drop the EAGAIN set while waiting for data.
            errno = errno_tmp;
        }
        return rc;
    }

    const ssize_t fetched =
        static_cast<ssize_t>(rx_fetch_ready_buffers(p_iov, p_iov + sz_iov, __msg));

    if (__from && __fromlen) {
        // For TCP connected 5T fetch from m_connected.
        // For TCP flow-tag we avoid filling packet with src for performance.
        m_connected.get_sa_by_family(__from, *__fromlen, m_family);
    }

    si_tcp_logfunc("RX completed, %d bytes. tid: %d", fetched, gettid());

    // Restore errno on function entry in case successs
    errno = errno_tmp;
    return fetched;
}

size_t sockinfo_tcp::rx_fetch_ready_buffers(iovec *p_iov, iovec *p_iov_end, struct msghdr *__msg)
{
    std::lock_guard<decltype(m_app_lock)> lock_app(m_app_lock);
    decltype(m_rx_pkt_ready_list) temp_list;
    size_t temp_ready_byte_count;
    int temp_rx_ready_list_count;

    {
        // Take all available buffers in a quick shot
        std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);
        temp_list.splice_head(m_rx_pkt_ready_list);
        temp_ready_byte_count = m_rx_ready_byte_count;
        temp_rx_ready_list_count = m_n_rx_pkt_ready_list_count;
        m_rx_ready_byte_count = 0U;
        m_n_rx_pkt_ready_list_count = 0;
    }

    mem_buf_desc_t *free_buf_last = nullptr;
    mem_buf_desc_t *free_buf_first;
    mem_buf_desc_t *partial_last = free_buf_first = temp_list.front();
    size_t prev_ready_byte_count = temp_ready_byte_count;
    int prev_rx_ready_list_count = temp_rx_ready_list_count;
    size_t curr_iov_left = p_iov->iov_len;
    size_t curr_buf_left;
    uint8_t tls_type = partial_last ? partial_last->rx.tls_type : 0U;

    while (partial_last && partial_last->rx.tls_type == tls_type) {
        // we can work with m_rx_pkt_ready_offset outside the lock because only the
        // retriever updates the offset.
        curr_buf_left = partial_last->lwip_pbuf.len - m_rx_pkt_ready_offset;
        if (curr_buf_left > curr_iov_left) {
            memcpy(
                reinterpret_cast<char *>(p_iov->iov_base) + p_iov->iov_len - curr_iov_left,
                reinterpret_cast<char *>(partial_last->lwip_pbuf.payload) + m_rx_pkt_ready_offset,
                curr_iov_left);
            temp_ready_byte_count -= curr_iov_left;
            m_rx_pkt_ready_offset += curr_iov_left;
            curr_iov_left = 0;
        } else {
            memcpy(
                reinterpret_cast<char *>(p_iov->iov_base) + p_iov->iov_len - curr_iov_left,
                reinterpret_cast<char *>(partial_last->lwip_pbuf.payload) + m_rx_pkt_ready_offset,
                curr_buf_left);
            temp_ready_byte_count -= curr_buf_left;
            curr_iov_left -= curr_buf_left;
            temp_list.pop_front();
            free_buf_last = partial_last;
            --temp_rx_ready_list_count;
            m_rx_pkt_ready_offset = 0U;
            partial_last->p_next_desc = temp_list.front();
            partial_last = partial_last->p_next_desc;
        }

        if (!curr_iov_left) {
            if (++p_iov < p_iov_end) {
                curr_iov_left = p_iov->iov_len;
            } else {
                break;
            }
        }
    }

    if (__msg && __msg->msg_control && free_buf_first) {
        // Handle cmsg including TLS-RX only on the first received packet.
        // free_buf_first is the first packet in the list.
        if (!rx_tls_msg(__msg, free_buf_first)) {
            rx_handle_cmsg(__msg, free_buf_first);
        }
    }

    uint32_t tot_read = prev_ready_byte_count - temp_ready_byte_count;
    if (tot_read > 0) {
        mem_buf_desc_t *return_buffer = free_buf_first;
        if (free_buf_last) { // Only if complete buffers were consumed.
            free_buf_last->p_next_desc = nullptr;
        } else {
            return_buffer = nullptr;
        }
        m_entity_context->add_job(entity_context::job_desc {
            entity_context::JOB_TYPE_SOCK_RX_DATA_RECVD, 0, this, return_buffer, 0U, tot_read});

        if (unlikely(m_p_socket_stats)) {
            m_p_socket_stats->n_rx_ready_byte_count -= tot_read;
            m_p_socket_stats->n_rx_ready_pkt_count -=
                (prev_rx_ready_list_count - temp_rx_ready_list_count);
        }
    }

    // If all the fetched buffers did not fit into iov return them back
    if (!temp_list.empty()) {
        std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);
        m_rx_pkt_ready_list.splice_head(temp_list);
        m_rx_ready_byte_count += temp_ready_byte_count;
        m_n_rx_pkt_ready_list_count += temp_rx_ready_list_count;
    }

    si_tcp_logfunc("tot_read=%u", tot_read);

    return static_cast<ssize_t>(tot_read);
}

bool sockinfo_tcp::rx_tls_msg(struct msghdr *__msg, mem_buf_desc_t *out_buf)
{
    /*
     * kTLS API doesn't require to set TLS_GET_RECORD_TYPE control
     * message for application data records (type 0x17). However,
     * OpenSSL returns an error if we don't insert 0x17 record type.
     */
    if (out_buf && out_buf->rx.tls_type != 0 && likely(__msg->msg_controllen >= CMSG_SPACE(1))) {
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(__msg);
        cmsg->cmsg_level = SOL_TLS;
        cmsg->cmsg_type = TLS_GET_RECORD_TYPE;
        cmsg->cmsg_len = CMSG_LEN(1);
        *CMSG_DATA(cmsg) = out_buf->rx.tls_type;
        __msg->msg_controllen = CMSG_SPACE(1);
        return true;
    }
    return false;
}

void sockinfo_tcp::rx_data_recvd(uint32_t tot_size)
{
    // We need to have this lock because this method can be called from a worker thread
    // while application may call setsockopt with SO_RCVBUF which updates the same fields.
    std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);
    if (tcp_recved(&m_pcb, tot_size, false)) {
        // The tcp_receved marks socket to have ACK on next output.
        // This way marking the socket as dirty is enough to have flush and output
        // which will trigger the ACK. This also allows reduce empty acks,
        // since if next output has payload the ACK will be part of the payload packet.
        make_dirty();
    }
}

int sockinfo_tcp::rx_wait_for_data(int in_flags, struct msghdr *__msg, loops_timer &rcv_timeout,
                                   size_t min_ready_bytes)
{
    // This conditions ensures that m_rx_pkt_ready_list.front() is not null later.
    if (m_rx_ready_byte_count < min_ready_bytes) {
        bool blocking = BLOCK_THIS_RUN(m_b_blocking, in_flags);
        if ((!blocking && (errno = EAGAIN)) || (rx_sleep_wait(rcv_timeout, min_ready_bytes) < 1)) {
            int ret = handle_rx_error(blocking);
            if (__msg && ret == 0) {
                /* We don't return a control message in this case. */
                __msg->msg_controllen = 0;
            }
            return ret;
        }
    }

    return 1;
}

int sockinfo_tcp::rx_sleep_wait(loops_timer &rcv_timeout, size_t min_ready_bytes)
{
    __log_info_func("");

    if (safe_mce_sys().is_threads_mode()) {
        return rx_sleep_wait_threads_mode(rcv_timeout, min_ready_bytes);
    }
    return rx_sleep_wait_poll(rcv_timeout, min_ready_bytes);
}

// Entered and returned without the socket lock.
int sockinfo_tcp::rx_sleep_wait_threads_mode(loops_timer &rcv_timeout, size_t min_ready_bytes)
{
    lock_tcp_con();

    tcp_con_lock_adapter lock_adapter(*this);
    blocking_wait_sock_waiter waiter(m_sock_wakeup_pipe, m_rx_epfd);

    const int timeout_ms = rcv_timeout.time_left_msec();

    // Terminals (exit, !is_rtr) must be in pred: producers wake without RX data.
    const blocking_wait::result r = blocking_wait::wait_until(
        lock_adapter, waiter,
        [this, min_ready_bytes]() {
            return m_rx_ready_byte_count >= min_ready_bytes || g_b_exit || !is_rtr();
        },
        timeout_ms);

    const rx_sleep_wait_outcome outcome =
        map_rx_sleep_wait_result(r, m_rx_ready_byte_count >= min_ready_bytes);
    if (outcome.err) {
        errno = outcome.err;
    }

    unlock_tcp_con();
    return outcome.proceed ? 1 : -1;
}

int sockinfo_tcp::rx_sleep_wait_poll(loops_timer &rcv_timeout, size_t min_ready_bytes)
{
    int32_t busy_loop_count = 0;

    while (m_rx_ready_byte_count < min_ready_bytes &&
           (busy_loop_count < safe_mce_sys().rx_poll_num || safe_mce_sys().rx_poll_num == -1)) {
        if (unlikely(g_b_exit || !is_rtr())) {
            return -1;
        }

        if (rcv_timeout.is_timeout()) {
            errno = EAGAIN;
            return -1;
        }

        if (safe_mce_sys().rx_poll_yield_loops > 0 &&
            static_cast<uint32_t>(busy_loop_count) > safe_mce_sys().rx_poll_yield_loops) {
            std::this_thread::yield();
        }

        busy_loop_count++;
        rmb(); // For the CPU to fetch m_rx_ready_byte_count which can be updated from another core.
    }

    lock_tcp_con();

    if (m_rx_ready_byte_count >= min_ready_bytes) {
        return 1;
    }

    // Go to sleep
    si_tcp_logfuncall("%d: Too many loops without data", m_fd);

    auto prev_sndbuf = sndbuf_available();

    // Check if we have a packet in receive queue before we going to sleep and
    // update is_sleeping flag under the same lock to synchronize between
    // this code and wakeup mechanism.
    m_sock_wakeup_pipe.going_to_sleep();
    unlock_tcp_con();

    epoll_event rx_epfd_events[SI_RX_EPFD_EVENT_MAX];
    int ret = SYSCALL(epoll_wait, m_rx_epfd, rx_epfd_events, SI_RX_EPFD_EVENT_MAX,
                      rcv_timeout.time_left_msec());

    lock_tcp_con();
    m_sock_wakeup_pipe.return_from_sleep();
    unlock_tcp_con();

    if (ret <= 0) {
        return ret;
    }

    // Remove wakeup fd only if its found to save syscalls.
    for (int event_idx = 0; event_idx < ret; event_idx++) {
        if (m_sock_wakeup_pipe.is_wakeup_fd(rx_epfd_events[event_idx].data.fd)) { // Wakeup event
            lock_tcp_con();
            m_sock_wakeup_pipe.remove_wakeup_fd();
            unlock_tcp_con();
            break;
        }
    }

    rmb(); // For the CPU to fetch m_rx_ready_byte_count which can be updated from another core.

    if (m_rx_ready_byte_count < min_ready_bytes &&
        prev_sndbuf == sndbuf_available()) { // Final check
        errno = EAGAIN;
        return -1;
    }

    return 1;
}

void sockinfo_tcp::register_timer()
{
    /* A reused time-wait socket will try to add a timer although it is already registered.
     * We should avoid calling register_socket_timer_event unnecessarily because it introduces
     * internal-thread locks contention.
     */
    if (!is_timer_registered()) {
        si_tcp_logdbg("Registering TCP socket timer: socket: %p, timer-col: %p, global-col: %p",
                      this, get_tcp_timer_collection(), g_tcp_timers_collection);

        set_timer_registered(true);
        get_event_mgr()->register_socket_timer_event(this);
    }
}

void sockinfo_tcp::remove_timer()
{
    if (is_timer_registered()) {
        si_tcp_logdbg("Removing TCP socket timer: socket: %p, timer-col: %p, global-col: %p", this,
                      get_tcp_timer_collection(), g_tcp_timers_collection);

        set_timer_registered(false);
        get_event_mgr()->unregister_socket_timer_event(this);
    }
}

bool sockinfo_tcp::rx_input_cb(mem_buf_desc_t *p_rx_pkt_mem_buf_desc_info, void *pv_fd_ready_array)
{
    return rx_input_cb(p_rx_pkt_mem_buf_desc_info, pv_fd_ready_array, nullptr);
}

bool sockinfo_tcp::rx_input_cb(mem_buf_desc_t *p_rx_pkt_mem_buf_desc_info, void *pv_fd_ready_array,
                               const tcp_syn_admission *admission)
{
    struct tcp_pcb *pcb = nullptr;

    lock_tcp_con();

    save_strq_stats(p_rx_pkt_mem_buf_desc_info->rx.strides_num);

    m_iomux_ready_fd_array = (fd_array_t *)pv_fd_ready_array;

    if (unlikely(get_tcp_state(&m_pcb) == LISTEN)) {
        // Listen socket is always 3T and so rx.src/dst are set as part of no-flow-id path.
        pcb = get_syn_received_pcb(p_rx_pkt_mem_buf_desc_info->rx.src,
                                   p_rx_pkt_mem_buf_desc_info->rx.dst);
        if (!pcb) {
            pcb = &m_pcb;

            // Check established backlog
            if (m_syn_received.size() >= (size_t)m_backlog &&
                p_rx_pkt_mem_buf_desc_info->rx.tcp.p_tcp_h->syn) {
                // TODO: consider check if we can now drain into Q of established
                si_tcp_logdbg("SYN/CTL packet drop. established-backlog=%d (limit=%d)",
                              (int)m_syn_received.size(), m_backlog);
                unlock_tcp_con();
                return false; // return without inc_ref_count() => packet will be dropped
            }
        }
    } else {
        pcb = &m_pcb;
    }

    p_rx_pkt_mem_buf_desc_info->inc_ref_count();
    lwip_pbuf_init_custom(p_rx_pkt_mem_buf_desc_info);

    sockinfo_tcp *sock = (sockinfo_tcp *)pcb->my_container;

#ifdef DEFINED_UTLS
    /* We must keep the TLS RX Resync indication even if the stack rejects the packet.
     * Note, TLS offload is not possible for a child socket here, because it's not accepted yet.
     * We don't have to handle the child lock. Ultra API doesn't support HW TLS offload yet.
     */
    if (p_rx_pkt_mem_buf_desc_info->rx.tls_decrypted == TLS_RX_RESYNC) {
        sock->get_ops()->incr_tls_rx_need_resync();
    }
#endif

    if (sock != this) {
        sock->m_tcp_con_lock.lock();
    }
    L3_level_tcp_input_admitted((pbuf *)p_rx_pkt_mem_buf_desc_info, pcb, admission);

    // Take the wake target from the PCB socket: a reused TIME_WAIT connection
    // can receive the handshake directly through its existing steering rule.
    sockinfo_tcp *parent_to_wake = sock->m_accept_parent_to_wake;
    sock->m_accept_parent_to_wake = nullptr;
    if (sock != this) {
        sock->m_tcp_con_lock.unlock();
    }

    m_iomux_ready_fd_array = nullptr;
    unlock_tcp_con();

    if (parent_to_wake) {
        // Both receive locks must be released: accept() harvests in the
        // opposite order (parent then RSS child).
        // Listener close waits for this worker's child-close job, so the
        // parent remains alive until this RX callback has returned.
        std::lock_guard<decltype(parent_to_wake->m_tcp_con_lock)> lock(
            parent_to_wake->m_tcp_con_lock);
        parent_to_wake->m_sock_wakeup_pipe.do_wakeup();
    }

    return true;
}

void sockinfo_tcp::passthrough_unlock(const char *dbg)
{
    setPassthrough();
    unlock_tcp_con();
    si_tcp_logdbg("%s", dbg);
    NOT_IN_USE(dbg); // Suppress --enable-opt-log=high warning
}

/**
 *  try to connect to the dest over RDMA cm
 *  try fallback to the OS connect (TODO)
 */
int sockinfo_tcp::connect(const sockaddr *__to, socklen_t __tolen)
{
    std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);

    /* Connection was closed by RST, timeout, ICMP error
     * or another process disconnected us.
     * Socket should be recreated.
     */
    int ret = 0;
    if (report_connected && is_errorable(&ret)) {
        errno = ECONNABORTED;
        return -1;
    }

    // Calling connect more than once should return error codes
    if (m_sock_state > TCP_SOCK_BOUND) {
        switch (m_sock_state) {
        case TCP_SOCK_CONNECTED_RD:
        case TCP_SOCK_CONNECTED_WR:
        case TCP_SOCK_CONNECTED_RDWR:
            if (report_connected && !m_b_blocking) {
                report_connected = false;
                return 0;
            }
            errno = EISCONN;
            break;
        case TCP_SOCK_ASYNC_CONNECT:
            errno = EALREADY;
            break;
        default:
            // print error so we can better track apps not following our assumptions ;)
            si_tcp_logerr("socket is in wrong state for connect: %d", m_sock_state);
            errno = EADDRINUSE;
            break;
        }
        return -1;
    }

    // take local ip from new sock and local port from acceptor
    if (m_sock_state == TCP_SOCK_INITED && bind(m_bound.get_p_sa(), m_bound.get_socklen()) == -1) {
        setPassthrough();
        si_tcp_logdbg("non offloaded socket --> connect only via OS (bind failed)");
        return -1;
    }

    m_connected.set_sockaddr(__to, __tolen);
    if (m_sock_state == TCP_SOCK_BOUND_NO_PORT) {
        if (bind(m_bound.get_p_sa(), m_bound.get_socklen()) == -1) {
            m_connected.clear_sa();
            setPassthrough();
            si_tcp_logdbg("non offloaded socket --> connect only via OS (bind no-port failed)");
            return -1;
        }
    }

    if (!validate_and_convert_mapped_ipv4(m_connected)) {
        setPassthrough();
        si_tcp_logdbg("Mapped IPv4 on IPv6-Only socket --> connect only via OS");
        return -1;
    }

    create_dst_entry();
    if (!m_p_connected_dst_entry) {
        setPassthrough();
        si_tcp_logdbg("non offloaded socket --> connect only via OS (no connected-dst-entry)");
        return -1;
    }

    if (should_use_threads_mode()) {
        // For Threads mode need to do partial preparation and the rest will be done by the Thread.
        // A non-blocking socket returns -1/EINPROGRESS; a blocking socket now waits for the
        // worker to complete/fail the handshake and returns 0 on success.
        return connect_threads_mode();
    }

    if (unlikely(!prepare_dst_to_send(false))) {
        setPassthrough();
        si_tcp_logdbg("non offloaded socket --> connect only via OS (prepare_dst_to_send failed)");
        return -1;
    }

    if (!connect_bind_any_and_check_rules()) {
        return -1;
    }

    bool success = attach_as_uc_receiver((role_t)NULL, true);
    if (!success) {
        setPassthrough();
        si_tcp_logdbg(
            "non offloaded socket --> connect only via OS (attach_as_uc_receiver failed)");
        return -1;
    }

    fit_rcv_wnd(true);
    report_connected = true;

    const ip_address &ip = m_connected.get_ip_addr();
    int err =
        tcp_connect(&m_pcb, reinterpret_cast<const ip_addr_t *>(&ip),
                    ntohs(m_connected.get_in_port()), m_pcb.is_ipv6, sockinfo_tcp::connect_lwip_cb);
    if (err != ERR_OK) {
        // todo consider setPassthrough and go to OS
        destructor_helper_tcp();
        m_conn_state = TCP_CONN_FAILED;
        errno = ECONNREFUSED;
        si_tcp_logerr("bad connect, err=%d", err);
        return -1;
    }

    // Now we should register socket to TCP timer.
    // It is important to register it before wait_for_conn_ready_blocking(),
    // since wait_for_conn_ready_blocking may block on epoll_wait and the timer sends SYN
    // rexmits.
    register_timer();

    if (!m_b_blocking) {
        connect_async_set_errs();
        return -1;
    }

    // Blocking Path
    int rc = wait_for_conn_ready_blocking();
    // Handle ret from blocking connect
    if (rc < 0) {
        // Interrupted wait for blocking socket currently considered as failure.
        if (errno == EINTR || errno == EAGAIN) {
            m_conn_state = TCP_CONN_FAILED;
        }

        // The errno is set inside wait_for_conn_ready_blocking
        // Following closing procedures may change/nullify errno, but this is not
        // the errno that we should return to the application, so we keep it.
        int keep_errno = errno;
        tcp_close(&m_pcb);

        destructor_helper_tcp();
        si_tcp_logdbg("Blocking connect error, m_sock_state=%d", static_cast<int>(m_sock_state));

        errno = keep_errno;
        return -1;
    }

    setPassthrough(false);
    return 0;
}

bool sockinfo_tcp::connect_bind_any_and_check_rules()
{
    bool bound_any_addr = m_bound.is_anyaddr();
    if (bound_any_addr) {
        const ip_address &ip = m_p_connected_dst_entry->get_src_addr();
        // The family of local_addr may change due to mapped IPv4.
        m_bound.set_ip_port(m_p_connected_dst_entry->get_sa_family(), &ip, m_bound.get_in_port());
    }

    IF_STATS(m_p_socket_stats->set_bound_if(m_bound));

    sock_addr remote_addr;
    remote_addr.set_sa_family(m_p_connected_dst_entry->get_sa_family());
    remote_addr.set_in_addr(m_p_connected_dst_entry->get_dst_addr());
    remote_addr.set_in_port(m_p_connected_dst_entry->get_dst_port());
    if (!m_p_connected_dst_entry->is_offloaded() ||
        find_target_family(ROLE_TCP_CLIENT, (sockaddr *)&remote_addr, m_bound.get_p_sa()) !=
            TRANS_XLIO) {
        setPassthrough();
        si_tcp_logdbg("non offloaded socket --> connect only via OS (rule or no-dst)");
        return false;
    }

    if (has_epoll_context()) {
        m_econtext->remove_fd_from_epoll_os(m_fd); // remove fd from os epoll
    }

    if (bound_any_addr) {
        if (unlikely(tcp_bind(&m_pcb, reinterpret_cast<const ip_addr_t *>(&m_bound.get_ip_addr()),
                              ntohs(m_bound.get_in_port()), m_pcb.is_ipv6) != 0)) {
            return false;
        }
    }

    m_conn_state = TCP_CONN_CONNECTING;
    return true;
}

void sockinfo_tcp::connect_async_set_errs()
{
    errno = EINPROGRESS;
    m_error_status = EINPROGRESS;
    m_sock_state = TCP_SOCK_ASYNC_CONNECT;
    si_tcp_logdbg("NON blocking connect");
}

int sockinfo_tcp::connect_threads_mode()
{
    // Job already posted. In-flight blocking wait stays BOUND, so the sock_state
    // gate above cannot see it. Do not post a second ADD_AND_CONNECT.
    if (m_conn_state != TCP_CONN_INIT) {
        errno = EALREADY;
        return -1;
    }

    m_p_connected_dst_entry->prepare_to_send(m_so_ratelimit, false, true);
    if (!connect_bind_any_and_check_rules()) {
        // Non-offloaded / rule mismatch: connect_bind_any_and_check_rules() already set
        // passthrough or errno.
        return -1;
    }

    fit_rcv_wnd(true);
    report_connected = true;

    entity_context_manager::instance()->distribute_socket(
        this, entity_context::JOB_TYPE_SOCK_ADD_AND_CONNECT);

    if (!m_b_blocking) {
        connect_async_set_errs();
        return -1;
    }

    // Non-blocking: EINPROGRESS. Blocking: wait for the worker handshake.
    return connect_wait_threads_mode();
}

// Entered with connect()'s socket lock held. wait_until releases it around block().
int sockinfo_tcp::connect_wait_threads_mode()
{
    const int timeout_ms = -1;

    tcp_con_lock_adapter lock_adapter(*this);
    blocking_wait_sock_waiter waiter(m_sock_wakeup_pipe, m_rx_epfd);

    // Handshake done, INITED, passthrough, CLOSING, or exit. Passthrough and CLOSING must be in
    // the pred: worker setPassthrough() leaves CONNECTING; close() may not move conn/sock state.
    // Without them the sleeper re-arms on that wake and hangs.
    const blocking_wait::result r = blocking_wait::wait_until(
        lock_adapter, waiter,
        [this]() {
            return m_conn_state != TCP_CONN_CONNECTING || m_sock_state == TCP_SOCK_INITED ||
                isPassthrough() || m_state >= SOCKINFO_CLOSING || g_b_exit;
        },
        timeout_ms);

    // The passthrough result is checked by map_connect_wait_result.
    /* coverity[check_return] */
    const connect_wait_outcome outcome =
        map_connect_wait_result(r, m_conn_state == TCP_CONN_CONNECTED,
                                m_conn_state == TCP_CONN_TIMEOUT, g_b_exit, isPassthrough());

    if (outcome.ok) {
        // Match R2C success: CONNECTED_RDWR, not passthrough.
        m_sock_state = TCP_SOCK_CONNECTED_RDWR;
        setPassthrough(false);
        si_tcp_logdbg("+++ CONNECT OK!!!! ++++");
        return 0;
    }

    if (outcome.err) {
        errno = outcome.err;
    }
    m_error_status = errno;
    // Force a terminal m_conn_state if we were woken by g_b_exit while still connecting, so a
    // later connect()/close() sees a coherent failed state (mirrors connect()'s EINTR handling).
    if (m_conn_state == TCP_CONN_CONNECTING) {
        m_conn_state = TCP_CONN_FAILED;
        // R2C tcp_close()s the pcb on this thread. The worker owns the pcb here, so post
        // cancel instead. FAILED is set first under this lock so a late SYN-ACK cannot
        // publish CONNECTED. Passthrough is the OS-connect redirect; close owns CLOSING.
        if (!isPassthrough() && m_state < SOCKINFO_CLOSING && m_entity_context) {
            m_entity_context->add_job(entity_context::job_desc {
                entity_context::JOB_TYPE_SOCK_CONNECT_CANCEL, 0, this, nullptr, 0U, 0U});
        }
    }
    si_tcp_logdbg("Blocking connect error, m_conn_state=%d m_sock_state=%d errno=%d",
                  static_cast<int>(m_conn_state), static_cast<int>(m_sock_state), errno);
    return -1;
}

void sockinfo_tcp::connect_entity_context()
{
    std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);

    // EINTR/cancel can land before this queued job. Do not send SYN after the app was
    // told connect() failed.
    if (m_conn_state != TCP_CONN_CONNECTING || m_state >= SOCKINFO_CLOSING) {
        return;
    }

    if (!prepare_dst_to_send(false)) {
        si_tcp_logdbg("non offloaded socket --> connect only via OS (prepare_dst_to_send failed)");
        setPassthrough();
        // Wake parked blocking connect(); lock already held. Non-blocking: no sleeper.
        m_sock_wakeup_pipe.do_wakeup();
        return;
    }

    if (!attach_as_uc_receiver((role_t)NULL, true)) {
        si_tcp_logdbg("Unable to attach uc receiver, falling back to passthrough.");
        setPassthrough();
        m_sock_wakeup_pipe.do_wakeup(); // Wake the parked blocking connect() (see above).
        return;
    }

    err_t err =
        tcp_connect(&m_pcb, reinterpret_cast<const ip_addr_t *>(&m_connected.get_ip_addr()),
                    ntohs(m_connected.get_in_port()), m_pcb.is_ipv6, sockinfo_tcp::connect_lwip_cb);

    if (err != ERR_OK) {
        /* tcp_connect return != ERR_OK means the SYN was not sent yet. We can fall back to
         * passthrough only in that case: once the SYN was sent, the remote has seen XLIO's initial
         * sequence number and we cannot hand off to the OS from that point. */
        si_tcp_logdbg("Unable to send SYN packet, falling back to passthrough.");

        setPassthrough();
        m_sock_wakeup_pipe.do_wakeup(); // Wake the parked blocking connect() (see above).
        return;
    }

    // Now we should register socket to TCP timer.
    // It is important to register it before wait_for_conn_ready_blocking(),
    // since wait_for_conn_ready_blocking may block on epoll_wait and the timer sends SYN
    // rexmits.
    register_timer();
}

void sockinfo_tcp::cancel_connect_entity_context()
{
    std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);

    if (m_state >= SOCKINFO_CLOSING || isPassthrough() || m_conn_state == TCP_CONN_CONNECTED) {
        return;
    }
    if (m_conn_state != TCP_CONN_CONNECTING && m_conn_state != TCP_CONN_FAILED) {
        return;
    }

    remove_timer();
    const enum tcp_state state = get_tcp_state(&m_pcb);
    if (state == SYN_SENT || state == CLOSED) {
        tcp_close(&m_pcb);
    } else {
        tcp_abort(&m_pcb);
    }
    destructor_helper_tcp();
    m_conn_state = TCP_CONN_FAILED;
    m_sock_wakeup_pipe.do_wakeup();
}

int sockinfo_tcp::bind(const sockaddr *__addr, socklen_t __addrlen)
{
    si_tcp_logfuncall("");

    int ret = 0;

    si_tcp_logdbg("to %s, m_bind_no_port=%d", sockaddr2str(__addr, __addrlen, true).c_str(),
                  m_bind_no_port);

    if (m_sock_state >= TCP_SOCK_BOUND) {
        // print error so we can better track apps not following our assumptions ;)
        si_tcp_logdbg("socket is in wrong state for bind: %d", m_sock_state);
        errno = EINVAL; // EADDRINUSE; //todo or EINVAL for RM BGATE 1545 case 1
        return -1;
    }
    in_port_t in_port = get_sa_port(__addr, __addrlen);

    lock_tcp_con();

    if (m_bind_no_port && handle_bind_no_port(ret, in_port, __addr, __addrlen)) {
        UNLOCK_RET(ret);
    }

    if (INPORT_ANY == in_port && (m_pcb.so_options & SOF_REUSEADDR)) {
        int reuse = 0;
        ret = SYSCALL(setsockopt, m_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        BULLSEYE_EXCLUDE_BLOCK_START
        if (ret) {
            si_tcp_logerr("Failed to disable SO_REUSEADDR option (ret=%d %m), connection will be "
                          "handled by OS",
                          ret);
            passthrough_unlock("socket bound only via OS");
            return ret;
        }
        BULLSEYE_EXCLUDE_BLOCK_END
        ret = SYSCALL(bind, m_fd, __addr, __addrlen);
        reuse = 1;
        int rv = SYSCALL(setsockopt, m_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        BULLSEYE_EXCLUDE_BLOCK_START
        if (rv) {
            si_tcp_logerr("Failed to enable SO_REUSEADDR option (ret=%d %m)", rv);
        }
        BULLSEYE_EXCLUDE_BLOCK_END
        if (ret < 0) {
            passthrough_unlock("socket bound only via OS");
            return ret;
        }
    } else {
        si_tcp_logdbg("OS bind to %s", sockaddr2str(__addr, __addrlen, true).c_str());
        ret = SYSCALL(bind, m_fd, __addr, __addrlen);
    }

#if defined(DEFINED_NGINX) || defined(DEFINED_ENVOY)
    if (g_p_app->type != APP_NONE && g_p_app->get_worker_id() >= 0) {
        // For worker ignore OS bind.
    } else
#endif
    {
        if (ret < 0) {
            UNLOCK_RET(ret);
        }
    }

    sock_addr addr;
    socklen_t addr_len = sizeof(addr);

    BULLSEYE_EXCLUDE_BLOCK_START
    if (SYSCALL(getsockname, m_fd, addr.get_p_sa(), &addr_len)) {
        si_tcp_logerr("get sockname failed");
        UNLOCK_RET(-1);
    }
    BULLSEYE_EXCLUDE_BLOCK_END

    validate_and_convert_mapped_ipv4(addr);

    // TODO: mark socket as accepting both os and offloaded connections
    if (!addr.is_supported()) {
        si_tcp_logdbg("Illegal family %d", addr.get_sa_family());
        errno = EAFNOSUPPORT;
        UNLOCK_RET(-1);
    }
    m_pcb.is_ipv6 = (addr.get_sa_family() == AF_INET6);
    // coverity[copy_assignment_call:FALSE] /*Turn off coverity check for COPY_INSTEAD_OF_MOVE*/
    m_bound = addr;

    if (!m_bound.is_anyaddr() &&
        !g_p_net_device_table_mgr->get_net_device_val(
            ip_addr(m_bound.get_ip_addr(), m_bound.get_sa_family()))) {
        // if socket is not bound to INADDR_ANY and not offloaded socket- only bind OS
        m_sock_state = TCP_SOCK_BOUND;
        passthrough_unlock("socket bound only via OS");
        return 0;
    }

    const ip_address &ip = m_bound.get_ip_addr();
    if (ERR_OK !=
        tcp_bind(&m_pcb, reinterpret_cast<const ip_addr_t *>(&ip), ntohs(m_bound.get_in_port()),
                 m_pcb.is_ipv6)) {
        errno = EINVAL;
        UNLOCK_RET(-1);
    }

    m_sock_state = TCP_SOCK_BOUND;

    si_tcp_logdbg("socket bound");

    if (m_p_socket_stats) {
        m_p_socket_stats->set_bound_if(m_bound);
        m_p_socket_stats->bound_port = m_bound.get_in_port();
    }

    UNLOCK_RET(0);
}

int sockinfo_tcp::prepareListen()
{
    std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);
    transport_t target_family;
    sock_addr addr;
    socklen_t addr_len;
    si_tcp_logfuncall("");

    if (m_sock_offload == TCP_SOCK_PASSTHROUGH) {
        return 1; // passthrough
    }

    if (unlikely(is_incoming())) {
        errno = EINVAL;
        return -1;
    }

    if (m_sock_state == TCP_SOCK_LISTEN_READY || is_server()) {
        return 0;
    }

    addr.set_sa_family(m_family);
    addr_len = addr.get_socklen();
    if (m_sock_state != TCP_SOCK_BOUND) {
        /* It is legal application behavior, listen was called without bind,
         * therefore need to call for bind() to get a random port from the OS
         */
        si_tcp_logdbg("listen was called without bind - calling for bind");

        if (bind(addr.get_p_sa(), addr_len) < 0) {
            si_tcp_logdbg("bind failed");
            return 1;
        }
    }

    getsockname(addr.get_p_sa(), &addr_len);
    validate_and_convert_mapped_ipv4(addr);

    target_family =
        __xlio_match_tcp_server(TRANS_XLIO, safe_mce_sys().app_id, addr.get_p_sa(), addr_len);
    si_tcp_logdbg("TRANSPORT: %s, sock state = %d", __xlio_get_transport_str(target_family),
                  get_tcp_state(&m_pcb));

    if (target_family == TRANS_OS || m_sock_offload == TCP_SOCK_PASSTHROUGH) {
        setPassthrough();
        m_sock_state = TCP_SOCK_ACCEPT_READY;
    } else {
        // Envoy can defer rule installation to a worker after listen has returned. Complete
        // discovery here so the caller receives a scan error before either TCP stack listens.
        if (m_family == AF_INET && supports_tcp_registration(m_bound.get_sa_family()) &&
            refresh_ip_transparent() && m_so_bindtodevice_ip.is_anyaddr() &&
            l4_rx_device_selection::prepare() < 0) {
            return -1;
        }
        setPassthrough(false);
        m_sock_state = TCP_SOCK_LISTEN_READY;
    }

    return isPassthrough() ? 1 : 0;
}

#if defined(DEFINED_ENVOY)
int sockinfo_tcp::prepare_duplicated_listen(int fd)
{
    // Envoy may call listen first on a duplicate which has no XLIO socket object yet. Read
    // this fd directly: the original fd could already belong to an unrelated socket.
    sockaddr_in bound = {};
    socklen_t length = sizeof(bound);
    if (SYSCALL(getsockname, fd, reinterpret_cast<sockaddr *>(&bound), &length) < 0 ||
        !supports_tcp_registration(bound.sin_family)) {
        return 0;
    }
    int value = 0;
    length = sizeof(value);
    if (SYSCALL(getsockopt, fd, SOL_SOCKET, SO_PROTOCOL, &value, &length) < 0 ||
        value != IPPROTO_TCP ||
        SYSCALL(getsockopt, fd, IPPROTO_IP, IP_TRANSPARENT, &value, &length) < 0 || !value) {
        return 0;
    }
    char device[IFNAMSIZ] = {};
    length = sizeof(device);
    if (SYSCALL(getsockopt, fd, SOL_SOCKET, SO_BINDTODEVICE, device, &length) < 0 || device[0] ||
        (bound.sin_addr.s_addr &&
         !g_p_net_device_table_mgr->get_net_device_val(ip_addr(bound.sin_addr))) ||
        __xlio_match_tcp_server(TRANS_XLIO, safe_mce_sys().app_id,
                                reinterpret_cast<sockaddr *>(&bound), sizeof(bound)) == TRANS_OS) {
        return 0;
    }
    return l4_rx_device_selection::prepare();
}
#endif

bool sockinfo_tcp::refresh_ip_transparent()
{
    // An untracked dup can change this kernel option on the same open file description.
    if (is_shadow_socket_present()) {
        int saved_errno = errno;
        int enabled = 0;
        socklen_t len = sizeof(enabled);
        const int rc = SYSCALL(getsockopt, m_fd, IPPROTO_IP, IP_TRANSPARENT, &enabled, &len);
        errno = saved_errno;
        if (rc < 0) {
            return false;
        }
        m_ip_transparent.store(enabled != 0, std::memory_order_relaxed);
    }
    return is_ip_transparent();
}

bool sockinfo_tcp::supports_tcp_registration(sa_family_t family)
{
#if defined(DEFINED_NGINX)
    if (safe_mce_sys().app.type == APP_NGINX) {
        return false;
    }
#endif
    return safe_mce_sys().m_tcp_transparent_enable && family == AF_INET &&
        !safe_mce_sys().tcp_2t_rules && !safe_mce_sys().worker_threads;
}

bool sockinfo_tcp::attach_tcp_listen_rules(bool ip_transparent)
{
    // Use flow-based attachment when this listener cannot use registrations. Also use it
    // for an ordinary listener whose RX ring can migrate. Migration recreates each flow
    // on the new ring from its tuple. An eligible transparent listener uses registrations
    // even when migration is configured. This pins the listener and its children to their
    // respective ingress rings.
    if (!supports_tcp_registration(m_bound.get_sa_family()) ||
        (!ip_transparent && m_ring_alloc_logic_rx.is_logic_support_migration())) {
        return attach_as_uc_receiver(ROLE_TCP_SERVER);
    }

    const bool bound_device = !m_so_bindtodevice_ip.is_anyaddr();
    local_ip_list_t addresses;
    const auto bound_ip = m_bound.get_ip_addr().get_in_addr();
    l4_rx_device_selection targets_for_bind;
    std::set<std::string> devices;
    try {
        g_p_net_device_table_mgr->get_ip_list(addresses, AF_INET);
        if (ip_transparent && !bound_device) {
            targets_for_bind.select(m_bound);
        }
    } catch (const std::bad_alloc &) {
        return false;
    }
    std::map<ring_slave *, std::vector<l4_rx_interface>> targets;
    std::vector<ip_addr> reservations;
    bool additional_ok = true;
    bool local_ok = true;
    bool legacy_local = false;
    try {
        reservations.reserve(addresses.size());
        for (const auto &item : addresses) {
            const auto &local = item.get().local_addr;
            const ip_addr address(local, AF_INET);
            auto *dev = g_p_net_device_table_mgr->get_net_device_val(address);
            if (!dev) {
                continue;
            }
            const std::string name = dev->get_ifname();
            sock_addr endpoint(AF_INET, &local, m_bound.get_in_port());
            const bool eligible =
                find_target_family(ROLE_TCP_SERVER, endpoint.get_p_sa()) == TRANS_XLIO;
            const bool ordinary = eligible &&
                (bound_device ? local == m_so_bindtodevice_ip
                              : (!bound_ip || local == m_bound.get_ip_addr()));
            if (!ordinary) {
                continue;
            }
            const bool extra = !devices.count(name) && targets_for_bind.includes(name);
            auto *resources = create_nd_resources(address);
            if (!resources) {
                local_ok = false;
                additional_ok &= !extra;
                continue;
            }
            reservations.push_back(address);
            auto *slave = dynamic_cast<ring_simple *>(resources->p_ring);
            if (!slave) {
                legacy_local = true;
                additional_ok &= !extra;
                continue;
            }
            if (extra) {
                devices.insert(name);
            }
            targets[slave].push_back({local, name, extra});
        }
    } catch (const std::bad_alloc &) {
        local_ok = false;
        additional_ok = false;
    }
    additional_ok &= targets_for_bind.covered_by(devices);

    std::vector<flow_tuple_with_local_if> installed;
    if (local_ok && !legacy_local) {
        for (auto &t : targets) {
            if (!additional_ok) {
                for (auto &iface : t.second) {
                    iface.m_bind_additional = false;
                }
            }
            std::vector<flow_tuple_with_local_if> attached;
            unlock_rx_q();
            bool ok = t.first->attach_tcp_listener(this, m_bound, t.second, ip_transparent,
                                                   local_ok, attached);
            lock_rx_q();
            bool can_record = true;
            try {
                installed.reserve(installed.size() + attached.size());
            } catch (const std::bad_alloc &) {
                can_record = false;
            }
            for (auto &flow : attached) {
                ip_addr address(flow.get_local_if(), AF_INET);

                // The temporary reservation ensures that this reference uses the same ring.
                auto *resources = can_record ? create_nd_resources(address) : nullptr;
                bool recorded = false;
                if (resources && resources->p_ring == t.first) {
                    try {
                        recorded = m_rx_flow_map.emplace(flow, t.first).second;
                    } catch (const std::bad_alloc &) {
                        // Withdraw the ring registration before releasing the reservation.
                    }
                }
                if (recorded) {
                    installed.push_back(flow);
                } else {
                    unlock_rx_q();
                    t.first->detach_flow(flow, this, nullptr);
                    lock_rx_q();
                    if (resources) {
                        destroy_nd_resources(address);
                    }
                    if (!flow.get_dst_ip().is_anyaddr()) {
                        local_ok = false;
                    }
                    ok = false;
                }
            }
            additional_ok &= ok;
        }
    }
    for (const auto &address : reservations) {
        destroy_nd_resources(address);
    }
    if (legacy_local) {
        if (targets_for_bind.has_additional_rules()) {
            l4_rx_device_selection::report_failure(m_fd, true);
        }
        return attach_as_uc_receiver(ROLE_TCP_SERVER);
    }
    // A failed transparent-bind-plan rule withdraws every additional registration from this listen
    // call, including registrations on earlier rings. Keep its successful local binds.
    if (!local_ok || !additional_ok) {
        for (auto &flow : installed) {
            if (!local_ok || flow.get_dst_ip().is_anyaddr()) {
                detach_receiver(flow);
            }
        }
    }
    if (!additional_ok) {
        l4_rx_device_selection::report_failure(m_fd);
    }
    if (local_ok && !m_rx_flow_map.empty()) {
        m_ring_alloc_logic_rx.pin_ingress_ring();
    }
    return local_ok;
}

bool sockinfo_tcp::attach_tcp_pending(const tcp_syn_admission &admission)
{
    flow_tuple_with_local_if flow(m_bound.get_ip_addr(), m_bound.get_in_port(),
                                  m_connected.get_ip_addr(), m_connected.get_in_port(), PROTO_TCP,
                                  AF_INET, admission.m_local_if);
    ip_addr local(admission.m_local_if, AF_INET);
    auto *resources =
        create_nd_resources(local, admission.m_listener->m_ring_alloc_logic_rx.get_key());
    if (!resources) {
        admission.log_pending_attach_failure(flow, get_fd(), "device-reservation-failed");
        return false;
    }
    bool inserted = false;
    if (resources->p_ring == admission.m_ring) {
        try {
            inserted = m_rx_flow_map.emplace(flow, admission.m_ring).second;
            if (!inserted) {
                admission.log_pending_attach_failure(flow, get_fd(), "socket-flow-exists");
            }
        } catch (const std::bad_alloc &) {
            admission.log_pending_attach_failure(flow, get_fd(), "socket-flow-map-allocation");
        }
    } else {
        admission.log_pending_attach_failure(flow, get_fd(), "receive-ring-mismatch",
                                             resources->p_ring);
    }
    if (inserted) {
        unlock_rx_q();
        bool ok = admission.m_ring->attach_tcp_pending(flow, this, admission);
        lock_rx_q();
        if (ok) {
            m_ring_alloc_logic_rx.pin_ingress_ring();
            return true;
        }
        m_rx_flow_map.erase(flow);
    }
    destroy_nd_resources(local);
    return false;
}

bool sockinfo_tcp::promote_tcp_child(bool &found)
{
    found = !m_rx_flow_map.empty();
    if (!found) {
        return false;
    }
    const auto &entry = *m_rx_flow_map.begin();
    auto *slave = dynamic_cast<ring_slave *>(entry.second);
    if (!slave) {
        return false;
    }
    flow_tuple flow = entry.first;
    unlock_rx_q();
    bool ok = slave->promote_tcp_child(flow, this);
    lock_rx_q();
    return ok;
}

int sockinfo_tcp::listen(int backlog)
{
    si_tcp_logfuncall("");

    int orig_backlog = backlog;

    /* Linux manual doesn't describe negative backlog value, however, kernel implementation treats
     * it as the maximum allowed backlog.
     * A backlog argument of 0 may allow the socket to accept connections, in which case the length
     * of the listen queue may be set to an implementation-defined minimum value.
     * Note: backlog behavior depends on safe_mce_sys().tcp_ctl_thread status.
     */
    if (backlog < 0) {
        backlog = safe_mce_sys().sysctl_reader.get_listen_maxconn();
        si_tcp_logdbg("changing listen backlog=%d to the maximum=%d", orig_backlog, backlog);
    } else if (backlog == 0) {
        backlog = 1;
        si_tcp_logdbg("changing listen backlog=%d to the minimum=%d", orig_backlog, backlog);
    } else {
        if (backlog >= 5 && backlog < 128) {
            backlog = 10 + 2 * backlog; // TODO: this place is not clear
        }
        /* If an application calls listen() with a backlog value larger than net.core.somaxconn,
         * then the backlog for that listener will be silently truncated to the somaxconn value.
         */
        if (backlog > safe_mce_sys().sysctl_reader.get_listen_maxconn()) {
            backlog = safe_mce_sys().sysctl_reader.get_listen_maxconn();
            si_tcp_logdbg("truncating listen backlog=%d to the maximun=%d", orig_backlog, backlog);
        }
    }
    lock_tcp_con();
    if (m_state == SOCKINFO_OPENED &&
        m_listener_phase.load(std::memory_order_relaxed) == listener_phase::installing) {
        std::unique_lock<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock, std::adopt_lock);
        ++m_listen_waiters;
        listen_install_completed().wait(lock, [this] {
            return m_listener_phase.load(std::memory_order_relaxed) != listener_phase::installing;
        });
        if (--m_listen_waiters == 0 && m_state == SOCKINFO_CLOSING) {
            listen_install_completed().notify_all();
        }
        lock.release();
    }
    if (m_state != SOCKINFO_OPENED) {
        errno = EBADF;
        unlock_tcp_con();
        return -1;
    }

    if (isPassthrough()) {
        const int rc = SYSCALL(listen, m_fd, orig_backlog);
        unlock_tcp_con();
        return rc;
    }
    if (is_server()) {
        // if listen is called again - only update the backlog
        // TODO: check if need to drop item in existing queues
        m_backlog = backlog;
        unlock_tcp_con();
        return 0;
    }
    if (m_sock_state != TCP_SOCK_LISTEN_READY) {
        // print error so we can better track bugs in XLIO)
        si_tcp_logerr("socket is in wrong state for listen: %d", m_sock_state);
        errno = EINVAL;
        unlock_tcp_con();
        return -1;
    }

    m_backlog = backlog;
    m_ready_conn_cnt = 0;

    if (get_tcp_state(&m_pcb) != LISTEN) {

        // Now we know that it is listen socket so we have to treat m_pcb as listen pcb
        // and update the relevant fields of tcp_listen_pcb.
        struct tcp_pcb tmp_pcb;
        memcpy(&tmp_pcb, &m_pcb, sizeof(struct tcp_pcb));
        tcp_listen(&m_pcb, &tmp_pcb);
    }

    m_sock_state = TCP_SOCK_ACCEPT_READY;

    tcp_accept(&m_pcb, sockinfo_tcp::accept_lwip_cb);
    tcp_syn_handled(&m_pcb, sockinfo_tcp::syn_received_lwip_cb);
    tcp_clone_conn(&m_pcb, sockinfo_tcp::clone_conn_cb);
    tcp_accepted_pcb(&m_pcb, sockinfo_tcp::accepted_pcb_cb);

    m_listener_phase.store(listener_phase::installing, std::memory_order_relaxed);
    int rc = install_listen_rules(orig_backlog);
    const bool closing = m_state != SOCKINFO_OPENED;
    const bool active =
        !closing && rc == 0 && !isPassthrough() && m_sock_state == TCP_SOCK_ACCEPT_READY;
    m_listener_phase.store(active ? listener_phase::ready : listener_phase::inactive,
                           std::memory_order_release);
    if (closing || m_listen_waiters) {
        listen_install_completed().notify_all();
    }
    if (closing) {
        errno = EBADF;
        rc = -1;
    }
    unlock_tcp_con();
    return rc;
}

// Called with the connection lock. Keep it held on return so phase publication and close serialize.
int sockinfo_tcp::install_listen_rules(int orig_backlog)
{
    bool success = false;
    if (should_use_threads_mode()) {
        create_listen_context();
        start_sockinfo_tcp_listen_objects();
        success = wait_for_listen_rss_children_ready();
    } else {
        success = attach_tcp_listen_rules(m_family == AF_INET && is_ip_transparent());
    }

    if (m_state != SOCKINFO_OPENED) {
        errno = EBADF;
        return -1;
    }
    if (!success) {
        shutdown_rx();
        setPassthrough();
        return SYSCALL(listen, m_fd, orig_backlog);
    }

    // Calling to orig_listen() by default to monitor connection requests for not offloaded
    // sockets
    if (SYSCALL(listen, m_fd, orig_backlog)) {
        const int listen_errno = errno;
        if (should_use_threads_mode()) {
            // The RSS children own the receive rules. Close them on their workers and
            // discard this attempt's child list before the application can retry listen().
            g_p_fd_collection->handle_listen_socket_close_worker_threads_mode(this);
            destroy_listen_context();
        } else {
            shutdown_rx();
        }
        m_sock_state = TCP_SOCK_LISTEN_READY;
        si_tcp_logdbg("orig_listen failed");
        errno = listen_errno;
        return -1;
    }

    if (m_rx_epfd != -1) {
        // Add the user's orig fd to the rx epfd handle
        epoll_event ev = {0, {nullptr}};
        ev.events = EPOLLIN;
        ev.data.fd = m_fd;
        int ret = SYSCALL(epoll_ctl, m_rx_epfd, EPOLL_CTL_ADD, ev.data.fd, &ev);
        if (unlikely(ret)) {
            if (errno == EEXIST) {
                si_tcp_logdbg("failed to add user's fd to internal epfd errno=%d (%m)", errno);
            } else {
                si_tcp_logerr("failed to add user's fd to internal epfd errno=%d (%m)", errno);
                destructor_helper_tcp();
                setPassthrough();
                return 0;
            }
        }
    }

    return 0;
}

int sockinfo_tcp::rx_verify_available_data()
{
    int poll_count = 0;

    int ret = 0;
    if (!m_entity_context) {
        // Poll CQ to verify the latest amount of ready bytes for R2C mode
        ret = rx_wait_helper(poll_count, false);
    }

    if (ret >= 0 || errno == EAGAIN) {
        errno = 0;
        ret = m_rx_ready_byte_count;
    }

    return ret;
}

// Entered with accept_helper's listen lock held.
int sockinfo_tcp::accept_wait_threads_mode(loops_timer &accept_timeout)
{
    const int timeout_ms = accept_timeout.time_left_msec();

    tcp_con_lock_adapter lock_adapter(*this);
    blocking_wait_sock_waiter waiter(m_sock_wakeup_pipe, m_rx_epfd, m_fd);

    // Child enqueue is not parent m_ready_conn_cnt until harvest. Save errno (harvest sets EAGAIN).
    const blocking_wait::result r = blocking_wait::wait_until(
        lock_adapter, waiter,
        [this, &waiter]() {
            if (m_sock_state != TCP_SOCK_ACCEPT_READY || m_ready_conn_cnt > 0) {
                return true;
            }
            // Give the kernel listener priority during normal operation.
            // On shutdown, check the child queues before ending the wait.
            if (waiter.was_woken_by_watched_fd() && !g_b_exit) {
                return true;
            }
            const int saved_errno = errno;
            harvest_sockinfo_tcp_listen_objects();
            errno = saved_errno;
            return m_ready_conn_cnt > 0 || g_b_exit;
        },
        timeout_ms);

    const accept_wait_outcome outcome = map_accept_wait_result(
        r, m_ready_conn_cnt > 0, g_b_exit, m_sock_state != TCP_SOCK_ACCEPT_READY);
    if (outcome.err) {
        errno = outcome.err;
    }
    return outcome.ok ? 0 : -1;
}

int sockinfo_tcp::accept_helper(struct sockaddr *__addr, socklen_t *__addrlen,
                                int __flags /* = 0 */)
{
    sockinfo_tcp *ns;
    // todo do one CQ poll and go to sleep even if infinite polling was set
    int poll_count = safe_mce_sys().rx_poll_num; // do one poll and go to sleep (if blocking)
    int ret;

    si_tcp_logfuncall("");

    // if in os pathrough just redirect to os
    if (m_sock_offload == TCP_SOCK_PASSTHROUGH) {
        si_tcp_logdbg("passthrough - go to OS accept()");
        if (__flags) {
            return SYSCALL(accept4, m_fd, __addr, __addrlen, __flags);
        } else {
            return SYSCALL(accept, m_fd, __addr, __addrlen);
        }
    }

    si_tcp_logdbg("socket accept, __addr = %p, __addrlen = %p, *__addrlen = %d", __addr, __addrlen,
                  __addrlen ? *__addrlen : 0);

    if (!is_server()) {
        // print error so we can better track apps not following our assumptions ;)
        si_tcp_logdbg("socket is in wrong state for accept: %d", m_sock_state);
        errno = EINVAL;
        return -1;
    }

    loops_timer accept_timeout(m_loops_timer.get_timeout_msec());
    lock_tcp_con();

    si_tcp_logdbg("sock state = %d", get_tcp_state(&m_pcb));
    while (m_ready_conn_cnt == 0 && !g_b_exit) {
        if (m_sock_state != TCP_SOCK_ACCEPT_READY) {
            unlock_tcp_con();
            errno = EINVAL;
            return -1;
        }

        // todo instead of doing blind poll, check if waken-up by OS fd in rx_wait
        //
        // Always try OS accept()

        // Poll OS socket for pending connection
        // smart bit to switch between the two
        pollfd os_fd[1];
        os_fd[0].fd = m_fd;
        os_fd[0].events = POLLIN;
        ret = SYSCALL(poll, os_fd, 1, 0); // Zero timeout - just poll and return quickly
        if (unlikely(ret == -1)) {
            IF_STATS(m_p_socket_stats->counters.n_rx_os_errors++);
            si_tcp_logdbg("SYSCALL(poll) returned with error (errno=%d %m)", errno);
            unlock_tcp_con();
            return -1;
        }
        if (ret == 1) {
            si_tcp_logdbg("SYSCALL(poll) returned with packet");
            unlock_tcp_con();
            if (__flags) {
                return SYSCALL(accept4, m_fd, __addr, __addrlen, __flags);
            } else {
                return SYSCALL(accept, m_fd, __addr, __addrlen);
            }
        }

        // Worker-threads: do not ring-poll. Non-blocking: harvest once (EAGAIN if empty).
        // Blocking: park; harvest lives in accept_wait_threads_mode()'s pred.
        // R2C keeps rx_wait().
        int tmp_ret;
        if (should_use_threads_mode()) {
            tmp_ret = m_b_blocking ? accept_wait_threads_mode(accept_timeout)
                                   : harvest_sockinfo_tcp_listen_objects();
        } else {
            tmp_ret = rx_wait(poll_count, m_b_blocking);
        }
        if (tmp_ret < 0) {
            si_tcp_logdbg("interrupted accept");
            unlock_tcp_con();
            return -1;
        }
    }
    // In threads mode, readiness may still reside on an RSS child when exit skips the loop.
    if (g_b_exit && m_ready_conn_cnt == 0 && should_use_threads_mode() &&
        m_sock_state == TCP_SOCK_ACCEPT_READY) {
        const int saved_errno = errno;
        harvest_sockinfo_tcp_listen_objects();
        errno = saved_errno;
    }
    if (g_b_exit && m_ready_conn_cnt == 0) {
        si_tcp_logdbg("interrupted accept");
        unlock_tcp_con();
        errno = EINTR;
        return -1;
    }

    si_tcp_logdbg("sock state = %d", get_tcp_state(&m_pcb));
    si_tcp_logdbg("socket accept - has some!!!");
    ns = m_accepted_conns.get_and_pop_front();
    BULLSEYE_EXCLUDE_BLOCK_START
    if (!ns) {
        si_tcp_logpanic("no socket in accepted queue!!! ready count = %d", m_ready_conn_cnt);
    }
    BULLSEYE_EXCLUDE_BLOCK_END

    // coverity[overflow_const:FALSE] /*Turn off coverity check for overflow
    m_ready_conn_cnt--;
    IF_STATS(m_p_socket_stats->listen_counters.n_conn_backlog--);

    should_use_threads_mode() ? assert(m_syn_received.empty()) : remove_received_syn_socket(ns);

    unlock_tcp_con();

    ns->lock_tcp_con();

    if (__addr && __addrlen) {
        if ((ret = ns->getpeername(__addr, __addrlen)) < 0) {
            int errno_tmp = errno;
            ns->unlock_tcp_con();
            close(ns->get_fd());
            errno = errno_tmp;

            /* According accept() man description ECONNABORTED is expected
             * error value in case connection was aborted.
             */
            switch (errno) {
            case ENOTCONN:
                /* accept() expected result
                 * If connection was established in background and client
                 * closed connection forcibly (using RST)
                 */
                errno = ECONNABORTED;
                break;
            default:
                break;
            }

            IF_STATS(m_p_socket_stats->listen_counters.n_conn_dropped++);
            return ret;
        }
    }

    IF_STATS(m_p_socket_stats->listen_counters.n_conn_accepted++);
    if (ns->m_p_socket_stats) {
        ns->m_p_socket_stats->set_connected_ip(ns->m_connected);
        ns->m_p_socket_stats->connected_port = ns->m_connected.get_in_port();
        ns->m_p_socket_stats->set_bound_if(ns->m_bound);
        ns->m_p_socket_stats->bound_port = ns->m_bound.get_in_port();
    }

    if (__flags & SOCK_NONBLOCK) {
        ns->fcntl(F_SETFL, O_NONBLOCK);
    }
    if (__flags & SOCK_CLOEXEC) {
        ns->fcntl(F_SETFD, FD_CLOEXEC);
    }

    ns->unlock_tcp_con();

    si_tcp_logdbg("CONN ACCEPTED: TCP PCB FLAGS: acceptor:0x%x newsock: fd=%d 0x%x new state: %d",
                  m_pcb.flags, ns->m_fd, ns->m_pcb.flags, get_tcp_state(&ns->m_pcb));
    return ns->m_fd;
}

int sockinfo_tcp::accept(struct sockaddr *__addr, socklen_t *__addrlen)
{
    si_tcp_logfuncall("");

    return accept_helper(__addr, __addrlen);
}

int sockinfo_tcp::accept4(struct sockaddr *__addr, socklen_t *__addrlen, int __flags)
{
    si_tcp_logfuncall("");
    si_tcp_logdbg("socket accept4, flags=%d", __flags);

    return accept_helper(__addr, __addrlen, __flags);
}

sockinfo_tcp *sockinfo_tcp::accept_clone()
{
    sockinfo_tcp *si;
    int fd;

    // Clone is always called first when a SYN packet received by a listen socket.
    IF_STATS(m_p_socket_stats->listen_counters.n_rx_syn++);

    // Create the socket object. We skip shadow sockets for incoming connections.
    fd = socket_internal(m_family, SOCK_STREAM, 0, false, false);
    if (fd < 0) {
        IF_STATS(m_p_socket_stats->listen_counters.n_conn_dropped++);
        return nullptr;
    }

    si = dynamic_cast<sockinfo_tcp *>(fd_collection_get_sockfd(fd));
    if (!si) {
        si_tcp_logwarn("Can not get accept socket from FD collection");
        XLIO_CALL(close, fd);
        return nullptr;
    }

    if (is_xlio_socket()) {
        struct xlio_socket_attr attr = {
            .flags = 0, /* unused */
            .domain = (int)m_family,
            .group = reinterpret_cast<xlio_poll_group_t>(m_p_group),
            .userdata_sq = 0,
        };
        si->set_xlio_socket(&attr);
        m_p_group->add_socket(si);
    }

    // This method is called from a flow which assumes that the socket is locked
    // (tcp_listen_input, L3_level_tcp_input).
    // Since we created a new socket and we are about to add it to the timers,
    // we need to make sure it is also locked for further processing.
    si->lock_tcp_con();

    si->m_parent = this;
    si->m_b_incoming = true;
    si->m_ip_transparent.store(m_ip_transparent.load(std::memory_order_relaxed),
                               std::memory_order_relaxed);

    si->m_sock_state = TCP_SOCK_BOUND;
    si->setPassthrough(false);

    // Inherit parent ring allocation logic
    if (si->m_ring_alloc_log_rx != m_ring_alloc_log_rx) {
        si->set_ring_logic_rx(m_ring_alloc_log_rx);
    }
    if (si->m_ring_alloc_log_tx != m_ring_alloc_log_tx) {
        si->set_ring_logic_tx(m_ring_alloc_log_tx);
    }

    // listen flow for incoming socket
    if (m_entity_context) {
        si->set_entity_context(m_entity_context);
        // CAUTION: add_incoming_socket() modifies the entity_context socket list which may cause
        // iterator invalidation if the list is being traversed concurrently. Currently it is
        // safe because the list is accessed solely by the xlio thread.
        m_entity_context->add_incoming_socket(si);
    }
    return si;
}

bool sockinfo_tcp::create_listen_rss_children()
{
    assert(m_listen_ctx->listen_rss_children_empty());

    size_t num_threads = safe_mce_sys().worker_threads;

    for (size_t i = 0; i < num_threads; ++i) {
        // Create sockinfo_tcp object with fake fd (RSS child doesn't need shadow socket)
        sockinfo_tcp *rss_child = new sockinfo_tcp(SOCKET_FAKE_FD, m_family);
        if (!rss_child) {
            si_tcp_logwarn("Cannot create listen rss_child sockinfo %zu", i);
            return false;
        }

        rss_child->lock_tcp_con();

        // Create listen context for rss_child if it doesn't exist
        rss_child->create_listen_context();
        rss_child->m_listen_ctx->set_parent_listen_socket(this);
        rss_child->setPassthrough(false);

        // Copy member variables that were updated during socket lifecycle
        // (create → bind → prepareListen → listen)
        rss_child->m_family = m_family;
        rss_child->m_protocol = m_protocol;
        // A zero backlog drops every SYN, so a backlog below the worker count still gets 1.
        rss_child->m_backlog = std::max(1, m_backlog / (int)num_threads);
        rss_child->m_bound = m_bound;
        rss_child->m_reuseaddr = m_reuseaddr; // SO_REUSEADDR - affects binding
        rss_child->m_reuseport = m_reuseport; // SO_REUSEPORT - affects port sharing
        rss_child->m_is_ipv6only = m_is_ipv6only; // IPV6_V6ONLY - affects IPv6 behavior
        rss_child->m_bind_no_port = m_bind_no_port; // Special binding mode
        rss_child->m_so_bindtodevice_ip = m_so_bindtodevice_ip; // SO_BINDTODEVICE
        rss_child->m_sock_offload = m_sock_offload; // From prepareListen/setPassthrough
        rss_child->m_b_blocking = m_b_blocking; // Blocking mode for accept() calls

        // Bind to same address as parent using already-copied m_bound - do tcp_bind
        const ip_address &ip = m_bound.get_ip_addr();
        if (ERR_OK !=
            tcp_bind(&rss_child->m_pcb, reinterpret_cast<const ip_addr_t *>(&ip),
                     ntohs(m_bound.get_in_port()), rss_child->m_pcb.is_ipv6)) {
            si_tcp_logwarn("tcp_bind failed for listen rss_child %zu", i);
            rss_child->unlock_tcp_con();
            return false;
        }
        if (rss_child->m_p_socket_stats) {
            rss_child->m_p_socket_stats->set_bound_if(rss_child->m_bound);
            rss_child->m_p_socket_stats->bound_port = rss_child->m_bound.get_in_port();
        }
        rss_child->m_sock_state = TCP_SOCK_BOUND;

        // Set up as listen socket - do tcp_listen
        if (get_tcp_state(&rss_child->m_pcb) != LISTEN) {
            struct tcp_pcb tmp_pcb;
            memcpy(&tmp_pcb, &rss_child->m_pcb, sizeof(struct tcp_pcb));
            tcp_listen(&rss_child->m_pcb, &tmp_pcb);
        }

        rss_child->m_sock_state = TCP_SOCK_ACCEPT_READY;

        // Set up TCP callbacks - accept, syn_handled, clone_conn, accepted_pcb
        tcp_accept(&rss_child->m_pcb, sockinfo_tcp::accept_lwip_cb);
        tcp_syn_handled(&rss_child->m_pcb, sockinfo_tcp::syn_received_lwip_cb);
        tcp_clone_conn(&rss_child->m_pcb, sockinfo_tcp::clone_conn_cb);
        tcp_accepted_pcb(&rss_child->m_pcb, sockinfo_tcp::accepted_pcb_cb);

        rss_child->unlock_tcp_con();

        m_listen_ctx->add_listen_rss_child(rss_child);
        si_tcp_logdbg("Created listen rss_child %zu (p: %p)", i, rss_child);
    }
    return true;
}

void sockinfo_tcp::start_sockinfo_tcp_listen_objects()
{
    si_tcp_logfunc("");

    if (!create_listen_rss_children()) {
        si_tcp_logerr(
            "Failed to create listen socket rss_children for entity context distribution");
        return;
    }
    entity_context_manager::instance()->distribute_listen_socket(this);
}

bool sockinfo_tcp::wait_for_listen_rss_children_ready()
{
    // Use condition_variable for efficient waiting instead of busy-wait loop
    m_listen_ctx->wait_for_rss_children_ready();

    if (m_listen_ctx->get_error_counter() > 0) {
        si_tcp_logerr("Failed to attach uc receiver for listen socket rss_children (%u errors)",
                      m_listen_ctx->get_error_counter());
        return false;
    }

    si_tcp_logdbg("All %zu listen socket rss_children successfully attached as uc receivers",
                  m_listen_ctx->get_listen_rss_children_size());
    return true;
}

void sockinfo_tcp::accept_connection_xlio_socket(sockinfo_tcp *new_sock)
{
    remove_received_syn_socket(new_sock);
    new_sock->set_xlio_app_callbacks_allowed();
    m_p_group->m_socket_accept_cb(reinterpret_cast<xlio_socket_t>(new_sock),
                                  reinterpret_cast<xlio_socket_t>(this), m_xlio_socket_userdata);
}

void sockinfo_tcp::remove_received_syn_socket(sockinfo_tcp *accepted)
{
    class flow_tuple key;
    sockinfo_tcp::create_flow_tuple_key_from_pcb(key, &(accepted->m_pcb));

    // The PCB should be removed from the listen socket list of awaiting PCBs.
    auto found = m_syn_received.find(key);
    if (found != m_syn_received.end() && found->second == &accepted->m_pcb) {
        m_syn_received.erase(found);
    } else {
        si_tcp_logwarn("Unable to find the established pcb in m_syn_received");
    }
}

err_t sockinfo_tcp::accept_lwip_cb(void *arg, struct tcp_pcb *child_pcb, err_t err)
{
    sockinfo_tcp *conn = (sockinfo_tcp *)(arg);
    sockinfo_tcp *new_sock;
    bool conn_nagle_disabled;

    if (!conn || !child_pcb) {
        return ERR_VAL;
    }

    __log_dbg("initial state=%x", get_tcp_state(&conn->m_pcb));
    __log_dbg("accept cb: arg=%p, new pcb=%p err=%d", arg, child_pcb, err);
    if (err != ERR_OK) {
        vlog_printf(VLOG_ERROR, "%s:%d: accept cb failed\n", __func__, __LINE__);
        return err;
    }
    if (conn->m_sock_state != TCP_SOCK_ACCEPT_READY) {
        __log_dbg("socket is not accept ready!");
        return ERR_RST;
    }
    // make new socket
    __log_dbg("new stateb4clone=%x", get_tcp_state(child_pcb));
    new_sock = (sockinfo_tcp *)child_pcb->my_container;

    if (!new_sock) {
        vlog_printf(VLOG_ERROR, "%s:%d: failed to clone socket\n", __func__, __LINE__);
        return ERR_RST;
    }

    tcp_ip_output(&new_sock->m_pcb, sockinfo_tcp::ip_output);
    tcp_arg(&new_sock->m_pcb, new_sock);

    if (new_sock->is_xlio_socket()) {
        tcp_recv(&new_sock->m_pcb, sockinfo_tcp::rx_lwip_cb_xlio_socket);
    } else if (new_sock->m_entity_context) {
        tcp_recv(&new_sock->m_pcb, sockinfo_tcp::rx_lwip_cb_entity_context);
    } else {
        tcp_recv(&new_sock->m_pcb, sockinfo_tcp::rx_lwip_cb);
    }

    if (new_sock->is_xlio_socket()) {
        tcp_err(&new_sock->m_pcb, sockinfo_tcp::err_lwip_cb_xlio_socket);
    } else {
        tcp_err(&new_sock->m_pcb, sockinfo_tcp::err_lwip_cb);
    }

    ASSERT_LOCKED(new_sock->m_tcp_con_lock);

    new_sock->m_sock_state = TCP_SOCK_CONNECTED_RDWR;

    __log_dbg("listen(fd=%d) state=%x: new sock(fd=%d) state=%x", conn->m_fd,
              get_tcp_state(&conn->m_pcb), new_sock->m_fd, get_tcp_state(&new_sock->m_pcb));

    /* Configure Nagle algorithm settings as they were set at the parent socket.
       This can happened if XLIO_TCP_NAGLE flag was set, but we disabled it for the parent
       socket.
     */
    if ((conn_nagle_disabled = tcp_nagle_disabled(&conn->m_pcb)) !=
        tcp_nagle_disabled(&new_sock->m_pcb)) {
        conn_nagle_disabled ? tcp_nagle_disable(&new_sock->m_pcb)
                            : tcp_nagle_enable(&new_sock->m_pcb);
    }

    if (new_sock->m_conn_state == TCP_CONN_INIT) {
        // in case m_conn_state is not in one of the error states
        new_sock->m_conn_state = TCP_CONN_CONNECTED;
    }

    if (!new_sock->m_b_attached) {
        bool managed = false;
        bool attached = new_sock->promote_tcp_child(managed);
        if (!managed) {
            attached = new_sock->attach_as_uc_receiver(role_t(NULL), true);
        }
        if (!attached) {
            __log_dbg("Unable to attach child receiver.");
            if (managed) {
                // lwIP aborts a failed promotion. Legacy receivers can still receive via their
                // listener.
                return ERR_RST;
            }
        }
        new_sock->m_b_attached = attached;
    }

    if (unlikely(g_vlogger_level >= VLOG_DEBUG) && new_sock->is_ip_transparent()) {
        vlog_printf(VLOG_DEBUG, "ip-transparent accepted local=%s peer=%s fd=%d\n",
                    new_sock->m_bound.to_str_ip_port(true).c_str(),
                    new_sock->m_connected.to_str_ip_port(true).c_str(), new_sock->m_fd);
    }
    // Set this before moving socket to m_accepted_conns.
    // In case of err_lwip_cb we will not handle new_sock as
    // half open but treat it the same as error on accept ready socket.
    new_sock->m_parent = nullptr;

    new_sock->unlock_tcp_con();

    conn->lock_tcp_con();

    if (conn->is_xlio_socket()) {
        conn->accept_connection_xlio_socket(new_sock);
    } else {
        conn->m_accepted_conns.push_back(new_sock);
        conn->m_ready_conn_cnt++;
        if (conn->is_sockinfo_tcp_listen_rss_child()) {
            conn->remove_received_syn_socket(new_sock);
            NOTIFY_ON_EVENTS(conn->m_listen_ctx->get_parent_listen_socket(), EPOLLIN);
        } else {
            NOTIFY_ON_EVENTS(conn, EPOLLIN);
        }
    }

    if (conn->m_p_socket_stats) {
        conn->m_p_socket_stats->listen_counters.n_conn_established++;
        conn->m_p_socket_stats->listen_counters.n_conn_backlog++;
    }

    // Now we should wakeup all threads that are sleeping on this socket.
    conn->m_sock_wakeup_pipe.do_wakeup();
    // Now we should register the child socket to TCP timer

    conn->unlock_tcp_con();

    new_sock->lock_tcp_con();

    // Defer the RSS parent wake until rx_input_cb() releases both receive
    // locks. conn's unlock above may only drop a recursive acquisition.
    if (conn->is_sockinfo_tcp_listen_rss_child()) {
        new_sock->m_accept_parent_to_wake = conn->m_listen_ctx->get_parent_listen_socket();
    }

    return ERR_OK;
}

void sockinfo_tcp::create_flow_tuple_key_from_pcb(flow_tuple &key, struct tcp_pcb *pcb)
{
    if (pcb->is_ipv6) {
        key =
            flow_tuple(ip_address((const in6_addr &)pcb->local_ip.ip6.addr), htons(pcb->local_port),
                       ip_address((const in6_addr &)pcb->remote_ip.ip6.addr),
                       htons(pcb->remote_port), PROTO_TCP, AF_INET6);
    } else {
        key = flow_tuple(ip_address(pcb->local_ip.ip4.addr), htons(pcb->local_port),
                         ip_address(pcb->remote_ip.ip4.addr), htons(pcb->remote_port), PROTO_TCP,
                         AF_INET);
    }
}

mem_buf_desc_t *sockinfo_tcp::get_front_m_rx_pkt_ready_list()
{
    return m_rx_pkt_ready_list.front();
}

size_t sockinfo_tcp::get_size_m_rx_pkt_ready_list()
{
    return m_rx_pkt_ready_list.size();
}

void sockinfo_tcp::pop_front_m_rx_pkt_ready_list()
{
    m_rx_pkt_ready_list.pop_front();
}

void sockinfo_tcp::push_back_m_rx_pkt_ready_list(mem_buf_desc_t *buff)
{
    m_rx_pkt_ready_list.push_back(buff);
}

struct tcp_pcb *sockinfo_tcp::get_syn_received_pcb(const flow_tuple &key) const
{
    struct tcp_pcb *ret_val = nullptr;
    syn_received_map_t::const_iterator itr;

    itr = m_syn_received.find(key);
    if (itr != m_syn_received.end()) {
        ret_val = itr->second;
    }
    return ret_val;
}

struct tcp_pcb *sockinfo_tcp::get_syn_received_pcb(const sock_addr &src, const sock_addr &dst)
{
    // Pay attention at the mixed dst and src order.
    flow_tuple key(dst.get_ip_addr(), dst.get_in_port(), src.get_ip_addr(), src.get_in_port(),
                   PROTO_TCP, dst.get_sa_family());
    return get_syn_received_pcb(key);
}

err_t sockinfo_tcp::clone_conn_cb(void *arg, struct tcp_pcb **newpcb)
{
    sockinfo_tcp *new_sock;
    err_t ret_val = ERR_OK;

    sockinfo_tcp *conn = (sockinfo_tcp *)((arg));

    if (!conn || !newpcb) {
        return ERR_VAL;
    }

    ASSERT_LOCKED(conn->m_tcp_con_lock);
    conn->m_tcp_con_lock.unlock();

    new_sock = conn->accept_clone();

    if (new_sock) {
        *newpcb = (struct tcp_pcb *)(&new_sock->m_pcb);
        new_sock->m_pcb.my_container = (void *)new_sock;
        /* XXX We have to search for correct listen socket every time,
         * because the listen socket may be closed and reopened. */
        new_sock->m_pcb.listen_sock = (void *)conn;
    } else {
        ret_val = ERR_MEM;
    }

    conn->m_tcp_con_lock.lock();

    return ret_val;
}

void sockinfo_tcp::accepted_pcb_cb(struct tcp_pcb *accepted_pcb)
{
    // A new pcb is always locked. When this callback is called the new pcb is ready
    // and all related processing is done. Now it must be unlocked.
    sockinfo_tcp *accepted_sock = reinterpret_cast<sockinfo_tcp *>(accepted_pcb->my_container);
    ASSERT_LOCKED(accepted_sock->m_tcp_con_lock);
    accepted_sock->unlock_tcp_con();
}

err_t sockinfo_tcp::syn_received_timewait_cb(void *arg, struct tcp_pcb *newpcb)
{
    sockinfo_tcp *listen_sock = (sockinfo_tcp *)((arg));

    if (unlikely(!listen_sock || !newpcb)) {
        return ERR_VAL;
    }

    sockinfo_tcp *new_sock = (sockinfo_tcp *)((newpcb->my_container));

    ASSERT_LOCKED(new_sock->m_tcp_con_lock);
    if (unlikely(!new_sock->is_incoming())) {
        return ERR_VAL;
    }

    /*
     * We reuse socket, so remove ULP. Currently there is no interface to
     * check whether an ULP is attached, therefore, we reset it
     * unconditionally.
     */
    new_sock->reset_ops();

    new_sock->m_b_blocking = true;

    /* Dump statistics of the previous incarnation of the socket. */
    IF_STATS_O(new_sock, print_full_stats(new_sock->m_p_socket_stats, nullptr, g_stats_file));

    new_sock->socket_stats_init();
    /*
     * socket_stats_init() clears the properties that are otherwise assigned only by
     * the constructor, which doesn't run for a reused socket. It can also allocate a
     * stats object here for a socket that found the pool exhausted at construction
     * time. Restore the properties from the socket object in both cases.
     */
    IF_STATS_O(new_sock, new_sock->m_p_socket_stats->socket_type = SOCK_STREAM);
    IF_STATS_O(new_sock, new_sock->m_p_socket_stats->b_is_offloaded = !new_sock->isPassthrough());

    new_sock->m_state = SOCKINFO_OPENED;
    new_sock->m_sock_state = TCP_SOCK_INITED;
    new_sock->m_conn_state = TCP_CONN_INIT;
    new_sock->m_rx_shutdown.store(false, std::memory_order_relaxed);
    // Recycle is a new life. The first close already consumed the one-shot latch.
    new_sock->m_worker_close_routed = false;
    new_sock->m_parent = listen_sock;
    tcp_recv(&new_sock->m_pcb, sockinfo_tcp::rx_lwip_cb);
    tcp_err(&new_sock->m_pcb, sockinfo_tcp::err_lwip_cb);
    tcp_acked(&new_sock->m_pcb, sockinfo_tcp::ack_recvd_lwip_cb);
    new_sock->m_pcb.syn_tw_handled_cb = nullptr;
    new_sock->m_sock_wakeup_pipe.wakeup_clear();
    new_sock->m_snd_buf_max = safe_mce_sys().tcp_send_buffer_size;
    new_sock->m_snd_buf = new_sock->m_snd_buf_max;
    new_sock->m_rcvbuff_max = std::max(listen_sock->m_rcvbuff_max, 2 * new_sock->m_pcb.mss);
    new_sock->fit_rcv_wnd(true);
    new_sock->m_xlio_app_callbacks_allowed = false;

    new_sock->register_timer();

    listen_sock->m_tcp_con_lock.lock();
    new_sock->m_pcb.callback_arg = arg;
    // Socket socket options
    listen_sock->set_sock_options(new_sock);

    flow_tuple key;
    create_flow_tuple_key_from_pcb(key, newpcb);
    listen_sock->m_syn_received[key] = newpcb;

    IF_STATS_O(listen_sock, listen_sock->m_p_socket_stats->listen_counters.n_rx_syn_tw++);
    listen_sock->m_tcp_con_lock.unlock();
    if (new_sock->m_p_group) {
        new_sock->m_p_group->reuse_sockfd(new_sock->m_fd, new_sock);
    } else {
        assert(g_p_fd_collection);
        g_p_fd_collection->reuse_sockfd(new_sock->m_fd, new_sock);
    }
    return ERR_OK;
}

err_t sockinfo_tcp::syn_received_lwip_cb(void *arg, struct tcp_pcb *newpcb,
                                         const tcp_syn_admission *admission)
{
    sockinfo_tcp *listen_sock = (sockinfo_tcp *)((arg));

    if (!listen_sock || !newpcb) {
        return ERR_VAL;
    }

    sockinfo_tcp *new_sock = (sockinfo_tcp *)((newpcb->my_container));

    ASSERT_LOCKED(listen_sock->m_tcp_con_lock);

    // Inherit properties from the parent.
    new_sock->set_conn_properties_from_pcb();

    new_sock->m_rcvbuff_max = std::max(listen_sock->m_rcvbuff_max, 2 * new_sock->m_pcb.mss);
    new_sock->fit_rcv_wnd(true);

    listen_sock->set_sock_options(new_sock);

    listen_sock->m_tcp_con_lock.unlock();

    new_sock->create_dst_entry();
    // Pass true for passive socket to skip the transport rules checking.
    bool is_new_offloaded =
        new_sock->m_p_connected_dst_entry && new_sock->prepare_dst_to_send(true);

    if (unlikely(g_vlogger_level >= VLOG_DEBUG) && admission && admission->m_additional) {
        if (is_new_offloaded) {
            auto *route = new_sock->m_p_connected_dst_entry;
            vlog_printf(VLOG_DEBUG,
                        "capture-route client=%s original=%s rx_ifindex=%d tx_ifindex=%d mtu=%d\n",
                        new_sock->m_connected.to_str_ip_port(true).c_str(),
                        new_sock->m_bound.to_str_ip_port(true).c_str(),
                        admission->m_ring->get_if_index(), route->get_ring()->get_if_index(),
                        route->get_route_mtu());
        } else {
            vlog_printf(VLOG_DEBUG, "capture-route-drop client=%s original=%s rx_ifindex=%d\n",
                        new_sock->m_connected.to_str_ip_port(true).c_str(),
                        new_sock->m_bound.to_str_ip_port(true).c_str(),
                        admission->m_ring->get_if_index());
        }
    }

    if (admission && is_new_offloaded) {
        is_new_offloaded = new_sock->attach_tcp_pending(*admission);
    }

    /* This can happen if there is no route back to the syn sender. So we just need to ignore it.
     * We set the state to close so we won't try to send fin when we don't have route.
     */
    if (!is_new_offloaded) {
        new_sock->setPassthrough();
        set_tcp_state(&new_sock->m_pcb, CLOSED);

        /* This method is called from a flow (tcp_listen_input, L3_level_tcp_input) which priorly
         * called clone_conn_cb which creates a locked new socket. Before we call to close() we
         * need to unlock the socket, so close() can perform as a regular close() call.
         */
        new_sock->unlock_tcp_con();

        close(new_sock->get_fd());
        listen_sock->m_tcp_con_lock.lock();
        IF_STATS_O(listen_sock, listen_sock->m_p_socket_stats->listen_counters.n_conn_dropped++);
        return ERR_ABRT;
    }

    new_sock->register_timer();

    listen_sock->m_tcp_con_lock.lock();

    flow_tuple key;
    create_flow_tuple_key_from_pcb(key, newpcb);

    listen_sock->m_syn_received[key] = newpcb;

    return ERR_OK;
}

err_t sockinfo_tcp::syn_received_drop_lwip_cb(void *arg, struct tcp_pcb *newpcb,
                                              const tcp_syn_admission *)
{
    sockinfo_tcp *listen_sock = (sockinfo_tcp *)((arg));

    if (!listen_sock || !newpcb) {
        return ERR_VAL;
    }

    sockinfo_tcp *new_sock = (sockinfo_tcp *)((newpcb->my_container));

    ASSERT_LOCKED(listen_sock->m_tcp_con_lock);
    listen_sock->m_tcp_con_lock.unlock();

    new_sock->set_conn_properties_from_pcb();
    new_sock->create_dst_entry();
    if (new_sock->m_p_connected_dst_entry) {
        // True for passive socket to skip the transport rules checking
        new_sock->prepare_dst_to_send(true);
        tcp_arg(&(new_sock->m_pcb), new_sock);
        new_sock->abort_connection();
    }

    // This method is called from a flow (tcp_listen_input, L3_level_tcp_input) which priorly
    // called clone_conn_cb which creates a locked new socket. Before we call to close() we need
    // to unlock the socket, so close() can perform as a regular close() call.
    new_sock->unlock_tcp_con();

    close(new_sock->get_fd());

    listen_sock->m_tcp_con_lock.lock();

    return ERR_ABRT;
}

void sockinfo_tcp::set_conn_properties_from_pcb()
{
    // setup peer address and local address
    if (m_pcb.is_ipv6) {
        m_connected.set_ip_port(AF_INET6, &m_pcb.remote_ip.ip6.addr, htons(m_pcb.remote_port));
        m_bound.set_ip_port(AF_INET6, &m_pcb.local_ip.ip6.addr, htons(m_pcb.local_port));
    } else {
        m_connected.set_ip_port(AF_INET, &m_pcb.remote_ip.ip4.addr, htons(m_pcb.remote_port));
        m_bound.set_ip_port(AF_INET, &m_pcb.local_ip.ip4.addr, htons(m_pcb.local_port));
    }
}

void sockinfo_tcp::set_sock_options(sockinfo_tcp *new_sock)
{
    si_tcp_logdbg("Applying all socket options on %p, fd %d", new_sock, new_sock->get_fd());

    for (const auto &opt : m_socket_options_list) {
        new_sock->setsockopt(opt->level, opt->optname, opt->optval, opt->optlen);
    }
    errno = 0;

    si_tcp_logdbg("set_sock_options completed");
}

err_t sockinfo_tcp::connect_lwip_cb(void *arg, struct tcp_pcb *tpcb, err_t err)
{
    sockinfo_tcp *conn = (sockinfo_tcp *)arg;
    bool is_connected = false;
    NOT_IN_USE(tpcb);

    __log_dbg("connect cb: arg=%p, pcp=%p err=%d", arg, tpcb, err);

    if (!conn || !tpcb) {
        return ERR_VAL;
    }

    conn->lock_tcp_con();

    if (conn->m_conn_state == TCP_CONN_TIMEOUT) {
        // tcp_si_logdbg("conn timeout");
        conn->m_error_status = ETIMEDOUT;
        conn->unlock_tcp_con();
        return ERR_OK;
    }
    // Blocking wait already returned failure (EINTR/exit) and marked FAILED. lwIP
    // has already set ESTABLISHED before this callback; abort so tcp_input skips
    // tcp_ack_now and RECV. Do not abort TIMEOUT (above) or CONNECTED.
    if (conn->m_conn_state == TCP_CONN_FAILED) {
        conn->abort_connection();
        conn->unlock_tcp_con();
        return ERR_ABRT;
    }
    if (conn->m_conn_state != TCP_CONN_CONNECTING) {
        conn->unlock_tcp_con();
        return ERR_OK;
    }
    if (err == ERR_OK) {
        conn->m_conn_state = TCP_CONN_CONNECTED;
        conn->m_sock_state = TCP_SOCK_CONNECTED_RDWR; // async connect verification
        conn->m_error_status = 0;
        if (conn->m_rcvbuff_max < 2 * conn->m_pcb.mss) {
            conn->m_rcvbuff_max = 2 * conn->m_pcb.mss;
        }
        conn->fit_rcv_wnd(false);
        is_connected = true;
    } else {
        conn->m_error_status = ECONNREFUSED;
        conn->m_conn_state = TCP_CONN_FAILED;
    }

    NOTIFY_ON_EVENTS(conn, EPOLLOUT);
    // OLG: Now we should wakeup all threads that are sleeping on this socket.
    conn->m_sock_wakeup_pipe.do_wakeup();

    if (conn->m_p_socket_stats) {
        conn->m_p_socket_stats->set_connected_ip(conn->m_connected);
        conn->m_p_socket_stats->connected_port = conn->m_connected.get_in_port();
    }

    conn->unlock_tcp_con();

    if (is_connected) {
        conn->xlio_socket_event(XLIO_SOCKET_EVENT_ESTABLISHED, 0);
    }
    return ERR_OK;
}

int sockinfo_tcp::wait_for_conn_ready_blocking()
{
    int poll_count = 0;

    si_tcp_logfuncall("");

    while (m_conn_state == TCP_CONN_CONNECTING && m_sock_state != TCP_SOCK_INITED) {
        /*In case of connect error err_lwip_cb is called and not connect_lwip_cb
         * therefore in this case the m_conn_state will not be changed only
         * m_sock_state
         */
        if (rx_wait(poll_count, true) < 0) {
            si_tcp_logdbg("connect interrupted");

            // Internally rx_wait uses epoll_wait wich may return unrecoverable error.
            // However, we do not want to expose internal errors due to epoll usage to the
            // outside. Consequently, since this method is used by blocking connect, we rewrite
            // the errno with one that is compatible with connect() API.
            if (errno != EINTR && errno != EAGAIN) {
                errno = EIO;
                m_conn_state = TCP_CONN_FAILED;
            }
            return -1;
        }

        if (unlikely(g_b_exit)) {
            errno = EINTR;
            return -1;
        }
    }
    if (m_sock_state == TCP_SOCK_INITED) {
        // we get here if err_lwip_cb() was called and set m_sock_state=TCP_SOCK_INITED
        m_conn_state = TCP_CONN_FAILED;
        errno = ECONNREFUSED;
        si_tcp_logdbg("got connection error");
        // if we got here, bind succeeded earlier (in connect()), so change m_sock_state back to
        // TCP_SOCK_BOUND to avoid binding again in case of recalling connect()
        m_sock_state = TCP_SOCK_BOUND;
        return -1;
    }
    if (m_conn_state != TCP_CONN_CONNECTED) {
        if (m_conn_state == TCP_CONN_TIMEOUT) {
            errno = ETIMEDOUT;
        } else {
            errno = ECONNREFUSED;
            if (m_conn_state < TCP_CONN_FAILED) {
                m_conn_state = TCP_CONN_FAILED;
            }
        }

        si_tcp_logdbg("bad connect -> timeout or none listening");
        return -1;
    }
    si_tcp_logdbg("+++ CONNECT OK!!!! ++++");
    m_sock_state = TCP_SOCK_CONNECTED_RDWR;
    si_tcp_logdbg("TCP PCB FLAGS: 0x%x", m_pcb.flags);
    return 0;
}

int sockinfo_tcp::os_epoll_wait(epoll_event *ep_events, int maxevents)
{
    return (
        likely(safe_mce_sys().tcp_ctl_thread !=
               option_tcp_ctl_thread::CTL_THREAD_DELEGATE_TCP_TIMERS)
            ? SYSCALL(epoll_wait, m_rx_epfd, ep_events, maxevents, m_loops_timer.time_left_msec())
            : os_epoll_wait_with_tcp_timers(ep_events, maxevents));
}

int sockinfo_tcp::os_epoll_wait_with_tcp_timers(epoll_event *ep_events, int maxevents)
{
    int rc;
    int sys_timer_resolution_msec = static_cast<int>(safe_mce_sys().tcp_timer_resolution_msec);
    do {
        int next_timeout =
            (m_loops_timer.time_left_msec() < 0 // Is infinite.
                 ? sys_timer_resolution_msec
                 : std::min(m_loops_timer.time_left_msec(), sys_timer_resolution_msec));

        rc = SYSCALL(epoll_wait, m_rx_epfd, ep_events, maxevents, next_timeout);

        if (rc != 0 || m_loops_timer.time_left_msec() == 0) {
            break;
        }

        // epol_wait timeout
        // We must run here TCP timers because we are in a mode when TCP timers are
        // handled by the context threads instead of the internal thread.
        g_event_handler_manager_local.do_tasks();
    } while (1);

    return rc;
}

bool sockinfo_tcp::is_readable(bool do_poll, fd_array_t *p_fd_array)
{
    if (is_server()) {
        bool state = false;
        // m_conn_cond.lock();
        if (m_listen_ctx) {
            for (size_t i = 0; i < m_listen_ctx->get_listen_rss_children_size(); i++) {
                if (m_listen_ctx->get_listen_rss_child(i)->m_ready_conn_cnt > 0) {
                    state = true;
                    break;
                }
            }
        }

        state |= m_ready_conn_cnt == 0 ? false : true;
        if (state) {
            si_tcp_logdbg("accept ready");
            return true;
        }

        if (m_sock_state == TCP_SOCK_ACCEPT_SHUT) {
            return true;
        }

        return false;
    } else if (m_sock_state == TCP_SOCK_ASYNC_CONNECT) {
        // socket is not ready to read in this state!!!
        return false;
    }

    if (!is_rtr()) {
        // unconnected tcp sock is always ready for read!
        // return its fd as ready
        si_tcp_logdbg("block check on unconnected socket");
        return true;
    }

    if (m_n_rx_pkt_ready_list_count) {
        return true;
    }

    if (!do_poll || m_skip_cq_poll_in_rx || m_entity_context) {
        return false;
    }

    consider_rings_migration_rx();

    m_rx_ring_map_lock.lock();
    while (!g_b_exit && is_rtr()) {
        if (likely(m_p_rx_ring)) {
            // likely scenario: rx socket bound to specific cq
            bool drained = m_p_rx_ring->poll_and_process_element_rx(p_fd_array);
            if (m_n_rx_pkt_ready_list_count || drained) {
                break;
            }
        } else if (!m_rx_ring_map.empty()) {
            rx_ring_map_t::iterator rx_ring_iter;
            for (rx_ring_iter = m_rx_ring_map.begin(); rx_ring_iter != m_rx_ring_map.end();
                 rx_ring_iter++) {
                if (rx_ring_iter->second->refcnt <= 0) {
                    continue;
                }
                ring *p_ring = rx_ring_iter->first;
                // g_p_lwip->do_timers();
                bool drained = p_ring->poll_and_process_element_rx(p_fd_array);
                if (m_n_rx_pkt_ready_list_count || drained) {
                    break;
                }
            }
        } else {
            // No available rx rings, break loop.
            break;
        }
    }

    m_rx_ring_map_lock.unlock();
    return (m_n_rx_pkt_ready_list_count != 0);
}

bool sockinfo_tcp::is_writeable()
{
    if (m_sock_state == TCP_SOCK_ASYNC_CONNECT) {
        if (!m_entity_context) {
            if (m_conn_state == TCP_CONN_CONNECTED) {
                si_tcp_logdbg("++++ async connect ready");
                m_sock_state = TCP_SOCK_CONNECTED_RDWR;
                goto noblock;
            } else if (m_conn_state != TCP_CONN_CONNECTING) {
                // async connect failed for some reason. Reset our state and return ready fd
                si_tcp_logerr("async connect failed");
                if (m_sock_state != TCP_SOCK_BOUND) { // Avoid binding twice
                    m_sock_state = TCP_SOCK_INITED;
                }
                goto noblock;
            }
        }
        return false;
    }
    if (!is_rts()) {
        // unconnected tcp sock is always ready for write! - TODO: verify!
        // return its fd as ready
        si_tcp_logdbg("block check on unconnected socket");
        goto noblock;
    }

    if (sndbuf_available()) {
        goto noblock;
    }

    return false;

noblock:
    /*
           if (p_fd_array) {
                   p_fd_array->fd_list[p_fd_array->fd_count] = m_fd;
                   p_fd_array->fd_count++;
           }
    */
    __log_funcall("--->>> tcp_sndbuf(&m_pcb)=%ld", sndbuf_available());
    return true;
}
bool sockinfo_tcp::is_errorable(int *errors)
{
    *errors = 0;

    if (m_conn_state == TCP_CONN_ERROR || m_conn_state == TCP_CONN_TIMEOUT ||
        m_conn_state == TCP_CONN_RESETED || m_conn_state == TCP_CONN_FAILED) {
        *errors |= POLLHUP;
    }
    // coverity[MISSING_LOCK:FALSE] /*Turn off coverity check for missing lock*/
    if (m_conn_state == TCP_CONN_ERROR) {
        *errors |= POLLERR;
    }

    return *errors;
}

/*
 * FIXME: need to split sock connected state in two: TCP_SOCK_CON_TX/RX
 */
int sockinfo_tcp::shutdown(int __how)
{
    err_t err = ERR_OK;

    int shut_rx, shut_tx;

    // if in os pathrough just redirect to os
    if (m_sock_offload == TCP_SOCK_PASSTHROUGH) {
        si_tcp_logdbg("passthrough - go to OS shutdown()");
        return SYSCALL(shutdown, m_fd, __how);
    }

    // Same order as tcp_tx_thread: m_lock_snd then tcp. In-flight send finishes posting first.
    std::unique_lock<decltype(m_lock_snd)> send_lock(m_lock_snd, std::defer_lock);
    const bool defer_tx_fin = m_entity_context && safe_mce_sys().is_threads_mode() &&
        (__how == SHUT_WR || __how == SHUT_RDWR);
    if (defer_tx_fin) {
        send_lock.lock();
    }

    lock_tcp_con();

    shut_tx = shut_rx = 0;
    switch (__how) {
    case SHUT_RD:
        if (is_connected()) {
            m_sock_state = TCP_SOCK_CONNECTED_WR;
            m_rx_shutdown.store(true, std::memory_order_relaxed);
            NOTIFY_ON_EVENTS(this, EPOLLIN | EPOLLRDHUP);
        } else if (is_rtr()) {
            m_sock_state = TCP_SOCK_BOUND;
            m_rx_shutdown.store(true, std::memory_order_relaxed);
            NOTIFY_ON_EVENTS(this, EPOLLIN | EPOLLHUP | EPOLLRDHUP);
        } else if (m_sock_state == TCP_SOCK_ACCEPT_READY) {
            m_sock_state = TCP_SOCK_ACCEPT_SHUT;
        } else {
            goto bad_state;
        }
        shut_rx = 1;
        break;
    case SHUT_WR:
        if (is_connected()) {
            m_sock_state = TCP_SOCK_CONNECTED_RD;
        } else if (is_rts()) {
            m_sock_state = TCP_SOCK_BOUND;
            NOTIFY_ON_EVENTS(this, EPOLLHUP);
        } else if (is_server()) {
            // ignore SHUT_WR on listen socket
        } else {
            goto bad_state;
        }
        shut_tx = 1;
        break;
    case SHUT_RDWR:
        if (is_connected() || is_rts() || is_rtr()) {
            m_sock_state = TCP_SOCK_BOUND;
            m_rx_shutdown.store(true, std::memory_order_relaxed);
            NOTIFY_ON_EVENTS(this, EPOLLIN | EPOLLHUP | EPOLLRDHUP);
        } else if (m_sock_state == TCP_SOCK_ACCEPT_READY) {
            m_sock_state = TCP_SOCK_ACCEPT_SHUT;
        } else {
            goto bad_state;
        }
        shut_rx = 1;
        shut_tx = 1;
        break;
        BULLSEYE_EXCLUDE_BLOCK_START
    default:
        si_tcp_logerr("unknow shutdown option %d", __how);
        break;
        BULLSEYE_EXCLUDE_BLOCK_END
    }

    if (is_server()) {
        if (shut_rx) {
            if (tcp_rules_ready()) {
                m_listener_phase.store(listener_phase::inactive, std::memory_order_release);
            }
            tcp_accept(&m_pcb, nullptr);
            tcp_syn_handled(&m_pcb, sockinfo_tcp::syn_received_drop_lwip_cb);
        }
    } else if (get_tcp_state(&m_pcb) != LISTEN && shut_rx && m_n_rx_pkt_ready_list_count) {
        abort_connection();
    } else if (defer_tx_fin) {
        // FIN behind queued SOCK_TX. App-thread tcp_shutdown() overtakes the tail.
        m_sock_wakeup_pipe.do_wakeup();
        unlock_tcp_con();
        m_entity_context->add_job(entity_context::job_desc {entity_context::JOB_TYPE_SOCK_SHUTDOWN,
                                                            __how, this, nullptr, 0U, 0U});
        return 0;
    } else {
        err = tcp_shutdown(&m_pcb, shut_rx, shut_tx);
    }

    m_sock_wakeup_pipe.do_wakeup();

    if (err == ERR_OK) {
        unlock_tcp_con();
        return 0;
    }

bad_state:
    unlock_tcp_con();
    errno = ENOTCONN;
    return -1;
}

int sockinfo_tcp::fcntl_helper(int __cmd, unsigned long int __arg, bool &bexit)
{
    switch (__cmd) {
    case F_SETFL: /* Set file status flags. */
        si_tcp_logdbg("cmd=F_SETFL, arg=%#lx", __arg);
        set_blocking(!(__arg & O_NONBLOCK));
        bexit = true;
        return 0;
    case F_GETFL: /* Get file status flags. */
        si_tcp_logdbg("cmd=F_GETFL");
        bexit = true;
        return O_NONBLOCK * !m_b_blocking;
    default:
        break;
    }

    bexit = false;
    return 0;
}

int sockinfo_tcp::fcntl(int __cmd, unsigned long int __arg)
{
    if (!safe_mce_sys().avoid_sys_calls_on_tcp_fd || !is_connected()) {
        return sockinfo::fcntl(__cmd, __arg);
    }

    bool bexit = false;
    int ret_val = fcntl_helper(__cmd, __arg, bexit);
    if (bexit) {
        return ret_val;
    }

    return sockinfo::fcntl(__cmd, __arg);
}

int sockinfo_tcp::fcntl64(int __cmd, unsigned long int __arg)
{
    if (!safe_mce_sys().avoid_sys_calls_on_tcp_fd || !is_connected()) {
        return sockinfo::fcntl64(__cmd, __arg);
    }

    bool bexit = false;
    int ret_val = fcntl_helper(__cmd, __arg, bexit);
    if (bexit) {
        return ret_val;
    }

    return sockinfo::fcntl64(__cmd, __arg);
}

int sockinfo_tcp::ioctl(unsigned long int __request, unsigned long int __arg)
{
    if (!safe_mce_sys().avoid_sys_calls_on_tcp_fd || !is_connected()) {
        return sockinfo::ioctl(__request, __arg);
    }

    int *p_arg = (int *)__arg;

    switch (__request) {
    case FIONBIO:
        si_tcp_logdbg("request=FIONBIO, arg=%d", *p_arg);
        set_blocking(!(*p_arg));
        return 0;
    default:
        break;
    }
    return sockinfo::ioctl(__request, __arg);
}

void sockinfo_tcp::fit_rcv_wnd(bool force_fit)
{
    m_pcb.rcv_wnd_max_desired = std::min(TCP_WND_SCALED(&m_pcb), m_rcvbuff_max);

    if (force_fit) {
        int rcv_wnd_max_diff = m_pcb.rcv_wnd_max_desired - m_pcb.rcv_wnd_max;

        m_pcb.rcv_wnd_max = m_pcb.rcv_wnd_max_desired;
        m_pcb.rcv_wnd = std::max(0, static_cast<int>(m_pcb.rcv_wnd) + rcv_wnd_max_diff);
        m_pcb.rcv_ann_wnd = std::max(0, static_cast<int>(m_pcb.rcv_ann_wnd) + rcv_wnd_max_diff);

        if (!m_pcb.rcv_wnd) {
            m_rcvbuff_non_tcp_recved = m_pcb.rcv_wnd_max;
        }
    } else if (m_pcb.rcv_wnd_max_desired > m_pcb.rcv_wnd_max) {
        uint32_t rcv_wnd_max_diff = m_pcb.rcv_wnd_max_desired - m_pcb.rcv_wnd_max;
        m_pcb.rcv_wnd_max = m_pcb.rcv_wnd_max_desired;
        m_pcb.rcv_wnd += rcv_wnd_max_diff;
        m_pcb.rcv_ann_wnd += rcv_wnd_max_diff;
    }
}

void sockinfo_tcp::fit_snd_bufs(uint32_t new_snd_buf_max)
{
    // m_snd_buf can become negative
    m_snd_buf += ((int32_t)new_snd_buf_max - m_snd_buf_max);
    m_snd_buf_max = new_snd_buf_max;
}

////////////////////////////////////////////////////////////////////////////////
bool sockinfo_tcp::try_un_offloading() // un-offload the socket if possible
{
    // be conservative and avoid off-loading a socket after it started connecting
    return m_conn_state == TCP_CONN_INIT ? sockinfo::try_un_offloading() : false;
}

////////////////////////////////////////////////////////////////////////////////
int sockinfo_tcp::setsockopt(int __level, int __optname, __const void *__optval, socklen_t __optlen)
{
    return m_ops->setsockopt(__level, __optname, __optval, __optlen);
}

////////////////////////////////////////////////////////////////////////////////
int sockinfo_tcp::tcp_setsockopt(int __level, int __optname, __const void *__optval,
                                 socklen_t __optlen)
{
    // todo check optlen and set proper errno on failure
    si_tcp_logfunc("level=%d, optname=%d", __level, __optname);

    if (m_family == AF_INET && __level == IPPROTO_IP && __optname == IP_TRANSPARENT) {
        int fd = m_fd;
        const bool shadowless = !is_shadow_socket_present();
        if (shadowless) {
            // Let the kernel validate the option and the caller's namespace capabilities.
            fd = SYSCALL(socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (fd < 0) {
                return -1;
            }
        }
        std::lock_guard<decltype(m_tcp_con_lock)> guard(m_tcp_con_lock);
        int ret = SYSCALL(setsockopt, fd, __level, __optname, __optval, __optlen);
        if (ret == 0) {
            int enabled = 0;
            socklen_t len = sizeof(enabled);
            ret = SYSCALL(getsockopt, fd, __level, __optname, &enabled, &len);
            if (ret == 0) {
                m_ip_transparent.store(enabled != 0, std::memory_order_relaxed);
            }
        }
        if (shadowless) {
            const int option_errno = errno;
            SYSCALL(close, fd);
            errno = option_errno;
        }
        return ret;
    }

    int ret_opt;
    if ((ret_opt = sockinfo::setsockopt(__level, __optname, __optval, __optlen)) !=
        SOCKOPT_PASS_TO_OS) {
        if (!is_incoming() &&
            (ret_opt == SOCKOPT_INTERNAL_XLIO_SUPPORT || ret_opt == SOCKOPT_HANDLE_BY_OS) &&
            m_sock_state <= TCP_SOCK_ACCEPT_READY && __optval &&
            is_inherited_option(__level, __optname)) {
            socket_option_t *opt_curr = new socket_option_t(__level, __optname, __optval, __optlen);
            if (opt_curr) {
                m_socket_options_list.push_back(opt_curr);
            } else {
                si_tcp_logwarn("Unable to allocate memory for socket option level=%d, optname=%d",
                               __level, __optname);
            }
        }

        return (ret_opt == SOCKOPT_HANDLE_BY_OS
                    ? setsockopt_kernel(__level, __optname, __optval, __optlen, true)
                    : ret_opt);
    }

    int val = 0;
    bool supported = true;
    bool pass_to_os_cond = true; // Pass to OS depending on a condition below
    bool pass_to_os_always = false; // Pass to OS regardless the condition below.
    int ret = 0;

    if (__level == IPPROTO_IP) {
        switch (__optname) {
        case IP_TOS: /* might be missing ECN logic */
            pass_to_os_always = true;
            if (__optlen == sizeof(int)) {
                val = *(int *)__optval;
            } else if (__optlen == sizeof(uint8_t)) {
                val = *(uint8_t *)__optval;
            } else {
                break;
            }
            val &= ~INET_ECN_MASK;
            val |= m_pcb.tos & INET_ECN_MASK;
            if (m_pcb.tos != val) {
                lock_tcp_con();
                m_pcb.tos = val;
                header_tos_updater du(m_pcb.tos);
                update_header_field(&du);
                // lists.openwall.net/netdev/2009/12/21/59
                int new_prio = ip_tos2prio[IPTOS_TOS(m_pcb.tos) >> 1];
                set_sockopt_prio(&new_prio, sizeof(new_prio));
                unlock_tcp_con();
            }
            break;
        default:
            pass_to_os_always = true;
            supported = false;
            break;
        }
    } else if (__level == IPPROTO_TCP) {
        switch (__optname) {
        case TCP_CORK:
            // We don't support TCP_CORK.
            break;
        case TCP_NODELAY:
            val = *(int *)__optval;
            lock_tcp_con();
            if (val) {
                tcp_nagle_disable(&m_pcb);
            } else {
                tcp_nagle_enable(&m_pcb);
            }
            unlock_tcp_con();
            si_tcp_logdbg("(TCP_NODELAY) nagle: %d", val);
            break;
        case TCP_QUICKACK:
            val = *(int *)__optval;
            lock_tcp_con();
            m_pcb.quickack = (uint8_t)(val > 0 ? val : 0);
            unlock_tcp_con();
            si_tcp_logdbg("(TCP_QUICKACK) value: %d", val);
            break;
        case TCP_ULP: {
            pass_to_os_cond = false;
#ifdef DEFINED_UTLS
            if (__optval && __optlen >= 3 && strncmp((char *)__optval, "tls", 3) == 0) {
                if (is_utls_supported(UTLS_MODE_TX | UTLS_MODE_RX)) {
                    sockinfo_tcp_ops *ops {nullptr};
                    si_tcp_logdbg("(TCP_ULP) val: tls");
                    if (unlikely(!is_rts())) {
                        errno = ENOTCONN;
                        ret = -1;
                        break;
                    }
                    ops = dynamic_cast<sockinfo_tcp_ops_tls *>(m_ops);
                    if (ops) {
                        si_tcp_logdbg("(TCP_ULP) val: tls, ULP is already TLS");
                        errno = EEXIST;
                        ret = -1;
                        break;
                    }
                    if (get_entity_context()) {
                        ops = new sockinfo_tcp_ops_tls_thread(this);
                    } else {
                        ops = new sockinfo_tcp_ops_tls(this);
                    }

                    if (unlikely(!ops)) {
                        errno = ENOMEM;
                        ret = -1;
                        break;
                    }

                    lock_tcp_con();
                    set_ops(ops);
                    unlock_tcp_con();
                } else {
                    si_tcp_logdbg("(TCP_ULP) val: tls, ULP is not supported");
                    errno = ENOPROTOOPT;
                    ret = -1;
                }
            } else
#endif /* DEFINED_UTLS */
            {
                si_tcp_logdbg("(TCP_ULP) %s option is not supported", (char *)__optval);
                errno = ENOPROTOOPT;
                ret = -1;
            }
            break;
        }
        case TCP_CONGESTION:
            if (__optval && __optlen > 0) {
                std::string cc_name((const char *)__optval,
                                    strnlen((const char *)__optval, __optlen));
                si_tcp_logdbg("TCP_CONGESTION value: %s", cc_name.c_str());
#if TCP_CC_ALGO_MOD
                struct cc_algo *algo = nullptr;
                if (cc_name == "reno" || cc_name == "newreno") {
                    algo = &lwip_cc_algo;
                } else if (cc_name == "none") {
                    algo = &none_cc_algo;
                }
                if (algo) {
                    lock_tcp_con();
                    cc_destroy(&m_pcb);
                    m_pcb.cc_algo = algo;
                    cc_init(&m_pcb);
                    cc_conn_init(&m_pcb);
                    unlock_tcp_con();
                } else {
                    errno = ENOENT;
                    ret = -1;
                }
#endif
            } else {
                // Meet Linux kernel behavior:
                errno = __optlen == 0 ? EINVAL : EFAULT;
                ret = -1;
            }
            break;
        case TCP_USER_TIMEOUT: {
            unsigned int user_timeout_ms = *(unsigned int *)__optval;
            si_tcp_logdbg("TCP_USER_TIMEOUT value: %u", user_timeout_ms);
            m_pcb.user_timeout_ms = user_timeout_ms;
        } break;
        case TCP_KEEPIDLE: {
            auto *int_ptr = reinterpret_cast<const int *>(__optval);
            if (__optlen < sizeof(int) || *int_ptr <= 0) {
                errno = EINVAL;
                ret = -1;
            } else {
                auto idle_sec = static_cast<unsigned int>(*int_ptr);
                si_tcp_logdbg("TCP_KEEPIDLE value: %us", idle_sec);
                m_pcb.keep_idle = idle_sec * 1000U;
            }
        } break;
#if LWIP_TCP_KEEPALIVE
        case TCP_KEEPINTVL: {
            auto *int_ptr = reinterpret_cast<const int *>(__optval);
            if (__optlen < sizeof(int) || *int_ptr <= 0) {
                errno = EINVAL;
                ret = -1;
            } else {
                auto keep_intvl = static_cast<unsigned int>(*int_ptr);
                si_tcp_logdbg("TCP_KEEPINTVL value: %us", keep_intvl);
                m_pcb.keep_intvl = keep_intvl * 1000U;
            }
        } break;
        case TCP_KEEPCNT: {
            auto *int_ptr = reinterpret_cast<const int *>(__optval);
            if (__optlen < sizeof(int) || *int_ptr <= 0) {
                errno = EINVAL;
                ret = -1;
            } else {
                auto keep_cnt = static_cast<unsigned int>(*int_ptr);
                si_tcp_logdbg("TCP_KEEPCNT value: %u", keep_cnt);
                m_pcb.keep_cnt = keep_cnt;
            }
        } break;
#endif /* LWIP_TCP_KEEPALIVE */
        default:
            pass_to_os_always = true;
            supported = false;
            break;
        }
    } else if (__level == SOL_SOCKET) {
        switch (__optname) {
        case SO_REUSEADDR:
            val = *(int *)__optval;
            lock_tcp_con();
            if (val) {
                m_pcb.so_options |= SOF_REUSEADDR;
            } else {
                m_pcb.so_options &= ~SOF_REUSEADDR;
            }
            pass_to_os_always = true; // SO_REUSEADDR is also relevant on OS
            unlock_tcp_con();
            si_tcp_logdbg("(SO_REUSEADDR) val: %d", val);
            break;
        case SO_KEEPALIVE:
            val = *(int *)__optval;
            lock_tcp_con();
            if (val) {
                m_pcb.so_options |= SOF_KEEPALIVE;
            } else {
                m_pcb.so_options &= ~SOF_KEEPALIVE;
            }
            unlock_tcp_con();
            si_tcp_logdbg("(SO_KEEPALIVE) val: %d", val);
            break;
        case SO_RCVBUF:
            val = std::min(*(int *)__optval, safe_mce_sys().sysctl_reader.get_net_core_rmem_max());
            lock_tcp_con();
            // OS allocates double the size of memory requested by the application - not sure we
            // need it.
            m_rcvbuff_max = std::max(2 * m_pcb.mss, 2 * val);

            fit_rcv_wnd(!is_connected());
            unlock_tcp_con();
            si_tcp_logdbg("setsockopt SO_RCVBUF: %d", m_rcvbuff_max);
            break;
        case SO_SNDBUF:
            val = std::min(*(int *)__optval, safe_mce_sys().sysctl_reader.get_net_core_wmem_max());
            lock_tcp_con();
            // OS allocates double the size of memory requested by the application - not sure we
            // need it.
            val = std::max(2 * m_pcb.mss, 2 * val);
            fit_snd_bufs(static_cast<uint32_t>(val));
            unlock_tcp_con();
            si_tcp_logdbg("setsockopt SO_SNDBUF: requested %d, set %d", *(int *)__optval, val);
            break;
        case SO_LINGER:
            if (__optlen < sizeof(struct linger)) {
                errno = EINVAL;
                ret = -1;
                break;
            }
            m_linger = *(struct linger *)__optval;
            si_tcp_logdbg("setsockopt SO_LINGER: l_onoff = %d, l_linger = %d", m_linger.l_onoff,
                          m_linger.l_linger);
            break;
        case SO_RCVTIMEO: {
            if (__optlen < sizeof(struct timeval)) {
                errno = EINVAL;
                ret = -1;
                break;
            }
            struct timeval *tv = (struct timeval *)__optval;
            if (tv->tv_sec || tv->tv_usec) {
                m_loops_timer.set_timeout_msec(tv->tv_sec * 1000 +
                                               (tv->tv_usec ? tv->tv_usec / 1000 : 0));
            } else {
                m_loops_timer.set_timeout_msec(-1);
            }
            si_tcp_logdbg("SOL_SOCKET: SO_RCVTIMEO=%d", m_loops_timer.get_timeout_msec());
            break;
        }
        case SO_BINDTODEVICE: {
            ip_addr addr {0};
            if (__optlen == 0 || ((char *)__optval)[0] == '\0') {
                m_so_bindtodevice_ip = ip_addr(ip_address::any_addr(), m_family);
            } else if (get_ip_addr_from_ifname((char *)__optval, addr, m_family) &&
                       !(m_family == AF_INET6 && !m_is_ipv6only &&
                         !get_ip_addr_from_ifname((char *)__optval, addr, AF_INET))) {
                si_tcp_logdbg("SOL_SOCKET, SO_BINDTODEVICE - NOT HANDLED, cannot find if_name");
                errno = EINVAL;
                ret = -1;
                break;
            } else {

                std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);
                // coverity[copy_assignment_call:FALSE] /*Turn off coverity COPY_INSTEAD_OF_MOVE*/
                m_so_bindtodevice_ip = addr;

                si_tcp_logdbg("SOL_SOCKET, %s='%s' (%s)", setsockopt_so_opt_to_str(__optname),
                              (char *)__optval, m_so_bindtodevice_ip.to_str().c_str());

                if (!is_connected() && !safe_mce_sys().worker_threads) {
                    /* Current implementation allows to create separate rings for tx and rx.
                     * tx ring is created basing on destination ip during connect() call,
                     * SO_BINDTODEVICE and routing table information
                     * whereas rx ring creation can be based on bound (local) ip
                     * As a result there are limitations in using this capability.
                     * Also we can not have bound information as
                     * (!m_bound.is_anyaddr() && !m_bound.is_local_loopback())
                     * and can not detect offload/non-offload socket
                     * Note:
                     * This inconsistency should be resolved.
                     */

                    /* We need to destroy this if attach/detach receiver is not called
                     * just reference counter for p_nd_resources is updated on attach/detach
                     */
                    if (NULL == create_nd_resources(m_so_bindtodevice_ip)) {
                        si_tcp_logdbg("Failed to get net device resources on ip %s",
                                      m_so_bindtodevice_ip.to_str().c_str());
                    }
                }
            }
            // handle TX side
            if (m_p_connected_dst_entry) {
                if (m_p_connected_dst_entry->is_offloaded()) {
                    if (!m_p_connected_dst_entry->is_the_same_ifname(
                            std::string(reinterpret_cast<const char *>(__optval)))) {
                        si_tcp_logdbg(
                            "SO_BINDTODEVICE will not work on already offloaded TCP socket");
                        errno = EINVAL;
                        return -1;
                    }
                } else {
                    m_p_connected_dst_entry->set_so_bindtodevice_addr(m_so_bindtodevice_ip);
                }
            }
            // TODO handle RX side
            si_tcp_logdbg("(SO_BINDTODEVICE) interface=%s", (char *)__optval);
            break;
        }
        case SO_MAX_PACING_RATE: {
            struct xlio_rate_limit_t rate_limit;

            if (!__optval) {
                errno = EINVAL;
                ret = -1;
                break;
            }
            if (sizeof(struct xlio_rate_limit_t) == __optlen) {
                rate_limit = *(struct xlio_rate_limit_t *)__optval; // value is in Kbits per second
            } else if (sizeof(uint32_t) == __optlen) {
                // value is in bytes per second
                rate_limit.rate = BYTE_TO_KB(*(uint32_t *)__optval); // value is in bytes per second
                rate_limit.max_burst_sz = 0;
                rate_limit.typical_pkt_sz = 0;
            } else {
                errno = EINVAL;
                ret = -1;
                break;
            }

            lock_tcp_con();
            ret = modify_ratelimit(m_p_connected_dst_entry, rate_limit);
            unlock_tcp_con();
            if (ret) {
                si_tcp_logdbg("error setting setsockopt SO_MAX_PACING_RATE: %d bytes/second ",
                              rate_limit.rate);
            } else {
                si_tcp_logdbg("setsockopt SO_MAX_PACING_RATE: %d bytes/second ", rate_limit.rate);
            }
            return ret;
        }
        case SO_PRIORITY: {
            lock_tcp_con();
            if (set_sockopt_prio(__optval, __optlen)) {
                unlock_tcp_con();
                return -1;
            }
            unlock_tcp_con();
            pass_to_os_always = true;
            break;
        }
        case SO_XLIO_EXT_VLAN_TAG:
            if (__optlen == sizeof(int)) {
                int tempval = *reinterpret_cast<const int *>(__optval);
                /* Option supports 12-bit VLAN ID part of the VLAN tag. */
                if (tempval >= 0 && tempval < 4096) {
                    m_external_vlan_tag = static_cast<uint16_t>(tempval);
                    pass_to_os_cond = false;
                    si_tcp_logdbg("(SO_XLIO_EXT_VLAN_TAG) m_external_vlan_tag: %" PRIu16,
                                  m_external_vlan_tag);
                    break;
                }
            }
            ret = -1;
            errno = EINVAL;
            break;
        default:
            pass_to_os_always = true;
            supported = false;
            break;
        }
    } else {
        // Unsupported level.
        pass_to_os_always = true;
        supported = false;
    }

    if (ret == -1) {
        // Avoid saving inherited option or calling kernel setsockopt() if XLIO fails
        // explicitly.
        return ret;
    }

    if (!is_incoming() && m_sock_state <= TCP_SOCK_ACCEPT_READY && __optval &&
        is_inherited_option(__level, __optname)) {
        m_socket_options_list.push_back(
            new socket_option_t(__level, __optname, __optval, __optlen));
    }

    if ((safe_mce_sys().avoid_sys_calls_on_tcp_fd && !pass_to_os_always && is_connected())) {
        pass_to_os_cond = false;
    }

    return ((pass_to_os_always || pass_to_os_cond)
                ? setsockopt_kernel(__level, __optname, __optval, __optlen, supported)
                : ret);
}

void sockinfo_tcp::get_tcp_info(struct tcp_info *ti)
{
    int state = get_tcp_state(&m_pcb);

    memset(ti, 0, sizeof(*ti));

    static std::unordered_map<int, int> pcb_to_tcp_state = {
        {CLOSED, TCP_CLOSE},         {LISTEN, TCP_LISTEN},           {SYN_SENT, TCP_SYN_SENT},
        {SYN_RCVD, TCP_SYN_RECV},    {ESTABLISHED, TCP_ESTABLISHED}, {FIN_WAIT_1, TCP_FIN_WAIT1},
        {FIN_WAIT_2, TCP_FIN_WAIT2}, {CLOSE_WAIT, TCP_CLOSE_WAIT},   {CLOSING, TCP_CLOSING},
        {LAST_ACK, TCP_LAST_ACK},    {TIME_WAIT, TCP_TIME_WAIT}};

    assert(pcb_to_tcp_state.size() == TCP_STATE_NR);

    ti->tcpi_state = state < TCP_STATE_NR ? pcb_to_tcp_state[state] : 0;
    ti->tcpi_options = (!!(m_pcb.flags & TF_TIMESTAMP) * TCPI_OPT_TIMESTAMPS) |
        (!!(m_pcb.flags & TF_WND_SCALE) * TCPI_OPT_WSCALE);

    /* Estimator clamps guarantee non-negative TCP_INFO values. */
    assert(m_pcb.rto_us >= 0 && "rto_us must be non-negative; tcp_rto_clamp_us bypassed?");
    ti->tcpi_rto = (uint32_t)m_pcb.rto_us;
    /* tcp_info reports microseconds; sa_us and sv_us store 8*SRTT and
     * 4*RTTVAR. Lock-free reads may span estimator updates. */
#ifdef HAVE_STRUCT_TCP_INFO_TCPI_RTT
    assert(m_pcb.sa_us >= 0 && "sa_us must be non-negative; estimator clamp bypassed?");
    ti->tcpi_rtt = (uint32_t)(m_pcb.sa_us >> 3);
#endif
#ifdef HAVE_STRUCT_TCP_INFO_TCPI_RTTVAR
    assert(m_pcb.sv_us >= 0 && "sv_us must be non-negative; estimator clamp bypassed?");
    ti->tcpi_rttvar = m_pcb.sa_us != 0 ? (uint32_t)(m_pcb.sv_us >> 2) : 0;
#endif
    ti->tcpi_advmss = m_pcb.advtsd_mss;
    ti->tcpi_snd_mss = m_pcb.mss;
    ti->tcpi_retransmits = m_pcb.nrtx;
    // ti->tcpi_retrans - we don't keep it and calculation would be O(N).
    ti->tcpi_snd_cwnd = m_pcb.cwnd / m_pcb.mss;
    ti->tcpi_snd_ssthresh = m_pcb.ssthresh / m_pcb.mss;

    // This will be incorrect if sockets number is bigger than safe_mce_sys().stats_fd_num_max.
    IF_STATS(ti->tcpi_total_retrans = m_p_socket_stats->counters.n_tx_retransmits);

    // Currently we miss per segment statistics and most of congestion control fields.
}

int sockinfo_tcp::getsockopt_offload(int __level, int __optname, void *__optval,
                                     socklen_t *__optlen)
{
    int ret = -1;

    if (!__optval || !__optlen) {
        errno = EFAULT;
        return ret;
    }

    if (0 == sockinfo::getsockopt(__level, __optname, __optval, __optlen)) {
        return 0;
    }

    switch (__level) {
    case IPPROTO_TCP:
        switch (__optname) {
        case TCP_NODELAY:
            if (*__optlen >= sizeof(int)) {
                *(int *)__optval = tcp_nagle_disabled(&m_pcb);
                si_tcp_logdbg("(TCP_NODELAY) nagle: %d", *(int *)__optval);
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
        case TCP_QUICKACK:
            if (*__optlen >= sizeof(int)) {
                *(int *)__optval = m_pcb.quickack;
                si_tcp_logdbg("(TCP_QUICKACK) value: %d", *(int *)__optval);
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
        case TCP_INFO:
            struct tcp_info ti;
            unsigned len;
            get_tcp_info(&ti);
            // Due to compatibility reasons TCP_INFO can return partial result.
            len = std::min<unsigned>(sizeof(ti), *__optlen);
            memcpy(__optval, &ti, len);
            *__optlen = len;
            ret = 0;
            break;
        case TCP_CONGESTION:
            const char *cc_name;
            socklen_t cc_len;
#if TCP_CC_ALGO_MOD
            cc_name = m_pcb.cc_algo ? m_pcb.cc_algo->name : "<NULL>";
#else
            cc_name = "lwip";
#endif
            if (strcmp(cc_name, "lwip") == 0) {
                // LwIP implements Reno mechanism by default.
                cc_name = "reno";
            }

            cc_len = std::min<socklen_t>(strlen(cc_name) + 1, *__optlen);
            strncpy((char *)__optval, cc_name, cc_len);
            *__optlen = cc_len;
            ret = 0;
            // XLIO doesn't meet Linux kernel behavior if (__optval == NULL && __optlen != NULL).
            break;
        case TCP_USER_TIMEOUT:
            if (*__optlen >= sizeof(unsigned int)) {
                *(unsigned int *)__optval = m_pcb.user_timeout_ms;
                *__optlen = sizeof(unsigned int);
                si_tcp_logdbg("TCP_USER_TIMEOUT value: %u", m_pcb.user_timeout_ms);
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
        case TCP_KEEPIDLE:
            if (*__optlen >= sizeof(unsigned int)) {
                *(unsigned int *)__optval = m_pcb.keep_idle / 1000;
                *__optlen = sizeof(unsigned int);
                si_tcp_logdbg("TCP_KEEPIDLE value: %us", m_pcb.keep_idle / 1000);
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
#if LWIP_TCP_KEEPALIVE
        case TCP_KEEPINTVL:
            if (*__optlen >= sizeof(unsigned int)) {
                *(unsigned int *)__optval = m_pcb.keep_intvl / 1000;
                *__optlen = sizeof(unsigned int);
                si_tcp_logdbg("TCP_KEEPINTVL value: %us", m_pcb.keep_intvl / 1000);
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
        case TCP_KEEPCNT:
            if (*__optlen >= sizeof(unsigned int)) {
                *(unsigned int *)__optval = m_pcb.keep_cnt;
                *__optlen = sizeof(unsigned int);
                si_tcp_logdbg("TCP_KEEPCNT value: %us", m_pcb.keep_cnt);
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
#endif /* LWIP_TCP_KEEPALIVE */
        default:
            ret = SOCKOPT_HANDLE_BY_OS;
            break;
        }
        break;
    case SOL_SOCKET:
        switch (__optname) {
        case SO_ERROR: {
            // Read and clear only after the worker finishes publishing the
            // connection result, even if readiness was already observed.
            std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);
            if (*__optlen >= sizeof(int)) {
                *(int *)__optval = m_error_status;
                si_tcp_logdbg("(SO_ERROR) status: %d", m_error_status);
                m_error_status = 0;
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
        }
        case SO_REUSEADDR:
            if (*__optlen >= sizeof(int)) {
                *(int *)__optval = m_pcb.so_options & SOF_REUSEADDR;
                si_tcp_logdbg("(SO_REUSEADDR) reuse: %d", *(int *)__optval);
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
        case SO_KEEPALIVE:
            if (*__optlen >= sizeof(int)) {
                *(int *)__optval = (bool)(m_pcb.so_options & SOF_KEEPALIVE);
                si_tcp_logdbg("(SO_KEEPALIVE) keepalive: %d", *(int *)__optval);
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
        case SO_RCVBUF:
            if (*__optlen >= sizeof(int)) {
                *(int *)__optval = m_rcvbuff_max;
                si_tcp_logdbg("(SO_RCVBUF) rcvbuf=%d", m_rcvbuff_max);
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
        case SO_SNDBUF:
            if (*__optlen >= sizeof(int)) {
                *(int *)__optval = static_cast<int>(m_snd_buf_max);
                si_tcp_logdbg("(SO_SNDBUF) sndbuf=%d", *(int *)__optval);
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
        case SO_LINGER:
            if (*__optlen > 0) {
                memcpy(__optval, &m_linger, std::min<size_t>(*__optlen, sizeof(struct linger)));
                si_tcp_logdbg("(SO_LINGER) l_onoff = %d, l_linger = %d", m_linger.l_onoff,
                              m_linger.l_linger);
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;
        case SO_RCVTIMEO:
            if (*__optlen >= sizeof(struct timeval)) {
                struct timeval *tv = (struct timeval *)__optval;
                tv->tv_sec = m_loops_timer.get_timeout_msec() / 1000;
                tv->tv_usec = (m_loops_timer.get_timeout_msec() % 1000) * 1000;
                si_tcp_logdbg("(SO_RCVTIMEO) msec=%d", m_loops_timer.get_timeout_msec());
                ret = 0;
            } else {
                errno = EINVAL;
            }
            break;

        case SO_BINDTODEVICE:
            // todo add support
            errno = ENOPROTOOPT;
            break;
        case SO_MAX_PACING_RATE:
            ret = sockinfo::getsockopt(__level, __optname, __optval, __optlen);
            break;
        default:
            ret = SOCKOPT_HANDLE_BY_OS;
            break;
        }
        break;
    case IPPROTO_IP:
        switch (__optname) {
        default:
            ret = SOCKOPT_HANDLE_BY_OS;
            break;
        }
        break;
    default:
        ret = SOCKOPT_HANDLE_BY_OS;
        break;
    }

    BULLSEYE_EXCLUDE_BLOCK_START
    if (ret && ret != SOCKOPT_HANDLE_BY_OS) {
        si_tcp_logdbg("getsockopt failed (ret=%d %m)", ret);
    }
    BULLSEYE_EXCLUDE_BLOCK_END
    return ret;
}

int sockinfo_tcp::getsockopt(int __level, int __optname, void *__optval, socklen_t *__optlen)
{
    if (m_family == AF_INET && __level == IPPROTO_IP) {
        if (__optname == IP_TRANSPARENT) {
            if (is_shadow_socket_present()) {
                return SYSCALL(getsockopt, m_fd, __level, __optname, __optval, __optlen);
            }
            if (__optlen == nullptr) {
                errno = EFAULT;
                return -1;
            }
            if (static_cast<int>(*__optlen) < 0) {
                errno = EINVAL;
                return -1;
            }
            if (*__optlen == 0) {
                return 0;
            }
            const int enabled = is_ip_transparent();
            *__optlen = *__optlen < sizeof(enabled) ? 1U : sizeof(enabled);
            if (__optval == nullptr) {
                errno = EFAULT;
                return -1;
            }
            if (*__optlen == 1) {
                *static_cast<unsigned char *>(__optval) = enabled;
            } else {
                memcpy(__optval, &enabled, sizeof(enabled));
            }
            return 0;
        }
        // Envoy can recover the original destination from the accepted local endpoint.
        if (__optname == SO_ORIGINAL_DST) {
            if (is_shadow_socket_present()) {
                return SYSCALL(getsockopt, m_fd, __level, __optname, __optval, __optlen);
            }
            errno = ENOPROTOOPT;
            return -1;
        }
    }
    int ret = getsockopt_offload(__level, __optname, __optval, __optlen);
    if (ret != SOCKOPT_HANDLE_BY_OS) {
        return ret;
    } else {
        char buf[256];
        snprintf(buf, sizeof(buf),
                 "unimplemented getsockopt __level=%#x, __optname=%#x, __optlen=%d",
                 (unsigned)__level, (unsigned)__optname, __optlen ? *__optlen : 0);
        buf[sizeof(buf) - 1] = '\0';

        VLOG_PRINTF_INFO(safe_mce_sys().exception_handling.get_log_severity(), "%s", buf);
        int rc = handle_exception_flow();
        switch (rc) {
        case -1:
            return rc;
        case -2:
            xlio_throw_object_with_msg(xlio_unsupported_api, buf);
        }
    }

    if (!is_shadow_socket_present()) {
        // Avoid getsockopt(2) syscall when there is no shadow socket.
        errno = ENOPROTOOPT;
        return -1;
    }

    ret = SYSCALL(getsockopt, m_fd, __level, __optname, __optval, __optlen);

    BULLSEYE_EXCLUDE_BLOCK_START
    if (ret) {
        si_tcp_logdbg("getsockopt failed (ret=%d %m)", ret);
    }
    BULLSEYE_EXCLUDE_BLOCK_END
    return ret;
}

int sockinfo_tcp::getsockname(sockaddr *__name, socklen_t *__namelen)
{
    __log_info_func("");

    if (m_sock_offload == TCP_SOCK_PASSTHROUGH) {
        si_tcp_logdbg("passthrough - go to OS getsockname");
        return SYSCALL(getsockname, m_fd, __name, __namelen);
    }

    // according to man address should be truncated if given struct is too small
    if (__name && __namelen) {
        if ((int)*__namelen < 0) {
            si_tcp_logdbg("negative __namelen is not supported: %d", *__namelen);
            errno = EINVAL;
            return -1;
        }

        m_bound.get_sa_by_family(__name, *__namelen, m_family);
        if (unlikely(g_vlogger_level >= VLOG_DEBUG) && is_incoming() && is_ip_transparent()) {
            vlog_printf(VLOG_DEBUG,
                        "ip-transparent original-dst local=%s peer=%s fd=%d api=getsockname\n",
                        m_bound.to_str_ip_port(true).c_str(),
                        m_connected.to_str_ip_port(true).c_str(), m_fd);
        }
    }

    return 0;
}

int sockinfo_tcp::getpeername(sockaddr *__name, socklen_t *__namelen)
{
    __log_info_func("");

    if (m_sock_offload == TCP_SOCK_PASSTHROUGH) {
        si_tcp_logdbg("passthrough - go to OS getpeername");
        return SYSCALL(getpeername, m_fd, __name, __namelen);
    }

    if (m_conn_state < TCP_CONN_CONNECTED) {
        errno = ENOTCONN;
        return -1;
    }

    // according to man address should be truncated if given struct is too small
    if (__name && __namelen) {
        if ((int)*__namelen < 0) {
            si_tcp_logdbg("negative __namelen is not supported: %d", *__namelen);
            errno = EINVAL;
            return -1;
        }

        si_tcp_logfunc("m_connected: %s, family: %u", m_connected.to_str_ip_port(true).c_str(),
                       static_cast<unsigned int>(m_family));
        m_connected.get_sa_by_family(__name, *__namelen, m_family);
    }

    return 0;
}

int sockinfo_tcp::rx_wait_helper(int &poll_count, bool blocking)
{
    epoll_event rx_epfd_events[SI_RX_EPFD_EVENT_MAX];
    // poll for completion
    __log_info_func("");
    poll_count++;
    // if in listen state go directly to wait part

    consider_rings_migration_rx();

    // There's only one CQ
    m_rx_ring_map_lock.lock();
    auto prev_sndbuf = sndbuf_available();
    bool all_drained = false;
    if (has_epoll_context() && !blocking) {
        all_drained =
            m_econtext->ring_poll_and_process_element(nullptr, epoll_poll_type_t::POLL_RX_ONLY);
    } else {
        all_drained = poll_and_progress_rx();
    }
    m_rx_ring_map_lock.unlock();

    lock_tcp_con(); // We must take a lock before checking m_n_rx_pkt_ready_list_count
    bool progress = check_last_rx_poll_progress(prev_sndbuf, all_drained);
    bool is_timeout = (!progress) ? m_loops_timer.is_timeout() : false; // Socket lock required.
    unlock_tcp_con(); // Must happen before g_event_handler_manager_local.do_tasks();

    if (progress) {
        return 1;
    }

    if (safe_mce_sys().tcp_ctl_thread == option_tcp_ctl_thread::CTL_THREAD_DELEGATE_TCP_TIMERS) {
        // There are scenarios when rx_wait_helper is called in an infinite loop but exits before
        // OS epoll_wait. Delegated TCP timers must be attempted in such case.
        // This is a slow path. So calling chrono::now(), even with every iteration, is OK here.
        g_event_handler_manager_local.do_tasks();
    }

    // if in blocking accept state skip poll phase and go to sleep directly
    if (!blocking || is_timeout || g_b_exit) {
        errno = (!g_b_exit ? EAGAIN : EINTR);
        return -1;
    }

    if (poll_count < safe_mce_sys().rx_poll_num || safe_mce_sys().rx_poll_num == -1) {
        return 0;
    }

    // If we polling too much - go to sleeps
    /* coverity[double_lock] */
    m_rx_ring_map_lock.lock();
    si_tcp_logfuncall("%d: too many polls without data blocking=%d", m_fd, blocking);
    if (likely(m_p_rx_ring)) {
        if (!m_p_rx_ring->request_notification(CQT_RX)) { // Arming CQs
            m_rx_ring_map_lock.unlock();
            return 0;
        }
    } else {
        rx_ring_map_t::iterator rx_ring_iter;
        for (rx_ring_iter = m_rx_ring_map.begin(); rx_ring_iter != m_rx_ring_map.end();
             rx_ring_iter++) {
            if (rx_ring_iter->second->refcnt <= 0) {
                continue;
            }
            ring *p_ring = rx_ring_iter->first;
            if (p_ring) {
                if (!p_ring->request_notification(CQT_RX)) {
                    m_rx_ring_map_lock.unlock();
                    return 0;
                }
            }
        }
    }

    // Do another poll to avoid request notification race with incoming packets.
    prev_sndbuf = sndbuf_available();
    all_drained = poll_and_progress_rx();
    m_rx_ring_map_lock.unlock();

    lock_tcp_con(); // We must take a lock before checking m_n_rx_pkt_ready_list_count
    progress = check_last_rx_poll_progress(prev_sndbuf, all_drained);
    // End of do another poll.

    if (progress || m_ready_conn_cnt) {
        unlock_tcp_con();
        return 1;
    }

    m_sock_wakeup_pipe.going_to_sleep();
    unlock_tcp_con();

    int ret = os_wait_sock_rx_epfd(rx_epfd_events, SI_RX_EPFD_EVENT_MAX);

    lock_tcp_con();
    m_sock_wakeup_pipe.return_from_sleep();
    unlock_tcp_con();

    if (ret <= 0) {
        return ret;
    }

    for (int event_idx = 0; event_idx < ret; event_idx++) {
        int fd = rx_epfd_events[event_idx].data.fd;
        if (m_sock_wakeup_pipe.is_wakeup_fd(fd)) { // wakeup event
            lock_tcp_con();
            m_sock_wakeup_pipe.remove_wakeup_fd();
            unlock_tcp_con();
            continue;
        }

        // Check if OS fd is ready for reading
        if (fd == m_fd) {
            continue;
        }

        // poll cq. fd == cq channel fd.
        assert(g_p_fd_collection);
        cq_channel_info *p_cq_ch_info = g_p_fd_collection->get_cq_channel_fd(fd);
        if (p_cq_ch_info) {
            ring *p_ring = p_cq_ch_info->get_ring();
            if (p_ring) {
                p_ring->wait_for_notification_and_process_element();
            }
        }
    }
    return ret;
}

bool sockinfo_tcp::poll_and_progress_rx()
{
    // We need to consider what to do in case poll_and_process_element_rx fails on try_lock.
    // It can be too expansive for the application to get nothing just because of lock contention.
    // In this case it will be better to have a lock() version of poll_and_process_element_rx.
    // And then we should continue polling untill we have ready packets or we drained the CQ.
    bool all_drained = true;
    if (likely(m_p_rx_ring)) {
        all_drained = m_p_rx_ring->poll_and_process_element_rx();
    } else { // There's more than one CQ, go over each one
        rx_ring_map_t::iterator rx_ring_iter;
        for (rx_ring_iter = m_rx_ring_map.begin(); rx_ring_iter != m_rx_ring_map.end();
             rx_ring_iter++) {
            if (unlikely(rx_ring_iter->second->refcnt <= 0)) {
                __log_err("Attempt to poll illegal cq");
                continue;
            }

            all_drained &= rx_ring_iter->first->poll_and_process_element_rx();
        }
    }

    return all_drained;
}

bool sockinfo_tcp::check_last_rx_poll_progress(unsigned int prev_sndbuf, bool all_drained)
{
    bool sndbuf_change = (sndbuf_available() != prev_sndbuf);
    if (likely(m_n_rx_pkt_ready_list_count || !all_drained || sndbuf_change)) {
        // Got completions from CQ
        __log_entry_funcall("Ready %d packets", m_n_rx_pkt_ready_list_count);
        IF_STATS(m_p_socket_stats->counters.n_rx_poll_hit++);
        return true;
    }

    IF_STATS(m_p_socket_stats->counters.n_rx_poll_miss++);
    return false;
}

mem_buf_desc_t *sockinfo_tcp::get_next_desc(mem_buf_desc_t *p_desc)
{
    m_rx_pkt_ready_list.pop_front();
    IF_STATS(m_p_socket_stats->n_rx_ready_pkt_count--);

    m_n_rx_pkt_ready_list_count--;
    if (p_desc->p_next_desc) {
        mem_buf_desc_t *prev = p_desc;
        p_desc = p_desc->p_next_desc;
        prev->rx.sz_payload = prev->lwip_pbuf.len;
        p_desc->rx.sz_payload = p_desc->lwip_pbuf.tot_len =
            prev->lwip_pbuf.tot_len - prev->lwip_pbuf.len;
        p_desc->rx.n_frags = --prev->rx.n_frags;
        p_desc->inc_ref_count();
        m_rx_pkt_ready_list.push_front(p_desc);
        m_n_rx_pkt_ready_list_count++;
        prev->lwip_pbuf.next = nullptr;
        prev->p_next_desc = nullptr;
        prev->rx.n_frags = 1;
        IF_STATS(m_p_socket_stats->n_rx_ready_pkt_count++);
        reuse_buffer(prev);
    } else {
        reuse_buffer(p_desc);
    }
    if (m_n_rx_pkt_ready_list_count) {
        return m_rx_pkt_ready_list.front();
    } else {
        return nullptr;
    }
}

mem_buf_desc_t *sockinfo_tcp::get_next_desc_peek(mem_buf_desc_t *pdesc, int &rx_pkt_ready_list_idx)
{

    if (unlikely(pdesc->p_next_desc)) {
        pdesc = pdesc->p_next_desc;
    } else if (rx_pkt_ready_list_idx < m_n_rx_pkt_ready_list_count) {
        pdesc = m_rx_pkt_ready_list[rx_pkt_ready_list_idx];
        rx_pkt_ready_list_idx++;
    } else {
        pdesc = nullptr;
    }

    return pdesc;
}

timestamps_t *sockinfo_tcp::get_socket_timestamps()
{
    return &m_rx_timestamps;
}

void sockinfo_tcp::statistics_print(vlog_levels_t log_level /* = VLOG_DEBUG */)
{
    const char *const tcp_sock_state_str[] = {
        "NA",
        "TCP_SOCK_INITED",
        "TCP_SOCK_BOUND",
        "TCP_SOCK_LISTEN_READY",
        "TCP_SOCK_ACCEPT_READY",
        "TCP_SOCK_CONNECTED_RD",
        "TCP_SOCK_CONNECTED_WR",
        "TCP_SOCK_CONNECTED_RDWR",
        "TCP_SOCK_ASYNC_CONNECT",
        "TCP_SOCK_ACCEPT_SHUT",
    };

    const char *const tcp_conn_state_str[] = {
        "TCP_CONN_INIT",    "TCP_CONN_CONNECTING", "TCP_CONN_CONNECTED", "TCP_CONN_FAILED",
        "TCP_CONN_TIMEOUT", "TCP_CONN_ERROR",      "TCP_CONN_RESETED",
    };
    struct tcp_pcb pcb;
    tcp_sock_state_e sock_state;
    tcp_conn_state_e conn_state;
    u32_t last_unsent_seqno = 0, last_unacked_seqno = 0, first_unsent_seqno = 0,
          first_unacked_seqno = 0;
    u32_t last_unsent_len = 0, last_unacked_len = 0, first_unsent_len = 0, first_unacked_len = 0;
    int rcvbuff_max, rcvbuff_current, rcvbuff_non_tcp_recved, rx_pkt_ready_list_size;

    sockinfo::statistics_print(log_level);

    // Prepare data
    lock_tcp_con();

    pcb = m_pcb;

    if (m_pcb.unsent) {
        first_unsent_seqno = m_pcb.unsent->seqno;
        first_unsent_len = m_pcb.unsent->len;

        if (m_pcb.last_unsent) {
            last_unsent_seqno = m_pcb.last_unsent->seqno;
            last_unsent_len = m_pcb.last_unsent->len;
        }
    }

    if (m_pcb.unacked) {
        first_unacked_seqno = m_pcb.unacked->seqno;
        first_unacked_len = m_pcb.unacked->len;

        if (m_pcb.last_unacked) {
            last_unacked_seqno = m_pcb.last_unacked->seqno;
            last_unacked_len = m_pcb.last_unacked->len;
        }
    }

    sock_state = m_sock_state;
    conn_state = m_conn_state;
    rcvbuff_max = m_rcvbuff_max;
    rcvbuff_current = m_rcvbuff_current;
    rcvbuff_non_tcp_recved = m_rcvbuff_non_tcp_recved;
    rx_pkt_ready_list_size = m_rx_pkt_ready_list.size();

    unlock_tcp_con();

    // Socket data
    vlog_printf(log_level, "Socket state : %s\n", tcp_sock_state_str[sock_state]);
    vlog_printf(log_level, "Connection state : %s\n", tcp_conn_state_str[conn_state]);
    vlog_printf(log_level,
                "Receive buffer : m_rcvbuff_current %d, m_rcvbuff_max %d, "
                "m_rcvbuff_non_tcp_recved %d\n",
                rcvbuff_current, rcvbuff_max, rcvbuff_non_tcp_recved);
    vlog_printf(log_level, "Rx lists size : m_rx_pkt_ready_list %d\n", rx_pkt_ready_list_size);

    // PCB data
    vlog_printf(log_level, "PCB state : %s\n", tcp_state_str[get_tcp_state(&pcb)]);
    vlog_printf(log_level, "PCB flags : 0x%x\n", pcb.flags);
    vlog_printf(log_level, "Segment size : mss %hu, advtsd_mss %hu\n", pcb.mss, pcb.advtsd_mss);

    // Window scaling
    if (pcb.flags & TF_WND_SCALE) {
        vlog_printf(log_level, "Window scaling : ENABLED, rcv_scale %u, snd_scale %u\n",
                    pcb.rcv_scale, pcb.snd_scale);

        // Receive and send windows
        vlog_printf(log_level,
                    "Receive window : rcv_wnd %u (%u), rcv_ann_wnd %u (%u), rcv_wnd_max %u (%u), "
                    "rcv_wnd_max_desired %u (%u)\n",
                    pcb.rcv_wnd, RCV_WND_SCALE(&pcb, pcb.rcv_wnd), pcb.rcv_ann_wnd,
                    RCV_WND_SCALE(&pcb, pcb.rcv_ann_wnd), pcb.rcv_wnd_max,
                    RCV_WND_SCALE(&pcb, pcb.rcv_wnd_max), pcb.rcv_wnd_max_desired,
                    RCV_WND_SCALE(&pcb, pcb.rcv_wnd_max_desired));

        vlog_printf(log_level, "Send window : snd_wnd %u (%u), snd_wnd_max %u (%u)\n", pcb.snd_wnd,
                    (pcb.snd_wnd >> pcb.snd_scale), pcb.snd_wnd_max,
                    (pcb.snd_wnd_max >> pcb.snd_scale));
    } else {
        vlog_printf(log_level, "Window scaling : DISABLED\n");

        // Receive and send windows
        vlog_printf(log_level,
                    "Receive window : rcv_wnd %u, rcv_ann_wnd %u, rcv_wnd_max %u, "
                    "rcv_wnd_max_desired %u\n",
                    pcb.rcv_wnd, pcb.rcv_ann_wnd, pcb.rcv_wnd_max, pcb.rcv_wnd_max_desired);

        vlog_printf(log_level, "Send window : snd_wnd %u, snd_wnd_max %u\n", pcb.snd_wnd,
                    pcb.snd_wnd_max);
    }

    // Congestion variable
    vlog_printf(log_level, "Congestion : cwnd %u\n", pcb.cwnd);

    // Receiver variables
    vlog_printf(log_level, "Receiver data : rcv_nxt %u, rcv_ann_right_edge %u\n", pcb.rcv_nxt,
                pcb.rcv_ann_right_edge);

    // Sender variables
    vlog_printf(log_level, "Sender data : snd_nxt %u, snd_wl1 %u, snd_wl2 %u\n", pcb.snd_nxt,
                pcb.snd_wl1, pcb.snd_wl2);

    // Send buffer
    vlog_printf(log_level, "Send buffer : snd_buf %d, snd_buf_max %u\n", m_snd_buf.load(),
                m_snd_buf_max);

    // Retransmission
    vlog_printf(log_level, "Retransmission : rtime %hd, rto_us %d, rto_deadline_us %lld, nrtx %u\n",
                pcb.rtime, (int)pcb.rto_us, (long long)pcb.rto_deadline_us, pcb.nrtx);

    // RTT
    vlog_printf(log_level, "RTT variables : rttest_us %lld, rtseq %u, sa_us %d, sv_us %d\n",
                (long long)pcb.rttest_us, pcb.rtseq, (int)pcb.sa_us, (int)pcb.sv_us);

    // First unsent
    if (first_unsent_seqno) {
        vlog_printf(log_level, "First unsent : seqno %u, len %hu, seqno + len %u\n",
                    first_unsent_seqno, first_unsent_len, first_unsent_seqno + first_unsent_len);

        // Last unsent
        if (last_unsent_seqno) {
            vlog_printf(log_level, "Last unsent : seqno %u, len %hu, seqno + len %u\n",
                        last_unsent_seqno, last_unsent_len, last_unsent_seqno + last_unsent_len);
        }
    } else {
        vlog_printf(log_level, "First unsent : NULL\n");
    }

    // First unsent
    if (first_unacked_seqno) {
        vlog_printf(log_level, "First unacked : seqno %u, len %hu, seqno + len %u\n",
                    first_unacked_seqno, first_unacked_len,
                    first_unacked_seqno + first_unacked_len);

        // Last unacked
        if (last_unacked_seqno) {
            vlog_printf(log_level, "Last unacked : seqno %u, len %hu, seqno + len %u\n",
                        last_unacked_seqno, last_unacked_len,
                        last_unacked_seqno + last_unacked_len);
        }
    } else {
        vlog_printf(log_level, "First unacked : NULL\n");
    }

    // Acknowledge
    vlog_printf(log_level, "Acknowledge : lastack %u\n", pcb.lastack);

    // TCP timestamp
#if LWIP_TCP_TIMESTAMPS
    if (pcb.flags & TF_TIMESTAMP) {
        vlog_printf(log_level, "Timestamp : ts_lastacksent %u, ts_recent %u\n", pcb.ts_lastacksent,
                    pcb.ts_recent);
    }
#endif
}

inline void sockinfo_tcp::non_tcp_recved(int rx_len)
{
    m_rcvbuff_current -= rx_len;
    // data that was not tcp_recved should do it now.
    if (m_rcvbuff_non_tcp_recved > 0) {
        int bytes_to_tcp_recved = std::min(m_rcvbuff_non_tcp_recved, rx_len);
        tcp_recved(&m_pcb, bytes_to_tcp_recved, true);
        m_rcvbuff_non_tcp_recved -= bytes_to_tcp_recved;
    }
}

mem_buf_desc_t *sockinfo_tcp::tcp_tx_mem_buf_alloc(pbuf_type type)
{
    dst_entry_tcp *p_dst = (dst_entry_tcp *)(m_p_connected_dst_entry);
    mem_buf_desc_t *desc = nullptr;

    if (likely(p_dst)) {
        /* Currently this method is called from TLS layer without locks */
        m_tcp_con_lock.lock();
        desc = p_dst->get_buffer(type, nullptr);
        m_tcp_con_lock.unlock();
    }
    return desc;
}

void sockinfo_tcp::tcp_rx_mem_buf_free(mem_buf_desc_t *p_desc)
{
    reuse_buffer(p_desc);
}

struct pbuf *sockinfo_tcp::tcp_tx_pbuf_alloc(void *p_conn, pbuf_type type, pbuf_desc *desc,
                                             struct pbuf *p_buff)
{
    sockinfo_tcp *p_si_tcp = (sockinfo_tcp *)(((struct tcp_pcb *)p_conn)->my_container);
    dst_entry_tcp *p_dst = (dst_entry_tcp *)(p_si_tcp->m_p_connected_dst_entry);
    mem_buf_desc_t *p_desc = nullptr;

    if (likely(p_dst)) {
        p_desc = p_dst->get_buffer(type, desc);
    }
    if (likely(p_desc) && p_desc->lwip_pbuf.type == PBUF_ZEROCOPY) {
        if (p_desc->lwip_pbuf.desc.attr == PBUF_DESC_EXPRESS) {
            p_desc->m_flags |= mem_buf_desc_t::ZCOPY;
            p_desc->tx.zc.callback = tcp_express_zc_callback;
            if (p_buff) {
                mem_buf_desc_t *p_prev_desc = reinterpret_cast<mem_buf_desc_t *>(p_buff);
                p_desc->tx.zc.ctx = p_prev_desc->tx.zc.ctx;
            } else {
                p_desc->tx.zc.ctx = reinterpret_cast<void *>(p_si_tcp);
            }
        }
    }
    return (struct pbuf *)p_desc;
}

void sockinfo_tcp::tcp_rx_pbuf_free(struct pbuf *p_buff)
{
    mem_buf_desc_t *desc = (mem_buf_desc_t *)p_buff;

    if (desc->p_desc_owner && p_buff->type != PBUF_ZEROCOPY) {
        desc->p_desc_owner->mem_buf_rx_release(desc);
    } else {
        buffer_pool::free_rx_lwip_pbuf_custom(p_buff);
    }
}

// single buffer only
void sockinfo_tcp::tcp_tx_pbuf_free(void *p_conn, struct pbuf *p_buff)
{
    sockinfo_tcp *p_si_tcp = (sockinfo_tcp *)(((struct tcp_pcb *)p_conn)->my_container);
    dst_entry_tcp *p_dst = (dst_entry_tcp *)(p_si_tcp->m_p_connected_dst_entry);

    if (likely(p_dst)) {
        p_dst->put_buffer((mem_buf_desc_t *)p_buff);
    } else if (p_buff) {
        mem_buf_desc_t *p_desc = (mem_buf_desc_t *)p_buff;

        // potential race, ref is protected here by tcp lock, and in ring by ring_tx lock
        if (likely(p_desc->lwip_pbuf_get_ref_count())) {
            p_desc->lwip_pbuf_dec_ref_count();
        } else {
            __log_err("ref count of %p is already zero, double free??", p_desc);
        }

        if (p_desc->lwip_pbuf.ref == 0) {
            p_desc->p_next_desc = nullptr;
            buffer_pool::free_tx_lwip_pbuf_custom(p_buff);
        }
    }
}

/*static*/
void sockinfo_tcp::tcp_express_zc_callback(mem_buf_desc_t *p_desc)
{
    sockinfo_tcp *si = reinterpret_cast<sockinfo_tcp *>(p_desc->tx.zc.ctx);
    const uintptr_t opaque_op = reinterpret_cast<uintptr_t>(p_desc->lwip_pbuf.desc.opaque);

    if (opaque_op && si->m_p_group && si->m_p_group->m_socket_comp_cb) {
        si->m_p_group->m_socket_comp_cb(reinterpret_cast<xlio_socket_t>(si),
                                        si->m_xlio_socket_userdata, opaque_op);
    }
}

struct tcp_seg *sockinfo_tcp::tcp_seg_alloc_direct(void *p_conn)
{
    sockinfo_tcp *p_si_tcp = (sockinfo_tcp *)(((struct tcp_pcb *)p_conn)->my_container);
    return p_si_tcp->get_tcp_seg_direct();
}

struct tcp_seg *sockinfo_tcp::tcp_seg_alloc_cached(void *p_conn)
{
    sockinfo_tcp *p_si_tcp = (sockinfo_tcp *)(((struct tcp_pcb *)p_conn)->my_container);
    return p_si_tcp->get_tcp_seg_cached();
}

void sockinfo_tcp::tcp_seg_free_direct(void *p_conn, struct tcp_seg *seg)
{
    sockinfo_tcp *p_si_tcp = (sockinfo_tcp *)(((struct tcp_pcb *)p_conn)->my_container);
    p_si_tcp->put_tcp_seg_direct(seg);
}

void sockinfo_tcp::tcp_seg_free_cached(void *p_conn, struct tcp_seg *seg)
{
    sockinfo_tcp *p_si_tcp = (sockinfo_tcp *)(((struct tcp_pcb *)p_conn)->my_container);
    p_si_tcp->put_tcp_seg_cached(seg);
}

void sockinfo_tcp::return_tcp_segs(struct tcp_seg *seg)
{
    (likely(m_p_rx_ring)) ? m_p_rx_ring->put_tcp_segs(seg) : g_tcp_seg_pool->put_objs(seg);
}

struct tcp_seg *sockinfo_tcp::get_tcp_seg_direct()
{
    return likely(m_p_rx_ring) ? m_p_rx_ring->get_tcp_segs(1U) : g_tcp_seg_pool->get_objs(1U);
}

struct tcp_seg *sockinfo_tcp::get_tcp_seg_cached()
{
    if (!m_tcp_seg_list) {
        m_tcp_seg_list = (likely(m_p_rx_ring))
            ? m_p_rx_ring->get_tcp_segs(m_sysvar_tx_segs_batch_tcp)
            : g_tcp_seg_pool->get_objs(m_sysvar_tx_segs_batch_tcp);

        if (unlikely(!m_tcp_seg_list)) {
            return nullptr;
        }
        m_tcp_seg_count += m_sysvar_tx_segs_batch_tcp;
    }

    tcp_seg *head = m_tcp_seg_list;
    m_tcp_seg_list = head->next;
    head->next = nullptr;
    ++m_tcp_seg_in_use;

    return head;
}

// Assumed seg != nullptr
void sockinfo_tcp::put_tcp_seg_direct(struct tcp_seg *seg)
{
    seg->next = nullptr; // We occasionally get here trashed seg->next.
    return_tcp_segs(seg);
}

void sockinfo_tcp::put_tcp_seg_cached(struct tcp_seg *seg)
{
    if (unlikely(!seg)) {
        return;
    }

    seg->next = m_tcp_seg_list;
    m_tcp_seg_list = seg;
    --m_tcp_seg_in_use;
    if (m_tcp_seg_count > 2U * m_sysvar_tx_segs_batch_tcp &&
        m_tcp_seg_in_use < m_tcp_seg_count / 2U) {
        return_tcp_segs(tcp_seg_pool::split_obj_list((m_tcp_seg_count - m_tcp_seg_in_use) / 2U,
                                                     m_tcp_seg_list, m_tcp_seg_count));
    }
}

tcp_timers_collection::tcp_timers_collection()
    : tcp_timers_collection(safe_mce_sys().tcp_timer_resolution_msec /
                            safe_mce_sys().timer_resolution_msec)
{
}

tcp_timers_collection::tcp_timers_collection(int intervals)
{
    m_n_intervals_size = intervals;
    m_p_intervals.resize(m_n_intervals_size);
}

// coverity[UNCAUGHT_EXCEPT]
tcp_timers_collection::~tcp_timers_collection()
{
    for (auto &bucket : m_p_intervals) {
        while (!bucket.empty()) {
            remove_timer(bucket.front());
        }
    }
    if (m_n_count) {
        __log_dbg("Not all TCP socket timers have been removed, count=%d", m_n_count);
    }
}

event_handler_manager *tcp_timers_collection::get_event_mgr()
{
    if (m_p_group) {
        return m_p_group->get_event_handler();
    } else if (safe_mce_sys().tcp_ctl_thread ==
               option_tcp_ctl_thread::CTL_THREAD_DELEGATE_TCP_TIMERS) {
        return &g_event_handler_manager_local;
    } else {
        return g_p_event_handler_manager;
    }
}

void tcp_timers_collection::clean_obj()
{
    if (is_cleaned()) {
        return;
    }

    set_cleaned();
    m_timer_handle = nullptr;

    event_handler_manager *p_event_mgr = get_event_mgr();
    if (p_event_mgr->is_running()) {
        p_event_mgr->unregister_timers_event_and_delete(this);
    } else {
        cleanable_obj::clean_obj();
    }
}

void tcp_timers_collection::handle_timer_expired(void *user_data)
{
    NOT_IN_USE(user_data);
    sock_list &bucket = m_p_intervals[m_n_location];
    m_n_location = (m_n_location + 1) % m_n_intervals_size;

    if (bucket.empty()) {
        return;
    }

    const int64_t timer_now_us = clock_gettime_monotonic_us();
    xlio_time_dbg_inc_timer_pass();

    auto iter = bucket.begin();
    while (iter != bucket.end()) {
        sockinfo_tcp *p_sock = *iter;
        // Must increment iterator first, the socket can be erased below in case of local timers.
        iter++;

        if (!p_sock->trylock_tcp_con()) {
            bool destroyable = false;
            if (!p_sock->is_cleaned()) {
                p_sock->handle_timer_expired(timer_now_us);
                p_sock->note_tcp_timer_attempt_acquired();
                destroyable = p_sock->is_destroyable_no_lock();
            }
            p_sock->unlock_tcp_con();
            if (destroyable) {
                if (p_sock->get_poll_group()) {
                    p_sock->get_poll_group()->mark_socket_to_destroy(p_sock);
                } else {
                    g_p_fd_collection->destroy_sockfd(p_sock);
                }
            }
        } else {
            /* trylock_tcp_con() returns nonzero on contention. */
            p_sock->note_tcp_timer_attempt_missed();
        }
    }
}

void tcp_timers_collection::add_new_timer(sockinfo_tcp *sock)
{
    if (!sock) {
        __log_warn("Trying to add timer for null TCP socket %p", sock);
        return;
    }

    sock_list &bucket = m_p_intervals[m_n_next_insert_bucket];
    bucket.emplace_back(sock);
    auto result =
        m_sock_remove_map.emplace(sock, std::make_tuple(m_n_next_insert_bucket, --(bucket.end())));

    // If the socket already exists in m_sock_remove_map, emplace returns false in result.second
    // Mainly for sanity check, we don't expect it.
    if (unlikely(!result.second)) {
        __log_warn("Trying to add timer twice for TCP socket %p", sock);
        bucket.pop_back();
        return;
    }

    m_n_next_insert_bucket = (m_n_next_insert_bucket + 1) % m_n_intervals_size;
    if (0 == m_n_count++) {
        m_timer_handle = get_event_mgr()->register_timer_event(safe_mce_sys().timer_resolution_msec,
                                                               this, PERIODIC_TIMER, nullptr);
    }

    __log_dbg("New TCP socket [%p] timer was added", sock);
}

void tcp_timers_collection::remove_timer(sockinfo_tcp *sock)
{
    auto node = m_sock_remove_map.find(sock);
    if (node != m_sock_remove_map.end()) {
        m_p_intervals[std::get<0>(node->second)].erase(std::get<1>(node->second));
        m_sock_remove_map.erase(node);
        sock->set_timer_registered(false);

        if (!(--m_n_count)) {
            if (m_timer_handle) {
                get_event_mgr()->unregister_timer_event(this, m_timer_handle);
                m_timer_handle = nullptr;
            }
        }

        __log_dbg("TCP socket [%p] timer was removed", sock);
    } else {
        // Listen sockets are not added to timers but this method is still called.
        __log_dbg("TCP socket [%p] timer was not found (listen socket)", sock);
    }
}

thread_local_tcp_timers::thread_local_tcp_timers()
    : tcp_timers_collection(1)
{
}

thread_local_tcp_timers::~thread_local_tcp_timers()
{
    m_timer_handle = nullptr;
    // We don't call base class destructor. All leftover timers are ignored.
}

void sockinfo_tcp::update_header_field(data_updater *updater)
{
    lock_tcp_con();

    if (m_p_connected_dst_entry) {
        updater->update_field(*m_p_connected_dst_entry);
    }

    unlock_tcp_con();
}

bool sockinfo_tcp::is_utls_supported(int direction) const
{
    bool result = false;

#ifdef DEFINED_UTLS
    ring *p_ring = get_tx_ring();

    if (direction & UTLS_MODE_TX) {
        result = result || (safe_mce_sys().enable_utls_tx && p_ring && p_ring->tls_tx_supported());
    }
    if (direction & UTLS_MODE_RX) {
        /*
         * For RX support we still can use TX ring capabilities,
         * because it refers to the same NIC as RX ring.
         */
        result = result || (safe_mce_sys().enable_utls_rx && p_ring && p_ring->tls_rx_supported());
    }
#else
    NOT_IN_USE(direction);
#endif /* DEFINED_UTLS */
    return result;
}

inline bool sockinfo_tcp::handle_bind_no_port(int &bind_ret, in_port_t in_port,
                                              const sockaddr *__addr, socklen_t __addrlen)
{
#define RETURN_FROM_BIND   true
#define CONTINUE_WITH_BIND false

    if (in_port) {
        return CONTINUE_WITH_BIND;
    }

    if (m_sock_state == TCP_SOCK_BOUND_NO_PORT) {
        // bind call from connect()
        if ((bind_ret = g_bind_no_port->bind_and_set_port_map(m_bound, m_connected, m_fd))) {
            return RETURN_FROM_BIND;
        }
    } else {
        // first bind call with port 0, we set SO_REUSEPORT so we will be able to bind to a
        // specific port later when we reuse port
        int so_reuseport = 1;
        if ((bind_ret = SYSCALL(setsockopt, m_fd, SOL_SOCKET, SO_REUSEPORT, &so_reuseport,
                                sizeof(so_reuseport)))) {
            return RETURN_FROM_BIND;
        }
        m_bound.set_sockaddr(__addr, __addrlen);
        m_sock_state = TCP_SOCK_BOUND_NO_PORT;
        return RETURN_FROM_BIND;
    }

    return CONTINUE_WITH_BIND;
}

void sockinfo_tcp::make_dirty()
{
    if (!m_b_xlio_socket_dirty) {
        m_b_xlio_socket_dirty = true;
        if (m_p_group) {
            m_p_group->add_dirty_socket(this);
        }
    }
}

int sockinfo_tcp::tcp_tx_express(const struct iovec *iov, unsigned iov_len, uint32_t mkey,
                                 unsigned flags, void *opaque_op)
{
    pbuf_desc mdesc;

    switch (flags & XLIO_EXPRESS_OP_TYPE_MASK) {
    case XLIO_EXPRESS_OP_TYPE_DESC:
        mdesc.attr = PBUF_DESC_EXPRESS;
        break;
    case XLIO_EXPRESS_OP_TYPE_FILE_ZEROCOPY:
        mdesc.attr = PBUF_DESC_MDESC;
        break;
    default:
        errno = ENOPROTOOPT;
        return -1;
    };
    mdesc.mkey = mkey;
    mdesc.opaque = opaque_op;

    int bytes_written = 0;
    for (unsigned i = 0; i < iov_len; ++i) {
        bytes_written += iov[i].iov_len;
    }

    std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);

    if (flags & XLIO_EXPRESS_TX_COMMITTED) {
        /* Committed bytes were accepted by a send() that already returned their count.
         * The SHUT_WR latch (m_sock_state via is_rts()) gates only new sends, under
         * m_lock_snd, and the SHUTDOWN job is FIFO-ordered behind every committed TX job,
         * so a live pcb here cannot have sequenced its own FIN yet. Refuse only when the
         * pcb can no longer legally carry new data (own FIN sequenced by close(), or the
         * connection reset/closed): accepted bytes are never dropped on the latch.
         */
        const enum tcp_state pcb_state = get_tcp_state(&m_pcb);
        if (unlikely(pcb_state != ESTABLISHED && pcb_state != CLOSE_WAIT)) {
            errno = (m_conn_state == TCP_CONN_RESETED) ? ECONNRESET : EPIPE;
            stats_update_tx_errors(errno);
            return -1;
        }
    } else if (unlikely(!is_connected_and_ready_to_send())) {
        stats_update_tx_errors(errno);
        return -1;
    }

    err_t err = tcp_write_express(&m_pcb, iov, iov_len, &mdesc);
    if (unlikely(err != ERR_OK)) {
        // The only error in tcp_write_express() is a memory error.
        // TODO Need to fail subsequent is_rts(), but trigger FIN handshake on close().
        m_conn_state = TCP_CONN_ERROR;
        m_error_status = ENOMEM;
        errno = ENOMEM;
        stats_update_tx_errors(ENOMEM);
        return -1;
    }

    if (unlikely(m_p_socket_stats)) {
        m_p_socket_stats->counters.n_tx_sent_byte_count += bytes_written;
        m_p_socket_stats->counters.n_tx_sent_pkt_count++;
    }

    if (flags & XLIO_EXPRESS_MSG_SND_BUF) {
        m_snd_buf -= bytes_written;
    }

    if (!(flags & XLIO_EXPRESS_MSG_MORE)) {
        tcp_output(&m_pcb);
        m_b_xlio_socket_dirty = false;
    } else if (m_p_group) {
        make_dirty();
    }

    return bytes_written;
}

int sockinfo_tcp::tcp_tx_express_inline(const struct iovec *iov, unsigned iov_len, unsigned flags)
{
    pbuf_desc mdesc;
    int bytes_written = 0;

    memset(&mdesc, 0, sizeof(mdesc));
    mdesc.attr = PBUF_DESC_NONE;

    std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);

    if (unlikely(!is_connected_and_ready_to_send())) {
        stats_update_tx_errors(errno);
        return -1;
    }

    for (unsigned i = 0; i < iov_len; ++i) {
        bytes_written += iov[i].iov_len;
        err_t err = tcp_write(&m_pcb, iov[i].iov_base, iov[i].iov_len, 0, &mdesc);
        if (unlikely(err != ERR_OK)) {
            // XXX tcp_write() can return multiple errors.
            m_conn_state = TCP_CONN_ERROR;
            m_error_status = ENOMEM;
            errno = ENOMEM;
            stats_update_tx_errors(ENOMEM);
            return -1;
        }
    }

    if (unlikely(m_p_socket_stats)) {
        m_p_socket_stats->counters.n_tx_sent_byte_count += bytes_written;
        m_p_socket_stats->counters.n_tx_sent_pkt_count++;
    }

    if (!(flags & XLIO_EXPRESS_MSG_MORE)) {
        m_b_xlio_socket_dirty = false;
        tcp_output(&m_pcb);
    } else if (m_p_group) {
        make_dirty();
    }

    return bytes_written;
}

void sockinfo_tcp::flush()
{
    std::lock_guard<decltype(m_tcp_con_lock)> lock(m_tcp_con_lock);
    m_b_xlio_socket_dirty = false;
    tcp_output(&m_pcb);
}

ssize_t sockinfo_tcp::tcp_tx_handle_done_and_unlock(ssize_t total_tx, int errno_tmp)
{
    tcp_output(&m_pcb); // force data out

    if (unlikely(m_p_socket_stats)) {
        m_p_socket_stats->counters.n_tx_sent_byte_count += total_tx;
        m_p_socket_stats->counters.n_tx_sent_pkt_count++;
        m_p_socket_stats->n_tx_ready_byte_count += total_tx;
    }

    unlock_tcp_con();

    /* Restore errno on function entry in case success */
    errno = errno_tmp;

    return total_tx;
}

void sockinfo_tcp::stats_update_tx_errors(int error_number)
{
    if (unlikely(m_p_socket_stats)) {
        if (error_number == EAGAIN) {
            m_p_socket_stats->counters.n_tx_eagain++;
        } else {
            m_p_socket_stats->counters.n_tx_errors++;
        }
    }
}

ssize_t sockinfo_tcp::tcp_tx_handle_errno_and_unlock(int error_number)
{
    errno = error_number;

    stats_update_tx_errors(error_number);
    unlock_tcp_con();
    return -1;
}

ssize_t sockinfo_tcp::tcp_tx_handle_partial_send_and_unlock(ssize_t total_tx, int errno_to_report,
                                                            int errno_to_restore)
{
    if (total_tx > 0) {
        return tcp_tx_handle_done_and_unlock(total_tx, errno_to_restore);
    }
    si_tcp_logdbg("Returning with: %d", errno_to_report);
    return tcp_tx_handle_errno_and_unlock(errno_to_report);
}

bool sockinfo_tcp::is_connected_and_ready_to_send()
{
    if (unlikely(!is_rts())) {
        if (m_conn_state == TCP_CONN_TIMEOUT) {
            si_tcp_logdbg("TX timed out");
            errno = ETIMEDOUT;
        } else if (m_conn_state == TCP_CONN_CONNECTING) {
            si_tcp_logdbg("TX while async-connect on socket return EAGAIN");
            errno = EAGAIN;
        } else if (m_conn_state == TCP_CONN_RESETED) {
            si_tcp_logdbg("TX on reseted socket");
            errno = ECONNRESET;
        } else if (m_conn_state == TCP_CONN_ERROR) {
            si_tcp_logdbg("TX on connection failed socket");
            errno = ECONNREFUSED;
        } else {
            si_tcp_logdbg("TX on unconnected socket");
            errno = EPIPE;
        }
        return false;
    }
    return true;
}

/* Process a case when space is not available at the sending socket
 * to hold the message to be transmitted
 * Nonblocking socket:
 *    - no data is buffered: return (-1) and EAGAIN
 *    - some data is buffered: return number of bytes ready to be sent
 */
ssize_t sockinfo_tcp::tcp_tx_handle_sndbuf_unavailable(ssize_t total_tx, int errno_to_restore)
{
    // non blocking socket should return in order not to tx_wait()
    if (total_tx > 0) {
        m_tx_consecutive_eagain_count = 0;
        return tcp_tx_handle_done_and_unlock(total_tx, errno_to_restore);
    } else {
        m_tx_consecutive_eagain_count++;
        if (m_tx_consecutive_eagain_count >= TX_CONSECUTIVE_EAGAIN_THREASHOLD) {
            if (safe_mce_sys().tcp_ctl_thread ==
                option_tcp_ctl_thread::CTL_THREAD_DELEGATE_TCP_TIMERS) {
                // Slow path. We must attempt TCP timers here for applications that
                // do not check for EV_OUT.
                g_event_handler_manager_local.do_tasks();
            }
            // in case of zero sndbuf and non-blocking just try once polling CQ for ACK
            int poll_count = 0;
            rx_wait(poll_count, false);
            m_tx_consecutive_eagain_count = 0;
        }
        return tcp_tx_handle_errno_and_unlock(EAGAIN);
    }
}

size_t sockinfo_tcp::handle_msg_trunc(size_t total_rx, size_t payload_size, int in_flags,
                                      int *p_out_flags)
{
    NOT_IN_USE(payload_size);
    NOT_IN_USE(in_flags);
    *p_out_flags &= ~MSG_TRUNC; // don't handle msg_trunc
    return total_rx;
}
