/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "utils/bullseye.h"
#include "dev/rfs_uc.h"
#include "proto/L2_address.h"
#include "dev/ring_simple.h"
#include "util/instrumentation.h"
#include "sock/sock-redirect.h"
#include "sock/sock-app.h"
#include "sock/sockinfo_tcp.h"
#include "event/entity_context_manager.h"
#include "util/sys_vars.h"

#define MODULE_NAME "rfs_uc"

#define rfs_logpanic   __log_info_panic
#define rfs_logerr     __log_info_err
#define rfs_logwarn    __log_info_warn
#define rfs_loginfo    __log_info_info
#define rfs_logdbg     __log_info_dbg
#define rfs_logfunc    __log_info_func
#define rfs_logfuncall __log_info_funcall

// Source port stride for hardware flow steering. Value of 2 ensures 100% of
// source ports map to a worker. Higher values create gaps in steering coverage.
static constexpr int SRC_PORT_STRIDE = 2;

rfs_uc::rfs_uc(flow_tuple *flow_spec_5t, ring_slave *p_ring, rfs_rule_filter *rule_filter,
               uint32_t flow_tag_id, int steering_index)
    : rfs(flow_spec_5t, p_ring, rule_filter, flow_tag_id)
    , m_steering_index(steering_index)
{
    BULLSEYE_EXCLUDE_BLOCK_START
    if (m_flow_tuple.is_udp_mc()) {
        throw_xlio_exception("rfs_uc called with MC destination ip");
    }
    BULLSEYE_EXCLUDE_BLOCK_END

    prepare_flow_spec();
}

void rfs_uc::prepare_flow_spec()
{
    if (!m_p_ring_simple) {
        rfs_logpanic("Incompatible ring type");
    }

    prepare_flow_spec_eth_ip(m_flow_tuple.get_dst_ip(), m_flow_tuple.get_src_ip());
    prepare_flow_spec_tcp_udp();

    memset(&m_match_mask.dst_mac, 0xFF, sizeof(m_match_mask.dst_mac));
    memcpy(&m_match_value.dst_mac, m_p_ring_simple->m_p_l2_addr->get_address(),
           sizeof(m_match_value.dst_mac));

    if (m_flow_tuple.get_src_port() || !m_flow_tuple.get_src_ip().is_anyaddr()) {
        // Set priority of 5-tuple to be higher than 3-tuple
        m_priority = 1;
    } else if (safe_mce_sys().worker_threads != 0) {
        // TCP listen socket - Threads mode
        prepare_flow_spec_worker_thread_mode();
    }
#if defined(DEFINED_NGINX) || defined(DEFINED_ENVOY)
    else if (g_p_app->type != APP_NONE) {
        const int worker_id = g_p_app->get_worker_id();

        // Per-worker UDP steering applies to Nginx only: the UDP reuse-port map exists in Nginx
        // builds and is populated by the Nginx socket flow; Envoy UDP listeners are not steered
        // per worker.
        bool nginx_udp_reuse_port_steering = false;
#if defined(DEFINED_NGINX)
        nginx_udp_reuse_port_steering = g_p_app->type == APP_NGINX &&
            g_map_udp_resue_port.count(((uint32_t)m_flow_tuple.get_family() << 16) |
                                       ntohs(m_flow_tuple.get_dst_port())) != 0;
#endif
        if (worker_id >= 0 &&
            (m_flow_tuple.get_protocol() != PROTO_UDP || nginx_udp_reuse_port_steering)) {
            m_app_worker_id = worker_id;

            m_match_mask.src_port =
                static_cast<uint16_t>((g_p_app->workers_pow2 * SRC_PORT_STRIDE) - 2);
            m_match_value.src_port = static_cast<uint16_t>(m_app_worker_id * SRC_PORT_STRIDE);

            m_priority = 1;
            rfs_logdbg("sp_tcp_udp->val.src_port: %d p_tcp_udp->mask.src_port %d \n",
                       m_match_value.src_port, m_match_mask.src_port);

            m_flow_tuple.set_src_port(m_match_value.src_port);
        }
    }
#endif

    rfs_logfunc("Transport type: %d, flow_tag_id: %d", m_p_ring_simple->get_transport_type(),
                m_flow_tag_id);
}

void rfs_uc::prepare_flow_spec_worker_thread_mode()
{

    if (m_steering_index < 0 || !m_flow_tuple.is_3_tuple()) {
        return;
    }

    int entity_context_pow2 = entity_context_manager::calculate_entity_context_pow2();

    m_match_mask.src_port = static_cast<uint16_t>((entity_context_pow2 * SRC_PORT_STRIDE) - 2);
    m_match_value.src_port = static_cast<uint16_t>(m_steering_index * SRC_PORT_STRIDE);

    m_priority = 2;
}

void rfs_uc::prepare_flow_spec_secondary_rule()
{

    int src_port = safe_mce_sys().worker_threads + m_steering_index;
#if defined(DEFINED_NGINX) || defined(DEFINED_ENVOY)
    if (m_app_worker_id >= 0) {
        src_port = g_p_app->workers_num + m_app_worker_id;
    }
#endif

    // We use the same m_match_mask as the first rule.
    m_match_value.src_port = static_cast<uint16_t>(src_port * SRC_PORT_STRIDE);
}

bool rfs_uc::if_secondary_rule_needed()
{
#if defined(DEFINED_NGINX) || defined(DEFINED_ENVOY)
    if (m_app_worker_id >= 0) {
        // The first workers also serve the source port buckets which no worker owns
        return (m_app_worker_id < (g_p_app->workers_pow2 % g_p_app->workers_num));
    }
#endif

    if (safe_mce_sys().worker_threads == 0) {
        return false;
    }

    if (m_steering_index < 0 || !m_flow_tuple.is_3_tuple()) {
        return false;
    }

    int entity_context_pow2 = entity_context_manager::calculate_entity_context_pow2();
    if (safe_mce_sys().worker_threads == entity_context_pow2) {
        return false;
    }

    // Only certain rss_child listen sockets/workers get the secondary rule to balance load
    return (m_steering_index < (entity_context_pow2 % safe_mce_sys().worker_threads));
}

bool rfs_uc::rx_dispatch_packet(mem_buf_desc_t *p_rx_wc_buf_desc, void *pv_fd_ready_array)
{
    p_rx_wc_buf_desc->reset_ref_count();
    for (uint32_t i = 0; i < m_n_sinks_list_entries; ++i) {
        if (likely(m_sinks_list[i])) {
            bool consumed = m_sinks_list[i]->rx_input_cb(p_rx_wc_buf_desc, pv_fd_ready_array);
            if (consumed) {
                // The sink will be responsible to return the buffer to CQ for reuse
                return true;
            }
        }
    }
    // Reuse this data buffer & mem_buf_desc
    return false;
}
