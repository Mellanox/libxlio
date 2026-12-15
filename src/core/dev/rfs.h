/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef RFS_H
#define RFS_H

#include <vector>
#include <mellanox/dpcp.h>
#include "ib/base/verbs_extra.h"
#include "util/vtypes.h"
#include "dev/ring_simple.h"
#include "proto/mem_buf_desc.h"
#include "proto/flow_tuple.h"

#define RFS_SINKS_LIST_DEFAULT_LEN 32

class hw_queue_rx;
class sockinfo;

// The NIC gives a TLS receive rule priority over the associated TCP rule. The TCP rule
// can remain installed for socket reuse after the TLS rule is removed.

class rfs_rule_filter {
public:
    rfs_rule_filter(shared_match_map &map, const sock_addr &key, flow_tuple &flow_tuple)
        : m_map(map)
        , m_key(key)
        , m_flow_tuple(flow_tuple)
    {
    }

    // The ring owns this map. The filter looks up the shared hardware handle and count
    // when a socket attaches or detaches.
    shared_match_map &m_map;

    // Destination used to find the rule in the ring map on each attach and detach.
    sock_addr m_key;

    // Match tuple used to prepare the hardware rule shared by users of this filter.
    flow_tuple m_flow_tuple;
};

/**
 * @class rfs
 *
 * Object to manages the sink list
 * This object is used for maintaining the sink list and dispatching packets
 *
 */

class rfs {
public:
    rfs(flow_tuple *flow_spec_5t, ring_slave *p_ring, rfs_rule_filter *rule_filter = nullptr,
        uint32_t flow_tag_id = 0);
    virtual ~rfs();

    /**
     * Register/Unregister a sink with this rfs object
     * Get notifications about incoming packets using the sockinfo callback api
     * The rfs will call ibv_attach on the QP once when at least one receiver sink is registered
     * An ibv_detach is called when the last receiver sink is deleted from the registered list
     *
     */
    bool attach_flow(sockinfo *sink); // Add a sink. If this is the first sink --> map the sink
                                      // and attach flow to QP
    // Delete a sink. If this is the last sink --> delete it and detach flow from QP
    bool detach_flow(sockinfo *sink, rfs_rule **rule_extract);
#ifdef DEFINED_UTLS
    rfs_rule *create_rule(xlio_tir *tir,
                          const flow_tuple &flow_spec); // Create a duplicate rule which points to
                                                        // specific TIR, caller is owner of the rule
#endif /* DEFINED_UTLS */

    // Install a NIC rule for this scope and destination. Return the handle to the caller,
    // which stores it in the ring's shared entry. Return null if installation fails.
    rfs_rule *create_listener_rule(const l4_rule_scope &scope, const sock_addr &key);

    // Return the receive ring if this flow uses a simple ring. A GRO stream uses this
    // ring to reserve aggregation space, update statistics and return receive buffers.
    ring_simple *get_ring_simple() const { return m_p_ring_simple; }

    // Return the first registered socket, or null if no socket is attached. A GRO stream
    // reads this socket after attachment to get the TCP receive sequence number.
    sockinfo *get_first_sink() const { return m_n_sinks_list_entries ? m_sinks_list[0] : nullptr; }
    uint32_t get_num_of_sinks() const { return m_n_sinks_list_entries; }
    virtual bool rx_dispatch_packet(mem_buf_desc_t *p_rx_wc_buf_desc, void *pv_fd_ready_array) = 0;
    virtual void prepare_flow_spec_worker_thread_mode() = 0;
    virtual void prepare_flow_spec_secondary_rule() = 0;
    virtual bool if_secondary_rule_needed() = 0;

protected:
    // Software flow that supplies the initial hardware match. A managed child starts with its
    // exact wire endpoints so promotion can install a private NIC rule for this connection.
    flow_tuple m_flow_tuple;
    ring_slave *m_p_ring;
    ring_simple *m_p_ring_simple;

    // Optional filter owned by this RFS. Legacy shared rules use it to find their count
    // in the ring map. Managed TCP children keep this pointer null throughout their life.
    rfs_rule_filter *m_p_rule_filter;

    // Primary NIC rule handle for this RFS. A listener builder transfers its handle to the
    // ring's counted map. A promoted 5T child keeps its exact handle here.
    rfs_rule *m_rfs_flow = nullptr;

    // Array of registered sockets for normal RFS dispatch. Promotion adds the managed child
    // as a sink. During the handshake the child RFS sends packets to the admitting listener.
    sockinfo **m_sinks_list;
    uint32_t m_n_sinks_list_entries; // Number of actual sinks in the array (we shrink the array if
                                     // a sink is removed)
    uint32_t m_n_sinks_list_max_length;

    // Tag to program in the NIC rule. A direct socket tag allows the ring to bypass tuple
    // lookup. Managed listener and child rules use software lookup for their packets.
    uint32_t m_flow_tag_id;

    // Lower numbers win when hardware rules overlap. TLS uses priority 0 and exact TCP
    // children use 1. Managed listener rules take the priority from l4_shared_rule_priority.
    // The default of 3 also serves ordinary unicast rules.
    uint16_t m_priority = 3U;

    // True when this RFS must account for an installed rule during detach or destruction.
    // A listener builder clears it when the ring takes ownership of the handle.
    bool m_b_tmp_is_attached;

    // Header values the NIC compares under m_match_mask. For a managed listener these include
    // the client and service networks, the worker partition value and the wire destination port.
    dpcp::match_params m_match_value;

    // Bits of each header field that participate in the NIC comparison. A managed listener
    // sets the IPv4 prefix masks, the source-port partition mask and the fixed or all-port mask.
    dpcp::match_params m_match_mask;

    // Optional second NIC handle for the legacy worker steering path. A managed listener
    // gives each partition a separate counted entry and keeps both handles in the ring map.
    rfs_rule *m_rfs_rule_secondary = nullptr;

    bool create_flow(); // Attach flow to all queues
    bool destroy_flow(rfs_rule **rule_extract); // Detach flow from all queues
    bool add_sink(sockinfo *p_sink);
    bool del_sink(sockinfo *p_sink);
    void prepare_flow_spec_eth_ip(const ip_address &dst_ip, const ip_address &src_ip);
    void prepare_flow_spec_tcp_udp();
    virtual void prepare_flow_spec() = 0;

private:
    rfs(); // I don't want anyone to use the default constructor
    inline void prepare_filter_attach(int &filter_counter, shared_match_map::iterator &filter_iter);
    inline void filter_keep_attached(shared_match_map::iterator &filter_iter);
    inline void prepare_filter_detach(int &filter_counter, bool decrease_counter);
};

#endif /* RFS_H */
