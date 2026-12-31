/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef RING_SLAVE_H_
#define RING_SLAVE_H_

#include "ring.h"
#include "tcp_syn_admission.h"
#include <memory>
#include <unordered_set>
#include "dev/net_device_table_mgr.h"
#include "util/sock_addr.h"

class rfs;
struct iphdr;
struct ip6_hdr;

struct __attribute__((packed)) flow_spec_2t_key_ipv4 {
    in_addr_t dst_ip;
    in_port_t dst_port;

    flow_spec_2t_key_ipv4() { flow_spec_2t_key_helper(INADDR_ANY, INPORT_ANY); }
    flow_spec_2t_key_ipv4(const ip_address &d_ip, in_port_t d_port)
    {
        flow_spec_2t_key_helper(d_ip.get_in_addr(), d_port);
    }

    flow_spec_2t_key_ipv4(const sock_addr &dst)
    {
        flow_spec_2t_key_helper(dst.get_ip_addr().get_in_addr(), dst.get_in_port());
    }

    void flow_spec_2t_key_helper(in_addr_t d_ip, in_port_t d_port)
    {
        dst_ip = d_ip;
        dst_port = d_port;
    };

    size_t hash() const
    {
        std::hash<size_t> _hash;
        return _hash(static_cast<size_t>(dst_ip) | (static_cast<size_t>(dst_port) << 32));
    }
};

struct __attribute__((packed)) flow_spec_4t_key_ipv4 {
    in_addr_t dst_ip;
    in_addr_t src_ip;
    in_port_t dst_port;
    in_port_t src_port;

    flow_spec_4t_key_ipv4()
    {
        flow_spec_4t_key_helper(INADDR_ANY, INADDR_ANY, INPORT_ANY, INPORT_ANY);
    }

    flow_spec_4t_key_ipv4(const ip_address &d_ip, const ip_address &s_ip, in_port_t d_port,
                          in_port_t s_port)
    {
        flow_spec_4t_key_helper(d_ip.get_in_addr(), s_ip.get_in_addr(), d_port, s_port);
    }

    flow_spec_4t_key_ipv4(const sock_addr &dst, const sock_addr &src)
    {
        flow_spec_4t_key_helper(dst.get_ip_addr().get_in_addr(), src.get_ip_addr().get_in_addr(),
                                dst.get_in_port(), src.get_in_port());
    }

    void flow_spec_4t_key_helper(in_addr_t d_ip, in_addr_t s_ip, in_port_t d_port, in_port_t s_port)
    {
        dst_ip = d_ip;
        src_ip = s_ip;
        dst_port = d_port;
        src_port = s_port;
    };

    size_t hash() const
    {
        std::hash<size_t> _hash;
        return _hash((static_cast<size_t>(dst_ip) | (static_cast<size_t>(src_ip) << 32)) ^
                     (static_cast<size_t>(src_port) << 32) ^ static_cast<size_t>(dst_port));
    }
};

#pragma pack(1)

struct flow_spec_2t_key_ipv6 {
    ip_address dst_ip;
    in_port_t dst_port;

    flow_spec_2t_key_ipv6() { flow_spec_2t_key_helper(ip_address::any_addr(), INPORT_ANY); }

    flow_spec_2t_key_ipv6(const ip_address &d_ip, in_port_t d_port)
    {
        flow_spec_2t_key_helper(d_ip, d_port);
    }

    flow_spec_2t_key_ipv6(const sock_addr &dst)
    {
        flow_spec_2t_key_helper(dst.get_ip_addr(), dst.get_in_port());
    }

    void flow_spec_2t_key_helper(const ip_address &d_ip, in_port_t d_port)
    {
        dst_ip = d_ip;
        dst_port = d_port;
    };

    size_t hash() const
    {
        const uint64_t *dst_ip_p = reinterpret_cast<const uint64_t *>(&dst_ip);
        std::hash<size_t> _hash;
        return _hash(static_cast<size_t>(dst_ip_p[0]) ^ static_cast<size_t>(dst_ip_p[1]) ^
                     static_cast<size_t>(dst_port));
    }
};

struct flow_spec_4t_key_ipv6 {
    ip_address dst_ip;
    ip_address src_ip;
    in_port_t dst_port;
    in_port_t src_port;

    flow_spec_4t_key_ipv6()
    {
        flow_spec_4t_key_helper(ip_address::any_addr(), ip_address::any_addr(), INPORT_ANY,
                                INPORT_ANY);
    }

    flow_spec_4t_key_ipv6(const ip_address &d_ip, const ip_address &s_ip, in_port_t d_port,
                          in_port_t s_port)
    {
        flow_spec_4t_key_helper(d_ip, s_ip, d_port, s_port);
    }

    flow_spec_4t_key_ipv6(const sock_addr &dst, const sock_addr &src)
    {
        flow_spec_4t_key_helper(dst.get_ip_addr(), src.get_ip_addr(), dst.get_in_port(),
                                src.get_in_port());
    }

    void flow_spec_4t_key_helper(const ip_address &d_ip, const ip_address &s_ip, in_port_t d_port,
                                 in_port_t s_port)
    {
        dst_ip = d_ip;
        src_ip = s_ip;
        dst_port = d_port;
        src_port = s_port;
    };

    size_t hash() const
    {
        const uint64_t *dst_ip_p = reinterpret_cast<const uint64_t *>(&dst_ip);
        const uint64_t *src_ip_p = reinterpret_cast<const uint64_t *>(&src_ip);
        std::hash<size_t> _hash;
        return _hash(static_cast<size_t>(dst_ip_p[0]) ^ static_cast<size_t>(dst_ip_p[1]) ^
                     static_cast<size_t>(src_ip_p[0]) ^ static_cast<size_t>(src_ip_p[1]) ^
                     (static_cast<size_t>(src_port) << 32) ^ static_cast<size_t>(dst_port));
    }
};

#pragma pack()

namespace std {
template <> class hash<flow_spec_2t_key_ipv4> {
public:
    size_t operator()(const flow_spec_2t_key_ipv4 &key) const { return key.hash(); }
};
template <> class hash<flow_spec_4t_key_ipv4> {
public:
    size_t operator()(const flow_spec_4t_key_ipv4 &key) const { return key.hash(); }
};
template <> class hash<flow_spec_2t_key_ipv6> {
public:
    size_t operator()(const flow_spec_2t_key_ipv6 &key) const { return key.hash(); }
};
template <> class hash<flow_spec_4t_key_ipv6> {
public:
    size_t operator()(const flow_spec_4t_key_ipv6 &key) const { return key.hash(); }
};
} // namespace std

/* UDP flow to rfs object hash map */
inline bool operator==(flow_spec_2t_key_ipv4 const &key1, flow_spec_2t_key_ipv4 const &key2)
{
    return (key1.dst_port == key2.dst_port) && (key1.dst_ip == key2.dst_ip);
}

inline bool operator==(flow_spec_2t_key_ipv6 const &key1, flow_spec_2t_key_ipv6 const &key2)
{
    return (key1.dst_port == key2.dst_port) && (key1.dst_ip == key2.dst_ip);
}

/* TCP flow to rfs object hash map */
inline bool operator==(flow_spec_4t_key_ipv4 const &key1, flow_spec_4t_key_ipv4 const &key2)
{
    return (key1.src_port == key2.src_port) && (key1.src_ip == key2.src_ip) &&
        (key1.dst_port == key2.dst_port) && (key1.dst_ip == key2.dst_ip);
}

inline bool operator==(flow_spec_4t_key_ipv6 const &key1, flow_spec_4t_key_ipv6 const &key2)
{
    return (key1.src_port == key2.src_port) && (key1.src_ip == key2.src_ip) &&
        (key1.dst_port == key2.dst_port) && (key1.dst_ip == key2.dst_ip);
}

struct counter_and_ibv_flows {
    // Number of active references to this hardware match. Each managed listener registration
    // and each pending child holds one. An established 3T child keeps its reference.
    // The ring destroys the hardware rule after the final release.
    int counter = 0;

    // Handle of the NIC rule shared by these references. The ring destroys the rule using this
    // handle after the last listener or child releases its reference.
    rfs_rule *rfs_rule_holder = nullptr;

    // Second NIC rule of a flow-based filter group, see rfs::m_rfs_rule_secondary. A managed
    // listener match never sets it.
    rfs_rule *rfs_rule_secondary_holder = nullptr;
};

// Each entry holds the hardware rule shared by attachments to one destination on this ring.
// TCP listener registrations also keep the two map keys that a child needs on final release.
struct shared_match {
    // The filter uses the count to decide when to create or release the shared NIC rule.
    // The handle identifies the rule while several sockets share it.
    counter_and_ibv_flows m_rule;

    // A TCP listener registration sets this pointer to the outer scope key. On final release,
    // the ring uses it to find the inner map. Destination-only filters leave this pointer null.
    const l4_rule_scope *m_scope_key = nullptr;

    // A TCP listener registration sets this pointer to the destination key in the inner map.
    // The key remains valid until the ring erases this entry. Destination-only filters keep
    // their own destination key in rfs_rule_filter and leave this pointer null.
    const sock_addr *m_destination_key = nullptr;
};

// Each destination map owns its entries. References to entries survive a rehash. UDP filters
// use a destination map directly. TCP filters use one destination map for each ring scope.
using shared_match_map = std::unordered_map<sock_addr, shared_match>;

// Track which bound endpoint uses each wire port. The ring must acquire a claim before
// it publishes an additional listener registration. A conflicting claim stops registration.
class l4_wire_port_claims;
class ring_slave;

template <typename KEY4T, typename KEY2T, typename HDR> class steering_handler {
public:
    steering_handler(ring_slave &ring)
        : m_ring(ring)
    {
    }

    bool attach_flow(flow_tuple &flow_spec_5t, sockinfo *sink, bool force_5t = false);
    bool detach_flow(flow_tuple &flow_spec_5t, sockinfo *sink, rfs_rule **rule_extract);

    inline bool rx_process_buffer_no_flow_id(mem_buf_desc_t *p_rx_wc_buf_desc,
                                             void *pv_fd_ready_array, HDR *p_ip_h);

    void flow_del_all_rfs();

#ifdef DEFINED_UTLS
    /* Call this method in an RX ring. */
    rfs_rule *tls_rx_create_rule(const flow_tuple &flow_spec_5t, xlio_tir *tir);
#endif /* DEFINED_UTLS */

private:
    typedef std::unordered_map<KEY4T, rfs *> flow_spec_4t_map;
    typedef std::unordered_map<KEY2T, rfs *> flow_spec_2t_map;

    friend class ring_slave;

    // Maps TCP wire endpoints to their receive flow steering objects on this ring. Receive
    // first looks up the exact client and service endpoints. For an IPv4 listener it then
    // tries the local endpoint, the wildcard address with the wire port, and the all-port key.
    flow_spec_4t_map m_flow_tcp_map;
    flow_spec_4t_map m_flow_udp_uc_map;
    flow_spec_2t_map m_flow_udp_mc_map;

    ring_slave &m_ring;
};

class ring_slave : public ring {
public:
    ring_slave(int if_index, ring *parent, bool use_locks);
    virtual ~ring_slave();

    virtual void print_val() override;
    virtual void restart() override;
    virtual int get_num_resources() const override { return 1; };
    virtual bool is_member(ring_slave *rng) override;
    virtual bool is_active_member(ring_slave *rng, ring_user_id_t id) override;
    virtual ring_user_id_t generate_id();
    virtual ring_user_id_t generate_id(const address_t src_mac, const address_t dst_mac,
                                       uint16_t eth_proto, uint16_t encap_proto,
                                       const ip_address &src_ip, const ip_address &dst_ip,
                                       uint16_t src_port, uint16_t dst_port) override;
    virtual bool is_up() = 0;
    virtual void inc_tx_retransmissions_stats(ring_user_id_t id) override;
    bool rx_process_buffer(mem_buf_desc_t *p_rx_wc_buf_desc, void *pv_fd_ready_array);

    // Return the socket tag only if this ring can receive tagged packets.
    inline uint32_t get_flow_tag(uint32_t socket_tag) const
    {
        return m_flow_tag_enabled ? socket_tag : 0U;
    }

    // Install local rules for each receive address and additional rules on the selected devices.
    // Append successful attachments so the socket can remove them. Return false on failure
    // and clear local_ok if installation failed for a local bind.
    bool attach_tcp_listener(sockinfo_tcp *sink, const sock_addr &bound,
                             const std::vector<l4_rx_interface> &interfaces, bool ip_transparent,
                             bool &local_ok, std::vector<flow_tuple_with_local_if> &attached);

    // Acquire one registration reference for this scope and destination. Create the NIC rule
    // on first use and claim the wire port for an additional rule. On success, return its
    // count and handle through record. The caller holds the receive lock.
    bool acquire_listener_match(rfs &builder, const sock_addr &bound, const l4_rule_scope &scope,
                                const sock_addr &destination, counter_and_ibv_flows *&record);

    // Look for a listener at the local address and port, at the wildcard address and port,
    // then at the all-port key. At the first key with a match, try eligible listeners until
    // one consumes the packet or all decline it.
    bool dispatch_tcp_listener(mem_buf_desc_t *packet, void *ready);

    // Publish the pending child under its exact wire tuple and hold the rule that admitted
    // its SYN. Fail if the registration was withdrawn or the tuple already has an owner.
    bool attach_tcp_pending(flow_tuple &flow, sockinfo_tcp *child,
                            const tcp_syn_admission &admission);

    // Find the pending child by its exact wire tuple and verify that this socket owns it.
    // Return true when the flow can deliver established packets to the child.
    bool promote_tcp_child(flow_tuple &flow, sockinfo_tcp *child);

    // Check that the original listener registration is still installed on this ring.
    // Callers hold the receive lock from this check through the admission decision.
    bool has_tcp_registration(uint64_t registration) const;

    // Remove one listener registration from the active set. Release its wire-port
    // claim and its hardware reference. Other users can continue to hold the match.
    void withdraw_tcp_registration(const tcp_syn_admission &registration);

    // Drop one hardware reference under the receive lock. The final release removes
    // the NIC rule and erases the match. The caller must then discard its pointer.
    void release_listener_match(shared_match &match);

    // Delete the NIC rule and decrease the receive steering rule count for this ring.
    // Call this after the last reference or when undoing a new installation.
    void destroy_listener_rule(rfs_rule *rule);
    virtual void inc_cq_moderation_stats() = 0;

    virtual bool attach_flow(flow_tuple &flow_spec_5t, sockinfo *sink,
                             bool force_5t = false) override;
    virtual bool detach_flow(flow_tuple &flow_spec_5t, sockinfo *sink,
                             rfs_rule **rule_extract) override;

#ifdef DEFINED_UTLS
    /* Call this method in an RX ring. */
    rfs_rule *tls_rx_create_rule(const flow_tuple &flow_spec_5t, xlio_tir *tir) override;
#endif /* DEFINED_UTLS */

    transport_type_t get_transport_type() const { return m_transport_type; }

    void accumulate_ring_stats(aggregated_ring_stats &agg) const override;

    bool m_active; /* State indicator */

    virtual mem_buf_desc_t *mem_buf_tx_get(ring_user_id_t id, bool b_block, pbuf_type type,
                                           int n_num_mem_bufs = 1 /* default = 1 */,
                                           bool tx_skip_poll = false) override = 0;

protected:
    bool request_more_tx_buffers(pbuf_type type, uint32_t count, uint32_t lkey);
    void flow_del_all_rfs();

    steering_handler<flow_spec_4t_key_ipv4, flow_spec_2t_key_ipv4, iphdr> m_steering_ipv4;
    steering_handler<flow_spec_4t_key_ipv6, flow_spec_2t_key_ipv6, ip6_hdr> m_steering_ipv6;

    // For IB MC flow, the port is zeroed in the ibv_flow_spec when calling to ibv_flow_spec().
    // It means that for every MC group, even if we have sockets with different ports - only one
    // rule in the HW. So the hash map below keeps track of the number of sockets per rule so we
    // know when to call ibv_attach and ibv_detach
    shared_match_map m_l2_mc_ip_attach_map;

    // The outer key groups shared TCP rules on this ring by their hardware match scope.
    // It contains the client IPv4 network and prefix length, the service prefix length,
    // the worker's source-port mask and value, and the hardware priority. The value for one
    // l4_rule_scope is a shared_match_map with every destination that shares these criteria.
    // The key at this second level is a sock_addr. It contains the
    // address family, the masked destination network and the TCP wire port. The address
    // and port are in network byte order. Port zero matches all destination ports.
    //
    // A managed local bind accepts any client network. Its outer key uses a /32 destination
    // prefix and local priority. Its inner key selects AF_INET, the local address and bound
    // port. A plan entry supplies the two prefixes and uses fixed-port or all-port priority.
    // Its inner key selects AF_INET, the masked service network and the wire port or zero.
    //
    // Each inner value is a shared_match. It holds one NIC rule and the number
    // of registrations and children that still use that rule. A listener acquires
    // one reference per registration and releases it on withdrawal. A pending child acquires
    // its own reference to the match that admitted the SYN. In 3T mode the child keeps it
    // through teardown. In 5T mode the child releases it after installing its exact rule.
    // The last hardware reference destroys the NIC rule and erases its destination entry.
    // The last listener withdrawal separately releases the wire-port claim on the device.
    // The ring erases an empty listener scope. The default scope stays until ring destruction.
    std::unordered_map<l4_rule_scope, shared_match_map> m_tcp_dst_port_attach_map;

    // Ordinary TCP filters use the destination map in the default scope, including for IPv6.
    // Keep the default scope even when its last destination is removed. Each filter can then
    // keep a reference to this map for its lifetime. Listener registrations use other scopes.
    shared_match_map &m_legacy_tcp_dst_port_attach_map;

    // Each ID identifies one listener registration that can still admit a SYN on this
    // ring. Withdrawal removes the ID even if a child keeps the hardware rule alive.
    // A replacement listener receives a new ID even when it uses the same match.
    std::unordered_set<uint64_t> m_active_registration_ids;
    shared_match_map m_udp_uc_dst_port_attach_map;

    multilock m_lock_ring_rx;
    mutable multilock m_lock_ring_tx;

    descq_t m_tx_pool;
    descq_t m_zc_pool;
    transport_type_t m_transport_type; /* transport ETH/IB */
    std::unique_ptr<ring_stats_t> m_p_ring_stat;

    // Non-owning pointer to the network device's registry. A simple ring sets this pointer
    // at construction and uses it to register and withdraw owners of transparent wire ports.
    l4_wire_port_claims *m_wire_port_claims = nullptr;
    uint16_t m_vlan;
    bool m_flow_tag_enabled;
    const bool m_b_sysvar_eth_mc_l2_only_rules;
    const bool m_b_sysvar_mc_force_flowtag;

    template <typename KEY4T, typename KEY2T, typename HDR> friend class steering_handler;

private:
    // Allocate a unique ID for a TCP listener registration across all rings.
    static uint64_t next_registration_id();

    // Fills the last cache line of the base class. The size check below requires the complete
    // ring_slave object to occupy a whole number of 64-byte cache lines.
    uint8_t padding[50] = {};
};

static_assert(sizeof(ring_slave) % 64 == 0, "ring_slave size is not a multiple of cache line size");

#endif /* RING_SLAVE_H_ */
