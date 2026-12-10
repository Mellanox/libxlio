/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TCP_LISTENER_RULE_H
#define XLIO_TCP_LISTENER_RULE_H

#include "core/util/sock_addr.h"
#include <set>
#include <tuple>
#include <string>

class flow_tuple;
class ring_slave;
class sockinfo_tcp;
class rfs_rule;

// Exact children retain priority 1. A live listener on a competing ring must win over
// every child-retained listener match. Within either band, local precedes fixed and any.
enum tcp_listener_priority : uint16_t {
    tcp_live_local = 2,
    tcp_live_fixed = 4,
    tcp_live_any = 5,
    tcp_base_local = 6,
    tcp_base_fixed = 7,
    tcp_base_any = 8
};
void log_tcp_listener_steering(sockinfo_tcp &listener, int parent_fd, int worker_id);

// One listen operation can reserve rings on several devices. This selection tells the
// socket which devices it needs and whether it must withdraw a partial installation.
class tcp_listener_targets {
public:
    void select(const sock_addr &bound);
    static void report_failure(int fd, bool unsupported_ring = false);
    bool includes(const std::string &device, in_port_t bound_port) const;
    bool covered_by(const std::set<std::string> &devices) const;
    bool has_additional_rules() const
    {
        return m_any_device || !m_required.empty() || m_bind_fallback;
    }
    bool require_all() const { return m_require_all; }

private:
    // Names of devices required by entries for this bound endpoint. The socket checks
    // coverage after reserving rings, so a missing device also counts as a failure.
    std::set<std::string> m_required;
    // A wildcard interface selects every eligible device. At least one must be available.
    bool m_any_device = false;
    // Automatic discovery permits a bound-port rule when no entry selects this wildcard
    // listener. Each device still needs a separate check for a conflicting redirect or DROP.
    bool m_bind_fallback = false;
    // A manually configured listener withdraws all additional rules after any required
    // installation fails. Its ordinary local rules can continue to serve the bound port.
    bool m_require_all = false;
};

// Source network is in network order. Source-port masks and values are in host order.
struct tcp_rule_scope {
    // IPv4 client network in network byte order. The NIC and the receive path compare the
    // leading source_prefix bits of the packet's source address with this network.
    in_addr_t source = 0;
    // Bits of the TCP source port that select an Envoy worker partition, in host byte order.
    // A zero mask allows the rule to receive packets from every client port.
    uint16_t worker_mask = 0;
    // Source-port value for this partition, in host byte order. A packet selects this rule
    // when its source port, masked with worker_mask, equals this value.
    uint16_t worker_value = 0;
    // Hardware priority of this match. The NIC selects the lower number when rules overlap.
    // The ring keeps base rules at different priorities in separate map entries.
    uint16_t priority = 0;
    // Number of leading bits to compare in the client IPv4 address. Zero accepts any client.
    // The rule builder uses this length to set the source-address mask in hardware.
    uint8_t source_prefix = 0;
    // Number of leading bits to compare in the service IPv4 address. The destination network
    // is in the inner map key. A local bind uses 32 to match its address exactly.
    uint8_t destination_prefix = 0;

    bool operator==(const tcp_rule_scope &other) const
    {
        return std::tie(source, worker_mask, worker_value, priority, source_prefix,
                        destination_prefix) ==
            std::tie(other.source, other.worker_mask, other.worker_value, other.priority,
                     other.source_prefix, other.destination_prefix);
    }
};

namespace std {
template <> struct hash<tcp_rule_scope> {
    size_t operator()(const tcp_rule_scope &scope) const noexcept
    {
        uint64_t ports = (static_cast<uint64_t>(scope.worker_mask) << 16) | scope.worker_value;
        uint64_t bits = (static_cast<uint64_t>(scope.source_prefix) << 24) |
            (static_cast<uint64_t>(scope.destination_prefix) << 16) | scope.priority;
        return std::hash<uint64_t> {}((ports << 32) | scope.source) ^
            (std::hash<uint64_t> {}(bits)*0x9e3779b1U);
    }
};
} //namespace std

struct tcp_listener_interface {
    // Local IPv4 address used to reserve this receive ring. The socket uses the same address
    // to release its device reservation, including for traffic to a non-local service.
    ip_address local;
    // Linux name of the ingress network device. The ring checks bind plan entries against
    // this name so a rule for a named device is installed only on that device.
    std::string name;
    // True when the socket's ordinary bind covers this local address. The ring then installs
    // a listener match for the local address and the socket's bound port.
    bool bind_local;
    // True for the local address selected to receive additional listener rules on this
    // device. The ring chooses the wire ports when it registers the listener.
    bool bind_additional;
};

struct tcp_syn_admission {
    // Receive ring that owns this registration. A pending child uses this ring to publish
    // its exact tuple and to release the hardware match that admitted its SYN.
    ring_slave *ring;
    // Listening socket that receives the initial SYN and the packets for a pending child.
    // The child clears its copy after promotion so it can outlive the listener.
    sockinfo_tcp *listener;
    // Outer key of the hardware rule that admitted this SYN. The ring combines this copy
    // with destination to acquire and release the same rule on behalf of a child.
    tcp_rule_scope scope;
    // Inner hardware key with the IPv4 destination network and wire port. Port zero identifies
    // an all-port rule, even when the child's exact wire tuple has a nonzero port.
    sock_addr destination;
    // Local IPv4 address used for this registration's receive resources. The child uses it
    // to reserve the same ingress path when its original service address is non-local.
    ip_address local_if;
    // Identifier of this installed registration. Before publishing a pending child, the ring
    // checks that the listener still owns the same registration after the SYN callback.
    uint64_t registration;
    // Envoy worker number recorded at attach, or -1 outside an Envoy worker. Diagnostics use
    // it to associate SYN admission and child promotion with the receiving worker.
    int worker;
    // True for a bind plan or automatic fallback registration. Admission then requires a
    // fresh SYN and a transparent listener. A local bind uses ordinary listener admission.
    bool additional;

    // If the device reservation selected a different ring, record its address as well.
    // Two receive rings can use the same interface index.
    void log_pending_attach_failure(const flow_tuple &flow, int child_fd, const char *reason,
                                    const void *other_rx_ring = nullptr) const;
};
#endif
