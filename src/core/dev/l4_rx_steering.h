/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_L4_RX_STEERING_H
#define XLIO_L4_RX_STEERING_H

#include "core/util/sock_addr.h"
#include <set>
#include <tuple>
#include <string>

// Lower numbers win in hardware. An ordinary local bind precedes both transparent
// matches. A transparent fixed-port match precedes a transparent all-port match.
enum l4_shared_rule_priority : uint16_t {
    l4_shared_local = 2,
    l4_shared_fixed_port = 4,
    l4_shared_all_ports = 5
};

// Record which devices need additional rules for one listener. The socket uses this
// selection to check that its ring reservations cover all required devices.
class l4_rx_device_selection {
public:
    // Resolve the process-wide discovery result before the public listen call succeeds.
    // On failure, return -1 and set errno to the error from the scanner.
    static int prepare();

    // Collect the device names from plan entries that match this bound address and port.
    // An entry with a wildcard interface makes every eligible device a candidate.
    void select(const sock_addr &bound);

    // Count an installation failure for this listener and log its file descriptor.
    // Report the simple-ring requirement when the selected ring type prevents installation.
    static void report_failure(int fd, bool unsupported_ring = false);

    // Return true if this device matches a named interface or a wildcard in the selection.
    bool includes(const std::string &device) const;

    // Check the devices for which the socket reserved rings. Each named device must be
    // present. A wildcard entry requires at least one reserved device.
    bool covered_by(const std::set<std::string> &devices) const;

    // Return true if any matching plan entry requests rules beyond the local bind.
    bool has_additional_rules() const { return m_any_device || !m_required.empty(); }

private:
    // Names of devices required by entries for this bound endpoint. The socket checks
    // coverage after reserving rings, so a missing device also counts as a failure.
    std::set<std::string> m_required;

    // A wildcard interface selects every eligible device. At least one must be available.
    bool m_any_device = false;
};

// Outer key for shared hardware rules on a ring. Destinations in the same scope use
// the same address prefix lengths, client network, worker partition and priority.
struct l4_rule_scope {
    // IPv4 client network in network byte order. The NIC and the receive path compare the
    // leading m_source_prefix bits of the packet's source address with this network.
    in_addr_t m_source = 0;

    // Bits of the transport source port that select an Envoy worker partition, in host byte order.
    // A zero mask allows the rule to receive packets from every client port.
    uint16_t m_worker_mask = 0;

    // Source-port value for this partition, in host byte order. A packet selects this rule
    // when its source port, masked with m_worker_mask, equals this value.
    uint16_t m_worker_value = 0;

    // Hardware priority of this match. The NIC selects the lower number when rules overlap.
    // The ring keeps rules at different priorities in separate map entries.
    uint16_t m_priority = 0;

    // Number of leading bits to compare in the client IPv4 address. Zero accepts any client.
    // The rule builder uses this length to set the source-address mask in hardware.
    uint8_t m_source_prefix = 0;

    // Number of leading bits to compare in the destination IPv4 address. The destination network
    // is in the inner map key. A local bind uses 32 to match its address exactly.
    uint8_t m_destination_prefix = 0;

    // Compare every field that controls the shared hardware match. Equal scopes can
    // use the same destination map on this ring.
    bool operator==(const l4_rule_scope &other) const
    {
        return std::tie(m_source, m_worker_mask, m_worker_value, m_priority, m_source_prefix,
                        m_destination_prefix) ==
            std::tie(other.m_source, other.m_worker_mask, other.m_worker_value, other.m_priority,
                     other.m_source_prefix, other.m_destination_prefix);
    }
};

namespace std {
// Hash the outer key of the shared-rule map. The hash uses the same fields as scope equality.
template <> struct hash<l4_rule_scope> {
    // Combine the client network, port partition, prefix lengths and priority into one hash value.
    size_t operator()(const l4_rule_scope &scope) const noexcept
    {
        uint64_t ports = (static_cast<uint64_t>(scope.m_worker_mask) << 16) | scope.m_worker_value;
        uint64_t bits = (static_cast<uint64_t>(scope.m_source_prefix) << 24) |
            (static_cast<uint64_t>(scope.m_destination_prefix) << 16) | scope.m_priority;
        return std::hash<uint64_t> {}((ports << 32) | scope.m_source) ^
            (std::hash<uint64_t> {}(bits)*0x9e3779b1U);
    }
};
} //namespace std

// Identify a local receive address and its device for listener installation. The socket can
// reserve several addresses on one device and select one to receive additional rules.
struct l4_rx_interface {
    // Local IPv4 address used to reserve this receive ring. The socket uses the same address
    // to release its device reservation, including for traffic to a non-local service.
    ip_address m_local;

    // Linux name of the ingress network device. The ring checks transparent bind plan entries
    // against this name so a rule for a named device is installed only on that device.
    std::string m_name;

    // True for the local address selected to receive additional listener rules on this
    // device. The ring chooses the wire ports when it registers the listener.
    bool m_bind_additional;
};

#endif
