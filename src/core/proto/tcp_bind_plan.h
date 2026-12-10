/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TCP_BIND_PLAN_H
#define XLIO_TCP_BIND_PLAN_H

#include <netinet/in.h>
#include <cstdint>
#include <string>
#include <vector>

enum class tcp_bind_status { complete, denied, unsupported, failed };
const char *tcp_bind_status_name(tcp_bind_status status);

// IPv4 addresses are in network byte order. Ports are in host byte order.
struct tcp_bind_entry {
    // IPv4 address used to select a listener. A manual entry requires the exact bound address,
    // including 0.0.0.0. A discovered concrete target can also select a wildcard listener.
    in_addr_t target_ip = INADDR_ANY;
    // Port of the listening socket. A discovered TPROXY target of zero keeps the wire port, so
    // the listener must bind that port.
    uint16_t target_port = 0;
    // Ingress interface on which the ring can install this entry. The value "*" permits any
    // eligible interface.
    std::string ifname;
    // IPv4 client network with all host bits clear. The receive rule matches the leading bits
    // of the packet source address against this value.
    in_addr_t src_network = INADDR_ANY;
    // IPv4 service network with all host bits clear. The receive rule matches the original
    // packet destination address against this network.
    in_addr_t dst_network = INADDR_ANY;
    // Number of source address bits that the receive rule compares. Zero admits every client
    // address.
    uint8_t src_prefix = 0;
    // Number of destination address bits that the receive rule compares. A value of 32 selects
    // one service address.
    uint8_t dst_prefix = 0;
    // TCP destination port in the incoming packet. Zero covers all ports in this scope. A
    // target that keeps the wire port narrows this match to the bound port.
    uint16_t wire_port = 0;
    // Kernel rule location or JSON entry path that produced this match. The tuning report
    // prints it beside the normalized addresses and ports.
    std::string origin;
};

// A reachable firewall DROP can rule out a broad bind-port fallback even when no
// TPROXY target owns that port. The intervals are inclusive and in host byte order.
struct tcp_bind_drop {
    // Ingress interface on which the compiler found a reachable DROP. The value "*" applies
    // the restriction to every interface except those listed below.
    std::string ifname;
    // Interfaces outside this DROP region after the compiler splits a negated interface match.
    // The fallback check skips the restriction on these interfaces.
    std::vector<std::string> excluded_interfaces;
    // Lowest destination port covered by the DROP. The fallback check compares the bound port
    // with both endpoints.
    uint16_t first_port;
    // Highest destination port covered by the DROP, including this port. Equal endpoints
    // restrict one port.
    uint16_t last_port;
};

struct tcp_bind_plan {
    // Wire traffic selectors and their listener targets. Each listener selects its entries
    // from this shared list when it attaches.
    std::vector<tcp_bind_entry> entries;
    // Reachable firewall drops from automatic discovery. The fallback check uses them to avoid
    // steering traffic that the kernel would drop.
    std::vector<tcp_bind_drop> drops;
    // Outcome of the read and policy evaluation. It controls bind-port fallback. An
    // unsupported result can still contain entries for traffic the compiler resolved.
    tcp_bind_status status = tcp_bind_status::complete;
    // Reason for a read failure or policy restriction. The reader records the available
    // location and cause for logs and the tuning report.
    std::string diagnostic;
    // True when the configuration selects a JSON file, including a file that cannot be read.
    // Manual plans require an exact listener endpoint and suppress automatic bind-port
    // fallback.
    bool manual = false;
};

void init_tcp_bind_plan();
const tcp_bind_plan *get_tcp_bind_plan();
// Reporting may inspect the published result without initiating or waiting for discovery.
const tcp_bind_plan *peek_tcp_bind_plan();
bool tcp_bind_fallback_allowed(const tcp_bind_plan &plan, const std::string &ifname, uint16_t port);
bool tcp_bind_wire_port(const tcp_bind_entry &entry, const tcp_bind_plan &plan, in_addr_t bound_ip,
                        uint16_t bound_port, uint16_t &wire_port);

#endif
