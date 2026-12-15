/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TRANSPARENT_BIND_PLAN_H
#define XLIO_TRANSPARENT_BIND_PLAN_H

#include <netinet/in.h>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

// Record whether discovery completed, access was denied, a policy was unsupported, or a read
// failed. An unsupported policy can still yield entries for packets with a known target.
enum class transparent_bind_plan_status { complete, denied, unsupported, failed };
const char *transparent_bind_plan_status_name(transparent_bind_plan_status status);

// Identify the incoming packets that one listener can receive through a steering rule.
// IPv4 addresses are in network byte order. Ports are in host byte order.
struct transparent_bind_plan_entry {
    // Ingress interface on which the ring can install this entry. The value "*" permits any
    // eligible interface.
    std::string m_ifname;

    // IPv4 client network with all host bits clear. The receive rule matches the leading bits
    // of the packet source address against this value.
    in_addr_t m_src_network = INADDR_ANY;

    // IPv4 service network with all host bits clear. The receive rule matches the original
    // packet destination address against this network.
    in_addr_t m_dst_network = INADDR_ANY;

    // Number of source address bits that the receive rule compares. Zero admits every client
    // address.
    uint8_t m_src_prefix = 0;

    // Number of destination address bits that the receive rule compares. A value of 32 selects
    // one service address.
    uint8_t m_dst_prefix = 0;

    // TCP destination port in the incoming packet. Zero covers all ports in this scope. A
    // target that keeps the wire port narrows this match to the bound port.
    uint16_t m_wire_port = 0;

    // Kernel rule location or JSON entry path that produced this match. The tuning report
    // prints it beside the normalized addresses and ports.
    std::string m_origin;
};

// One listener owns all the wire selectors for one target endpoint. The manual reader
// keeps each declaration until validation. The scanner groups rules with the same target.
struct transparent_bind_plan_listener {
    // IPv4 address used to select a listener. A concrete target selects a socket bound to
    // that address or a wildcard socket. A wildcard target selects only a wildcard socket.
    in_addr_t m_target_ip = INADDR_ANY;

    // Port of the listening socket. A target port of zero keeps the wire port, so
    // the listener must bind that port.
    uint16_t m_target_port = 0;

    // Wire traffic that can reach this listener. An empty list keeps a manual declaration
    // visible to validation and does not request any additional steering rule.
    std::vector<transparent_bind_plan_entry> m_entries;
};

// Store the result of reading a manual plan or evaluating kernel firewall rules. Listeners
// use the entries to request steering. Reports also use the status and diagnostic text.
struct transparent_bind_plan {
    // Each record owns its target endpoint and its wire selectors. A wildcard-bound socket
    // can match several target addresses, so the ring checks every applicable listener.
    std::vector<transparent_bind_plan_listener> m_listeners;

    // Outcome of the read and policy evaluation. An unsupported result can still contain
    // entries for traffic the compiler resolved.
    transparent_bind_plan_status m_status = transparent_bind_plan_status::complete;

    // Reason for a read failure or policy restriction. The reader records the available
    // location and cause for logs and the tuning report.
    std::string m_diagnostic;

    // The first transparent listen that needs discovery stores the scan error here. Each
    // eligible listen returns this error to its caller. Zero permits listener setup.
    int m_scan_error = 0;

    // True when the configuration selects a JSON file, including a file that cannot be read.
    bool m_manual = false;

    // Check the completed plan before publication. On failure, throw std::invalid_argument with
    // the reason and the available entry locations.
    void validate() const;

    // Sum the wire selectors across all listener records. An empty listener contributes zero
    // to the scanner limit and to the count shown in reports.
    size_t entry_count() const;

    // Serialize the listeners and their wire selectors as a version 1 manual plan. Preserve
    // wildcard ports and network prefixes so the manual reader can use the exported entries.
    std::string to_json() const;

    // Find the record for this target address and port. Append an empty record on the first
    // match so the scanner can group later selectors under the same endpoint.
    transparent_bind_plan_listener &listener_for(in_addr_t target_ip, uint16_t target_port);

    // Check whether the target and wire selector apply to this bound socket. On success, set
    // wire_port to the port for steering. A port-preserving target uses the bound port.
    bool match_wire_port(const transparent_bind_plan_listener &listener,
                         const transparent_bind_plan_entry &entry, in_addr_t bound_ip,
                         uint16_t bound_port, uint16_t &wire_port) const;
};

void init_transparent_bind_plan();
const transparent_bind_plan *get_transparent_bind_plan();

// Reporting may inspect the published result without initiating or waiting for discovery.
const transparent_bind_plan *peek_transparent_bind_plan();

#endif
