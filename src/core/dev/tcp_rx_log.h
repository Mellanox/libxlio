/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef XLIO_TCP_RX_LOG_H
#define XLIO_TCP_RX_LOG_H

#include "core/proto/flow_tuple.h"
#include <arpa/inet.h>
#include <cstdio>

namespace tcp_rx_log {
// Store a printable IPv4 address and TCP port together. A log call can format both wire
// endpoints at once because each object owns its character buffer.
struct endpoint_text {
    // Formatted IPv4 address and host-order TCP port. This object keeps the string valid
    // for the debug call that prints the client or original service endpoint.
    char m_text[INET_ADDRSTRLEN + 6];

    // Format the network-order IPv4 address and port as a dotted address and a decimal port.
    endpoint_text(const ip_address &ip, in_port_t port)
    {
        char address[INET_ADDRSTRLEN];
        const auto value = ip.get_in_addr();
        inet_ntop(AF_INET, &value, address, sizeof(address));
        snprintf(m_text, sizeof(m_text), "%s:%u", address, ntohs(port));
    }

    // Return the formatted endpoint for a log call. The pointer stays valid while this
    // object exists.
    const char *c_str() const { return m_text; }
};

inline endpoint_text peer(const flow_tuple &flow)
{
    return {flow.get_src_ip(), flow.get_src_port()};
}

inline endpoint_text service(const flow_tuple &flow)
{
    return {flow.get_dst_ip(), flow.get_dst_port()};
}
} // namespace tcp_rx_log

#endif
