/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_L4_WIRE_PORT_CLAIMS_H
#define XLIO_L4_WIRE_PORT_CLAIMS_H
#include "util/sock_addr.h"
#include <map>
#include <mutex>

// Each instance tracks one transport protocol on one device. All rings on that device
// share the registry for that protocol. Each wire port
// can serve one bound endpoint, including its workers and SO_REUSEPORT listeners.
class l4_wire_port_claims {
public:
    bool acquire(in_port_t wire_port, const sock_addr &bound, int ifindex);
    void withdraw(in_port_t wire_port);

private:
    struct claim {
        // Address and transport port supplied by bind(). All listeners that register this
        // wire port on the device must use this same bound endpoint.
        sock_addr bound;
        // Number of listener registrations for this wire port across the device's rings.
        // A child holds its hardware reference in the ring and does not add a registration here.
        size_t registrations;
    };
    // Protects the port owners and their registration counts during listener attach and detach.
    std::mutex m_mutex;
    // The key is the transport destination port in network byte order. Zero represents the
    // all-port match and can coexist with fixed-port matches. Each value identifies the
    // owner and counts its registrations. The last withdrawal makes the port available again.
    std::map<in_port_t, claim> m_ports;
};
#endif
