/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TRANSPARENT_BIND_PLAN_DISCOVERY_H
#define XLIO_TRANSPARENT_BIND_PLAN_DISCOVERY_H

#include "core/proto/transparent_bind_plan.h"
#include <sys/socket.h>

// The scanner uses one interface for file and socket operations. Each operation follows the
// Linux system call convention and sets errno on failure. Tests can supply recorded replies.
// All table reads use these Linux API operations in the caller's network namespace.
class kernel_table_api {
public:
    // Allow a caller to destroy an implementation through this interface. The caller owns
    // the descriptors returned by open() and socket().
    virtual ~kernel_table_api() = default;

    // Open a file or directory with the supplied flags. The scanner uses the returned
    // descriptor to check which firewall tables the kernel can expose.
    virtual int open(const char *path, int flags) = 0;

    // Copy up to count bytes from the inventory file into buf. Zero indicates the end of
    // the file. A short read can leave more data for the next call.
    virtual ssize_t read(int fd, void *buf, size_t count) = 0;

    // Create a socket for the requested family, type and protocol. The scanner uses one
    // socket for each backend that it reads.
    virtual int socket(int family, int type, int protocol) = 0;

    // Send the request buffer to the specified netlink address. The scanner checks the
    // returned byte count before it waits for a reply.
    virtual ssize_t sendto(int fd, const void *buf, size_t len, int flags, const sockaddr *addr,
                           socklen_t addrlen) = 0;

    // Receive one datagram into msg. Supply the sender address and message flags so the
    // scanner can check the origin and detect truncation.
    virtual ssize_t recvmsg(int fd, msghdr *msg, int flags) = 0;

    // Read an IPv4 iptables option into value. The caller supplies the buffer size in len.
    // On success, len gives the number of bytes returned by the kernel.
    virtual int getsockopt(int fd, int level, int option, void *value, socklen_t *len) = 0;

    // Release a file or socket descriptor obtained through this interface. Return the
    // status from the close operation.
    virtual int close(int fd) = 0;
};

transparent_bind_plan discover_transparent_bind_plan(kernel_table_api &api);
transparent_bind_plan discover_transparent_bind_plan();
#endif
