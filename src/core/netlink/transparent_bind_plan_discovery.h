/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TRANSPARENT_BIND_PLAN_DISCOVERY_H
#define XLIO_TRANSPARENT_BIND_PLAN_DISCOVERY_H

#include "core/proto/transparent_bind_plan.h"
#include <sys/socket.h>

// All table reads use these Linux API operations in the caller's network namespace.
class kernel_table_api {
public:
    virtual ~kernel_table_api() = default;
    virtual int open(const char *path, int flags) = 0;
    virtual ssize_t read(int fd, void *buf, size_t count) = 0;
    virtual int socket(int family, int type, int protocol) = 0;
    virtual ssize_t sendto(int fd, const void *buf, size_t len, int flags, const sockaddr *addr,
                           socklen_t addrlen) = 0;
    virtual ssize_t recvmsg(int fd, msghdr *msg, int flags) = 0;
    virtual int getsockopt(int fd, int level, int option, void *value, socklen_t *len) = 0;
    virtual int close(int fd) = 0;
};

transparent_bind_plan discover_transparent_bind_plan(kernel_table_api &api);
transparent_bind_plan discover_transparent_bind_plan();
#endif
