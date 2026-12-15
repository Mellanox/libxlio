/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "transparent_bind_plan_policy.h"
#include <cerrno>
#include <fcntl.h>
#include <cstring>
#include <sys/syscall.h>
#include <unistd.h>

namespace transparent_bind_plan_discovery {
read_error::read_error(const std::string &where, int ec)
    : std::runtime_error(where + ": " + strerror(ec))
    , m_code(ec)
{
}
void require(bool value, const char *reason)
{
    if (!value) {
        throw read_error(reason, EBADMSG);
    }
}
bool absent(int ec)
{
    return ec == ENOENT || ec == ENOPROTOOPT || ec == EPROTONOSUPPORT || ec == EAFNOSUPPORT;
}
table_socket::table_socket(kernel_table_api &io, int domain, int type, int protocol)
    : m_api(io)
    , m_fd(io.socket(domain, type | SOCK_CLOEXEC, protocol))
{
    if (m_fd < 0) {
        throw read_error("opening firewall socket", errno);
    }
}
table_socket::~table_socket()
{
    m_api.close(m_fd);
}
} //namespace transparent_bind_plan_discovery
