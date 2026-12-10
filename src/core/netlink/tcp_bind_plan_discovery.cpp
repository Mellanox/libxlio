/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "tcp_bind_plan_policy.h"
#include <cerrno>
#include <cstring>
#include <sys/syscall.h>
#include <unistd.h>

namespace bind_discovery {
read_error::read_error(const std::string &where, int ec)
    : std::runtime_error(where + ": " + strerror(ec))
    , code(ec)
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
    : api(io)
    , fd(io.socket(domain, type | SOCK_CLOEXEC, protocol))
{
    if (fd < 0) {
        throw read_error("opening firewall socket", errno);
    }
}
table_socket::~table_socket()
{
    api.close(fd);
}

// Direct system calls bypass XLIO socket interposition during listen().
class linux_tables final : public kernel_table_api {
public:
    int socket(int f, int t, int p) override { return syscall(SYS_socket, f, t, p); }
    ssize_t sendto(int f, const void *b, size_t n, int flags, const sockaddr *a,
                   socklen_t len) override
    {
        return syscall(SYS_sendto, f, b, n, flags, a, len);
    }
    ssize_t recvmsg(int fd, msghdr *msg, int flags) override
    {
        return syscall(SYS_recvmsg, fd, msg, flags);
    }
    int getsockopt(int f, int level, int name, void *v, socklen_t *n) override
    {
        return syscall(SYS_getsockopt, f, level, name, v, n);
    }
    int close(int f) override { return syscall(SYS_close, f); }
};
} //namespace bind_discovery

tcp_bind_plan discover_tcp_bind_plan(kernel_table_api &api)
{
    using namespace bind_discovery;
    tcp_bind_plan result;
    result.status = tcp_bind_status::complete;
    try {
        for (unsigned attempt = 0; attempt < 3; ++attempt) {
            chains rules;
            result = tcp_bind_plan {};
            bool retry = false;
            auto read = [&](const char *backend, const auto &operation) {
                try {
                    operation();
                    return true;
                } catch (const bind_discovery::read_error &e) {
                    if (e.code == EAGAIN) {
                        retry = true;
                    }
                    auto status = e.code == EACCES || e.code == EPERM ? tcp_bind_status::denied
                                                                      : tcp_bind_status::failed;
                    if (result.status == tcp_bind_status::complete ||
                        status == tcp_bind_status::failed) {
                        result.status = status;
                    }
                    result.diagnostic += std::string(backend) + ": " + e.what() + "\n";
                    return false;
                }
            };
            int64_t before = -1;
            const bool nft_read = read("nftables", [&] {
                chains nft;
                before = read_nft(api, &nft);
                rules.swap(nft);
            });
            read("legacy mangle", [&] {
                chains legacy;
                read_legacy(api, legacy);
                rules.insert(legacy.begin(), legacy.end());
            });
            // The legacy snapshot lies between these two generation observations.
            if (nft_read) {
                read("nftables generation", [&] {
                    if (read_nft(api, nullptr) != before) {
                        retry = true;
                    }
                });
            }
            if (retry) {
                continue;
            }
            if (result.status == tcp_bind_status::complete) {
                return compile(rules);
            }
            if (result.status == tcp_bind_status::denied) {
                bool restricted = false;
                auto observed = compile(rules, &restricted);
                if (restricted || observed.status != tcp_bind_status::complete) {
                    result.status = tcp_bind_status::unsupported;
                    result.diagnostic +=
                        "could not reconcile the visible policy with the denied backend\n";
                    result.diagnostic += observed.diagnostic;
                }
            }
            return result;
        }
        throw read_error("firewall changed during discovery", EAGAIN);
    } catch (const std::exception &e) {
        result.status = tcp_bind_status::failed;
        result.entries.clear();
        result.diagnostic = e.what();
    }
    return result;
}

tcp_bind_plan discover_tcp_bind_plan()
{
    bind_discovery::linux_tables api;
    return discover_tcp_bind_plan(api);
}
