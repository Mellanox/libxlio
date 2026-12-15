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

// Use the kernel descriptors and replies from the network namespace of the listening thread.
// Direct system calls bypass XLIO socket interposition during listen().
class linux_tables final : public kernel_table_api {
public:
    // Open the inventory path with openat and the supplied flags. A relative path uses the
    // current working directory.
    int open(const char *path, int flags) override
    {
        return syscall(SYS_openat, AT_FDCWD, path, flags);
    }

    // Read inventory bytes into the supplied buffer. Pass the byte count or error back to
    // the inventory reader so it can handle short reads and interruptions.
    ssize_t read(int fd, void *buf, size_t count) override
    {
        return syscall(SYS_read, fd, buf, count);
    }

    // Open a kernel socket for the requested firewall backend. Pass the descriptor directly
    // to the table reader.
    int socket(int f, int t, int p) override { return syscall(SYS_socket, f, t, p); }

    // Send a netfilter command to the address supplied by the caller. Return the byte count
    // so the caller can detect an incomplete request.
    ssize_t sendto(int f, const void *b, size_t n, int flags, const sockaddr *a,
                   socklen_t len) override
    {
        return syscall(SYS_sendto, f, b, n, flags, a, len);
    }

    // Receive the next netfilter datagram. Let the kernel fill the sender address and
    // flags along with the reply bytes.
    ssize_t recvmsg(int fd, msghdr *msg, int flags) override
    {
        return syscall(SYS_recvmsg, fd, msg, flags);
    }

    // Read table metadata or packed entries from the IPv4 socket. Pass the kernel reply
    // length back to the legacy table reader.
    int getsockopt(int f, int level, int name, void *v, socklen_t *n) override
    {
        return syscall(SYS_getsockopt, f, level, name, v, n);
    }

    // Close the underlying Linux descriptor. The inventory reader and table socket both
    // use this call to release their descriptors.
    int close(int f) override { return syscall(SYS_close, f); }
};

// Opening these files reads backend inventory without requesting a netfilter module.
// With a search string, stop on a match and keep only the text needed to match across reads.
static bool read_inventory(kernel_table_api &api, const std::string &path, std::string &contents,
                           const std::string &needle = {})
{
    const int fd = api.open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            return false;
        }
        throw read_error("opening " + path, errno);
    }
    // Own the open inventory file until this read ends. An early match or a read error
    // can end the search before the reader reaches the end of the file.
    struct close_file {
        // Close the inventory descriptor through the same interface that opened it.
        kernel_table_api &m_api;

        // Descriptor owned by this guard until the read completes or raises an error.
        int m_fd;

        // Close the descriptor on every exit from the reader. Use the same interface that
        // opened it so the matching implementation receives the close.
        ~close_file() { m_api.close(m_fd); }
    } file {api, fd};
    char buf[4096];
    for (;;) {
        const auto n = api.read(fd, buf, sizeof(buf));
        if (n > 0) {
            contents.append(buf, static_cast<size_t>(n));
            if (!needle.empty()) {
                if (contents.find(needle) != std::string::npos) {
                    return true;
                }
                if (contents.size() >= needle.size()) {
                    contents.erase(0, contents.size() - needle.size() + 1);
                }
            }
        } else if (!n) {
            return needle.empty();
        } else if (errno != EINTR) {
            throw read_error("reading " + path, errno);
        }
    }
}

// Check the module directory without asking the kernel to load the module. Report errors
// other than a missing directory so discovery cannot mistake a denied check for an absent module.
static bool module_in_sysfs(kernel_table_api &api, const char *path)
{
    const int fd = api.open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0) {
        api.close(fd);
        return true;
    }
    if (errno != ENOENT) {
        throw read_error(std::string("opening ") + path, errno);
    }
    return false;
}

static bool nft_available(kernel_table_api &api)
{
    // A loaded module is visible in sysfs. A built-in backend may have no sysfs directory.
    if (module_in_sysfs(api, "/sys/module/nf_tables")) {
        return true;
    }
    std::string release;
    if (!read_inventory(api, "/proc/sys/kernel/osrelease", release)) {
        throw read_error("reading kernel release for built-in nftables", ENOENT);
    }
    const auto newline = release.find('\n');
    if (newline != std::string::npos) {
        release.erase(newline);
    }
    std::string modules;
    if (read_inventory(api, "/lib/modules/" + release + "/modules.builtin", modules)) {
        return ("\n" + modules + "\n").find("\nkernel/net/netfilter/nf_tables.ko\n") !=
            std::string::npos;
    }
    // Minimal containers often omit the module catalogue. A built-in nftables backend
    // exports this symbol even when the kernel masks symbol addresses for the caller.
    std::string symbols;
    return read_inventory(api, "/proc/kallsyms", symbols, " nft_register_expr\n");
}

static bool legacy_mangle_available(kernel_table_api &api)
{
    // Prefer the list for this network namespace. A readable list is authoritative even
    // when another namespace has loaded the module.
    std::string names;
    try {
        if (read_inventory(api, "/proc/thread-self/net/ip_tables_names", names)) {
            return ("\n" + names + "\n").find("\nmangle\n") != std::string::npos;
        }
    } catch (const read_error &) {
        // CAP_NET_ADMIN permits reading table rules, but procfs can still deny this file.
    }
    // Without the list, query the table only if sysfs shows the module. GET_INFO can then
    // create an empty table here if the module was loaded for another namespace.
    return module_in_sysfs(api, "/sys/module/iptable_mangle");
}
} //namespace transparent_bind_plan_discovery

transparent_bind_plan discover_transparent_bind_plan(kernel_table_api &api)
{
    using namespace transparent_bind_plan_discovery;
    transparent_bind_plan result;
    result.m_status = transparent_bind_plan_status::complete;
    try {
        for (unsigned attempt = 0; attempt < 3; ++attempt) {
            chains rules;
            result = transparent_bind_plan {};
            bool retry = false;
            auto read = [&](const char *backend, const auto &operation) {
                try {
                    operation();
                } catch (const std::domain_error &e) {
                    // The backend was readable, but this policy cannot be represented safely.
                    if (!result.m_scan_error) {
                        result.m_status = transparent_bind_plan_status::unsupported;
                    }
                    result.m_diagnostic += std::string(backend) + ": " + e.what() + "\n";
                } catch (const transparent_bind_plan_discovery::read_error &e) {
                    if (e.m_code == EACCES || e.m_code == EPERM) {
                        result.m_diagnostic += std::string(backend) + ": ";
                        throw;
                    }
                    if (!result.m_scan_error || result.m_scan_error == EAGAIN) {
                        result.m_scan_error = e.m_code;
                    }
                    retry |= e.m_code == EAGAIN;
                    result.m_status = transparent_bind_plan_status::failed;
                    result.m_diagnostic += std::string(backend) + ": " + e.what() + "\n";
                }
            };
            int64_t before = -1;
            read("nftables", [&] {
                if (nft_available(api)) {
                    before = read_nft(api, &rules);
                }
            });
            read("legacy mangle", [&] {
                if (legacy_mangle_available(api)) {
                    chains legacy;
                    read_legacy(api, legacy);
                    rules.insert(legacy.begin(), legacy.end());
                }
            });
            // Sample nftables again even if it was absent at the first observation. A
            // backend that appeared during the legacy read requires a fresh combined snapshot.
            if (result.m_status == transparent_bind_plan_status::complete) {
                read("nftables generation", [&] {
                    const auto after = nft_available(api) ? read_nft(api, nullptr) : -1;
                    if (after != before) {
                        retry = true;
                    }
                });
            }
            if (retry && (!result.m_scan_error || result.m_scan_error == EAGAIN)) {
                continue;
            }
            if (result.m_status == transparent_bind_plan_status::complete) {
                return compile(rules);
            }
            return result;
        }
        throw read_error("firewall changed during discovery", EAGAIN);
    } catch (const read_error &e) {
        result.m_status = (e.m_code == EPERM || e.m_code == EACCES)
            ? transparent_bind_plan_status::denied
            : transparent_bind_plan_status::failed;
        result.m_scan_error = e.m_code;
        result.m_diagnostic += e.what();
    } catch (const std::bad_alloc &) {
        throw; // The cache records an allocation failure from either scanning or validation.
    } catch (const std::exception &e) {
        result.m_scan_error = EIO;
        result.m_status = transparent_bind_plan_status::failed;
        result.m_listeners.clear();
        result.m_diagnostic = e.what();
    }
    return result;
}

transparent_bind_plan discover_transparent_bind_plan()
{
    transparent_bind_plan_discovery::linux_tables api;
    return discover_transparent_bind_plan(api);
}
