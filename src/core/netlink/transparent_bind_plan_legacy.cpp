/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "transparent_bind_plan_ipt.h"
#include "transparent_bind_plan_policy.h"
#include <arpa/inet.h>
#include <algorithm>
#include <cstring>
#include <linux/netfilter/xt_TPROXY.h>
#include <linux/netfilter/xt_comment.h>
#include <linux/netfilter/xt_iprange.h>
#include <linux/netfilter/xt_tcpudp.h>

namespace transparent_bind_plan_discovery {
// The kernel uses _xt_align to set the alignment of xtables entries and matches.
static bool is_xt_aligned(size_t size)
{
    return size % alignof(_xt_align) == 0;
}

template <typename T> static T structure(const void *data, size_t len)
{
    require(len >= sizeof(T), "truncated xtables structure");
    T value;
    memcpy(&value, data, sizeof(value));
    return value;
}
static std::string name_of(const char *data, size_t len)
{
    const char *nul = static_cast<const char *>(memchr(data, '\0', len));
    require(nul != nullptr, "unterminated xtables name");
    return std::string(data, nul);
}
static bool has_interface_mask(const unsigned char *mask)
{
    return std::any_of(mask, mask + IFNAMSIZ, [](unsigned char byte) { return byte != 0; });
}

static void in_device(rule &r, const char *name, const unsigned char *mask, bool inverse)
{
    if (!has_interface_mask(mask)) {
        if (inverse) {
            r.m_skip = true;
        }
        return;
    }
    const auto iface = name_of(name, IFNAMSIZ);
    bool exact = true;
    for (size_t i = 0; i < IFNAMSIZ; ++i) {
        if (mask[i] != (i <= iface.size() ? 0xff : 0)) {
            exact = false;
        }
    }
    if (!exact || iface.empty()) {
        r.m_unknown = true;
    } else {
        r.m_matches.push_back({field::interface, 0, 0, inverse, iface});
    }
}

static void decode_entry(rule &r, const xlio_ipt_entry &e)
{
    const auto &ip = e.m_ip;
    if (ip.m_proto && ((ip.m_proto != IPPROTO_TCP) != !!(ip.m_invflags & XLIO_IPT_INV_PROTO))) {
        r.m_skip = true;
    }
    if (ip.m_flags ||
        (ip.m_invflags &
         ~(XLIO_IPT_INV_VIA_IN | XLIO_IPT_INV_SRCIP | XLIO_IPT_INV_DSTIP | XLIO_IPT_INV_PROTO)) ||
        has_interface_mask(ip.m_outiface_mask)) {
        r.m_unknown = true;
    }
    append_address(r, field::source, ip.m_src.s_addr, ip.m_smsk.s_addr,
                   ip.m_invflags & XLIO_IPT_INV_SRCIP);
    append_address(r, field::destination, ip.m_dst.s_addr, ip.m_dmsk.s_addr,
                   ip.m_invflags & XLIO_IPT_INV_DSTIP);
    in_device(r, ip.m_iniface, ip.m_iniface_mask, ip.m_invflags & XLIO_IPT_INV_VIA_IN);
    const auto *bytes = reinterpret_cast<const uint8_t *>(&e);
    size_t pos = sizeof(xlio_ipt_entry);
    while (pos < e.m_target_offset) {
        require(e.m_target_offset - pos >= sizeof(xt_entry_match),
                "truncated xtables match header");
        const auto &m = *reinterpret_cast<const xt_entry_match *>(bytes + pos);
        const size_t len = m.u.match_size;
        require(len >= sizeof(m) && len <= e.m_target_offset - pos && is_xt_aligned(len),
                "invalid xtables match size");
        xt_match(r, name_of(m.u.user.name, sizeof(m.u.user.name)), m.u.user.revision, m.data,
                 len - sizeof(m));
        pos += len;
    }
    const auto &t = *reinterpret_cast<const xt_entry_target *>(bytes + e.m_target_offset);
    const size_t len = t.u.target_size;
    require(len >= sizeof(t) && len == size_t(e.m_next_offset - e.m_target_offset),
            "invalid xtables target size");
    const auto name = name_of(t.u.user.name, sizeof(t.u.user.name));
    if (name == "TPROXY") {
        xt_tproxy(r, t.u.user.revision, t.data, len - sizeof(t));
    } else if (name.empty() && t.u.user.revision == 0) {
        const int verdict = structure<xt_standard_target>(&t, len).verdict;
        if (verdict == XT_RETURN) {
            r.m_verdict = action::ret;
        } else if (verdict == -NF_ACCEPT - 1) {
            r.m_verdict = action::accept;
        } else if (verdict == -NF_DROP - 1) {
            r.m_verdict = action::drop;
        } else if (verdict >= 0) {
            r.m_verdict = action::jump;
            r.m_jump = std::to_string(verdict);
        } else {
            r.m_unknown = true;
        }
    } else {
        r.m_unknown = true;
    }
}

static void decode(const xlio_ipt_getinfo &info, const uint8_t *bytes, chains &out)
{
    std::map<size_t, std::string> starts;
    std::map<size_t, size_t> ends;
    std::map<std::string, std::string> labels;
    for (unsigned hook = 0; hook < NF_INET_NUMHOOKS; ++hook) {
        if (!(info.m_valid_hooks & (1U << hook))) {
            continue;
        }
        const auto begin = info.m_hook_entry[hook], end = info.m_underflow[hook];
        require(begin <= end && end < info.m_size && starts.count(begin) == 0,
                "invalid xtables hook bounds");
        static const char *const hook_names[] = {"PREROUTING", "INPUT", "FORWARD", "OUTPUT",
                                                 "POSTROUTING"};
        static_assert(sizeof(hook_names) / sizeof(hook_names[0]) == NF_INET_NUMHOOKS,
                      "Name each IPv4 netfilter hook");
        starts[begin] = std::string("legacy/mangle/") + hook_names[hook];
        ends[end] = begin;
    }
    std::string name;
    size_t n = 0;
    for (size_t pos = 0; pos < info.m_size; ++n) {
        require(info.m_size - pos >= sizeof(xlio_ipt_entry), "truncated xtables entry");
        const auto &e = *reinterpret_cast<const xlio_ipt_entry *>(bytes + pos);
        require(e.m_target_offset >= sizeof(e) && is_xt_aligned(e.m_target_offset) &&
                    e.m_next_offset >= e.m_target_offset + sizeof(xt_entry_target) &&
                    e.m_next_offset <= info.m_size - pos && is_xt_aligned(e.m_next_offset),
                "invalid xtables entry offsets");
        const auto &t = *reinterpret_cast<const xt_entry_target *>(bytes + pos + e.m_target_offset);
        const size_t len = e.m_next_offset - e.m_target_offset;
        require(len == t.u.target_size, "invalid xtables target boundary");
        if (starts.count(pos)) {
            name = starts[pos];
            require(out.count(name) == 0, "duplicate xtables chain");
            auto &base = out[name];
            base.m_base = pos == info.m_hook_entry[NF_INET_PRE_ROUTING] &&
                (info.m_valid_hooks & (1U << NF_INET_PRE_ROUTING));
            base.m_priority = NF_IP_PRI_MANGLE;
        }
        if (name_of(t.u.user.name, sizeof(t.u.user.name)) == XT_ERROR_TARGET) {
            const auto marker = structure<xt_error_target>(&t, len);
            name = "legacy/mangle/" + name_of(marker.errorname, sizeof(marker.errorname));
            require(out.count(name) == 0, "duplicate xtables chain marker");
            out[name] = chain {};
            labels[std::to_string(pos + e.m_next_offset)] = name;
        } else {
            require(!name.empty(), "xtables rule outside a chain");
            rule r;
            r.m_location = name + " rule=" + std::to_string(out.at(name).m_rules.size() + 1) +
                " offset=" + std::to_string(pos);
            decode_entry(r, e);
            if (ends.count(pos)) {
                require(name == starts.at(ends.at(pos)) &&
                            (r.m_verdict == action::accept || r.m_verdict == action::drop) &&
                            !r.m_unknown && !r.m_skip && !e.m_ip.m_proto && !e.m_ip.m_invflags &&
                            !has_interface_mask(e.m_ip.m_iniface_mask) && !e.m_ip.m_smsk.s_addr &&
                            !e.m_ip.m_dmsk.s_addr && e.m_target_offset == sizeof(e),
                        "invalid xtables base chain policy");
                out.at(name).m_drop = r.m_verdict == action::drop;
                ends.erase(pos);
                name.clear();
            } else {
                if (r.m_verdict == action::jump &&
                    r.m_jump == std::to_string(pos + e.m_next_offset)) {
                    r.m_verdict = action::next;
                }
                out.at(name).m_rules.push_back(std::move(r));
            }
        }
        pos += e.m_next_offset;
    }
    require(n == info.m_num_entries && ends.empty(), "inconsistent xtables chain metadata");
    for (auto &pair : out) {
        if (pair.first.compare(0, 7, "legacy/") != 0) {
            continue;
        }
        for (auto &r : pair.second.m_rules) {
            if (r.m_verdict == action::jump) {
                auto it = labels.find(r.m_jump);
                require(it != labels.end(), "invalid xtables jump offset");
                r.m_jump = it->second;
            }
        }
    }
}

void xt_match(rule &r, const std::string &name, unsigned rev, const void *data, size_t size)
{
    if (name == "comment" && rev == 0) {
        require(size >= sizeof(xt_comment_info), "truncated xtables comment");
    } else if (name == "tcp" && rev == 0) {
        const auto m = structure<xt_tcp>(data, size);
        if (m.spts[0] || m.spts[1] != UINT16_MAX || m.option || m.flg_mask || m.flg_cmp ||
            (m.invflags & ~XT_TCP_INV_DSTPT)) {
            r.m_unknown = true;
        }
        require(m.dpts[0] <= m.dpts[1], "invalid xtables destination port range");
        r.m_matches.push_back(
            {field::port, m.dpts[0], m.dpts[1], bool(m.invflags & XT_TCP_INV_DSTPT), {}});
    } else if (name == "iprange" && rev == 1) {
        const auto m = structure<xt_iprange_mtinfo>(data, size);
        if (m.flags & ~(IPRANGE_SRC | IPRANGE_DST | IPRANGE_SRC_INV | IPRANGE_DST_INV)) {
            r.m_unknown = true;
        }
        if (m.flags & IPRANGE_SRC) {
            require(ntohl(m.src_min.ip) <= ntohl(m.src_max.ip), "invalid xtables source range");
            r.m_matches.push_back({field::source,
                                   ntohl(m.src_min.ip),
                                   ntohl(m.src_max.ip),
                                   bool(m.flags & IPRANGE_SRC_INV),
                                   {}});
        }
        if (m.flags & IPRANGE_DST) {
            require(ntohl(m.dst_min.ip) <= ntohl(m.dst_max.ip),
                    "invalid xtables destination range");
            r.m_matches.push_back({field::destination,
                                   ntohl(m.dst_min.ip),
                                   ntohl(m.dst_max.ip),
                                   bool(m.flags & IPRANGE_DST_INV),
                                   {}});
        }
    } else {
        r.m_unknown = true;
    }
}
void xt_tproxy(rule &r, unsigned rev, const void *data, size_t size)
{
    r.m_verdict = action::capture;
    if (rev == 0) {
        const auto t = structure<xt_tproxy_target_info>(data, size);
        r.m_target_ip = t.laddr;
        r.m_target_port = ntohs(t.lport);
    } else if (rev == 1) {
        const auto t = structure<xt_tproxy_target_info_v1>(data, size);
        r.m_target_ip = t.laddr.ip;
        r.m_target_port = ntohs(t.lport);
    } else {
        r.m_unknown = true;
    }
}
void read_legacy(kernel_table_api &api, chains &out)
{
    table_socket sock(api, AF_INET, SOCK_DGRAM, 0);
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        xlio_ipt_getinfo info {};
        strcpy(info.m_name, "mangle");
        socklen_t len = sizeof(info);
        if (api.getsockopt(sock.m_fd, IPPROTO_IP, XLIO_IPT_SO_GET_INFO, &info, &len) < 0) {
            if (absent(errno)) {
                return;
            }
            throw read_error("IPT_SO_GET_INFO", errno);
        }
        require(
            len == sizeof(info) && info.m_size <= max_dump_bytes && info.m_num_entries <= max_rules,
            "invalid xtables table metadata");
        std::vector<uint8_t> blob(sizeof(xlio_ipt_get_entries) + info.m_size);
        auto *dump = reinterpret_cast<xlio_ipt_get_entries *>(blob.data());
        strcpy(dump->m_name, "mangle");
        dump->m_size = info.m_size;
        len = blob.size();
        if (api.getsockopt(sock.m_fd, IPPROTO_IP, XLIO_IPT_SO_GET_ENTRIES, dump, &len) < 0) {
            if (errno == EAGAIN) {
                continue;
            }
            throw read_error("IPT_SO_GET_ENTRIES", errno);
        }
        require(len == blob.size() && dump->m_size == info.m_size, "truncated xtables entry table");
        xlio_ipt_getinfo after {};
        strcpy(after.m_name, "mangle");
        len = sizeof(after);
        if (api.getsockopt(sock.m_fd, IPPROTO_IP, XLIO_IPT_SO_GET_INFO, &after, &len) < 0) {
            throw read_error("rechecking xtables metadata", errno);
        }
        if (len != sizeof(after) || memcmp(&info, &after, sizeof(info))) {
            continue;
        }
        decode(info, reinterpret_cast<uint8_t *>(dump->m_entrytable), out);
        return;
    }
    throw read_error("xtables changed during discovery", EAGAIN);
}
} //namespace transparent_bind_plan_discovery
