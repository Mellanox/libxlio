/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "transparent_bind_plan_policy.h"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cstring>
#include <endian.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nf_tables_compat.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <net/if.h>

namespace transparent_bind_plan_discovery {
namespace {
struct bytes {
    // First byte of an attribute or other value in the reply buffer. Readers borrow this
    // memory only while they decode the current netlink message.
    const uint8_t *p = nullptr;
    // Number of bytes available from p. Decoders check this length before they read a number,
    // a name, or nested attributes.
    size_t n = 0;
    uint32_t integer() const
    {
        require(n == 4, "invalid nftables integer size");
        uint32_t v;
        memcpy(&v, p, 4);
        return ntohl(v);
    }
    std::string str() const
    {
        require(n && p[n - 1] == 0 && !memchr(p, 0, n - 1), "invalid nftables name");
        return std::string(reinterpret_cast<const char *>(p), n - 1);
    }
};

template <typename F> void attributes(bytes data, const F &fn)
{
    while (data.n) {
        require(data.n >= sizeof(nlattr), "short nftables attribute");
        nlattr a;
        memcpy(&a, data.p, sizeof(a));
        const size_t padded = NLA_ALIGN(a.nla_len);
        require(a.nla_len >= sizeof(a) && padded <= data.n, "invalid nftables attribute length");
        fn(a.nla_type & NLA_TYPE_MASK, bytes {data.p + sizeof(a), a.nla_len - sizeof(a)});
        data.p += padded;
        data.n -= padded;
    }
}
class attrs {
    // Attribute payloads indexed by their netlink type. The decoder uses the index to find a
    // requested attribute and to reject duplicate types.
    std::map<unsigned, bytes> values;

public:
    explicit attrs(bytes data)
    {
        attributes(data, [&](unsigned id, bytes value) {
            require(values.emplace(id, value).second, "duplicate nftables attribute");
        });
    }
    bool has(unsigned id) const { return values.count(id) != 0; }
    bytes get(unsigned id) const
    {
        auto it = values.find(id);
        require(it != values.end(), "missing nftables attribute");
        return it->second;
    }
    uint32_t num(unsigned id) const { return get(id).integer(); }
    std::string str(unsigned id) const { return get(id).str(); }
    bytes data(unsigned id) const { return attrs(get(id)).get(NFTA_DATA_VALUE); }
};
struct nft_socket : table_socket {
    // Sequence number for this socket. Each request increments it, and every message in the
    // reply must carry that number.
    unsigned seq = 0;
    nft_socket(kernel_table_api &io)
        : table_socket(io, AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER)
    {
    }

    template <typename F>
    void request(unsigned type, unsigned expected, bool multipart, const F &decode)
    {
        struct {
            // Netlink header sent with this request. It gives the kernel the command, request
            // flags, message length, and sequence number.
            nlmsghdr hdr;
            // Netfilter header following the netlink header. The request sets its address
            // family to AF_UNSPEC so the kernel can return tables across families.
            nfgenmsg gen;
        } query {};
        query.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(query.gen));
        query.hdr.nlmsg_seq = ++seq;
        query.hdr.nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | type;
        query.hdr.nlmsg_flags = NLM_F_REQUEST | (multipart ? NLM_F_DUMP : 0);
        query.gen.nfgen_family = AF_UNSPEC;
        sockaddr_nl kernel {};
        kernel.nl_family = AF_NETLINK;
        ssize_t sent;
        do {
            sent = api.sendto(fd, &query, query.hdr.nlmsg_len, 0,
                              reinterpret_cast<sockaddr *>(&kernel), sizeof(kernel));
        } while (sent < 0 && errno == EINTR);
        if (sent < 0) {
            throw read_error("netfilter sendto", errno);
        }
        require(static_cast<size_t>(sent) == query.hdr.nlmsg_len, "short netfilter sendto");
        std::vector<uint8_t> buffer(128U << 10);
        size_t total = 0;
        while (total < max_dump_bytes) {
            sockaddr_nl from {};
            iovec iov {buffer.data(), buffer.size()};
            msghdr msg {};
            msg.msg_name = &from;
            msg.msg_namelen = sizeof(from);
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            ssize_t received;
            do {
                received = api.recvmsg(fd, &msg, 0);
            } while (received < 0 && errno == EINTR);
            if (received < 0) {
                throw read_error("netfilter recvmsg", errno);
            }
            require(received > 0 && size_t(received) <= buffer.size() &&
                        !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) &&
                        msg.msg_namelen == sizeof(from) && from.nl_family == AF_NETLINK &&
                        from.nl_pid == 0,
                    "invalid netfilter reply sender or datagram");
            total += received;
            size_t pos = 0;
            while (pos < static_cast<size_t>(received)) {
                const size_t remaining = received - pos;
                require(remaining >= sizeof(nlmsghdr), "short netfilter header");
                auto *hdr = reinterpret_cast<const nlmsghdr *>(buffer.data() + pos);
                require(hdr->nlmsg_len >= NLMSG_HDRLEN && hdr->nlmsg_len <= remaining &&
                            NLMSG_ALIGN(hdr->nlmsg_len) <= remaining && hdr->nlmsg_seq == seq,
                        "invalid netfilter message length or sequence");
                if (hdr->nlmsg_flags & NLM_F_DUMP_INTR) {
                    throw read_error("netfilter dump interrupted", EAGAIN);
                }
                const size_t len = hdr->nlmsg_len - NLMSG_HDRLEN;
                auto *payload = buffer.data() + pos + NLMSG_HDRLEN;
                pos += NLMSG_ALIGN(hdr->nlmsg_len);
                if (hdr->nlmsg_type == NLMSG_ERROR || hdr->nlmsg_type == NLMSG_DONE) {
                    const bool error = hdr->nlmsg_type == NLMSG_ERROR;
                    require((error && len >= sizeof(nlmsgerr)) ||
                                (!error && (!len || len >= sizeof(int))),
                            "short netfilter response status");
                    int code = 0;
                    if (len) {
                        memcpy(&code, payload, sizeof(code));
                    }
                    require(code <= 0 && code >= -4095, "invalid netfilter response status");
                    if (code) {
                        throw read_error("netfilter reply", -code);
                    }
                    require(!error && multipart && pos == size_t(received),
                            "unexpected netfilter terminator");
                    return;
                }
                require(hdr->nlmsg_type == ((NFNL_SUBSYS_NFTABLES << 8) | expected) &&
                            len >= sizeof(nfgenmsg) &&
                            (!multipart || (hdr->nlmsg_flags & NLM_F_MULTI)),
                        "unexpected netfilter response");
                const auto *gen = reinterpret_cast<const nfgenmsg *>(payload);
                require(gen->version == NFNETLINK_V0, "unsupported nfnetlink version");
                decode(gen->nfgen_family, attrs({payload + sizeof(*gen), len - sizeof(*gen)}));
                if (!multipart) {
                    require(pos == size_t(received), "unexpected second netfilter reply");
                    return;
                }
            }
        }
        throw read_error("netfilter dump exceeds scanner limits", E2BIG);
    }
    uint32_t generation()
    {
        uint32_t id = 0;
        request(NFT_MSG_GETGEN, NFT_MSG_NEWGEN, false,
                [&](unsigned, const attrs &a) { id = a.num(NFTA_GEN_ID); });
        return id;
    }
};

enum class kind { invalid, src, dst, port, l4, family, iface, literal };
struct reg {
    // Source of the value held in this nftables register. The decoder uses it to recognize
    // packet fields and immediate constants.
    kind from = kind::invalid;
    // Width of the register value in bytes. The decoder checks comparison widths and
    // invalidates values that overlap a new register write.
    size_t len = 0;
    // Accumulated address mask in host byte order. The decoder applies bitwise masks before it
    // converts an address comparison to a network prefix.
    uint32_t mask = UINT32_MAX;
    // View of a constant loaded by an immediate expression. TPROXY reads this constant when
    // the rule supplies a target address or port.
    bytes literal;
};
// The 128-bit registers alias groups of four 32-bit register slots.
unsigned slot(uint32_t id)
{
    if (id >= NFT_REG_1 && id <= NFT_REG_4) {
        return (id - NFT_REG_1) * 4;
    }
    require(id >= NFT_REG32_00 && id <= NFT_REG32_15, "invalid nftables data register");
    return id - NFT_REG32_00;
}
uint32_t value(bytes data)
{
    require(data.n >= 1 && data.n <= 4, "invalid nftables comparison width");
    uint32_t v = 0;
    for (size_t i = 0; i < data.n; ++i) {
        v = (v << 8) | data.p[i];
    }
    return v;
}

struct expressions {
    // Policy rule under construction for this sequence of nftables expressions. The decoder
    // appends conditions and records the action here.
    rule &r;
    // Qualified table identifier for this rule. The decoder prefixes a jump destination with
    // it so equal chain names in different tables remain distinct.
    const std::string &table;
    // Sixteen 32-bit register slots shared by the expressions in one rule. Register writes
    // record a value at its first slot and invalidate overlapping values.
    std::array<reg, 16> regs {};
    // True after the decoder sees a terminating verdict or xtables TPROXY target. A later
    // expression with behavior other than a counter makes this rule unsupported.
    bool terminal = false;
    void store(uint32_t id, reg v)
    {
        const auto idx = slot(id);
        const auto width = (v.len + 3U) / 4U;
        require(v.len && width <= 4 && idx + width <= regs.size(),
                "invalid nftables register width");
        // A partial overwrite invalidates any overlapping value that began earlier.
        for (size_t i = idx > 3 ? idx - 3 : 0; i < idx + width; ++i) {
            if (i >= idx || i + (regs[i].len + 3U) / 4U > idx) {
                regs[i] = reg {};
            }
        }
        regs[idx] = v;
    }
    void cmp(const reg &reg, bytes lo, bytes hi, bool inverse)
    {
        if (r.verdict == action::capture) {
            r.unknown = true;
            return;
        }
        if (reg.from == kind::iface) {
            if (lo.n == 0 || lo.n > IFNAMSIZ || lo.n != hi.n || memcmp(lo.p, hi.p, lo.n)) {
                r.unknown = true;
                return;
            }
            const auto *nul = static_cast<const uint8_t *>(memchr(lo.p, 0, lo.n));
            if (!nul || std::any_of(nul, lo.p + lo.n, [](uint8_t b) { return b != 0; })) {
                r.unknown = true;
                return;
            }
            r.matches.push_back({field::interface, 0, 0, inverse,
                                 std::string(reinterpret_cast<const char *>(lo.p), nul - lo.p)});
            return;
        }
        if (reg.from == kind::invalid || reg.from == kind::literal || lo.n != reg.len ||
            hi.n != reg.len) {
            r.unknown = true;
            return;
        }
        const auto low = value(lo), high = value(hi);
        require(low <= high, "invalid nftables range bounds");
        if (reg.from == kind::l4 || reg.from == kind::family) {
            const unsigned tcp =
                reg.from == kind::l4 ? unsigned(IPPROTO_TCP) : unsigned(NFPROTO_IPV4);
            if (((tcp >= low && tcp <= high) == inverse)) {
                r.skip = true;
            }
            return;
        }
        const field key = reg.from == kind::src
            ? field::source
            : (reg.from == kind::dst ? field::destination : field::port);
        // nft can compare only the leading address bytes of a CIDR. The remaining
        // bytes span their full range even when the comparison operand is a scalar.
        const unsigned shift = key == field::port ? 0U : (4U - reg.len) * 8U;
        const uint32_t first = low << shift;
        if (reg.mask != UINT32_MAX) {
            if (reg.from == kind::port || low != high || (first & ~reg.mask)) {
                r.unknown = true;
                return;
            }
            append_address(r, key, htonl(first), htonl(reg.mask), inverse);
        } else {
            r.matches.push_back(
                {key, first, (high << shift) | ((UINT32_C(1) << shift) - 1U), inverse, {}});
        }
    }
    void decode(const std::string &name, const attrs &a)
    {
        if (r.unknown || r.skip || name == "counter") {
            return;
        }
        if (terminal) {
            r.unknown = true;
            return;
        }
        if (name == "meta" && a.has(NFTA_META_DREG)) {
            auto k = a.num(NFTA_META_KEY);
            kind from = k == NFT_META_L4PROTO
                ? kind::l4
                : (k == NFT_META_NFPROTO ? kind::family
                                         : (k == NFT_META_IIFNAME ? kind::iface : kind::invalid));
            if (from == kind::invalid) {
                r.unknown = true;
                return;
            }
            store(a.num(NFTA_META_DREG),
                  {from, from == kind::iface ? size_t(IFNAMSIZ) : 1U, UINT32_MAX, {}});
        } else if (name == "payload" && a.has(NFTA_PAYLOAD_DREG)) {
            auto base = a.num(NFTA_PAYLOAD_BASE), off = a.num(NFTA_PAYLOAD_OFFSET),
                 len = a.num(NFTA_PAYLOAD_LEN);
            kind from = kind::invalid;
            if (base == NFT_PAYLOAD_NETWORK_HEADER) {
                if (off == 12 && len >= 1 && len <= 4) {
                    from = kind::src;
                }
                if (off == 16 && len >= 1 && len <= 4) {
                    from = kind::dst;
                }
                if (off == 9 && len == 1) {
                    from = kind::l4;
                }
            } else if (base == NFT_PAYLOAD_TRANSPORT_HEADER && off == 2 && len == 2) {
                from = kind::port;
            }
            if (from == kind::invalid) {
                r.unknown = true;
                return;
            }
            store(a.num(NFTA_PAYLOAD_DREG), {from, len, UINT32_MAX, {}});
        } else if (name == "bitwise") {
            reg v = regs[slot(a.num(NFTA_BITWISE_SREG))];
            auto mask = a.data(NFTA_BITWISE_MASK), x = a.data(NFTA_BITWISE_XOR);
            if ((v.from != kind::src && v.from != kind::dst) || x.n != v.len || mask.n != v.len ||
                a.num(NFTA_BITWISE_LEN) != v.len || value(x)) {
                r.unknown = true;
                return;
            }
            v.mask &= value(mask) << ((4U - v.len) * 8U);
            store(a.num(NFTA_BITWISE_DREG), v);
        } else if (name == "cmp" || name == "range") {
            const bool ranged = name == "range";
            const auto op = a.num(ranged ? int(NFTA_RANGE_OP) : int(NFTA_CMP_OP));
            if (op > 1) {
                r.unknown = true;
                return;
            }
            const auto &v = regs[slot(a.num(ranged ? int(NFTA_RANGE_SREG) : int(NFTA_CMP_SREG)))];
            auto lo = a.data(ranged ? int(NFTA_RANGE_FROM_DATA) : int(NFTA_CMP_DATA));
            cmp(v, lo, ranged ? a.data(NFTA_RANGE_TO_DATA) : lo, op != 0);
        } else if (name == "immediate") {
            auto dreg = a.num(NFTA_IMMEDIATE_DREG);
            const attrs data(a.get(NFTA_IMMEDIATE_DATA));
            if (dreg != NFT_REG_VERDICT) {
                auto v = data.get(NFTA_DATA_VALUE);
                store(dreg, {kind::literal, v.n, UINT32_MAX, v});
                return;
            }
            const attrs v(data.get(NFTA_DATA_VERDICT));
            int32_t code = static_cast<int32_t>(v.num(NFTA_VERDICT_CODE));
            if (code == NF_ACCEPT && r.verdict == action::capture) {
                r.continues = false;
            } else if (r.verdict == action::capture) {
                r.unknown = true;
            } else if (code == NF_ACCEPT) {
                r.verdict = action::accept;
            } else if (code == NF_DROP) {
                r.verdict = action::drop;
            } else if (code == NFT_RETURN) {
                r.verdict = action::ret;
            } else if (code == NFT_JUMP) {
                r.verdict = action::jump;
                r.jump = table + v.str(NFTA_VERDICT_CHAIN);
            } else {
                r.unknown = true;
            }
            terminal = true;
        } else if (name == "meta" && a.has(NFTA_META_SREG) &&
                   a.num(NFTA_META_KEY) == NFT_META_MARK) {
            // Changes to the packet mark are routing metadata. A later mark-dependent
            // test is unsupported and will withhold the affected region.
        } else if (name == "tproxy") {
            auto family = a.num(NFTA_TPROXY_FAMILY);
            if (family != NFPROTO_IPV4 && family != NFPROTO_UNSPEC) {
                r.skip = true;
                return;
            }
            if (r.verdict == action::capture) {
                r.unknown = true;
                return;
            }
            if (a.has(NFTA_TPROXY_REG_ADDR)) {
                const auto &v = regs[slot(a.num(NFTA_TPROXY_REG_ADDR))];
                if (v.from != kind::literal || v.len != 4) {
                    r.unknown = true;
                    return;
                }
                r.target_ip = htonl(value(v.literal));
            }
            if (a.has(NFTA_TPROXY_REG_PORT)) {
                const auto &v = regs[slot(a.num(NFTA_TPROXY_REG_PORT))];
                if (v.from != kind::literal || v.len != 2) {
                    r.unknown = true;
                    return;
                }
                r.target_port = value(v.literal);
            }
            r.verdict = action::capture;
            r.continues = true;
        } else if (name == "match") {
            auto b = a.get(NFTA_MATCH_INFO);
            xt_match(r, a.str(NFTA_MATCH_NAME), a.num(NFTA_MATCH_REV), b.p, b.n);
        } else if (name == "target" && a.str(NFTA_TARGET_NAME) == "TPROXY") {
            auto b = a.get(NFTA_TARGET_INFO);
            xt_tproxy(r, a.num(NFTA_TARGET_REV), b.p, b.n);
            terminal = true;
        } else {
            r.unknown = true;
        }
    }
};

bool ipv4(unsigned family)
{
    return family == NFPROTO_IPV4 || family == NFPROTO_INET;
}
std::string table_key(unsigned family, const std::string &table)
{
    return "nft/" + std::to_string(family) + "/" + std::to_string(table.size()) + ":" + table + "/";
}
void snapshot(nft_socket &sock, chains &out)
{
    std::map<std::string, bool> tables;
    sock.request(NFT_MSG_GETTABLE, NFT_MSG_NEWTABLE, true, [&](unsigned fam, const attrs &a) {
        if (!ipv4(fam)) {
            return;
        }
        auto key = table_key(fam, a.str(NFTA_TABLE_NAME));
        require(tables.size() < max_rules &&
                    tables.emplace(key, !(a.num(NFTA_TABLE_FLAGS) & NFT_TABLE_F_DORMANT)).second,
                "invalid nftables table list");
    });
    sock.request(NFT_MSG_GETCHAIN, NFT_MSG_NEWCHAIN, true, [&](unsigned fam, const attrs &a) {
        if (!ipv4(fam)) {
            return;
        }
        auto table = table_key(fam, a.str(NFTA_CHAIN_TABLE));
        require(tables.count(table), "missing nftables table");
        if (!tables.at(table)) {
            return;
        }
        auto key = table + a.str(NFTA_CHAIN_NAME);
        require(out.size() < max_rules && out.emplace(key, chain {}).second,
                "invalid nftables chain list");
        auto &c = out.at(key);
        if (!a.has(NFTA_CHAIN_HOOK)) {
            return;
        }
        const attrs hook(a.get(NFTA_CHAIN_HOOK));
        if (hook.num(NFTA_HOOK_HOOKNUM) != NF_INET_PRE_ROUTING) {
            return;
        }
        c.base = true;
        c.priority = static_cast<int32_t>(hook.num(NFTA_HOOK_PRIORITY));
        const unsigned policy = a.num(NFTA_CHAIN_POLICY);
        require(policy == NF_ACCEPT || policy == NF_DROP, "invalid nftables base policy");
        c.drop = policy == NF_DROP;
        if (hook.has(NFTA_HOOK_DEV)) {
            throw read_error("device-bound prerouting chain", EOPNOTSUPP);
        }
    });
    size_t count = 0;
    sock.request(NFT_MSG_GETRULE, NFT_MSG_NEWRULE, true, [&](unsigned fam, const attrs &a) {
        if (!ipv4(fam)) {
            return;
        }
        const auto table_name = a.str(NFTA_RULE_TABLE);
        auto table = table_key(fam, table_name);
        require(tables.count(table), "missing nftables rules table");
        if (!tables.at(table)) {
            return;
        }
        const auto chain_name = a.str(NFTA_RULE_CHAIN);
        auto key = table + chain_name;
        require(out.count(key) && ++count <= max_rules, "invalid nftables rules list");
        rule r;
        r.location = std::string("nft/") + (fam == NFPROTO_IPV4 ? "ip/" : "inet/") + table_name +
            "/" + chain_name + " rule=" + std::to_string(out.at(key).rules.size() + 1);
        if (a.has(NFTA_RULE_HANDLE)) {
            const auto handle = a.get(NFTA_RULE_HANDLE);
            uint64_t value;
            require(handle.n == sizeof(value), "invalid nftables rule handle");
            memcpy(&value, handle.p, sizeof(value));
            r.location += " handle=" + std::to_string(be64toh(value));
        }
        expressions decoder {r, table};
        attributes(a.get(NFTA_RULE_EXPRESSIONS), [&](unsigned id, bytes b) {
            require(id == NFTA_LIST_ELEM, "invalid nftables expression list");
            const attrs expression(b);
            auto name = expression.str(NFTA_EXPR_NAME);
            decoder.decode(
                name,
                attrs(expression.has(NFTA_EXPR_DATA) ? expression.get(NFTA_EXPR_DATA) : bytes {}));
        });
        out.at(key).rules.push_back(std::move(r));
    });
}
} // namespace
int64_t read_nft(kernel_table_api &api, chains *tables)
{
    bool started = false;
    try {
        nft_socket sock(api);
        const auto generation = sock.generation();
        started = true;
        if (tables) {
            snapshot(sock, *tables);
        }
        return generation;
    } catch (const read_error &e) {
        if (started || !absent(e.code)) {
            throw;
        }
        return -1; // The nf_tables subsystem was absent at this observation.
    }
}
} // namespace transparent_bind_plan_discovery
