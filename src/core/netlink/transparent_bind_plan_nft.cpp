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
// Borrow a contiguous part of the current netlink reply. Its length limits each read and
// the reply buffer must remain valid until the decoder finishes with the view.
struct bytes {
    // First byte of an attribute or other value in the reply buffer. Readers borrow this
    // memory only while they decode the current netlink message.
    const uint8_t *m_p = nullptr;

    // Number of bytes available from m_p. Decoders check this length before they read a number,
    // a name, or nested attributes.
    size_t m_n = 0;

    // Read a 32-bit integer in network byte order and return it in host byte order. Reject
    // a payload of any other size.
    uint32_t integer() const
    {
        require(m_n == 4, "invalid nftables integer size");
        uint32_t v;
        memcpy(&v, m_p, 4);
        return ntohl(v);
    }

    // Read one name terminated by a single null byte. Reject an empty buffer, a missing
    // terminator, or a null byte before the end.
    std::string str() const
    {
        require(m_n && m_p[m_n - 1] == 0 && !memchr(m_p, 0, m_n - 1), "invalid nftables name");
        return std::string(reinterpret_cast<const char *>(m_p), m_n - 1);
    }
};
} // namespace

template <typename F> static void attributes(bytes data, const F &fn)
{
    while (data.m_n) {
        require(data.m_n >= sizeof(nlattr), "short nftables attribute");
        nlattr a;
        memcpy(&a, data.m_p, sizeof(a));
        const size_t padded = NLA_ALIGN(a.nla_len);
        require(a.nla_len >= sizeof(a) && padded <= data.m_n, "invalid nftables attribute length");
        fn(a.nla_type & NLA_TYPE_MASK, bytes {data.m_p + sizeof(a), a.nla_len - sizeof(a)});
        data.m_p += padded;
        data.m_n -= padded;
    }
}

namespace {
// Index the attributes at one level of a netlink reply by type. The index borrows each
// payload from the reply so nested decoders can use the same buffer.
class attrs {
    // Attribute payloads indexed by their netlink type. The decoder uses the index to find a
    // requested attribute and to reject duplicate types.
    std::map<unsigned, bytes> m_values;

public:
    // Read the aligned attributes in data and index their payloads. Reject invalid lengths
    // and repeated types at this level.
    explicit attrs(bytes data)
    {
        attributes(data, [&](unsigned id, bytes value) {
            require(m_values.emplace(id, value).second, "duplicate nftables attribute");
        });
    }

    // Check whether this group contains the given attribute type. The decoder uses this
    // test before it reads an optional attribute.
    bool has(unsigned id) const { return m_values.count(id) != 0; }

    // Return the payload for a required attribute type. Throw a read error when this
    // group has no such attribute.
    bytes get(unsigned id) const
    {
        auto it = m_values.find(id);
        require(it != m_values.end(), "missing nftables attribute");
        return it->second;
    }

    // Read the required attribute as a four-byte network integer. Return the value in host
    // byte order for comparison with the nftables constants.
    uint32_t num(unsigned id) const { return get(id).integer(); }

    // Read the required attribute as a null-terminated name. The returned string owns the
    // name bytes after the reply buffer is released.
    std::string str(unsigned id) const { return get(id).str(); }

    // Open the specified nested attribute and return the NFTA_DATA_VALUE payload. Its
    // bytes remain valid only while the current reply buffer exists.
    bytes data(unsigned id) const { return attrs(get(id)).get(NFTA_DATA_VALUE); }
};

// Send nftables queries and check their replies on one netfilter socket. Each query has a
// sequence number so replies can be associated with the request that produced them.
struct nft_socket : table_socket {
    // Sequence number for this socket. Each request increments it, and every message in the
    // reply must carry that number.
    unsigned m_seq = 0;

    // Open a raw netfilter socket through the supplied interface. The base class closes
    // it after the last request or when discovery fails.
    nft_socket(kernel_table_api &io)
        : table_socket(io, AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER)
    {
    }

    // Send one nftables command and pass each valid reply to decode. For a dump, read until
    // the kernel sends the completion message. Reject incomplete or interrupted replies.
    template <typename F>
    void request(unsigned type, unsigned expected, bool multipart, const F &decode)
    {
        // Place the netfilter header directly after the netlink header in the request.
        // The kernel expects both headers in a single message.
        struct {
            // Netlink header sent with this request. It gives the kernel the command, request
            // flags, message length, and sequence number.
            nlmsghdr m_hdr;

            // Netfilter header following the netlink header. The request sets its address
            // family to AF_UNSPEC so the kernel can return tables across families.
            nfgenmsg m_gen;
        } query {};
        query.m_hdr.nlmsg_len = NLMSG_LENGTH(sizeof(query.m_gen));
        query.m_hdr.nlmsg_seq = ++m_seq;
        query.m_hdr.nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | type;
        query.m_hdr.nlmsg_flags = NLM_F_REQUEST | (multipart ? NLM_F_DUMP : 0);
        query.m_gen.nfgen_family = AF_UNSPEC;
        sockaddr_nl kernel {};
        kernel.nl_family = AF_NETLINK;
        ssize_t sent;
        do {
            sent = m_api.sendto(m_fd, &query, query.m_hdr.nlmsg_len, 0,
                                reinterpret_cast<sockaddr *>(&kernel), sizeof(kernel));
        } while (sent < 0 && errno == EINTR);
        if (sent < 0) {
            throw read_error("netfilter sendto", errno);
        }
        require(static_cast<size_t>(sent) == query.m_hdr.nlmsg_len, "short netfilter sendto");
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
                received = m_api.recvmsg(m_fd, &msg, 0);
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
                            NLMSG_ALIGN(hdr->nlmsg_len) <= remaining && hdr->nlmsg_seq == m_seq,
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

    // Request the current nftables generation ID. Discovery compares two observations to
    // detect a table change during the scan.
    uint32_t generation()
    {
        uint32_t id = 0;
        request(NFT_MSG_GETGEN, NFT_MSG_NEWGEN, false,
                [&](unsigned, const attrs &a) { id = a.num(NFTA_GEN_ID); });
        return id;
    }
};
} // namespace

// The 128-bit registers alias groups of four 32-bit register slots.
static unsigned slot(uint32_t id)
{
    if (id >= NFT_REG_1 && id <= NFT_REG_4) {
        return (id - NFT_REG_1) * 4;
    }
    require(id >= NFT_REG32_00 && id <= NFT_REG32_15, "invalid nftables data register");
    return id - NFT_REG32_00;
}
static uint32_t value(bytes data)
{
    require(data.m_n >= 1 && data.m_n <= 4, "invalid nftables comparison width");
    uint32_t v = 0;
    for (size_t i = 0; i < data.m_n; ++i) {
        v = (v << 8) | data.m_p[i];
    }
    return v;
}

namespace {
// Translate one rule in the order of its nftables expressions. Keep the register values
// between expressions so comparisons can be traced to packet fields or constants.
struct expressions {
    // Decode expressions into target_rule. Use its table name to resolve chain jumps.
    expressions(rule &target_rule, const std::string &table)
        : m_r(target_rule)
        , m_table(table)
    {
    }

    // Apply one expression to this rule and its register state. An expression that cannot
    // be represented makes the rule unsupported if a packet can reach it.
    void decode(const std::string &name, const attrs &a)
    {
        if (m_r.m_unknown || m_r.m_skip || name == "counter") {
            return;
        }
        if (m_terminal) {
            m_r.m_unknown = true;
            return;
        }
        if (name == "meta" && a.has(NFTA_META_DREG)) {
            auto k = a.num(NFTA_META_KEY);
            kind from = k == NFT_META_L4PROTO
                ? kind::l4
                : (k == NFT_META_NFPROTO ? kind::family
                                         : (k == NFT_META_IIFNAME ? kind::iface : kind::invalid));
            if (from == kind::invalid) {
                m_r.m_unknown = true;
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
                m_r.m_unknown = true;
                return;
            }
            store(a.num(NFTA_PAYLOAD_DREG), {from, len, UINT32_MAX, {}});
        } else if (name == "bitwise") {
            reg v = m_regs[slot(a.num(NFTA_BITWISE_SREG))];
            const uint32_t dreg = a.num(NFTA_BITWISE_DREG);
            const uint32_t len = a.num(NFTA_BITWISE_LEN);
            // Older Linux headers omit NFTA_BITWISE_OP and NFTA_BITWISE_DATA. Use their
            // netlink IDs so these builds can also read replies from newer kernels.
            constexpr unsigned bitwise_op = 6;
            constexpr unsigned bitwise_data = 7;
            constexpr uint32_t mask_xor = 0;
            constexpr uint32_t left_shift = 1;
            constexpr uint32_t right_shift = 2;
            const uint32_t op = a.has(bitwise_op) ? a.num(bitwise_op) : mask_xor;
            if (op != mask_xor) {
                // Left and right shifts carry a 32-bit shift count instead of a mask and XOR.
                if (op == left_shift || op == right_shift) {
                    require(a.data(bitwise_data).m_n == sizeof(uint32_t),
                            "invalid nftables shift count size");
                }
                m_r.m_unknown = true;
                return;
            }
            auto mask = a.data(NFTA_BITWISE_MASK), x = a.data(NFTA_BITWISE_XOR);
            if ((v.m_from != kind::src && v.m_from != kind::dst) || x.m_n != v.m_len ||
                mask.m_n != v.m_len || len != v.m_len || value(x)) {
                m_r.m_unknown = true;
                return;
            }
            v.m_mask &= value(mask) << ((4U - v.m_len) * 8U);
            store(dreg, v);
        } else if (name == "cmp" || name == "range") {
            const bool ranged = name == "range";
            const auto op = a.num(ranged ? int(NFTA_RANGE_OP) : int(NFTA_CMP_OP));
            if (op > 1) {
                m_r.m_unknown = true;
                return;
            }
            const auto &v = m_regs[slot(a.num(ranged ? int(NFTA_RANGE_SREG) : int(NFTA_CMP_SREG)))];
            auto lo = a.data(ranged ? int(NFTA_RANGE_FROM_DATA) : int(NFTA_CMP_DATA));
            cmp(v, lo, ranged ? a.data(NFTA_RANGE_TO_DATA) : lo, op != 0);
        } else if (name == "immediate") {
            auto dreg = a.num(NFTA_IMMEDIATE_DREG);
            const attrs data(a.get(NFTA_IMMEDIATE_DATA));
            if (dreg != NFT_REG_VERDICT) {
                auto v = data.get(NFTA_DATA_VALUE);
                store(dreg, {kind::literal, v.m_n, UINT32_MAX, v});
                return;
            }
            const attrs v(data.get(NFTA_DATA_VERDICT));
            int32_t code = static_cast<int32_t>(v.num(NFTA_VERDICT_CODE));
            if (code == NF_ACCEPT && m_r.m_verdict == action::capture) {
                m_r.m_continues = false;
            } else if (m_r.m_verdict == action::capture) {
                m_r.m_unknown = true;
            } else if (code == NF_ACCEPT) {
                m_r.m_verdict = action::accept;
            } else if (code == NF_DROP) {
                m_r.m_verdict = action::drop;
            } else if (code == NFT_RETURN) {
                m_r.m_verdict = action::ret;
            } else if (code == NFT_JUMP) {
                m_r.m_verdict = action::jump;
                m_r.m_jump = m_table + v.str(NFTA_VERDICT_CHAIN);
            } else {
                m_r.m_unknown = true;
            }
            m_terminal = true;
        } else if (name == "meta" && a.has(NFTA_META_SREG) &&
                   a.num(NFTA_META_KEY) == NFT_META_MARK) {
            // Changes to the packet mark are routing metadata. A later mark-dependent
            // test is unsupported and will withhold the affected region.
        } else if (name == "tproxy") {
            auto family = a.num(NFTA_TPROXY_FAMILY);
            if (family != NFPROTO_IPV4 && family != NFPROTO_UNSPEC) {
                m_r.m_skip = true;
                return;
            }
            if (m_r.m_verdict == action::capture) {
                m_r.m_unknown = true;
                return;
            }
            if (a.has(NFTA_TPROXY_REG_ADDR)) {
                const auto &v = m_regs[slot(a.num(NFTA_TPROXY_REG_ADDR))];
                if (v.m_from != kind::literal || v.m_len != 4) {
                    m_r.m_unknown = true;
                    return;
                }
                m_r.m_target_ip = htonl(value(v.m_literal));
            }
            if (a.has(NFTA_TPROXY_REG_PORT)) {
                const auto &v = m_regs[slot(a.num(NFTA_TPROXY_REG_PORT))];
                if (v.m_from != kind::literal || v.m_len != 2) {
                    m_r.m_unknown = true;
                    return;
                }
                m_r.m_target_port = value(v.m_literal);
            }
            m_r.m_verdict = action::capture;
            m_r.m_continues = true;
        } else if (name == "match") {
            auto b = a.get(NFTA_MATCH_INFO);
            xt_match(m_r, a.str(NFTA_MATCH_NAME), a.num(NFTA_MATCH_REV), b.m_p, b.m_n);
        } else if (name == "target" && a.str(NFTA_TARGET_NAME) == "TPROXY") {
            auto b = a.get(NFTA_TARGET_INFO);
            xt_tproxy(m_r, a.num(NFTA_TARGET_REV), b.m_p, b.m_n);
            m_terminal = true;
        } else {
            m_r.m_unknown = true;
        }
    }

private:
    // Identify the source of a register value. An invalid slot has no value that the decoder
    // can use in a comparison or as a TPROXY target.
    enum class kind { invalid, src, dst, port, l4, family, iface, literal };

    // Describe a value produced by a load or mask operation in this rule. Later expressions
    // use its source and width to translate a comparison or read a TPROXY target.
    struct reg {
        // Source of the value held in this nftables register. The decoder uses it to recognize
        // packet fields and immediate constants.
        kind m_from = kind::invalid;

        // Width of the register value in bytes. The decoder checks comparison widths and
        // invalidates values that overlap a new register write.
        size_t m_len = 0;

        // Accumulated address mask in host byte order. The decoder applies bitwise masks before it
        // converts an address comparison to a network prefix.
        uint32_t m_mask = UINT32_MAX;

        // View of a constant loaded by an immediate expression. TPROXY reads this constant when
        // the rule supplies a target address or port.
        bytes m_literal;
    };

    // Install a decoded value in its first 32-bit register slot. Invalidate every previous
    // value that overlaps this write, including a value that starts in an earlier slot.
    void store(uint32_t id, reg v)
    {
        const auto idx = slot(id);
        const auto width = (v.m_len + 3U) / 4U;
        require(v.m_len && width <= 4 && idx + width <= m_regs.size(),
                "invalid nftables register width");
        // A partial overwrite invalidates any overlapping value that began earlier.
        for (size_t i = idx > 3 ? idx - 3 : 0; i < idx + width; ++i) {
            if (i >= idx || i + (m_regs[i].m_len + 3U) / 4U > idx) {
                m_regs[i] = reg {};
            }
        }
        m_regs[idx] = v;
    }

    // Translate a register comparison with inclusive bounds and optional inversion. Record
    // the packet condition, skip the rule if it excludes IPv4 TCP, or mark it unsupported.
    void cmp(const reg &source, bytes lo, bytes hi, bool inverse)
    {
        if (m_r.m_verdict == action::capture) {
            m_r.m_unknown = true;
            return;
        }
        if (source.m_from == kind::iface) {
            if (lo.m_n == 0 || lo.m_n > IFNAMSIZ || lo.m_n != hi.m_n ||
                memcmp(lo.m_p, hi.m_p, lo.m_n)) {
                m_r.m_unknown = true;
                return;
            }
            const auto *nul = static_cast<const uint8_t *>(memchr(lo.m_p, 0, lo.m_n));
            // The policy compiler uses an empty name to match all ingress interfaces.
            if (!nul || nul == lo.m_p ||
                std::any_of(nul, lo.m_p + lo.m_n, [](uint8_t b) { return b != 0; })) {
                m_r.m_unknown = true;
                return;
            }
            m_r.m_matches.push_back(
                {field::interface, 0, 0, inverse,
                 std::string(reinterpret_cast<const char *>(lo.m_p), nul - lo.m_p)});
            return;
        }
        if (source.m_from == kind::invalid || source.m_from == kind::literal ||
            lo.m_n != source.m_len || hi.m_n != source.m_len) {
            m_r.m_unknown = true;
            return;
        }
        const auto low = value(lo), high = value(hi);
        require(low <= high, "invalid nftables range bounds");
        if (source.m_from == kind::l4 || source.m_from == kind::family) {
            const unsigned tcp =
                source.m_from == kind::l4 ? unsigned(IPPROTO_TCP) : unsigned(NFPROTO_IPV4);
            if (((tcp >= low && tcp <= high) == inverse)) {
                m_r.m_skip = true;
            }
            return;
        }
        const field key = source.m_from == kind::src
            ? field::source
            : (source.m_from == kind::dst ? field::destination : field::port);

        // nft can compare only the leading address bytes of a CIDR. The remaining
        // bytes span their full range even when the comparison operand is a scalar.
        const unsigned shift = key == field::port ? 0U : (4U - source.m_len) * 8U;
        const uint32_t first = low << shift;
        if (source.m_mask != UINT32_MAX) {
            if (source.m_from == kind::port || low != high || (first & ~source.m_mask)) {
                m_r.m_unknown = true;
                return;
            }
            append_address(m_r, key, htonl(first), htonl(source.m_mask), inverse);
        } else {
            m_r.m_matches.push_back(
                {key, first, (high << shift) | ((UINT32_C(1) << shift) - 1U), inverse, {}});
        }
    }

    // Policy rule under construction for this sequence of nftables expressions. The decoder
    // appends conditions and records the action here.
    rule &m_r;

    // Qualified table identifier for this rule. The decoder prefixes a jump destination with
    // it so equal chain names in different tables remain distinct.
    const std::string &m_table;

    // Sixteen 32-bit register slots shared by the expressions in one rule. Register writes
    // record a value at its first slot and invalidate overlapping values.
    std::array<reg, 16> m_regs {};

    // True after the decoder sees a terminating verdict or xtables TPROXY target. A later
    // expression with behavior other than a counter makes this rule unsupported.
    bool m_terminal = false;
};
} // namespace

static bool ipv4(unsigned family)
{
    return family == NFPROTO_IPV4 || family == NFPROTO_INET;
}
static std::string table_key(unsigned family, const std::string &table)
{
    return "nft/" + std::to_string(family) + "/" + std::to_string(table.size()) + ":" + table + "/";
}
static void snapshot(nft_socket &sock, chains &out)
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
        c.m_base = true;
        c.m_priority = static_cast<int32_t>(hook.num(NFTA_HOOK_PRIORITY));
        const unsigned policy = a.num(NFTA_CHAIN_POLICY);
        require(policy == NF_ACCEPT || policy == NF_DROP, "invalid nftables base policy");
        c.m_drop = policy == NF_DROP;
        if (hook.has(NFTA_HOOK_DEV)) {
            throw std::domain_error("device-bound prerouting chain");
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
        r.m_location = std::string("nft/") + (fam == NFPROTO_IPV4 ? "ip/" : "inet/") + table_name +
            "/" + chain_name + " rule=" + std::to_string(out.at(key).m_rules.size() + 1);
        if (a.has(NFTA_RULE_HANDLE)) {
            const auto handle = a.get(NFTA_RULE_HANDLE);
            uint64_t value;
            require(handle.m_n == sizeof(value), "invalid nftables rule handle");
            memcpy(&value, handle.m_p, sizeof(value));
            r.m_location += " handle=" + std::to_string(be64toh(value));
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
        out.at(key).m_rules.push_back(std::move(r));
    });
}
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
        if (started || !absent(e.m_code)) {
            throw;
        }
        return -1; // The nf_tables subsystem was absent at this observation.
    }
}
} // namespace transparent_bind_plan_discovery
