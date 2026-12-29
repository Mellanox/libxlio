/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "core/netlink/transparent_bind_plan_ipt.h"
#include "core/netlink/transparent_bind_plan_discovery.h"
#include <algorithm>
#include <arpa/inet.h>
#include <deque>
#include <gtest/gtest.h>
#include <endian.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nf_tables_compat.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/xt_TPROXY.h>
#include <linux/netfilter/xt_tcpudp.h>
#include <linux/netlink.h>
#include <map>

template <typename Predicate>
static bool any_entry(const transparent_bind_plan &plan, Predicate matches)
{
    for (const auto &listener : plan.m_listeners) {
        for (const auto &entry : listener.m_entries) {
            if (matches(listener, entry)) {
                return true;
            }
        }
    }
    return false;
}

static xt_entry_target *xlio_ipt_get_target(xlio_ipt_entry *entry)
{
    return reinterpret_cast<xt_entry_target *>(reinterpret_cast<unsigned char *>(entry) +
                                               entry->m_target_offset);
}

static constexpr size_t xt_aligned_size(size_t size)
{
    constexpr size_t mask = alignof(_xt_align) - 1;
    return (size + mask) & ~mask;
}

namespace {
// Supply the kernel files and socket replies that discovery reads for a legacy mangle table.
// Tests build the rule bytes in the order in which the kernel would return them.
class table_fixture : public kernel_table_api {
public:
    // Legacy mangle table metadata returned by IPT_SO_GET_INFO. The fixture updates the rule
    // count, offsets, and table size as it constructs the test input.
    xlio_ipt_getinfo m_info = {};

    // Packed legacy entries returned by IPT_SO_GET_ENTRIES. Tests can change individual bytes
    // to exercise the production decoder and its validation checks.
    std::vector<unsigned char> m_blob;

    // Error number returned when this fixture opens a netlink socket. The default represents
    // an absent nftables backend. Tests can select a permission failure.
    int m_nft_error = EPROTONOSUPPORT;

    // Error number for the legacy table query. Zero returns the prepared table. Tests set a
    // nonzero value to simulate a failed read.
    int m_legacy_error = 0;

    // Number of socket descriptors the scanner has closed. The fixture counts these separately
    // from inventory files so tests can check that the scanner released its sockets.
    unsigned m_closed = 0;

    // Passive files visible to this scanner. An absent key simulates ENOENT.
    std::map<std::string, std::string> m_inventory {
        {"/sys/module/nf_tables", ""},
        {"/proc/sys/kernel/osrelease", "test\n"},
        {"/lib/modules/test/modules.builtin", ""},
        {"/proc/thread-self/net/ip_tables_names", "mangle\n"}};

    // Error to return when opening a specific inventory path. All other paths use m_inventory.
    std::map<std::string, int> m_open_errors;

    // Unread content of the inventory file currently open on the synthetic descriptor.
    std::string m_pending_file;

    // Number of legacy table sockets opened. Tests check that absent tables receive no query.
    unsigned m_legacy_sockets = 0;

    // Open one file from the simulated inventory. Save its contents for read().
    // Return ENOENT for a path that the test did not add.
    int open(const char *path, int) override
    {
        auto failure = m_open_errors.find(path);
        if (failure != m_open_errors.end()) {
            errno = failure->second;
            return -1;
        }
        auto item = m_inventory.find(path);
        if (item == m_inventory.end()) {
            errno = ENOENT;
            return -1;
        }
        m_pending_file = item->second;
        return 20;
    }

    // Copy up to count bytes from the open inventory file. Each call starts where the previous
    // read ended. Return zero at the end of the file.
    ssize_t read(int, void *buf, size_t count) override
    {
        auto n = std::min(count, m_pending_file.size());
        memcpy(buf, m_pending_file.data(), n);
        m_pending_file.erase(0, n);
        return static_cast<ssize_t>(n);
    }

    // Fail netlink socket requests with the selected error. Count each legacy socket request
    // so tests can check when discovery queried the legacy backend.
    int socket(int family, int, int) override
    {
        if (family == AF_NETLINK) {
            errno = m_nft_error;
            return -1;
        }
        ++m_legacy_sockets;
        return 11;
    }

    // Return a send failure for netlink requests. This fixture provides only legacy table
    // replies through getsockopt().
    ssize_t sendto(int, const void *, size_t, int, const sockaddr *, socklen_t) override
    {
        return -1;
    }

    // Return a receive failure. Tests that need netlink replies use the nftables fixture.
    ssize_t recvmsg(int, msghdr *, int) override { return -1; }

    // Return success for each descriptor. Count closed sockets separately from inventory files
    // so tests can check that discovery released its sockets.
    int close(int fd) override
    {
        m_closed += fd != 20;
        return 0;
    }

    // Copy the requested table metadata or packed entries into a buffer of the expected size.
    // Return the configured legacy error when the test simulates a failed query.
    int getsockopt(int, int, int name, void *data, socklen_t *len) override
    {
        if (m_legacy_error) {
            errno = m_legacy_error;
            return -1;
        }
        if (name == XLIO_IPT_SO_GET_INFO && *len == sizeof(m_info)) {
            memcpy(data, &m_info, sizeof(m_info));
            return 0;
        }
        if (name == XLIO_IPT_SO_GET_ENTRIES &&
            *len == sizeof(xlio_ipt_get_entries) + m_blob.size()) {
            memcpy(static_cast<xlio_ipt_get_entries *>(data)->m_entrytable, m_blob.data(),
                   m_blob.size());
            return 0;
        }
        errno = EINVAL;
        return -1;
    }

    // Add a TPROXY rule for one TCP destination port. Use the same lower and upper bounds
    // as the kernel uses for a single-port match.
    void append(uint16_t port, uint16_t target) { append(port, port, target); }

    // Add a packed TCP match for the inclusive destination port range. Follow the match with
    // a TPROXY target that redirects to the specified listener port.
    void append(uint16_t first_port, uint16_t last_port, uint16_t target)
    {
        const auto match_size = xt_aligned_size(sizeof(xt_entry_match) + sizeof(xt_tcp));
        const auto target_size =
            xt_aligned_size(sizeof(xt_entry_target) + sizeof(xt_tproxy_target_info_v1));
        const auto base = m_blob.size();
        m_blob.resize(base + sizeof(xlio_ipt_entry) + match_size + target_size);
        auto *e = reinterpret_cast<xlio_ipt_entry *>(m_blob.data() + base);
        e->m_ip.m_proto = IPPROTO_TCP;
        e->m_ip.m_src.s_addr = inet_addr("198.51.100.0");
        e->m_ip.m_smsk.s_addr = htonl(0xffffff00U);
        e->m_target_offset = sizeof(*e) + match_size;
        e->m_next_offset = e->m_target_offset + target_size;
        auto *m = reinterpret_cast<xt_entry_match *>(e->m_elems);
        strcpy(m->u.user.name, "tcp");
        m->u.match_size = match_size;
        auto *tcp = reinterpret_cast<xt_tcp *>(m->data);
        tcp->spts[1] = UINT16_MAX;
        tcp->dpts[0] = first_port;
        tcp->dpts[1] = last_port;
        auto *t = xlio_ipt_get_target(e);
        strcpy(t->u.user.name, "TPROXY");
        t->u.user.revision = 1;
        t->u.target_size = target_size;
        reinterpret_cast<xt_tproxy_target_info_v1 *>(t->data)->lport = htons(target);
        ++m_info.m_num_entries;
    }

    // Append the ACCEPT policy rule for PREROUTING after the test rules. Record its offset,
    // the final entry count and the table size for the legacy metadata query.
    void finish()
    {
        strcpy(m_info.m_name, "mangle");
        m_info.m_valid_hooks = 1 << NF_INET_PRE_ROUTING;
        const auto base = m_blob.size();
        const auto size = sizeof(xlio_ipt_entry) + xt_aligned_size(sizeof(xt_standard_target));
        m_blob.resize(base + size);
        auto *e = reinterpret_cast<xlio_ipt_entry *>(m_blob.data() + base);
        e->m_next_offset = size;
        e->m_target_offset = sizeof(*e);
        auto *t = reinterpret_cast<xt_standard_target *>(xlio_ipt_get_target(e));
        t->target.u.target_size = xt_aligned_size(sizeof(*t));
        t->verdict = -NF_ACCEPT - 1;
        m_info.m_underflow[NF_INET_PRE_ROUTING] = base;
        m_info.m_size = m_blob.size();
        ++m_info.m_num_entries;
    }
};

TEST(transparent_bind_plan_discovery, compiles_both_listener_ports_from_raw_legacy_table)
{
    table_fixture kernel;
    kernel.append(80, 8080);
    kernel.append(443, 8443);
    kernel.finish();
    auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    ASSERT_EQ(2U, plan.entry_count());
    EXPECT_EQ(80U, plan.m_listeners[0].m_entries.at(0).m_wire_port);
    EXPECT_EQ(8080U, plan.m_listeners[0].m_target_port);
    EXPECT_EQ(443U, plan.m_listeners[1].m_entries.at(0).m_wire_port);
    EXPECT_EQ(8443U, plan.m_listeners[1].m_target_port);
    EXPECT_EQ(24U, plan.m_listeners[1].m_entries.at(0).m_src_prefix);
    EXPECT_EQ(inet_addr("198.51.100.0"), plan.m_listeners[1].m_entries.at(0).m_src_network);
    EXPECT_EQ(1U, kernel.m_closed);
}
TEST(transparent_bind_plan_discovery, sparse_legacy_interface_masks_never_become_wildcards)
{
    for (bool input : {true, false}) {
        table_fixture kernel;
        kernel.append(443, 8443);
        kernel.finish();
        auto &ip = reinterpret_cast<xlio_ipt_entry *>(kernel.m_blob.data())->m_ip;
        auto *mask = input ? ip.m_iniface_mask : ip.m_outiface_mask;
        mask[2] = 0xff;
        auto plan = discover_transparent_bind_plan(kernel);
        EXPECT_EQ(transparent_bind_plan_status::unsupported, plan.m_status);
        EXPECT_TRUE(plan.m_listeners.empty());
    }
}
TEST(transparent_bind_plan_discovery, log_and_report_use_readable_status_names)
{
    EXPECT_STREQ("complete",
                 transparent_bind_plan_status_name(transparent_bind_plan_status::complete));
    EXPECT_STREQ("denied", transparent_bind_plan_status_name(transparent_bind_plan_status::denied));
    EXPECT_STREQ("unsupported",
                 transparent_bind_plan_status_name(transparent_bind_plan_status::unsupported));
    EXPECT_STREQ("failed", transparent_bind_plan_status_name(transparent_bind_plan_status::failed));
}

TEST(transparent_bind_plan_discovery, distinguishes_denial_from_empty_tables)
{
    table_fixture kernel;
    kernel.m_nft_error = EPERM;
    kernel.m_legacy_error = ENOENT;
    auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::denied, plan.m_status);
    EXPECT_EQ(EPERM, plan.m_scan_error);
    EXPECT_TRUE(plan.m_listeners.empty());
}
using wire = std::vector<uint8_t>;
} // namespace

static wire raw(const void *data, size_t len)
{
    const auto *p = static_cast<const uint8_t *>(data);
    return {p, p + len};
}
static wire joined(std::initializer_list<wire> blocks)
{
    wire bytes;
    for (const auto &part : blocks) {
        bytes.insert(bytes.end(), part.begin(), part.end());
    }
    return bytes;
}
static wire attr(uint16_t type, const wire &data)
{
    auto len = static_cast<uint16_t>(NLA_HDRLEN + data.size());
    nlattr a {len, type};
    wire out(NLA_ALIGN(len));
    memcpy(out.data(), &a, sizeof(a));
    if (!data.empty()) {
        memcpy(out.data() + NLA_HDRLEN, data.data(), data.size());
    }
    return out;
}
static wire num(uint16_t key, uint32_t val)
{
    auto net = htonl(val);
    return attr(key, raw(&net, sizeof(net)));
}
static wire str(uint16_t key, const std::string &val)
{
    return attr(key, raw(val.c_str(), val.size() + 1));
}
static wire expression(const std::string &type, std::initializer_list<wire> args)
{
    return attr(NFTA_LIST_ELEM,
                joined({str(NFTA_EXPR_NAME, type), attr(NFTA_EXPR_DATA, joined(args))}));
}
static wire literal(unsigned reg, const wire &value)
{
    return expression(
        "immediate",
        {num(NFTA_IMMEDIATE_DREG, reg), attr(NFTA_IMMEDIATE_DATA, attr(NFTA_DATA_VALUE, value))});
}
static wire verdict(int action, const std::string &chain = "")
{
    auto data = num(NFTA_VERDICT_CODE, action);
    if (!chain.empty()) {
        data = joined({data, str(NFTA_VERDICT_CHAIN, chain)});
    }
    return expression("immediate",
                      {num(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT),
                       attr(NFTA_IMMEDIATE_DATA, attr(NFTA_DATA_VERDICT, data))});
}
static wire cmp(const wire &v, bool inverse = false)
{
    return expression(
        "cmp",
        {num(NFTA_CMP_SREG, NFT_REG_1), num(NFTA_CMP_OP, inverse ? NFT_CMP_NEQ : NFT_CMP_EQ),
         attr(NFTA_CMP_DATA, attr(NFTA_DATA_VALUE, v))});
}
static wire load_dport()
{
    return expression(
        "payload",
        {num(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_TRANSPORT_HEADER), num(NFTA_PAYLOAD_DREG, NFT_REG_1),
         num(NFTA_PAYLOAD_OFFSET, 2), num(NFTA_PAYLOAD_LEN, 2)});
}
static wire dport(uint16_t port)
{
    port = htons(port);
    return joined({load_dport(), cmp(raw(&port, sizeof(port)))});
}
static wire dport_range(uint16_t first, uint16_t last)
{
    first = htons(first);
    last = htons(last);
    return joined(
        {load_dport(),
         expression("range",
                    {num(NFTA_RANGE_SREG, NFT_REG_1), num(NFTA_RANGE_OP, NFT_RANGE_EQ),
                     attr(NFTA_RANGE_FROM_DATA, attr(NFTA_DATA_VALUE, raw(&first, sizeof(first)))),
                     attr(NFTA_RANGE_TO_DATA, attr(NFTA_DATA_VALUE, raw(&last, sizeof(last))))})});
}
static wire tproxy(uint16_t port)
{
    port = htons(port);
    return joined(
        {literal(NFT_REG_1, raw(&port, sizeof(port))),
         expression("tproxy",
                    {num(NFTA_TPROXY_FAMILY, NFPROTO_IPV4), num(NFTA_TPROXY_REG_PORT, NFT_REG_1)}),
         verdict(NF_ACCEPT)});
}

namespace {
// Supply nftables generation, chain and rule replies for the discovery tests. The inherited
// legacy table lets a test present both backends to the same scanner.
class nft_fixture : public table_fixture {
    // Netlink datagrams waiting for the scanner. The fake sender adds replies for each
    // request, and the fake receiver returns them in order.
    std::deque<wire> m_replies;

    // Sequence number from the most recent request. The fixture copies it into every reply to
    // that request.
    unsigned m_seq = 0;

    // Encode an aligned netlink message with the sequence number of the current request.
    // Set the multipart flag for messages that belong to a dump.
    wire msg(int type, const wire &payload, bool multi)
    {
        nlmsghdr h {};
        h.nlmsg_seq = m_seq;
        h.nlmsg_len = NLMSG_LENGTH(payload.size());
        h.nlmsg_flags = multi ? NLM_F_MULTI : 0;
        h.nlmsg_type = type;
        wire out(NLMSG_ALIGN(h.nlmsg_len));
        memcpy(out.data(), &h, sizeof(h));
        if (!payload.empty()) {
            memcpy(out.data() + NLMSG_HDRLEN, payload.data(), payload.size());
        }
        return out;
    }

    // Add the IPv4 netfilter header to the reply attributes. Queue the resulting nftables
    // message for the next receive call.
    void add_reply(unsigned type, const wire &content, bool multi)
    {
        nfgenmsg nfg {};
        nfg.nfgen_family = NFPROTO_IPV4;
        m_replies.push_back(msg((NFNL_SUBSYS_NFTABLES << 8) | type,
                                joined({raw(&nfg, sizeof(nfg)), content}), multi));
    }

public:
    // Encoded nftables rules for the test snapshot. A rule dump returns them in insertion
    // order so tests can exercise kernel rule precedence.
    std::vector<wire> m_rules;

    // Attach the worker chain to prerouting at the same priority as the first chain.
    // Tests can then check both possible hook orders in one nftables snapshot.
    bool m_tied_hooks = false;

    // The fixture can attach the prerouting chain to one named device. The scanner
    // must distinguish this unsupported policy from a failure to read the table.
    bool m_device_hook = false;

    // Makes the next and subsequent receives report MSG_TRUNC. Tests use this flag to verify
    // that discovery rejects incomplete datagrams.
    bool m_truncate = false;

    // Makes the receiver write an invalid netlink message length into the reply. This
    // exercises the size check in the production reader.
    bool m_corrupt_length = false;

    // Makes later generation queries return a different ID from the first query. Tests use it
    // to exercise snapshot change detection and retry.
    bool m_change_generation = false;

    // Changes the nftables generation during a legacy table read. This tests whether the
    // scanner detects a change between its two backend observations.
    bool m_change_on_legacy_read = false;

    // Generation returned in the normal nftables reply. The simulated legacy read can change
    // this value between the initial and final checks.
    unsigned m_generation_id = 1;

    // Read the legacy table through the base fixture. When requested, change the nftables
    // generation during that read so the scanner must retry its snapshot.
    int getsockopt(int fd, int level, int option, void *value, socklen_t *len) override
    {
        if (m_change_on_legacy_read) {
            m_generation_id = 2;
        }
        return table_fixture::getsockopt(fd, level, option, value, len);
    }

    // Number of generation queries already answered. The fixture can distinguish the first
    // observation from later observations and simulate a ruleset update.
    unsigned m_generations = 0;

    // Start with an absent legacy table so tests can exercise nftables alone. Tests can
    // clear the legacy error to enable both backends.
    nft_fixture() { m_legacy_error = ENOENT; }

    // Return a separate descriptor for netlink requests. Use the base fixture for legacy
    // sockets so tests can count legacy queries independently.
    int socket(int family, int type, int protocol) override
    {
        return family == AF_NETLINK ? 12 : table_fixture::socket(family, type, protocol);
    }

    // Queue replies for a generation query or a table, chain or rule dump. End each dump
    // with NLMSG_DONE so discovery can detect the end of a multipart reply.
    ssize_t sendto(int, const void *buf, size_t len, int, const sockaddr *, socklen_t) override
    {
        const auto &h = *static_cast<const nlmsghdr *>(buf);
        m_seq = h.nlmsg_seq;
        switch (h.nlmsg_type & 0xff) {
        case NFT_MSG_GETGEN:
            add_reply(NFT_MSG_NEWGEN,
                      num(NFTA_GEN_ID, m_change_generation && m_generations ? 2 : m_generation_id),
                      false);
            ++m_generations;
            return len;
        case NFT_MSG_GETTABLE:
            add_reply(NFT_MSG_NEWTABLE,
                      joined({str(NFTA_TABLE_NAME, "mangle"), num(NFTA_TABLE_FLAGS, 0)}), true);
            break;
        case NFT_MSG_GETCHAIN: {
            const auto hook =
                joined({attr(NFTA_CHAIN_HOOK,
                             joined({num(NFTA_HOOK_HOOKNUM, NF_INET_PRE_ROUTING),
                                     num(NFTA_HOOK_PRIORITY, -150),
                                     m_device_hook ? str(NFTA_HOOK_DEV, "sf-in") : wire {}})),
                        num(NFTA_CHAIN_POLICY, NF_ACCEPT)});
            add_reply(
                NFT_MSG_NEWCHAIN,
                joined({str(NFTA_CHAIN_TABLE, "mangle"), str(NFTA_CHAIN_NAME, "prerouting"), hook}),
                true);
            add_reply(NFT_MSG_NEWCHAIN,
                      joined({str(NFTA_CHAIN_TABLE, "mangle"), str(NFTA_CHAIN_NAME, "worker"),
                              m_tied_hooks ? hook : wire {}}),
                      true);
            add_reply(NFT_MSG_NEWCHAIN,
                      joined({str(NFTA_CHAIN_TABLE, "mangle"), str(NFTA_CHAIN_NAME, "input"),
                              attr(NFTA_CHAIN_HOOK,
                                   joined({num(NFTA_HOOK_HOOKNUM, NF_INET_LOCAL_IN),
                                           num(NFTA_HOOK_PRIORITY, 0)})),
                              num(NFTA_CHAIN_POLICY, NF_ACCEPT)}),
                      true);
            break;
        }
        case NFT_MSG_GETRULE:
            for (const auto &rule : m_rules) {
                add_reply(NFT_MSG_NEWRULE, rule, true);
            }
            break;
        default:
            errno = EINVAL;
            return -1;
        }
        m_replies.push_back(msg(NLMSG_DONE, {}, true));
        return len;
    }

    // Copy the next queued datagram into the caller's buffer and identify the netlink family.
    // Tests can set an invalid length or the truncation flag to exercise receive errors.
    ssize_t recvmsg(int, msghdr *msg, int) override
    {
        if (m_replies.empty()) {
            errno = EIO;
            return -1;
        }
        auto packet = std::move(m_replies.front());
        m_replies.pop_front();
        if (packet.size() > msg->msg_iov[0].iov_len) {
            errno = EMSGSIZE;
            return -1;
        }
        memcpy(msg->msg_iov[0].iov_base, packet.data(), packet.size());
        auto *from = static_cast<sockaddr_nl *>(msg->msg_name);
        from->nl_family = AF_NETLINK;
        if (m_corrupt_length) {
            static_cast<nlmsghdr *>(msg->msg_iov[0].iov_base)->nlmsg_len = UINT32_MAX;
        }
        msg->msg_flags = m_truncate ? MSG_TRUNC : 0;
        return packet.size();
    }

    // Append a rule to the named chain in the mangle table. Include the handle only when
    // the test supplies a nonzero value.
    void add(const std::string &chain, const wire &expr, uint64_t handle = 0)
    {
        const uint64_t network_handle = htobe64(handle);
        m_rules.push_back(
            joined({str(NFTA_RULE_TABLE, "mangle"), str(NFTA_RULE_CHAIN, chain),
                    attr(NFTA_RULE_EXPRESSIONS, expr),
                    handle ? attr(NFTA_RULE_HANDLE, raw(&network_handle, sizeof(network_handle)))
                           : wire {}}));
    }
};

TEST(transparent_bind_plan_discovery, empty_ingress_name_leaves_both_comparisons_to_the_kernel)
{
    for (bool inverse : {false, true}) {
        SCOPED_TRACE(inverse);
        nft_fixture kernel;
        // For inequality, the redirect applies to the packets that miss the ACCEPT rule.
        // Both cases exercise the path that the decoder used to treat as all interfaces.
        kernel.add(
            "prerouting",
            joined(
                {expression("meta",
                            {num(NFTA_META_KEY, NFT_META_IIFNAME), num(NFTA_META_DREG, NFT_REG_1)}),
                 cmp(wire(IFNAMSIZ, 0), inverse), inverse ? verdict(NF_ACCEPT) : tproxy(8080)}));
        if (inverse) {
            kernel.add("prerouting", tproxy(8080));
        }
        const transparent_bind_plan plan = discover_transparent_bind_plan(kernel);
        EXPECT_EQ(0, plan.m_scan_error);
        EXPECT_EQ(transparent_bind_plan_status::unsupported, plan.m_status);
        EXPECT_EQ(0U, plan.entry_count());
    }
}

TEST(transparent_bind_plan_discovery, input_shifts_do_not_block_prerouting_redirects)
{
    // Older kernel headers do not define NFTA_BITWISE_OP or NFTA_BITWISE_DATA.
    constexpr uint16_t bitwise_op = 6;
    constexpr uint16_t bitwise_data = 7;
    constexpr uint32_t left_shift = 1;
    constexpr uint32_t right_shift = 2;
    const uint32_t count = 8;
    for (uint32_t op : {left_shift, right_shift}) {
        SCOPED_TRACE(op);
        nft_fixture kernel;
        kernel.add("prerouting", joined({dport(80), tproxy(8080)}));
        kernel.add(
            "input",
            joined({expression("payload",
                               {num(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER),
                                num(NFTA_PAYLOAD_DREG, NFT_REG_1), num(NFTA_PAYLOAD_OFFSET, 12),
                                num(NFTA_PAYLOAD_LEN, 4)}),
                    expression(
                        "bitwise",
                        {num(NFTA_BITWISE_SREG, NFT_REG_1), num(NFTA_BITWISE_DREG, NFT_REG_1),
                         num(NFTA_BITWISE_LEN, 4), num(bitwise_op, op),
                         attr(bitwise_data, attr(NFTA_DATA_VALUE, raw(&count, sizeof(count))))}),
                    cmp(wire(4, 0))}));
        const transparent_bind_plan plan = discover_transparent_bind_plan(kernel);
        EXPECT_EQ(0, plan.m_scan_error) << plan.m_diagnostic;
        EXPECT_EQ(transparent_bind_plan_status::complete, plan.m_status);
        EXPECT_EQ(1U, plan.entry_count());
        EXPECT_TRUE(any_entry(plan,
                              [](const transparent_bind_plan_listener &listener,
                                 const transparent_bind_plan_entry &entry) {
                                  return listener.m_target_port == 8080 && entry.m_wire_port == 80;
                              }));
    }
}

TEST(transparent_bind_plan_discovery, nft_short_ipv4_payload_compares_cover_the_full_address_prefix)
{
    for (unsigned offset : {12U, 16U}) {
        for (size_t width : {1U, 2U, 3U}) {
            for (bool masked : {false, true}) {
                nft_fixture kernel;
                wire value = {192, 128, 128};
                value.resize(width);
                auto payload =
                    expression("payload",
                               {num(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER),
                                num(NFTA_PAYLOAD_DREG, NFT_REG_1), num(NFTA_PAYLOAD_OFFSET, offset),
                                num(NFTA_PAYLOAD_LEN, width)});
                if (masked) {
                    wire mask(width, 255);
                    mask.back() = 128;
                    value.back() &= 128;
                    payload = joined(
                        {payload,
                         expression(
                             "bitwise",
                             {num(NFTA_BITWISE_SREG, NFT_REG_1), num(NFTA_BITWISE_DREG, NFT_REG_1),
                              num(NFTA_BITWISE_LEN, width),
                              attr(NFTA_BITWISE_MASK, attr(NFTA_DATA_VALUE, mask)),
                              attr(NFTA_BITWISE_XOR, attr(NFTA_DATA_VALUE, wire(width, 0)))})});
                }
                kernel.add("prerouting", joined({payload, cmp(value), tproxy(15001)}));
                const auto plan = discover_transparent_bind_plan(kernel);
                ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status)
                    << plan.m_diagnostic;
                ASSERT_EQ(1U, plan.entry_count());
                const auto &entry = plan.m_listeners.front().m_entries.at(0);
                value.resize(4, 0);
                in_addr_t network;
                memcpy(&network, value.data(), sizeof(network));
                EXPECT_EQ(network, offset == 12 ? entry.m_src_network : entry.m_dst_network);
                EXPECT_EQ(width * 8U - (masked ? 7U : 0U),
                          offset == 12 ? entry.m_src_prefix : entry.m_dst_prefix);
            }
        }
    }
}

TEST(transparent_bind_plan_discovery, nft_jump_and_gateway_return_limit_all_port_capture)
{
    nft_fixture kernel;
    kernel.add(
        "prerouting",
        joined({expression("meta",
                           {num(NFTA_META_KEY, NFT_META_IIFNAME), num(NFTA_META_DREG, NFT_REG_1)}),
                cmp(raw("sf-in", 6)), verdict(NFT_JUMP, "worker")}));
    auto gateway = inet_addr("192.0.2.1");
    kernel.add("worker",
               joined({expression("payload",
                                  {num(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER),
                                   num(NFTA_PAYLOAD_DREG, NFT_REG_1), num(NFTA_PAYLOAD_OFFSET, 16),
                                   num(NFTA_PAYLOAD_LEN, 4)}),
                       cmp(raw(&gateway, 4)), verdict(NFT_RETURN)}));
    kernel.add("worker", tproxy(15001));
    auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    ASSERT_EQ(1U, plan.m_listeners.size());
    ASSERT_EQ(32U, plan.m_listeners.front().m_entries.size());
    uint64_t covered = 0;
    for (const auto &listener : plan.m_listeners) {
        for (auto &entry : listener.m_entries) {
            EXPECT_EQ("sf-in", entry.m_ifname);
            EXPECT_EQ(0U, entry.m_wire_port);
            EXPECT_EQ(15001U, listener.m_target_port);
            EXPECT_GT(entry.m_dst_prefix, 0U);
            const auto size = UINT64_C(1) << (32 - entry.m_dst_prefix);
            const auto first = ntohl(entry.m_dst_network);
            EXPECT_FALSE(ntohl(gateway) >= first && uint64_t(ntohl(gateway)) < first + size);
            covered += size;
        }
    }
    EXPECT_EQ(UINT32_MAX, covered);
}
TEST(transparent_bind_plan_discovery, compatibility_target_and_native_target_use_the_same_decoder)
{
    nft_fixture kernel;
    xt_tproxy_target_info_v1 target {};
    target.laddr.ip = inet_addr("192.0.2.1");
    target.lport = htons(8080);
    kernel.add("prerouting",
               joined({dport(80),
                       expression("target",
                                  {str(NFTA_TARGET_NAME, "TPROXY"), num(NFTA_TARGET_REV, 1),
                                   attr(NFTA_TARGET_INFO, raw(&target, sizeof(target)))})}));
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    ASSERT_EQ(2U, plan.entry_count());
    EXPECT_EQ(80U, plan.m_listeners[0].m_entries.at(0).m_wire_port);
    EXPECT_EQ(target.laddr.ip, plan.m_listeners[0].m_target_ip);
    EXPECT_EQ(443U, plan.m_listeners[1].m_entries.at(0).m_wire_port);
    EXPECT_EQ(8443U, plan.m_listeners[1].m_target_port);
}
TEST(transparent_bind_plan_discovery, unsupported_reachable_expression_withholds_affected_port_only)
{
    nft_fixture kernel;
    kernel.add("prerouting", joined({dport(80), expression("ct", {}), tproxy(8080)}));
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::unsupported, plan.m_status);
    ASSERT_EQ(1U, plan.entry_count());
    EXPECT_EQ(0, plan.m_scan_error);
    EXPECT_EQ(443U, plan.m_listeners[0].m_entries.at(0).m_wire_port);
}
TEST(transparent_bind_plan_discovery, device_bound_prerouting_is_an_unsupported_policy)
{
    nft_fixture kernel;
    kernel.m_device_hook = true;
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    const auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::unsupported, plan.m_status);
    EXPECT_EQ(0, plan.m_scan_error);
    EXPECT_TRUE(plan.m_listeners.empty());
    EXPECT_NE(std::string::npos, plan.m_diagnostic.find("device-bound prerouting chain"));
}

TEST(transparent_bind_plan_discovery, truncated_nft_dump_and_broken_legacy_offsets_fail_closed)
{
    nft_fixture kernel;
    kernel.m_truncate = true;
    EXPECT_EQ(transparent_bind_plan_status::failed,
              discover_transparent_bind_plan(kernel).m_status);
    table_fixture legacy;
    legacy.append(443, 8443);
    legacy.finish();
    reinterpret_cast<xlio_ipt_entry *>(legacy.m_blob.data())->m_next_offset = 1;
    auto bad = discover_transparent_bind_plan(legacy);
    EXPECT_EQ(transparent_bind_plan_status::failed, bad.m_status);
    EXPECT_EQ(EBADMSG, bad.m_scan_error);
    EXPECT_TRUE(bad.m_listeners.empty());
}
TEST(transparent_bind_plan_discovery, nft_changes_generation_during_dump_retries_whole_snapshot)
{
    nft_fixture kernel;
    kernel.m_change_generation = true;
    kernel.add("prerouting", joined({dport(443), tproxy(0)}));
    auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    ASSERT_EQ(1U, plan.entry_count());
    EXPECT_EQ(0U, plan.m_listeners[0].m_target_port);
    EXPECT_EQ(4U, kernel.m_generations);
}

TEST(transparent_bind_plan_discovery, legacy_user_chain_inherits_interface_and_excluded_destination)
{
    table_fixture kernel;

    // The base chain jumps to a user chain containing a single port-443 target.
    const size_t step = sizeof(xlio_ipt_entry) + xt_aligned_size(sizeof(xt_standard_target));
    kernel.m_blob.resize(step);
    auto *e = reinterpret_cast<xlio_ipt_entry *>(kernel.m_blob.data());
    e->m_target_offset = sizeof(xlio_ipt_entry);
    e->m_next_offset = step;
    strcpy(e->m_ip.m_iniface, "sf-in");
    memset(e->m_ip.m_iniface_mask, 0xff, strlen(e->m_ip.m_iniface) + 1);
    e->m_ip.m_dst.s_addr = inet_addr("192.0.2.1");
    e->m_ip.m_dmsk.s_addr = UINT32_MAX;
    e->m_ip.m_invflags = XLIO_IPT_INV_DSTIP;
    xlio_ipt_get_target(e)->u.target_size = xt_aligned_size(sizeof(xt_standard_target));
    ++kernel.m_info.m_num_entries;
    kernel.finish();

    const auto pos = kernel.m_blob.size();
    const auto marker_len = sizeof(xlio_ipt_entry) + xt_aligned_size(sizeof(xt_error_target));
    kernel.m_blob.resize(pos + marker_len);
    e = reinterpret_cast<xlio_ipt_entry *>(kernel.m_blob.data() + pos);
    e->m_target_offset = sizeof(*e);
    e->m_next_offset = marker_len;
    auto *marker = reinterpret_cast<xt_error_target *>(xlio_ipt_get_target(e));
    marker->target.u.target_size = xt_aligned_size(sizeof(*marker));
    strcpy(marker->target.u.user.name, XT_ERROR_TARGET);
    strcpy(marker->errorname, "worker");
    ++kernel.m_info.m_num_entries;
    e = reinterpret_cast<xlio_ipt_entry *>(kernel.m_blob.data());
    reinterpret_cast<xt_standard_target *>(xlio_ipt_get_target(e))->verdict = kernel.m_blob.size();
    kernel.append(443, 8443);
    kernel.m_info.m_size = kernel.m_blob.size();

    auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    ASSERT_EQ(1U, plan.m_listeners.size());
    ASSERT_EQ(32U, plan.m_listeners.front().m_entries.size());
    for (const auto &listener : plan.m_listeners) {
        for (const auto &entry : listener.m_entries) {
            EXPECT_EQ("sf-in", entry.m_ifname);
            EXPECT_EQ(443U, entry.m_wire_port);
            EXPECT_EQ(8443U, listener.m_target_port);
        }
    }
}
TEST(transparent_bind_plan_discovery, first_rule_owns_overlapping_wire_port)
{
    nft_fixture kernel;
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    kernel.add("prerouting", joined({dport(443), tproxy(9443)}));
    auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    ASSERT_EQ(1U, plan.entry_count());
    EXPECT_EQ(8443U, plan.m_listeners[0].m_target_port);
}
TEST(transparent_bind_plan_discovery, unrelated_udp_and_unreachable_rules_do_not_block_tcp)
{
    nft_fixture kernel;
    const uint8_t udp = IPPROTO_UDP;
    kernel.add(
        "prerouting",
        joined({expression("meta",
                           {num(NFTA_META_KEY, NFT_META_L4PROTO), num(NFTA_META_DREG, NFT_REG_1)}),
                cmp(raw(&udp, 1)), expression("unknown", {})}));
    kernel.add("worker", expression("unknown", {}));
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    ASSERT_EQ(1U, plan.entry_count());
    EXPECT_EQ(443U, plan.m_listeners[0].m_entries.at(0).m_wire_port);
}
TEST(transparent_bind_plan_discovery, predicate_expansion_limit_is_unsupported_policy)
{
    nft_fixture kernel;

    // Each negated address or port splits a range. Combining the three fields produces
    // more regions than the compiler can retain, although the kernel supplied a valid rule.
    wire predicates;
    for (unsigned offset : {12U, 16U}) {
        predicates =
            joined({predicates,
                    expression("payload",
                               {num(NFTA_PAYLOAD_DREG, NFT_REG_1),
                                num(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER),
                                num(NFTA_PAYLOAD_OFFSET, offset), num(NFTA_PAYLOAD_LEN, 4)})});
        for (uint32_t i = 2; i <= 34; i += 2) {
            uint32_t address = htonl(i);
            predicates = joined({predicates, cmp(raw(&address, sizeof(address)), true)});
        }
    }
    predicates = joined({predicates, load_dport()});
    for (uint16_t i = 2; i <= 34; i += 2) {
        uint16_t port = htons(i);
        predicates = joined({predicates, cmp(raw(&port, sizeof(port)), true)});
    }
    kernel.add("prerouting", joined({predicates, tproxy(15001)}));
    const auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::unsupported, plan.m_status) << plan.m_diagnostic;
    EXPECT_EQ(0, plan.m_scan_error);
    EXPECT_TRUE(plan.m_listeners.empty());
    EXPECT_NE(std::string::npos, plan.m_diagnostic.find("rule predicate expansion"));
}

TEST(transparent_bind_plan_discovery, unbounded_recursive_jump_is_unsupported)
{
    nft_fixture kernel;
    kernel.add("prerouting", verdict(NFT_JUMP, "worker"));
    kernel.add("worker", verdict(NFT_JUMP, "worker"));
    auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::unsupported, plan.m_status);
    EXPECT_FALSE(plan.m_diagnostic.empty());
    EXPECT_TRUE(plan.m_listeners.empty());
}

TEST(transparent_bind_plan_discovery, disjoint_nft_and_legacy_matches_at_same_priority_are_proven)
{
    nft_fixture kernel;
    kernel.m_legacy_error = 0;
    kernel.append(80, 8080);
    kernel.finish();
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    const auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    ASSERT_TRUE(any_entry(plan, [](const auto &listener, const auto &e) {
        return e.m_wire_port == 80 && listener.m_target_port == 8080;
    }));
    ASSERT_TRUE(any_entry(plan, [](const auto &listener, const auto &e) {
        return e.m_wire_port == 443 && listener.m_target_port == 8443;
    }));
}

TEST(transparent_bind_plan_discovery, tied_hooks_keep_the_all_port_rule_when_both_orders_agree)
{
    nft_fixture kernel;
    kernel.m_tied_hooks = true;
    for (const auto *chain : {"prerouting", "worker"}) {
        kernel.add(chain, joined({dport(443), tproxy(8443)}));
        kernel.add(chain, tproxy(15001));
    }
    const auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    ASSERT_EQ(2U, plan.entry_count());
    std::map<uint16_t, uint16_t> owners;
    for (const auto &listener : plan.m_listeners) {
        for (const auto &entry : listener.m_entries) {
            owners.emplace(entry.m_wire_port, listener.m_target_port);
        }
    }
    const std::map<uint16_t, uint16_t> expected {{0, 15001}, {443, 8443}};
    EXPECT_EQ(expected, owners);
}

TEST(transparent_bind_plan_discovery,
     tied_hooks_cannot_widen_an_all_port_rule_across_a_disputed_port)
{
    nft_fixture kernel;
    kernel.m_tied_hooks = true;
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}), UINT64_C(4294967297));
    kernel.add("prerouting", tproxy(15001));
    kernel.add("worker", joined({dport(443), tproxy(9443)}), 47);
    kernel.add("worker", tproxy(15001));
    const auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::unsupported, plan.m_status);
    for (const auto *detail :
         {"wire_port=443 ", "interface=*", "source=any", "destination=any", "hook_priority=-150",
          "left to kernel", "nft/ip/mangle/prerouting rule=1 handle=4294967297 target=0.0.0.0:8443",
          "nft/ip/mangle/worker rule=1 handle=47 target=0.0.0.0:9443"}) {
        EXPECT_NE(std::string::npos, plan.m_diagnostic.find(detail))
            << detail << " in " << plan.m_diagnostic;
    }
    EXPECT_TRUE(any_entry(plan, [](const auto &listener, const auto &e) {
        return e.m_wire_port == 80 && listener.m_target_port == 15001;
    }));
    EXPECT_FALSE(any_entry(
        plan, [](const auto &, const auto &e) { return !e.m_wire_port || e.m_wire_port == 443; }));
}

TEST(transparent_bind_plan_discovery, tied_hooks_compact_equivalent_targets_from_different_rules)
{
    for (const auto *early_accept : {"worker", "prerouting"}) {
        nft_fixture kernel;
        kernel.m_tied_hooks = true;
        kernel.add(early_accept, joined({dport_range(1000, 2000), verdict(NF_ACCEPT)}));
        for (const auto *chain : {"prerouting", "worker"}) {
            kernel.add(chain, joined({dport(443), tproxy(8443)}));
            kernel.add(chain, tproxy(15001));
        }
        const auto plan = discover_transparent_bind_plan(kernel);
        ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
        ASSERT_EQ(2U, plan.entry_count());
        EXPECT_TRUE(any_entry(plan, [](const auto &listener, const auto &e) {
            return e.m_wire_port == 0 && listener.m_target_port == 15001;
        }));
        EXPECT_TRUE(any_entry(plan, [](const auto &listener, const auto &e) {
            return e.m_wire_port == 443 && listener.m_target_port == 8443;
        }));
    }
}

TEST(transparent_bind_plan_discovery, plan_limit_cannot_publish_a_wildcard_without_its_exception)
{
    nft_fixture kernel;
    kernel.m_legacy_error = 0;
    kernel.add("prerouting", verdict(NF_ACCEPT));
    auto append = [&](const char *source, uint16_t first, uint16_t last, uint16_t target) {
        const size_t offset = kernel.m_blob.size();
        kernel.append(first, last, target);
        auto &ip = reinterpret_cast<xlio_ipt_entry *>(kernel.m_blob.data() + offset)->m_ip;
        ip.m_src.s_addr = inet_addr(source);
        ip.m_smsk.s_addr = htonl(0x80000000U);
    };
    // The lower half needs 4095 entries. Only one more entry fits for the upper half.
    append("0.0.0.0", 1, 4095, 18000);
    append("128.0.0.0", UINT16_MAX, UINT16_MAX, 8443);
    append("128.0.0.0", 0, UINT16_MAX, 15001);
    kernel.finish();
    const auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::unsupported, plan.m_status);
    EXPECT_TRUE(any_entry(plan, [](const auto &listener, const auto &e) {
        return e.m_wire_port == UINT16_MAX && listener.m_target_port == 8443;
    }));
    EXPECT_FALSE(any_entry(plan, [](const auto &, const auto &e) { return e.m_wire_port == 0; }));
}

TEST(transparent_bind_plan_discovery, conflicting_mixed_backend_owners_withhold_only_their_overlap)
{
    nft_fixture kernel;
    kernel.m_legacy_error = 0;
    kernel.append(443, 9443);
    kernel.finish();
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    kernel.add("prerouting", joined({dport(80), tproxy(8080)}));
    const auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::unsupported, plan.m_status) << plan.m_diagnostic;
    ASSERT_TRUE(any_entry(plan, [](const auto &listener, const auto &e) {
        return e.m_wire_port == 80 && listener.m_target_port == 8080;
    }));
    const uint32_t client = ntohl(inet_addr("198.51.100.24"));
    for (const auto &listener : plan.m_listeners) {
        for (const auto &entry : listener.m_entries) {
            const uint32_t mask = entry.m_src_prefix ? UINT32_MAX << (32U - entry.m_src_prefix) : 0;
            EXPECT_FALSE(entry.m_wire_port == 443 && (client & mask) == ntohl(entry.m_src_network));
        }
    }
}
TEST(transparent_bind_plan_discovery, denied_legacy_read_overrides_visible_redirect)
{
    nft_fixture kernel;
    kernel.m_legacy_error = EACCES;
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    const auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::denied, plan.m_status);
    EXPECT_TRUE(plan.m_listeners.empty());
    EXPECT_NE(std::string::npos, plan.m_diagnostic.find("legacy mangle"));
    EXPECT_EQ(EACCES, plan.m_scan_error);
    EXPECT_NE(std::string::npos, plan.m_diagnostic.find(strerror(EACCES)));
}
TEST(transparent_bind_plan_discovery, skips_backends_that_are_absent_from_inventory)
{
    for (const auto &names : {"", "filter\nnot_mangle\n"}) {
        nft_fixture kernel;
        kernel.m_inventory.erase("/sys/module/nf_tables");
        kernel.m_inventory["/sys/module/iptable_mangle"] = "";
        kernel.m_inventory["/proc/thread-self/net/ip_tables_names"] = names;
        const auto plan = discover_transparent_bind_plan(kernel);
        EXPECT_EQ(transparent_bind_plan_status::complete, plan.m_status);
        EXPECT_TRUE(plan.m_listeners.empty());
        EXPECT_EQ(0U, kernel.m_generations);
        EXPECT_EQ(0U, kernel.m_legacy_sockets);
    }
}
TEST(transparent_bind_plan_discovery, scans_builtin_nft_without_registering_legacy_table)
{
    nft_fixture kernel;
    kernel.m_inventory.erase("/sys/module/nf_tables");
    kernel.m_inventory["/lib/modules/test/modules.builtin"] = "kernel/net/netfilter/nf_tables.ko\n";
    kernel.m_inventory.erase("/proc/thread-self/net/ip_tables_names");
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    const auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(1U, plan.entry_count());
    EXPECT_EQ(0U, kernel.m_legacy_sockets);
}

TEST(transparent_bind_plan_discovery, builtin_nft_is_detected_without_a_module_catalogue)
{
    nft_fixture kernel;
    kernel.m_inventory.erase("/sys/module/nf_tables");
    kernel.m_inventory.erase("/lib/modules/test/modules.builtin");
    // Place the built-in symbol across the inventory reader's buffer boundary.
    kernel.m_inventory["/proc/kallsyms"] = std::string(4090, '0') + " T nft_register_expr\n";
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    const auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(1U, plan.entry_count()) << plan.m_diagnostic;
    EXPECT_EQ(2U, kernel.m_generations);
}
TEST(transparent_bind_plan_discovery, reads_loaded_legacy_module_when_proc_inventory_is_unreadable)
{
    table_fixture kernel;
    kernel.m_open_errors["/proc/thread-self/net/ip_tables_names"] = EACCES;
    kernel.m_inventory["/sys/module/iptable_mangle"] = "";
    kernel.append(443, 8443);
    kernel.finish();
    const auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    EXPECT_TRUE(any_entry(plan, [](const auto &listener, const auto &entry) {
        return listener.m_target_port == 8443 && entry.m_wire_port == 443;
    }));
    EXPECT_EQ(1U, kernel.m_legacy_sockets);
}

TEST(transparent_bind_plan_discovery, skips_absent_legacy_module_when_proc_inventory_is_unreadable)
{
    nft_fixture kernel;
    kernel.m_open_errors["/proc/thread-self/net/ip_tables_names"] = EACCES;
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    const auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    EXPECT_EQ(1U, plan.entry_count());
    EXPECT_EQ(0U, kernel.m_legacy_sockets);
}

TEST(transparent_bind_plan_discovery, reports_unreadable_legacy_module_inventory)
{
    table_fixture kernel;
    kernel.m_open_errors["/proc/thread-self/net/ip_tables_names"] = EACCES;
    kernel.m_open_errors["/sys/module/iptable_mangle"] = EPERM;
    const auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::denied, plan.m_status);
    EXPECT_NE(std::string::npos, plan.m_diagnostic.find("/sys/module/iptable_mangle"));
    EXPECT_EQ(EPERM, plan.m_scan_error);
    EXPECT_EQ(0U, kernel.m_legacy_sockets);
}
TEST(transparent_bind_plan_discovery, detects_nft_module_appearance_during_legacy_scan)
{
    // Simulate the nftables module appearing while discovery reads a legacy table.
    // The next inventory check can then detect the new backend.
    class changing_inventory : public nft_fixture {
        // Make the nftables module visible before returning the legacy socket reply.
        // A second scan can now read both backends.
        int getsockopt(int fd, int level, int name, void *data, socklen_t *len) override
        {
            m_inventory["/sys/module/nf_tables"] = "";
            return nft_fixture::getsockopt(fd, level, name, data, len);
        }
    } kernel;
    kernel.m_inventory.erase("/sys/module/nf_tables");
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    const auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(1U, plan.entry_count()) << plan.m_diagnostic;
    EXPECT_EQ(3U, kernel.m_generations);
    EXPECT_EQ(2U, kernel.m_legacy_sockets);
}

TEST(transparent_bind_plan_discovery, malformed_netlink_length_does_not_wrap_alignment)
{
    nft_fixture kernel;
    kernel.m_corrupt_length = true;
    EXPECT_EQ(transparent_bind_plan_status::failed,
              discover_transparent_bind_plan(kernel).m_status);
}
TEST(transparent_bind_plan_discovery,
     first_match_with_negated_interface_does_not_capture_its_exclusion)
{
    nft_fixture kernel;
    kernel.add(
        "prerouting",
        joined({expression("meta",
                           {num(NFTA_META_KEY, NFT_META_IIFNAME), num(NFTA_META_DREG, NFT_REG_1)}),
                cmp(raw("sf-in", 6), true), verdict(NF_ACCEPT)}));
    kernel.add("prerouting", joined({dport(443), tproxy(8443)}));
    const auto plan = discover_transparent_bind_plan(kernel);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    ASSERT_EQ(1U, plan.entry_count());
    EXPECT_EQ("sf-in", plan.m_listeners[0].m_entries.at(0).m_ifname);
}
TEST(transparent_bind_plan_discovery, long_interface_exclusion_list_keeps_the_rule_in_the_warning)
{
    nft_fixture kernel;
    for (unsigned i = 0; i != 180; ++i) {
        const auto name = "ingress-port" + std::to_string(100 + i);
        kernel.add("prerouting",
                   joined({expression("meta",
                                      {num(NFTA_META_KEY, NFT_META_IIFNAME),
                                       num(NFTA_META_DREG, NFT_REG_1)}),
                           cmp(raw(name.c_str(), name.size() + 1)), verdict(NF_ACCEPT)}));
    }
    kernel.add("prerouting", tproxy(8443), 65539);
    const auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::unsupported, plan.m_status);
    EXPECT_LE(plan.m_diagnostic.size(), 2048U);
    for (const auto *detail :
         {"excluded_interfaces=ingress-port100", "additional_interfaces=176",
          "nft/ip/mangle/prerouting rule=181 handle=65539 target=0.0.0.0:8443"}) {
        EXPECT_NE(std::string::npos, plan.m_diagnostic.find(detail)) << detail;
    }
}

TEST(transparent_bind_plan_discovery, nft_and_legacy_are_read_from_a_common_snapshot)
{
    nft_fixture kernel;
    kernel.m_change_on_legacy_read = true;
    auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    EXPECT_EQ(4U, kernel.m_generations);
}
TEST(transparent_bind_plan_discovery, visible_drop_with_permission_denial_reports_denied)
{
    nft_fixture kernel;
    kernel.m_legacy_error = EPERM;
    kernel.add("prerouting", joined({dport(443), verdict(NF_DROP)}));
    auto plan = discover_transparent_bind_plan(kernel);
    EXPECT_EQ(transparent_bind_plan_status::denied, plan.m_status);
    EXPECT_TRUE(plan.m_listeners.empty());
}
TEST(transparent_bind_plan_discovery, a_reachable_drop_with_no_redirect_leaves_an_empty_plan)
{
    for (bool inverse : {false, true}) {
        nft_fixture kernel;
        kernel.add("prerouting",
                   joined({expression("meta",
                                      {num(NFTA_META_KEY, NFT_META_IIFNAME),
                                       num(NFTA_META_DREG, NFT_REG_1)}),
                           cmp(raw("sf-in", 6), inverse), dport(443), verdict(NF_DROP)}));
        const auto plan = discover_transparent_bind_plan(kernel);
        ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
        EXPECT_TRUE(plan.m_listeners.empty());
    }
}
TEST(transparent_bind_plan_discovery, native_and_legacy_fixed_exception_then_all_ports)
{
    for (bool fixed_first : {true, false}) {
        nft_fixture nft;
        const auto fixed = joined({dport(443), tproxy(8443)});
        nft.add("prerouting", fixed_first ? fixed : tproxy(15001));
        nft.add("prerouting", fixed_first ? tproxy(15001) : fixed);

        table_fixture legacy;
        if (fixed_first) {
            legacy.append(443, 8443);
            legacy.append(0, UINT16_MAX, 15001);
        } else {
            legacy.append(0, UINT16_MAX, 15001);
            legacy.append(443, 8443);
        }
        legacy.finish();
        for (auto *api : std::vector<kernel_table_api *> {&nft, &legacy}) {
            auto policy = discover_transparent_bind_plan(*api);
            ASSERT_EQ(transparent_bind_plan_status::complete, policy.m_status)
                << policy.m_diagnostic;
            ASSERT_EQ(fixed_first ? 2U : 1U, policy.entry_count());
            EXPECT_TRUE(any_entry(policy, [](const auto &listener, const auto &e) {
                return e.m_wire_port == 0 && listener.m_target_port == 15001;
            }));
            EXPECT_EQ(fixed_first, any_entry(policy, [](const auto &listener, const auto &e) {
                          return e.m_wire_port == 443 && listener.m_target_port == 8443;
                      }));
        }
    }
}

TEST(transparent_bind_plan_discovery, port_preserving_redirect_excludes_an_earlier_fixed_port)
{
    nft_fixture nft;
    nft.add("prerouting", joined({dport(443), tproxy(8443)}));
    nft.add("prerouting", tproxy(0));
    table_fixture legacy;
    legacy.append(443, 8443);
    legacy.append(0, UINT16_MAX, 0);
    legacy.finish();

    for (auto *api : std::vector<kernel_table_api *> {&nft, &legacy}) {
        const auto plan = discover_transparent_bind_plan(*api);
        auto wire_ports_for = [&](uint16_t listen_port) {
            std::vector<uint16_t> ports;
            for (const auto &listener : plan.m_listeners) {
                for (const auto &entry : listener.m_entries) {
                    uint16_t wire_port;
                    if (plan.match_wire_port(listener, entry, INADDR_ANY, listen_port, wire_port)) {
                        ports.push_back(wire_port);
                    }
                }
            }
            return ports;
        };
        EXPECT_TRUE(wire_ports_for(443).empty());
        EXPECT_EQ(std::vector<uint16_t> {443}, wire_ports_for(8443));
        EXPECT_EQ(std::vector<uint16_t> {442}, wire_ports_for(442));
        // The range from 444 through 65535 exceeds the plan limit. It stays on the kernel path.
        EXPECT_TRUE(wire_ports_for(444).empty());
        EXPECT_EQ(transparent_bind_plan_status::unsupported, plan.m_status);
        EXPECT_NE(std::string::npos,
                  plan.m_diagnostic.find("match expansion exceeds scanner limits"));
        for (const auto *detail : {"wire_port=444-65535", "target=0.0.0.0:preserve-wire-port",
                                   "required_entries=65092", "remaining_entries=", "limit=4096",
                                   api == &nft ? "nft/ip/mangle/prerouting rule=2"
                                               : "legacy/mangle/PREROUTING rule=2 offset="}) {
            EXPECT_NE(std::string::npos, plan.m_diagnostic.find(detail))
                << detail << " in " << plan.m_diagnostic;
        }
    }
}

TEST(transparent_bind_plan_discovery, standalone_port_preserving_redirect_covers_all_ports)
{
    nft_fixture nft;
    nft.add("prerouting", tproxy(0));
    const auto plan = discover_transparent_bind_plan(nft);
    ASSERT_EQ(transparent_bind_plan_status::complete, plan.m_status) << plan.m_diagnostic;
    ASSERT_EQ(1U, plan.entry_count());
    EXPECT_EQ(0U, plan.m_listeners.front().m_entries.at(0).m_wire_port);
    EXPECT_EQ(0U, plan.m_listeners.front().m_target_port);
    uint16_t wire_port;
    ASSERT_TRUE(plan.match_wire_port(plan.m_listeners.front(),
                                     plan.m_listeners.front().m_entries.at(0), INADDR_ANY, 443,
                                     wire_port));
    EXPECT_EQ(443U, wire_port);
}

TEST(transparent_bind_plan_discovery, multiple_fixed_exceptions_share_the_exact_fallback_scope)
{
    nft_fixture nft;
    nft.add("prerouting", joined({dport(80), tproxy(8080)}));
    nft.add("prerouting", joined({dport(443), tproxy(8443)}));
    nft.add("prerouting", tproxy(15001));
    auto policy = discover_transparent_bind_plan(nft);
    ASSERT_EQ(transparent_bind_plan_status::complete, policy.m_status) << policy.m_diagnostic;
    ASSERT_EQ(3U, policy.entry_count());
    std::map<uint16_t, uint16_t> actual;
    for (const auto &listener : policy.m_listeners) {
        for (const auto &e : listener.m_entries) {
            actual.emplace(e.m_wire_port, listener.m_target_port);
        }
    }
    const std::map<uint16_t, uint16_t> expected {{0, 15001}, {80, 8080}, {443, 8443}};
    EXPECT_EQ(expected, actual);
}

TEST(transparent_bind_plan_discovery,
     all_port_reduction_cannot_cover_a_drop_unknown_or_partial_exception)
{
    for (const auto &hole : std::vector<wire> {
             verdict(NF_DROP), expression("ct", {}),
             joined({expression(
                         "meta",
                         {num(NFTA_META_KEY, NFT_META_IIFNAME), num(NFTA_META_DREG, NFT_REG_1)}),
                     cmp(raw("sf-in", 6)), tproxy(9443)})}) {
        nft_fixture nft;
        nft.add("prerouting", joined({dport(443), tproxy(8443)}));
        nft.add("prerouting", joined({dport(80), hole}));
        nft.add("prerouting", tproxy(15001));
        auto policy = discover_transparent_bind_plan(nft);
        EXPECT_EQ(transparent_bind_plan_status::unsupported, policy.m_status);
        EXPECT_FALSE(any_entry(policy, [](const auto &, const auto &e) {
            return e.m_wire_port == 0 && e.m_ifname == "*";
        }));
    }
}
} // namespace
