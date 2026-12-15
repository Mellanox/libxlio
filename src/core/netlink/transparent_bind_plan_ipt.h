/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TRANSPARENT_BIND_PLAN_IPT_H
#define XLIO_TRANSPARENT_BIND_PLAN_IPT_H

#include <netinet/in.h>
#include <linux/if.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4.h>

// Some kernel headers define ipt_get_target with C-only pointer arithmetic.
// The C translation unit checks these wire layouts against the installed IPv4 iptables ABI.

// This is the fixed IPv4 match at the start of each iptables rule. The decoder reads it
// before it examines the variable-length extension matches.
struct xlio_ipt_ip {
    // Packet source and destination addresses and their masks, in network byte order.
    struct in_addr m_src, m_dst, m_smsk, m_dmsk;

    // Input and output interface names. Their masks select the bytes to compare.
    char m_iniface[IFNAMSIZ], m_outiface[IFNAMSIZ];
    unsigned char m_iniface_mask[IFNAMSIZ], m_outiface_mask[IFNAMSIZ];

    // IP protocol in host byte order. Zero matches all protocols.
    __u16 m_proto;

    // Rule flags and the mask of comparisons to invert.
    __u8 m_flags, m_invflags;
};

// One packed rule starts at this header. Its offsets locate the target after the matches
// and the next rule after the target. Both offsets are relative to this header.
struct xlio_ipt_entry {
    // IPv4 address, interface and protocol matches for this rule.
    struct xlio_ipt_ip m_ip;

    // Kernel cache field. It fixes the location of the two offsets that follow.
    unsigned int m_nfcache;

    // Byte offsets from this entry to its target and to the next entry.
    __u16 m_target_offset, m_next_offset;

    // The kernel back pointer and counters precede the match records in the ABI.
    unsigned int m_comefrom;
    struct xt_counters m_counters;

    // Packed extension matches followed by the target at m_target_offset.
    unsigned char m_elems[];
};

// IPT_SO_GET_INFO returns this fixed-size description of a table. The reader uses it
// to allocate the entry buffer and locate each built-in chain in the reply.
struct xlio_ipt_getinfo {
    // Name of the table to query. The scanner requests the mangle table.
    char m_name[XT_TABLE_MAXNAMELEN];

    // One bit for each netfilter hook that has a built-in chain in this table.
    unsigned int m_valid_hooks;

    // Byte offsets to each hook's first rule and policy rule from the start of the table.
    unsigned int m_hook_entry[NF_INET_NUMHOOKS], m_underflow[NF_INET_NUMHOOKS];

    // Number of rules and total byte size of the packed entries.
    unsigned int m_num_entries, m_size;
};

// IPT_SO_GET_ENTRIES takes the table name and the required data size in this header.
// The kernel places the packed rules in the same buffer immediately after the header.
struct xlio_ipt_get_entries {
    // Name of the table to query. The scanner requests the mangle table.
    char m_name[XT_TABLE_MAXNAMELEN];

    // Number of bytes available for the entries in the request and reply.
    unsigned int m_size;

    // Variable-length entries. Each entry gives the offset of the next one.
    struct xlio_ipt_entry m_entrytable[];
};

enum {
    XLIO_IPT_SO_GET_INFO = 64,
    XLIO_IPT_SO_GET_ENTRIES = 65,
    XLIO_IPT_INV_VIA_IN = 0x01,
    XLIO_IPT_INV_SRCIP = 0x08,
    XLIO_IPT_INV_DSTIP = 0x10,
    XLIO_IPT_INV_PROTO = XT_INV_PROTO
};

#endif // XLIO_TRANSPARENT_BIND_PLAN_IPT_H
