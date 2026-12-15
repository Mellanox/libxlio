/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "transparent_bind_plan_ipt.h"
#include <linux/netfilter_ipv4/ip_tables.h>
#include <stddef.h>

#define CHECK_TYPE(type)                                                                           \
    _Static_assert(sizeof(struct xlio_##type) == sizeof(struct type) &&                            \
                       __alignof__(struct xlio_##type) == __alignof__(struct type),                \
                   "iptables ABI mismatch: " #type)
#define CHECK_OFFSET(type, member)                                                                 \
    _Static_assert(offsetof(struct xlio_##type, m_##member) == offsetof(struct type, member),      \
                   "iptables ABI offset mismatch: " #type "." #member)
#define CHECK_MEMBER(type, member)                                                                 \
    CHECK_OFFSET(type, member);                                                                    \
    _Static_assert(                                                                                \
        sizeof(((struct xlio_##type *)0)->m_##member) == sizeof(((struct type *)0)->member),       \
        "iptables ABI size mismatch: " #type "." #member)
#define CHECK_VALUE(name) _Static_assert(XLIO_##name == name, "iptables ABI mismatch: " #name)

CHECK_TYPE(ipt_ip);
CHECK_MEMBER(ipt_ip, src);
CHECK_MEMBER(ipt_ip, dst);
CHECK_MEMBER(ipt_ip, smsk);
CHECK_MEMBER(ipt_ip, dmsk);
CHECK_MEMBER(ipt_ip, iniface);
CHECK_MEMBER(ipt_ip, outiface);
CHECK_MEMBER(ipt_ip, iniface_mask);
CHECK_MEMBER(ipt_ip, outiface_mask);
CHECK_MEMBER(ipt_ip, proto);
CHECK_MEMBER(ipt_ip, flags);
CHECK_MEMBER(ipt_ip, invflags);

CHECK_TYPE(ipt_entry);
CHECK_MEMBER(ipt_entry, ip);
CHECK_MEMBER(ipt_entry, nfcache);
CHECK_MEMBER(ipt_entry, target_offset);
CHECK_MEMBER(ipt_entry, next_offset);
CHECK_MEMBER(ipt_entry, comefrom);
CHECK_MEMBER(ipt_entry, counters);
CHECK_OFFSET(ipt_entry, elems);

CHECK_TYPE(ipt_getinfo);
CHECK_MEMBER(ipt_getinfo, name);
CHECK_MEMBER(ipt_getinfo, valid_hooks);
CHECK_MEMBER(ipt_getinfo, hook_entry);
CHECK_MEMBER(ipt_getinfo, underflow);
CHECK_MEMBER(ipt_getinfo, num_entries);
CHECK_MEMBER(ipt_getinfo, size);

CHECK_TYPE(ipt_get_entries);
CHECK_MEMBER(ipt_get_entries, name);
CHECK_MEMBER(ipt_get_entries, size);
CHECK_OFFSET(ipt_get_entries, entrytable);

CHECK_VALUE(IPT_SO_GET_INFO);
CHECK_VALUE(IPT_SO_GET_ENTRIES);
CHECK_VALUE(IPT_INV_VIA_IN);
CHECK_VALUE(IPT_INV_SRCIP);
CHECK_VALUE(IPT_INV_DSTIP);
CHECK_VALUE(IPT_INV_PROTO);
