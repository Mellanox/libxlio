/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TCP_LISTENER_CLAIMS_H
#define XLIO_TCP_LISTENER_CLAIMS_H
#include "dev/tcp_listener_rule.h"
#include <atomic>
#include <vector>
#include <map>
#include <mutex>

// One registry per netdevice. Each key is the stable hardware handle in a ring's
// counted map. Children need no separate claim and never look up a different ring.
class tcp_listener_claims {
public:
    bool acquire(rfs_rule *physical, ring_slave *ring, const sock_addr &bound,
                 const tcp_rule_scope &scope, const sock_addr &destination, sockinfo_tcp *listener);
    void withdraw(rfs_rule *physical, sockinfo_tcp *listener);
    bool has_overlaps() const { return m_overlaps.load(std::memory_order_acquire) != 0; }
    bool admits_syn(ring_slave *ingress, const sock_addr &src, const sock_addr &dst);
    void forget(rfs_rule *physical);

private:
    struct match {
        // Receive ring that installed the base rule. The registry uses it to create a higher
        // priority rule for this queue when another ring can match the same packets.
        ring_slave *ring;
        // Application address and port of the listener that claims this match. The registry
        // checks this endpoint before it allows another listener to claim the same wire port.
        sock_addr bound;
        // Copy of the base rule's source network, prefix lengths, worker partition and priority.
        // The registry compares these values to find matches that can compete across rings.
        tcp_rule_scope scope;
        // Destination network and TCP port of the base rule. The registry applies the
        // destination prefix from scope. Port zero allows every destination port.
        sock_addr destination;
        // One socket pointer per listener registration on this physical match. Withdrawal
        // removes one occurrence. A child can retain the base rule after this list is empty.
        std::vector<sockinfo_tcp *> listeners;
        // Number of other physical matches on this device that overlap this match on a
        // different ring. A match can still count here when only its children retain it.
        unsigned contenders = 0;
        // Optional higher priority NIC rule for this ring. During competition it steers traffic
        // to a live listener ahead of a base rule that another ring retains for its children.
        rfs_rule *active_rule = nullptr;

        bool competes_with(const match &other) const;
        bool ensure_active_rule();
        void clear_active_rule();
    };
    // Number of pairs of overlapping physical matches on different rings of this device.
    // A zero value lets the new SYN use ring-local lookup without taking the registry lock.
    std::atomic<size_t> m_overlaps {0};
    // Serializes updates to the match records and their higher priority hardware rules.
    // The receive path takes this lock to check competing listeners for a new SYN.
    std::mutex m_mutex;
    // One record per base hardware rule, keyed by its handle. The ring removes the record
    // before it destroys the base rule after the last listener or child releases it.
    std::map<rfs_rule *, match> m_matches;
};
#endif
