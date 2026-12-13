/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "tcp_rx_steering.h"
#include "rfs_tcp_connection_gro.h"
#include "rfs_tcp_shared.h"
#include "tcp_rx_log.h"
#include "core/proto/transparent_bind_plan.h"
#include "core/sock/sockinfo_tcp.h"
#include "core/sock/sock-app.h"

#include "core/tuning_report_printer.h"
#include <atomic>
#include <algorithm>

namespace {
std::atomic<uint64_t> next_registration {1};
} // namespace

void tcp_syn_admission::log_pending_attach_failure(const flow_tuple &flow, int child_fd,
                                                   const char *reason,
                                                   const void *other_rx_ring) const
{
    vlog_printf(VLOG_DEBUG,
                "capture-pending-attach-failed reason=%s client=%s original=%s listener_fd=%d "
                "child_fd=%d ifindex=%d worker=%d registration=%lu rule_port=%u priority=%u "
                "rx_ring=%p other_rx_ring=%p\n",
                reason, tcp_rx_log::peer(flow).c_str(), tcp_rx_log::service(flow).c_str(),
                listener->get_fd(), child_fd, ring->get_if_index(), worker, registration,
                ntohs(destination.get_in_port()), scope.priority, static_cast<void *>(ring),
                other_rx_ring);
}

void ring_slave::destroy_listener_rule(rfs_rule *rule)
{
    delete rule;
    __atomic_fetch_sub(&m_p_ring_stat->n_rx_steering_rules, 1U, __ATOMIC_RELAXED);
}

bool ring_slave::release_listener_match(const l4_rule_scope &scope, const sock_addr &key,
                                        bool withdraw_listener)
{
    auto outer = m_tcp_dst_port_attach_map.find(scope);
    if (outer == m_tcp_dst_port_attach_map.end()) {
        return false;
    }
    auto inner = outer->second.find(key);
    if (inner == outer->second.end()) {
        return false;
    }
    if (withdraw_listener && scope.priority != l4_shared_local) {
        m_wire_port_claims->withdraw(key.get_in_port());
    }
    --inner->second.counter;
    vlog_printf(VLOG_DEBUG, "tcp-filter-release rule=%p priority=%u references=%d\n",
                inner->second.rfs_rule_holder, scope.priority, inner->second.counter);
    if (inner->second.counter == 0) {
        destroy_listener_rule(inner->second.rfs_rule_holder);
        outer->second.erase(inner);
        if (outer->second.empty()) {
            m_tcp_dst_port_attach_map.erase(outer);
        }
    }
    return true;
}

bool ring_slave::acquire_listener_match(rfs &builder, const sock_addr &bound,
                                        const l4_rule_scope &scope, const sock_addr &destination,
                                        counter_and_ibv_flows *&record)
{
    auto &inner = m_tcp_dst_port_attach_map[scope];
    auto match = inner.emplace(destination, counter_and_ibv_flows {});
    auto &physical = match.first->second;
    try {
        if (match.second) {
            physical.rfs_rule_holder = builder.create_listener_rule(scope, destination);
        }
        if (physical.rfs_rule_holder &&
            (scope.priority == l4_shared_local ||
             m_wire_port_claims->acquire(destination.get_in_port(), bound, get_if_index()))) {
            ++physical.counter;
            record = &physical;
            return true;
        }
    } catch (const std::bad_alloc &) {
        // The match has not acquired a reference. Undo only new hardware below.
    }
    if (match.second) {
        if (physical.rfs_rule_holder) {
            destroy_listener_rule(physical.rfs_rule_holder);
        }
        inner.erase(match.first);
        if (inner.empty()) {
            m_tcp_dst_port_attach_map.erase(scope);
        }
    }
    return false;
}

void log_tcp_listener_steering(sockinfo_tcp &listener, int parent_fd, int worker_id)
{
    const auto *plan = peek_transparent_bind_plan();
    sock_addr bound;
    socklen_t len = bound.get_socklen();
    if (plan && listener.getsockname(bound.get_p_sa(), &len) == 0) {
        const int fd = listener.get_fd();
        vlog_printf(VLOG_DEBUG, "%s local=%s fd=%d parent_fd=%d worker=%d entries=%zu\n",
                    fd == parent_fd ? "capture-worker-listener" : "capture-worker-copy",
                    bound.to_str_ip_port(true).c_str(), fd, parent_fd, worker_id,
                    plan->entries.size());
    }
}

bool ring_slave::attach_tcp_listener(sockinfo_tcp *sink, const sock_addr &bound,
                                     const std::vector<l4_rx_interface> &interfaces,
                                     bool ip_transparent, bool &local_ok,
                                     std::vector<flow_tuple_with_local_if> &attached)
{
    const auto *plan = ip_transparent &&
            std::any_of(interfaces.begin(), interfaces.end(),
                        [](const l4_rx_interface &iface) { return iface.bind_additional; })
        ? get_transparent_bind_plan()
        : nullptr;
    std::lock_guard<decltype(m_lock_ring_rx)> guard(m_lock_ring_rx);
    auto &dispatch = m_steering_ipv4.m_flow_tcp_map;
    int worker = -1;
    unsigned workers = 1, partitions = 1;
#if defined(DEFINED_ENVOY) || defined(DEFINED_NGINX)
    if (g_p_app && g_p_app->type == APP_ENVOY && g_p_app->get_worker_id() >= 0) {
        worker = g_p_app->get_worker_id();
        workers = g_p_app->workers_num;
        partitions = g_p_app->workers_pow2;
    }
#endif
    const auto bound_port = ntohs(bound.get_in_port());
    auto install = [&](const l4_rx_interface &iface, uint16_t port, bool additional,
                       const std::vector<const transparent_bind_plan_entry *> &entries) {
        const ip_address &address = additional ? ip_address::any_addr() : iface.local;
        flow_tuple_with_local_if logical(address, htons(port), ip_address::any_addr(), 0, PROTO_TCP,
                                         AF_INET, iface.local);
        flow_spec_4t_key_ipv4 key(address, ip_address::any_addr(), htons(port), 0);
        auto pos = dispatch.find(key);
        if (pos == dispatch.end()) {
            std::unique_ptr<rfs_tcp_shared> pending(
                new rfs_tcp_shared(&logical, this, nullptr, FLOW_TAG_MASK));
            pos = dispatch.emplace(key, nullptr).first;
            pos->second = pending.release();
        }
        auto *listener = dynamic_cast<rfs_tcp_shared *>(pos->second);
        if (!listener) {
            return false;
        }
        auto &regs = listener->registrations;
        const size_t before = regs.size();
        bool ok = true;
        try {
            attached.reserve(attached.size() + 1);
            regs.reserve(before + entries.size() * ((partitions + workers - 1) / workers));
            for (const auto *entry : entries) {
                ip_address network(entry->dst_network);
                sock_addr destination(AF_INET, &network, htons(port));
                l4_rule_scope scope;
                scope.source = entry->src_network;
                scope.source_prefix = entry->src_prefix;
                scope.destination_prefix = entry->dst_prefix;
                scope.worker_mask = (partitions - 1) * 2;
                scope.priority = additional ? (port ? l4_shared_fixed_port : l4_shared_all_ports)
                                            : l4_shared_local;
                for (unsigned part = worker < 0 ? 0U : static_cast<unsigned>(worker);
                     part < partitions; part += workers) {
                    scope.worker_value = part * 2;
                    if (std::any_of(regs.begin(), regs.end(), [&](const tcp_syn_admission &r) {
                            return r.listener == sink && r.local_if == iface.local &&
                                r.scope == scope && r.destination == destination;
                        })) {
                        continue;
                    }
                    counter_and_ibv_flows *physical = nullptr;
                    if (!acquire_listener_match(*listener, bound, scope, destination, physical)) {
                        ok = false;
                        break;
                    }
                    regs.push_back({this, sink, scope, destination, iface.local,
                                    next_registration++, worker, additional});
                    if (additional) {
                        g_tuning_report_counters.transparent_registrations.fetch_add(
                            1, std::memory_order_relaxed);
                        const auto *queue = static_cast<ring_simple *>(this)->get_hw_rx_queue();
                        vlog_printf(VLOG_DEBUG,
                                    "capture-filter listener_fd=%d port=%u worker=%d rx_queue=%p "
                                    "registration=%lu ifindex=%d\n",
                                    sink->get_fd(), port, worker, queue, regs.back().registration,
                                    get_if_index());
                        if (physical->counter == 1) {
                            g_tuning_report_counters.transparent_rules_installed.fetch_add(
                                1, std::memory_order_relaxed);
                            vlog_printf(VLOG_DEBUG,
                                        "capture-hardware rule=%p port=%u worker=%d rx_queue=%p "
                                        "src_port_mask=%u src_port_value=%u priority=%u\n",
                                        physical->rfs_rule_holder, port, worker, queue,
                                        scope.worker_mask, scope.worker_value, scope.priority);
                        }
                        vlog_printf(VLOG_DEBUG,
                                    "tcp-filter-acquire rule=%p priority=%u references=%d\n",
                                    physical->rfs_rule_holder, scope.priority, physical->counter);
                    }
                }
                if (!ok) {
                    break;
                }
            }
        } catch (const std::bad_alloc &) {
            ok = false;
        }
        if (ok) {
            attached.push_back(logical);
        } else {
            while (regs.size() > before) {
                const auto &r = regs.back();
                release_listener_match(r.scope, r.destination, true);
                regs.pop_back();
            }
            if (regs.empty()) {
                dispatch.erase(pos);
                delete listener;
            }
        }
        return ok;
    };
    try {
        for (const auto &iface : interfaces) {
            if (iface.bind_local) {
                transparent_bind_plan_entry bind;
                bind.dst_network = iface.local.get_in_addr();
                bind.dst_prefix = 32;
                if (!install(iface, bound_port, false, {&bind})) {
                    local_ok = false;
                    return false;
                }
            }
        }
    } catch (const std::bad_alloc &) {
        local_ok = false;
        return false;
    }
    try {
        for (const auto &iface : interfaces) {
            if (plan && iface.bind_additional) {
                transparent_bind_plan_entry fallback;
                std::map<uint16_t, std::vector<const transparent_bind_plan_entry *>> groups;
                for (const auto &entry : plan->entries) {
                    uint16_t port;
                    if ((entry.ifname == "*" || entry.ifname == iface.name) &&
                        plan->match_wire_port(entry, bound.get_ip_addr().get_in_addr(), bound_port,
                                              port)) {
                        groups[port].push_back(&entry);
                    }
                }
                // Device selection requests additional rules here only for a matching entry
                // or for the automatic wildcard-bind fallback. With no matching entry, use
                // the bound port if the firewall allows that fallback on this device.
                if (groups.empty() && bound.get_ip_addr().is_anyaddr() &&
                    plan->allows_fallback(iface.name, bound_port)) {
                    groups[bound_port].push_back(&fallback);
                }
                for (const auto &group : groups) {
                    if (!install(iface, group.first, true, group.second)) {
                        return false;
                    }
                }
            }
        }
    } catch (const std::bad_alloc &) {
        return false;
    }
    return true;
}

bool ring_slave::dispatch_tcp_listener(mem_buf_desc_t *packet, void *ready)
{
    auto &map = m_steering_ipv4.m_flow_tcp_map;
    const auto &dst = packet->rx.dst;
    const sock_addr candidates[] = {dst,
                                    sock_addr(AF_INET, &ip_address::any_addr(), dst.get_in_port()),
                                    sock_addr(AF_INET, &ip_address::any_addr(), 0)};
    bool additional_lookup = false;
    for (const auto &candidate : candidates) {
        auto it = map.find(flow_spec_4t_key_ipv4(candidate, sock_addr()));
        if (it == map.end()) {
            continue;
        }
        auto *listener = dynamic_cast<rfs_tcp_shared *>(it->second);
        if (!listener) {
            return it->second->rx_dispatch_packet(packet, ready);
        }
        additional_lookup |= candidate.get_ip_addr().is_anyaddr();
        const auto *registration = listener->select(packet);
        if (registration) {
            // The callback can release a socket lock. Keep the identity by value and recheck
            // the registration under the ring lock before publishing a pending child.
            const tcp_syn_admission admission = *registration;
            packet->reset_ref_count();
            return admission.listener->rx_input_cb(packet, ready, &admission);
        }
    }
    if (additional_lookup) {
        g_tuning_report_counters.transparent_software_misses.fetch_add(1,
                                                                       std::memory_order_relaxed);
    }
    return false;
}

// The caller holds the receive lock. Registration IDs distinguish a replacement
// listener even if its socket or dispatch entry reuses the same address.
bool ring_slave::has_tcp_registration(const tcp_syn_admission &admission) const
{
    const auto &map = m_steering_ipv4.m_flow_tcp_map;
    const auto &ip = admission.additional ? ip_address::any_addr() : admission.local_if;
    const auto it = map.find(
        flow_spec_4t_key_ipv4(ip, ip_address::any_addr(), admission.destination.get_in_port(), 0));
    auto *listener = it != map.end() ? dynamic_cast<rfs_tcp_shared *>(it->second) : nullptr;
    return listener &&
        std::any_of(listener->registrations.begin(), listener->registrations.end(),
                    [&](const tcp_syn_admission &r) {
                        return r.registration == admission.registration;
                    });
}

bool ring_slave::attach_tcp_pending(flow_tuple &flow, sockinfo_tcp *child,
                                    const tcp_syn_admission &admission)
{
    std::lock_guard<decltype(m_lock_ring_rx)> guard(m_lock_ring_rx);
    auto &map = m_steering_ipv4.m_flow_tcp_map;
    flow_spec_4t_key_ipv4 exact(flow.get_dst_ip(), flow.get_src_ip(), flow.get_dst_port(),
                                flow.get_src_port());
    if (map.count(exact)) {
        admission.log_pending_attach_failure(flow, child->get_fd(), "exact-flow-exists");
        return false;
    }
    if (!has_tcp_registration(admission)) {
        admission.log_pending_attach_failure(flow, child->get_fd(),
                                             "listener-registration-missing");
        return false;
    }
    auto &inner = m_tcp_dst_port_attach_map.at(admission.scope);
    auto &physical = inner.at(admission.destination);
    flow_tuple admitted(admission.destination.get_ip_addr(), admission.destination.get_in_port(),
                        ip_address::any_addr(), 0, PROTO_TCP, AF_INET);
    const char *allocation_failure = "rule-filter-allocation";
    try {
        std::unique_ptr<rfs_rule_filter> filter(
            new rfs_rule_filter(inner, admission.destination, admitted));
        allocation_failure = "child-dispatch-allocation";
        std::unique_ptr<rfs_tcp_connection> child_rfs;
        if (safe_mce_sys().gro_streams_max) {
            child_rfs.reset(new rfs_tcp_connection_gro(flow, std::move(filter), admission, child));
        } else {
            child_rfs.reset(new rfs_tcp_connection(flow, std::move(filter), admission, child));
        }
        ++physical.counter;
        vlog_printf(VLOG_DEBUG, "tcp-filter-acquire rule=%p priority=%u references=%d\n",
                    physical.rfs_rule_holder, admission.scope.priority, physical.counter);
        // A failed insertion destroys child_rfs, balancing the same hardware reference.
        allocation_failure = "ring-flow-map-allocation";
        auto inserted = map.emplace(exact, nullptr);
        if (!inserted.second) {
            admission.log_pending_attach_failure(flow, child->get_fd(), "exact-flow-exists");
            return false;
        }
        inserted.first->second = child_rfs.release();
    } catch (const std::bad_alloc &) {
        admission.log_pending_attach_failure(flow, child->get_fd(), allocation_failure);
        return false;
    }
    if (admission.additional) {
        g_tuning_report_counters.transparent_admissions.fetch_add(1, std::memory_order_relaxed);
    }
    return true;
}

bool ring_slave::promote_tcp_child(flow_tuple &flow, sockinfo_tcp *child)
{
    std::lock_guard<decltype(m_lock_ring_rx)> guard(m_lock_ring_rx);
    auto &map = m_steering_ipv4.m_flow_tcp_map;
    auto it = map.find(flow_spec_4t_key_ipv4(flow.get_dst_ip(), flow.get_src_ip(),
                                             flow.get_dst_port(), flow.get_src_port()));
    auto *r = it != map.end() ? dynamic_cast<rfs_tcp_connection *>(it->second) : nullptr;
    return r && r->owner == child && r->promote();
}
