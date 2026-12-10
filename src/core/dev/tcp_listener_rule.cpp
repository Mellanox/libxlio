/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "tcp_listener_rfs.h"
#include "core/proto/tcp_bind_plan.h"
#include "core/sock/sockinfo_tcp.h"
#include "core/sock/sock-app.h"

#include "core/tuning_report_printer.h"
#include <atomic>
#include <algorithm>

namespace {
std::atomic<uint64_t> next_registration {1};
std::atomic<uint64_t> next_handshake {1};

struct endpoint_text {
    // Formatted IPv4 address and host-order TCP port. This object keeps the string valid
    // for the debug call that prints the client or original service endpoint.
    char text[INET_ADDRSTRLEN + 6];
    endpoint_text(const ip_address &ip, in_port_t port)
    {
        char address[INET_ADDRSTRLEN];
        const auto value = ip.get_in_addr();
        inet_ntop(AF_INET, &value, address, sizeof(address));
        snprintf(text, sizeof(text), "%s:%u", address, ntohs(port));
    }
    const char *c_str() const { return text; }
};

endpoint_text peer(const flow_tuple &flow)
{
    return {flow.get_src_ip(), flow.get_src_port()};
}

endpoint_text service(const flow_tuple &flow)
{
    return {flow.get_dst_ip(), flow.get_dst_port()};
}

bool matches_prefix(in_addr_t address, in_addr_t network, uint8_t length)
{
    return !length || ((ntohl(address ^ network) >> (32 - length)) == 0);
}
} //namespace

void tcp_syn_admission::log_pending_attach_failure(const flow_tuple &flow, int child_fd,
                                                   const char *reason,
                                                   const void *other_rx_ring) const
{
    vlog_printf(VLOG_DEBUG,
                "capture-pending-attach-failed reason=%s client=%s original=%s listener_fd=%d "
                "child_fd=%d ifindex=%d worker=%d registration=%lu rule_port=%u priority=%u "
                "rx_ring=%p other_rx_ring=%p\n",
                reason, peer(flow).c_str(), service(flow).c_str(), listener->get_fd(), child_fd,
                ring->get_if_index(), worker, registration, ntohs(destination.get_in_port()),
                scope.priority, static_cast<void *>(ring), other_rx_ring);
}

const tcp_syn_admission *tcp_listener_rfs::select(const mem_buf_desc_t *packet) const
{
    for (const auto &r : registrations) {
        const auto &src = packet->rx.src;
        const auto &dst = packet->rx.dst;
        if (r.listener->tcp_rules_ready() &&
            (ntohs(src.get_in_port()) & r.scope.worker_mask) == r.scope.worker_value &&
            matches_prefix(src.get_ip_addr().get_in_addr(), r.scope.source,
                           r.scope.source_prefix) &&
            matches_prefix(dst.get_ip_addr().get_in_addr(),
                           r.destination.get_ip_addr().get_in_addr(), r.scope.destination_prefix) &&
            (!r.additional ||
             (packet->rx.tcp.p_tcp_h->syn && !packet->rx.tcp.p_tcp_h->ack &&
              !packet->rx.tcp.p_tcp_h->rst && r.listener->refresh_ip_transparent()))) {
            return &r;
        }
    }
    return nullptr;
}

tcp_listener_rfs::~tcp_listener_rfs()
{
    for (const auto &r : registrations) {
        r.ring->release_listener_match(r.scope, r.destination, r.listener);
    }
}

tcp_child_rfs::tcp_child_rfs(flow_tuple &flow, std::unique_ptr<rfs_rule_filter> filter,
                             const tcp_syn_admission &admission, sockinfo_tcp *child)
    : rfs_uc_tcp_gro(&flow, admission.ring, nullptr, FLOW_TAG_MASK)
    , owner(child)
    , m_admission(admission)
    , m_handshake(next_handshake++)
{
    if (admission.additional) {
        vlog_printf(VLOG_DEBUG,
                    "capture-syn client=%s original=%s registration=%lu handshake=%lu ifindex=%d "
                    "worker=%d rx_queue=%p\n",
                    peer(flow).c_str(), service(flow).c_str(), admission.registration, m_handshake,
                    admission.ring->get_if_index(), admission.worker,
                    static_cast<ring_simple *>(admission.ring)->get_hw_rx_queue());
    }
    // Transfer ownership after the potentially throwing constructor work. The base
    // constructor has already prepared the child's exact tuple for eventual 5T use.
    m_p_rule_filter = filter.release();
}

void tcp_child_rfs::log_exact(const char *action) const
{
    if (m_admission.additional) {
        vlog_printf(VLOG_DEBUG,
                    "capture-exact action=%s client=%s original=%s rule=%p rx_queue=%p priority=%u "
                    "src_mask=%#x dst_mask=%#x src_port_mask=%u dst_port_mask=%u\n",
                    action, peer(m_flow_tuple).c_str(), service(m_flow_tuple).c_str(), m_rfs_flow,
                    static_cast<ring_simple *>(m_admission.ring)->get_hw_rx_queue(), m_priority,
                    m_match_mask.src.ipv4, m_match_mask.dst.ipv4, m_match_mask.src_port,
                    m_match_mask.dst_port);
    }
}

void tcp_child_rfs::retire()
{
    if (owner->get_rfs_ptr() == this) {
        owner->set_rfs_ptr(nullptr);
    }
    release_gro();
    release_dispatch();
}

void tcp_child_rfs::release_dispatch()
{
    if (!--m_dispatch_refs) {
        delete this;
    }
}

tcp_child_rfs::~tcp_child_rfs()
{
    if (m_rfs_flow) {
        log_exact("release");
    }
    if (m_p_rule_filter) {
        m_admission.ring->release_listener_match(m_admission.scope, m_p_rule_filter->m_key);
    }
}

bool tcp_child_rfs::promote()
{
    if (m_established) {
        return true;
    }
    if (!add_sink(owner)) {
        return false;
    }
    if (!safe_mce_sys().tcp_3t_rules) {
        bool created;
        try {
            created = create_flow();
        } catch (const std::bad_alloc &) {
            // If debug formatting failed after create_flow published the rule, keep it.
            created = m_rfs_flow != nullptr;
        }
        if (!created) {
            del_sink(owner);
            return false;
        }
        m_admission.ring->release_listener_match(m_admission.scope, m_p_rule_filter->m_key);
        log_exact("install");
        delete m_p_rule_filter;
        m_p_rule_filter = nullptr;
    }
    m_admission.listener = nullptr;
    m_established = true;
    owner->set_rfs_ptr(this);
    if (m_admission.additional) {
        vlog_printf(VLOG_DEBUG,
                    "capture-promote client=%s original=%s registration=%lu handshake=%lu fd=%d "
                    "worker=%d rx_queue=%p steering=%s\n",
                    peer(m_flow_tuple).c_str(), service(m_flow_tuple).c_str(),
                    m_admission.registration, m_handshake, owner->get_fd(), m_admission.worker,
                    static_cast<ring_simple *>(m_admission.ring)->get_hw_rx_queue(),
                    m_p_rule_filter ? "3t" : "5t");
    }
    return true;
}

bool tcp_child_rfs::rx_dispatch_packet(mem_buf_desc_t *packet, void *ready)
{
    if (m_established && m_admission.additional && packet->rx.sz_payload) {
        vlog_printf(VLOG_DEBUG, "capture-rx client=%s original=%s fd=%d bytes=%zu\n",
                    peer(m_flow_tuple).c_str(), service(m_flow_tuple).c_str(), owner->get_fd(),
                    static_cast<size_t>(packet->rx.sz_payload));
    }
    ++m_dispatch_refs;
    bool keep;
    if (m_established && safe_mce_sys().gro_streams_max) {
        keep = rfs_uc_tcp_gro::rx_dispatch_packet(packet, ready);
    } else {
        packet->reset_ref_count();
        keep = (m_established ? owner : m_admission.listener)->rx_input_cb(packet, ready);
    }
    // A reusable SYN or a terminal handshake error can retire this RFS inside the callback.
    release_dispatch();
    return keep;
}

void ring_slave::destroy_listener_rule(rfs_rule *rule)
{
    delete rule;
    __atomic_fetch_sub(&m_p_ring_stat->n_rx_steering_rules, 1U, __ATOMIC_RELAXED);
}

bool ring_slave::release_listener_match(const tcp_rule_scope &scope, const sock_addr &key,
                                        sockinfo_tcp *withdraw_listener)
{
    auto outer = m_tcp_dst_port_attach_map.find(scope);
    if (outer == m_tcp_dst_port_attach_map.end()) {
        return false;
    }
    auto inner = outer->second.find(key);
    if (inner == outer->second.end()) {
        return false;
    }
    if (withdraw_listener) {
        m_listener_claims->withdraw(inner->second.rfs_rule_holder, withdraw_listener);
    }
    --inner->second.counter;
    vlog_printf(VLOG_DEBUG, "tcp-filter-release rule=%p priority=%u references=%d\n",
                inner->second.rfs_rule_holder, scope.priority, inner->second.counter);
    if (inner->second.counter == 0) {
        m_listener_claims->forget(inner->second.rfs_rule_holder);
        destroy_listener_rule(inner->second.rfs_rule_holder);
        outer->second.erase(inner);
        if (outer->second.empty()) {
            m_tcp_dst_port_attach_map.erase(outer);
        }
    }
    return true;
}

bool ring_slave::acquire_listener_match(rfs &builder, sockinfo_tcp *sink, const sock_addr &bound,
                                        const tcp_rule_scope &scope, const sock_addr &destination,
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
            m_listener_claims->acquire(physical.rfs_rule_holder, this, bound, scope, destination,
                                       sink)) {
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
    const auto *plan = peek_tcp_bind_plan();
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

void tcp_listener_targets::select(const sock_addr &bound)
{
    const auto *plan = get_tcp_bind_plan();
    if (!plan) {
        return;
    }
    m_require_all = plan->manual;
    const auto ip = bound.get_ip_addr().get_in_addr();
    const auto port = ntohs(bound.get_in_port());
    for (const auto &entry : plan->entries) {
        uint16_t wire_port;
        if (tcp_bind_wire_port(entry, *plan, ip, port, wire_port)) {
            if (entry.ifname == "*") {
                m_any_device = true;
            } else {
                m_required.insert(entry.ifname);
            }
        }
    }
    m_bind_fallback = !plan->manual && !m_any_device && m_required.empty() && !ip &&
        (plan->status == tcp_bind_status::complete || plan->status == tcp_bind_status::denied);
}

bool tcp_listener_targets::includes(const std::string &device, in_port_t bound_port) const
{
    if (m_any_device || m_required.count(device)) {
        return true;
    }
    const auto *plan = m_bind_fallback ? peek_tcp_bind_plan() : nullptr;
    return plan && tcp_bind_fallback_allowed(*plan, device, ntohs(bound_port));
}

bool tcp_listener_targets::covered_by(const std::set<std::string> &devices) const
{
    return (!m_any_device || !devices.empty()) &&
        std::includes(devices.begin(), devices.end(), m_required.begin(), m_required.end());
}

void tcp_listener_targets::report_failure(int fd, bool unsupported_ring)
{
    g_tuning_report_counters.transparent_install_failures.fetch_add(1, std::memory_order_relaxed);
    if (unsupported_ring) {
        vlog_printf(VLOG_WARNING, "TCP bind plan needs simple receive rings for listener fd %d\n",
                    fd);
    } else {
        vlog_printf(VLOG_WARNING, "TCP bind plan installation incomplete for listener fd %d\n", fd);
    }
}

bool ring_slave::attach_tcp_listener(sockinfo_tcp *sink, const sock_addr &bound,
                                     const std::vector<tcp_listener_interface> &interfaces,
                                     bool ip_transparent, bool &local_ok,
                                     std::vector<flow_tuple_with_local_if> &attached)
{
    const auto *plan = ip_transparent &&
            std::any_of(interfaces.begin(), interfaces.end(),
                        [](const tcp_listener_interface &iface) { return iface.bind_additional; })
        ? get_tcp_bind_plan()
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
    bool all_ok = true;
    auto install = [&](const tcp_listener_interface &iface, uint16_t port, bool additional,
                       const std::vector<const tcp_bind_entry *> &entries) {
        const ip_address &address = additional ? ip_address::any_addr() : iface.local;
        flow_tuple_with_local_if logical(address, htons(port), ip_address::any_addr(), 0, PROTO_TCP,
                                         AF_INET, iface.local);
        flow_spec_4t_key_ipv4 key(address, ip_address::any_addr(), htons(port), 0);
        auto pos = dispatch.find(key);
        if (pos == dispatch.end()) {
            std::unique_ptr<tcp_listener_rfs> pending(
                new tcp_listener_rfs(&logical, this, nullptr, FLOW_TAG_MASK));
            pos = dispatch.emplace(key, nullptr).first;
            pos->second = pending.release();
        }
        auto *listener = dynamic_cast<tcp_listener_rfs *>(pos->second);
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
                tcp_rule_scope scope;
                scope.source = entry->src_network;
                scope.source_prefix = entry->src_prefix;
                scope.destination_prefix = entry->dst_prefix;
                scope.worker_mask = (partitions - 1) * 2;
                scope.priority =
                    additional ? (port ? tcp_base_fixed : tcp_base_any) : tcp_base_local;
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
                    if (!acquire_listener_match(*listener, sink, bound, scope, destination,
                                                physical)) {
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
                release_listener_match(r.scope, r.destination, r.listener);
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
                tcp_bind_entry bind;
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
                tcp_bind_entry fallback;
                std::map<uint16_t, std::vector<const tcp_bind_entry *>> groups;
                for (const auto &entry : plan->entries) {
                    uint16_t port;
                    if ((entry.ifname == "*" || entry.ifname == iface.name) &&
                        tcp_bind_wire_port(entry, *plan, bound.get_ip_addr().get_in_addr(),
                                           bound_port, port)) {
                        groups[port].push_back(&entry);
                    }
                }
                // Device selection requests additional rules here only for a matching entry
                // or for the automatic wildcard-bind fallback. With no matching entry, use
                // the bound port if the firewall allows that fallback on this device.
                if (groups.empty() && bound.get_ip_addr().is_anyaddr() &&
                    tcp_bind_fallback_allowed(*plan, iface.name, bound_port)) {
                    groups[bound_port].push_back(&fallback);
                }
                for (const auto &group : groups) {
                    if (!install(iface, group.first, true, group.second)) {
                        all_ok = false;
                    }
                }
            }
        }
    } catch (const std::bad_alloc &) {
        return false;
    }
    return all_ok;
}

bool ring_slave::dispatch_tcp_listener(mem_buf_desc_t *packet, void *ready)
{
    auto &map = m_steering_ipv4.m_flow_tcp_map;
    const auto &dst = packet->rx.dst;
    const auto *tcp = packet->rx.tcp.p_tcp_h;
    if (tcp->syn && !tcp->ack && !tcp->rst && m_listener_claims &&
        m_listener_claims->has_overlaps()) {
        auto local = map.find(flow_spec_4t_key_ipv4(dst, sock_addr()));
        if (local != map.end() && !dynamic_cast<tcp_listener_rfs *>(local->second)) {
            // A local listener using legacy steering already won this tuple in hardware.
            return local->second->rx_dispatch_packet(packet, ready);
        }
        if (!m_listener_claims->admits_syn(this, packet->rx.src, dst)) {
            return false;
        }
    }
    const sock_addr candidates[] = {dst,
                                    sock_addr(AF_INET, &ip_address::any_addr(), dst.get_in_port()),
                                    sock_addr(AF_INET, &ip_address::any_addr(), 0)};
    bool additional_lookup = false;
    for (const auto &candidate : candidates) {
        auto it = map.find(flow_spec_4t_key_ipv4(candidate, sock_addr()));
        if (it == map.end()) {
            continue;
        }
        auto *listener = dynamic_cast<tcp_listener_rfs *>(it->second);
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
    const auto &logical_ip = admission.additional ? ip_address::any_addr() : admission.local_if;
    auto port = admission.destination.get_in_port();
    auto it = map.find(flow_spec_4t_key_ipv4(logical_ip, ip_address::any_addr(), port, 0));
    auto *listener = it != map.end() ? dynamic_cast<tcp_listener_rfs *>(it->second) : nullptr;
    if (!listener ||
        std::none_of(listener->registrations.begin(), listener->registrations.end(),
                     [&](const tcp_syn_admission &r) {
                         return r.registration == admission.registration &&
                             r.listener == admission.listener;
                     })) {
        admission.log_pending_attach_failure(flow, child->get_fd(),
                                             "listener-registration-missing");
        return false;
    }
    auto &inner = m_tcp_dst_port_attach_map.at(admission.scope);
    auto &physical = inner.at(admission.destination);
    flow_tuple admitted(admission.destination.get_ip_addr(), port, ip_address::any_addr(), 0,
                        PROTO_TCP, AF_INET);
    const char *allocation_failure = "rule-filter-allocation";
    try {
        std::unique_ptr<rfs_rule_filter> filter(
            new rfs_rule_filter(inner, admission.destination, admitted));
        allocation_failure = "child-dispatch-allocation";
        std::unique_ptr<tcp_child_rfs> child_rfs(
            new tcp_child_rfs(flow, std::move(filter), admission, child));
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
    auto *r = it != map.end() ? dynamic_cast<tcp_child_rfs *>(it->second) : nullptr;
    return r && r->owner == child && r->promote();
}

bool ring_slave::retire_tcp_child(flow_tuple &flow, sockinfo_tcp *child)
{
    std::lock_guard<decltype(m_lock_ring_rx)> guard(m_lock_ring_rx);
    auto &map = m_steering_ipv4.m_flow_tcp_map;
    auto it = map.find(flow_spec_4t_key_ipv4(flow.get_dst_ip(), flow.get_src_ip(),
                                             flow.get_dst_port(), flow.get_src_port()));
    auto *r = it != map.end() ? dynamic_cast<tcp_child_rfs *>(it->second) : nullptr;
    if (!r || r->owner != child) {
        return false;
    }
    map.erase(it);
    r->retire();
    return true;
}
