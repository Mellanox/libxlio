/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "tcp_bind_plan_policy.h"
#include <algorithm>
#include <arpa/inet.h>
#include <limits>
#include <tuple>

namespace bind_discovery {
void append_address(rule &r, field key, uint32_t address, uint32_t mask, bool inverse)
{
    const uint32_t host_mask = ntohl(mask);
    if ((~host_mask & (~host_mask + 1U)) != 0U) {
        r.unknown = true;
        return;
    }
    const uint32_t lo = ntohl(address) & host_mask;
    r.matches.push_back({key, lo, lo | ~host_mask, inverse, {}});
}

namespace {
constexpr unsigned max_output = 4096;
constexpr unsigned max_states = 131072;
struct interval {
    // First value in this inclusive interval, in host byte order. The splitter uses it to
    // calculate the lower boundary of an intersection.
    uint32_t lo = 0;
    // Last value in this inclusive interval, in host byte order. The splitter uses it to
    // preserve the values above a match.
    uint32_t hi = UINT32_MAX;
};
struct region {
    // src holds the possible IPv4 client addresses on this path. Source tests narrow this
    // interval.
    // dst holds the possible service addresses on this path. Destination tests narrow this
    // interval.
    interval src, dst;
    // TCP destination ports still possible on this path. Evaluation starts with every port
    // from 1 through 65535.
    interval ports {1, UINT16_MAX};
    // Exact ingress interface for this path. An empty name covers all interfaces except the
    // names in excluded_ifaces.
    std::string iface;
    // Interface names removed from the wildcard interface region by earlier tests. DROP
    // restrictions preserve these exclusions when the compiler finishes the path.
    std::vector<std::string> excluded_ifaces;
};

// Partition a region into the packets that match one condition and its exact complement.
void split(const region &in, const condition &c, std::vector<region> &hit,
           std::vector<region> &miss)
{
    auto &yes = c.invert ? miss : hit;
    auto &no = c.invert ? hit : miss;
    if (c.key == field::interface) {
        if (!in.iface.empty()) {
            (in.iface == c.name ? yes : no).push_back(in);
        } else if (std::find(in.excluded_ifaces.begin(), in.excluded_ifaces.end(), c.name) !=
                   in.excluded_ifaces.end()) {
            no.push_back(in);
        } else {
            yes.push_back(in);
            yes.back().iface = c.name;
            yes.back().excluded_ifaces.clear();
            no.push_back(in);
            no.back().excluded_ifaces.push_back(c.name);
        }
        return;
    }
    auto member = c.key == field::source
        ? &region::src
        : (c.key == field::destination ? &region::dst : &region::ports);
    const auto range = in.*member;
    const uint32_t lo = std::max(range.lo, c.lo), hi = std::min(range.hi, c.hi);
    if (lo > hi) {
        no.push_back(in);
        return;
    }
    yes.push_back(in);
    yes.back().*member = {lo, hi};
    if (range.lo < lo) {
        no.push_back(in);
        no.back().*member = {range.lo, lo - 1U};
    }
    if (range.hi > hi) {
        no.push_back(in);
        no.back().*member = {hi + 1U, range.hi};
    }
}

struct prefix {
    // First IPv4 address of a CIDR block, in network byte order. The compiler puts this
    // address into a source or destination selector.
    uint32_t network;
    // Number of leading bits shared by addresses in this block. The compiler uses this length
    // to represent exactly the addresses in a terminal region.
    uint8_t length;
};
std::vector<prefix> prefixes(interval ip)
{
    std::vector<prefix> result;
    uint64_t lo = ip.lo;
    while (lo <= ip.hi) {
        uint64_t size = lo ? (lo & (~lo + 1U)) : (UINT64_C(1) << 32);
        unsigned length = 32U - static_cast<unsigned>(__builtin_ctzll(size));
        while (size > ip.hi - lo + 1U) {
            size >>= 1;
            ++length;
        }
        result.push_back({htonl(static_cast<uint32_t>(lo)), static_cast<uint8_t>(length)});
        lo += size;
    }
    return result;
}
struct frame {
    // Chain currently executing at this level of a jump. The evaluator borrows the chain from
    // the decoded tables for the duration of compilation.
    const chain *body;
    // Index of the next rule in this chain. A jump keeps this position so evaluation can
    // resume here when the called chain returns.
    size_t pc = 0;
};
struct cursor {
    // Packets that took this path through the rules. Each test narrows or splits this region
    // before evaluation continues.
    region scope;
    // Active chain and its callers. The evaluator pushes a frame on a jump and pops it on
    // return or at chain end.
    std::vector<frame> stack;
    // Index of the next prerouting hook. The evaluator enters it after the current chain stack
    // empties.
    size_t hook = 0;
    // Most recent TPROXY rule on this path. At the end of all hooks, the compiler emits a bind
    // entry only if a rule selected a target.
    const rule *owner = nullptr;
};

struct terminal_match {
    // Packets that reach the end of this path. The scanner keeps the port interval intact
    // until it has compared the results of all possible hook orders.
    region scope;
    // Final TPROXY rule for these packets. A null pointer means that XLIO must leave them
    // on the kernel path. Two orders can select different rules with the same target.
    const rule *owner;
    // True if a later hook order gave this region a different target. Keep the original
    // owner for comparison and diagnostics until all orders have been evaluated.
    bool disputed = false;
};

auto scope_key(const region &r)
{
    return std::tie(r.iface, r.excluded_ifaces, r.src.lo, r.src.hi, r.dst.lo, r.dst.hi, r.ports.lo,
                    r.ports.hi);
}

bool same_target(const rule &a, const rule &b)
{
    return a.target_ip == b.target_ip && a.target_port == b.target_port;
}

std::string ipv4_text(in_addr_t network)
{
    char text[INET_ADDRSTRLEN];
    return inet_ntop(AF_INET, &network, text, sizeof(text)) ? text : "<invalid>";
}

std::string describe_region(const region &r)
{
    auto addresses = [](const interval &ip) -> std::string {
        if (ip.lo == 0 && ip.hi == UINT32_MAX) {
            return "any";
        }
        auto text = ipv4_text(htonl(ip.lo));
        if (ip.lo != ip.hi) {
            text += "-" + ipv4_text(htonl(ip.hi));
        }
        return text;
    };
    auto ports = std::to_string(r.ports.lo);
    if (r.ports.lo != r.ports.hi) {
        ports += "-" + std::to_string(r.ports.hi);
    }
    auto text = "wire_port=" + ports + " interface=" + (r.iface.empty() ? "*" : r.iface) +
        " source=" + addresses(r.src) + " destination=" + addresses(r.dst);
    if (!r.excluded_ifaces.empty()) {
        text += " excluded_interfaces=";
        const size_t count = std::min<size_t>(4, r.excluded_ifaces.size());
        for (size_t i = 0; i < count; ++i) {
            if (i) {
                text += ",";
            }
            text += r.excluded_ifaces[i];
        }
        if (count < r.excluded_ifaces.size()) {
            text += " additional_interfaces=" + std::to_string(r.excluded_ifaces.size() - count);
        }
    }
    return text;
}

std::string describe_owner(const rule *owner)
{
    if (!owner) {
        return "kernel (no redirect)";
    }
    return owner->location + " target=" + ipv4_text(owner->target_ip) + ":" +
        (owner->target_port ? std::to_string(owner->target_port) : "preserve-wire-port");
}

bool matches_all_ports(const rule &r)
{
    return std::none_of(r.matches.begin(), r.matches.end(), [](const condition &c) {
        return c.key == field::port && (c.invert || c.lo > 1 || c.hi < UINT16_MAX);
    });
}

bool intersect(interval &a, const interval &b)
{
    a.lo = std::max(a.lo, b.lo);
    a.hi = std::min(a.hi, b.hi);
    return a.lo <= a.hi;
}

bool intersect(region &a, const region &b)
{
    if (!intersect(a.ports, b.ports) || !intersect(a.src, b.src) || !intersect(a.dst, b.dst) ||
        (!a.iface.empty() && !b.iface.empty() && a.iface != b.iface)) {
        return false;
    }
    if (a.iface.empty() && b.iface.empty()) {
        a.excluded_ifaces.insert(a.excluded_ifaces.end(), b.excluded_ifaces.begin(),
                                 b.excluded_ifaces.end());
        std::sort(a.excluded_ifaces.begin(), a.excluded_ifaces.end());
        a.excluded_ifaces.erase(std::unique(a.excluded_ifaces.begin(), a.excluded_ifaces.end()),
                                a.excluded_ifaces.end());
    } else {
        if (a.iface.empty()) {
            a.iface = b.iface;
        }
        const auto &excluded = b.iface.empty() ? b.excluded_ifaces : a.excluded_ifaces;
        if (std::find(excluded.begin(), excluded.end(), a.iface) != excluded.end()) {
            return false;
        }
        a.excluded_ifaces.clear();
    }
    return true;
}

void add_drop(tcp_bind_plan &plan, const tcp_bind_drop &drop)
{
    // A broad bind fallback spans every source/destination address. A single
    // dropped address therefore disqualifies the whole interface/port interval.
    if (plan.status != tcp_bind_status::complete ||
        std::any_of(plan.drops.begin(), plan.drops.end(), [&](const tcp_bind_drop &other) {
            return other.ifname == drop.ifname &&
                other.excluded_interfaces == drop.excluded_interfaces &&
                other.first_port <= drop.first_port && other.last_port >= drop.last_port;
        })) {
        return;
    }
    if (plan.drops.size() == max_output) {
        plan.status = tcp_bind_status::unsupported;
        plan.diagnostic += "firewall DROP scopes exceed the bind fallback limit\n";
        return;
    }
    plan.drops.push_back(drop);
}

// Each terminal region is disjoint. A broad rule may replace its port fragments
// only when higher-priority fixed redirects account for every missing wire port
// on exactly the same address and interface scope. A drop, undecidable path,
// or partial-scope exception leaves a hole and prevents this reduction.
void combine_fixed_exceptions(std::vector<terminal_match> &matches)
{
    using address_scope = std::tuple<uint32_t, uint32_t, uint32_t, uint32_t, std::string>;
    std::map<address_scope, std::vector<terminal_match *>> groups;
    for (auto &m : matches) {
        const auto &s = m.scope;
        if (m.owner && s.excluded_ifaces.empty()) {
            groups[{s.src.lo, s.src.hi, s.dst.lo, s.dst.hi, s.iface}].push_back(&m);
        }
    }
    for (auto &item : groups) {
        auto &group = item.second;
        if (group.size() < 2) {
            continue;
        }
        std::sort(group.begin(), group.end(), [](const terminal_match *a, const terminal_match *b) {
            return a->scope.ports.lo < b->scope.ports.lo;
        });
        const rule *range_owner = nullptr;
        unsigned next = 1U;
        for (auto *m : group) {
            const auto ports = m->scope.ports;
            if (ports.lo != next) {
                next = 0;
                break;
            }
            if (ports.lo < ports.hi) {
                if (range_owner && !same_target(*range_owner, *m->owner)) {
                    next = 0;
                    break;
                }
                range_owner = m->owner;
            }
            next = ports.hi + 1U;
        }
        // A zero target port selects the listener bound to each wire port. Keep the original
        // ranges so that listener cannot also claim a port assigned to an earlier redirect.
        if (!range_owner || !range_owner->target_port || next != UINT16_MAX + 1U) {
            continue;
        }
        // Different hooks can name the same listener. Use an all-port rule for that target
        // as the origin of the wildcard entry.
        auto origin = std::find_if(group.begin(), group.end(), [&](const terminal_match *m) {
            return same_target(*range_owner, *m->owner) && matches_all_ports(*m->owner);
        });
        if (origin == group.end()) {
            continue;
        }
        auto *background = *origin;
        for (auto *m : group) {
            if (m != background && same_target(*range_owner, *m->owner)) {
                m->owner = nullptr;
            }
        }
        background->scope.ports = {1, UINT16_MAX};
    }
}

class evaluator {
    // Decoded nftables and legacy chains for this snapshot. The evaluator borrows them to find
    // base chains and jump targets.
    const chains &all;
    // Output flag shared with discovery. A reachable capture or DROP sets it so discovery can
    // assess a permission failure on the other backend.
    bool &restricted;
    // Prerouting base chains that can affect IPv4 TCP traffic. The evaluator sorts them by
    // priority and tests the permitted orders for tied priorities.
    std::vector<const chain *> roots;
    // Paths that still need evaluation. The evaluator takes one path at a time and appends the
    // paths produced by a rule or chain transition.
    std::vector<cursor> pending;
    // Final packet regions for the hook order under evaluation. Comparison also needs regions
    // that stay on the kernel path, since another order might redirect the same packets.
    std::vector<terminal_match> terminal;
    // True if prerouting hooks share a priority. Only these snapshots need to compare orders.
    bool compare_orders = false;
    // Accumulates DROP restrictions and diagnostics from every order. The evaluator adds
    // the agreed capture entries after it compares the final regions.
    tcp_bind_plan result;
    // Number of evaluation steps charged to this hook order. The evaluator stops expanding
    // paths when it reaches its work limit.
    size_t states = 0;

    void reject(const std::string &why)
    {
        result.status = tcp_bind_status::unsupported;
        // Keep both rule locations in each reported conflict. If another complete record
        // would exceed the budget, leave room to explain why the list ended.
        constexpr size_t diagnostic_limit = 2048;
        static const char omitted[] = "Additional scanner diagnostics omitted.\n";
        if (result.diagnostic.find(omitted) != std::string::npos ||
            result.diagnostic.find(why) != std::string::npos) {
            return;
        }
        if (result.diagnostic.size() + why.size() + sizeof(omitted) > diagnostic_limit) {
            result.diagnostic += omitted;
        } else {
            result.diagnostic += why + "\n";
        }
    }
    void record(region &scope, const rule *owner)
    {
        if (owner || compare_orders) {
            require(terminal.size() < max_rules, "too many terminal prerouting regions");
            if (compare_orders) {
                std::sort(scope.excluded_ifaces.begin(), scope.excluded_ifaces.end());
            }
            terminal.push_back({std::move(scope), owner});
        }
    }
    void common_outcome(std::vector<terminal_match> &proven, const std::string &priorities)
    {
        const auto less = [](const terminal_match &a, const terminal_match &b) {
            return scope_key(a.scope) < scope_key(b.scope);
        };
        std::sort(proven.begin(), proven.end(), less);
        std::sort(terminal.begin(), terminal.end(), less);
        auto compare_target = [&](terminal_match &a, const terminal_match &b) {
            if (a.owner != b.owner && (!a.owner || !b.owner || !same_target(*a.owner, *b.owner))) {
                a.disputed = true;
                reject("prerouting rules at equal priority disagree (hook_priority=" + priorities +
                       "); left to kernel: " + describe_region(a.scope) + "\n  first outcome: " +
                       describe_owner(a.owner) + "\n  other outcome: " + describe_owner(b.owner));
            }
        };
        if (proven.size() == terminal.size() &&
            std::equal(proven.begin(), proven.end(), terminal.begin(),
                       [](const terminal_match &a, const terminal_match &b) {
                           return scope_key(a.scope) == scope_key(b.scope);
                       })) {
            for (size_t i = 0; i < proven.size(); ++i) {
                compare_target(proven[i], terminal[i]);
            }
            return;
        }

        // The orders can split the same packets at different boundaries. Compare the target
        // on each intersection before any port range becomes a wildcard or individual ports.
        std::vector<terminal_match> common;
        if (proven.size() * terminal.size() > max_states) {
            reject("prerouting hook order comparison exceeds scanner limits");
        } else {
            for (const auto &a : proven) {
                for (const auto &b : terminal) {
                    auto part = a;
                    if (intersect(part.scope, b.scope)) {
                        if (common.size() == max_rules) {
                            reject("too many common prerouting regions");
                            proven.clear();
                            return;
                        }
                        compare_target(part, b);
                        common.push_back(std::move(part));
                    }
                }
            }
        }
        proven.swap(common);
    }
    bool budget()
    {
        if (++states <= max_states && pending.size() < max_rules) {
            return true;
        }
        reject("prerouting expansion exceeds scanner limits");
        pending.clear();
        terminal.clear();
        return false;
    }
    void emit(const region &r, const rule &owner)
    {
        if (!r.excluded_ifaces.empty()) {
            reject("interface complement cannot be represented; left to kernel: " +
                   describe_region(r) + "\n  rule: " + describe_owner(&owner));
            return;
        }
        const bool any_port = r.ports.lo == 1 && r.ports.hi == UINT16_MAX;
        const auto src = prefixes(r.src), dst = prefixes(r.dst);
        const unsigned ports = any_port ? 1U : (r.ports.hi - r.ports.lo + 1U);
        const size_t required = src.size() * dst.size() * ports;
        const size_t remaining = max_output - result.entries.size();
        if (required > remaining) {
            reject("match expansion exceeds scanner limits; left to kernel: " + describe_region(r) +
                   "\n  rule: " + describe_owner(&owner) + "\n  required_entries=" +
                   std::to_string(required) + " remaining_entries=" + std::to_string(remaining) +
                   " limit=" + std::to_string(max_output));
            return;
        }
        for (const auto &s : src) {
            for (const auto &d : dst) {
                for (unsigned i = 0; i < ports; ++i) {
                    tcp_bind_entry entry {};
                    entry.target_ip = owner.target_ip;
                    entry.target_port = owner.target_port;
                    entry.ifname = r.iface.empty() ? "*" : r.iface;
                    entry.src_network = s.network;
                    entry.src_prefix = s.length;
                    entry.dst_network = d.network;
                    entry.dst_prefix = d.length;
                    entry.wire_port = any_port ? 0 : static_cast<uint16_t>(r.ports.lo + i);
                    entry.origin = owner.location;
                    result.entries.push_back(std::move(entry));
                }
            }
        }
    }
    void drop(region &r)
    {
        restricted = true;
        add_drop(result,
                 {r.iface.empty() ? "*" : r.iface, r.excluded_ifaces,
                  static_cast<uint16_t>(r.ports.lo), static_cast<uint16_t>(r.ports.hi)});
        record(r, nullptr);
    }

    void route(cursor &at, const rule &r)
    {
        if (r.unknown || r.verdict == action::unsupported) {
            reject(r.location + ": unsupported reachable expression or target");
            record(at.scope, nullptr);
            return;
        }
        if (r.verdict == action::capture) {
            restricted = true;
        }
        switch (r.verdict) {
        case action::capture:
            at.owner = &r;
            if (!r.continues) {
                at.stack.clear();
            }
            break;
        case action::accept:
            at.stack.clear();
            break;
        case action::drop:
            drop(at.scope);
            return;
        case action::jump: {
            auto body = all.find(r.jump);
            if (body == all.end() || body->second.base || at.stack.size() >= 32 ||
                std::any_of(at.stack.begin(), at.stack.end(),
                            [&](const frame &f) { return f.body == &body->second; })) {
                reject(r.location + ": invalid or cyclic chain jump");
                record(at.scope, nullptr);
                return;
            }
            at.stack.push_back({&body->second, 0});
            break;
        }
        case action::ret:
            if (at.stack.size() == 1 && at.stack.back().body->drop) {
                drop(at.scope);
                return;
            }
            at.stack.pop_back();
            break;
        default:
            break;
        }
        pending.push_back(std::move(at));
    }

    void step(cursor at)
    {
        if (at.stack.empty()) {
            if (at.hook == roots.size()) {
                record(at.scope, at.owner);
                return;
            }
            at.stack.push_back({roots[at.hook++], 0});
        }
        auto &f = at.stack.back();
        if (f.pc >= f.body->rules.size()) {
            if (f.body->base && f.body->drop) {
                drop(at.scope);
                return;
            }
            at.stack.pop_back();
            pending.push_back(std::move(at));
            return;
        }
        const auto &r = f.body->rules[f.pc++];
        if (r.skip) {
            pending.push_back(std::move(at));
            return;
        }
        std::vector<region> hit {at.scope}, miss;
        for (const auto &cond : r.matches) {
            std::vector<region> next;
            for (const auto &candidate : hit) {
                split(candidate, cond, next, miss);
            }
            hit.swap(next);
            if (hit.empty()) {
                break;
            }
            if (hit.size() + miss.size() > max_output) {
                throw read_error("rule predicate expansion exceeds scanner limits", E2BIG);
            }
        }
        for (auto &region : miss) {
            at.scope = std::move(region);
            pending.push_back(at);
        }
        for (auto &region : hit) {
            cursor matched(at);
            matched.scope = std::move(region);
            route(matched, r);
        }
    }

public:
    evaluator(const chains &tables, bool &restricted_policy)
        : all(tables)
        , restricted(restricted_policy)
    {
        result.status = tcp_bind_status::complete;
    }
    tcp_bind_plan run()
    {
        for (const auto &item : all) {
            const auto &c = item.second;
            if (c.base && (c.drop || std::any_of(c.rules.begin(), c.rules.end(), [](const rule &r) {
                               return !r.skip && (r.unknown || r.verdict != action::next);
                           }))) {
                roots.push_back(&c);
            }
        }
        std::sort(roots.begin(), roots.end(),
                  [](const chain *a, const chain *b) { return a->priority < b->priority; });
        std::vector<size_t> ties;
        for (size_t i = 1; i < roots.size(); ++i) {
            if (roots[i]->priority != roots[i - 1]->priority) {
                continue;
            }
            if ((!ties.empty() && ties.back() + 1 == i) || ties.size() == 2) {
                reject("too many ambiguous prerouting hook orders");
                return result;
            }
            ties.push_back(i);
        }
        compare_orders = !ties.empty();
        run_order();
        auto proven = std::move(terminal);
        for (unsigned order = 1; order < (1U << ties.size()); ++order) {
            std::string priorities;
            // Each bit selects the order of one tied pair. Swap the pairs whose bits changed.
            const unsigned changed = order ^ (order - 1U);
            for (size_t bit = 0; bit < ties.size(); ++bit) {
                if (changed & (1U << bit)) {
                    std::swap(roots[ties[bit] - 1], roots[ties[bit]]);
                }
                if (order & (1U << bit)) {
                    if (!priorities.empty()) {
                        priorities += ",";
                    }
                    priorities += std::to_string(roots[ties[bit]]->priority);
                }
            }
            run_order();
            common_outcome(proven, priorities);
        }
        proven.erase(std::remove_if(proven.begin(), proven.end(),
                                    [](const terminal_match &m) { return m.disputed; }),
                     proven.end());
        combine_fixed_exceptions(proven);
        // Emit fixed exceptions first. Each exception takes as many entries as its wildcard
        // for the same address scope. If an exception cannot fit, its wildcard cannot fit later.
        std::stable_partition(proven.begin(), proven.end(), [](const terminal_match &m) {
            return m.scope.ports.lo == m.scope.ports.hi;
        });
        for (const auto &m : proven) {
            if (m.owner) {
                emit(m.scope, *m.owner);
            }
        }
        return std::move(result);
    }

private:
    void run_order()
    {
        terminal.clear();
        states = 0;
        pending.emplace_back();
        while (!pending.empty() && budget()) {
            auto at = std::move(pending.back());
            pending.pop_back();
            step(std::move(at));
        }
    }
};
} //namespace
tcp_bind_plan compile(const chains &tables, bool *restricted)
{
    bool observed = false;
    auto result = evaluator(tables, observed).run();
    if (restricted) {
        *restricted = observed;
    }
    return result;
}
} //namespace bind_discovery
