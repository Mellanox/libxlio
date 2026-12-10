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

// Both Linux backends can register a prerouting hook at the same priority.
// Keep only the packet regions that resolve to the same target in every order.
auto entry_key(const tcp_bind_entry &e)
{
    return std::tie(e.target_ip, e.target_port, e.ifname, e.src_network, e.src_prefix,
                    e.dst_network, e.dst_prefix, e.wire_port);
}

bool common_prefix(uint32_t &ip, uint8_t &bits, uint32_t other, uint8_t other_bits)
{
    const auto n = std::min(bits, other_bits);
    const uint32_t mask = n ? htonl(UINT32_MAX << (32 - n)) : 0;
    if ((ip & mask) != (other & mask)) {
        return false;
    }
    if (bits < other_bits) {
        ip = other;
        bits = other_bits;
    }
    return true;
}

bool intersect(tcp_bind_entry &result, const tcp_bind_entry &b)
{
    if (result.target_ip != b.target_ip || result.target_port != b.target_port ||
        (result.ifname != "*" && b.ifname != "*" && result.ifname != b.ifname) ||
        (result.wire_port && b.wire_port && result.wire_port != b.wire_port)) {
        return false;
    }
    if (result.ifname == "*") {
        result.ifname = b.ifname;
    }
    if (!result.wire_port) {
        result.wire_port = b.wire_port;
    }
    return common_prefix(result.src_network, result.src_prefix, b.src_network, b.src_prefix) &&
        common_prefix(result.dst_network, result.dst_prefix, b.dst_network, b.dst_prefix);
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

void common_outcome(tcp_bind_plan &first, tcp_bind_plan second)
{
    const auto less = [](const tcp_bind_entry &a, const tcp_bind_entry &b) {
        return entry_key(a) < entry_key(b);
    };
    for (const auto &drop : second.drops) {
        add_drop(first, drop);
    }
    std::sort(first.entries.begin(), first.entries.end(), less);
    std::sort(second.entries.begin(), second.entries.end(), less);
    if (second.status == tcp_bind_status::unsupported) {
        first.status = second.status;
        if (first.diagnostic != second.diagnostic) {
            first.diagnostic += second.diagnostic;
        }
    }
    if (first.entries.size() == second.entries.size() &&
        std::equal(first.entries.begin(), first.entries.end(), second.entries.begin(),
                   [](const tcp_bind_entry &a, const tcp_bind_entry &b) {
                       return entry_key(a) == entry_key(b);
                   })) {
        return;
    }
    first.status = tcp_bind_status::unsupported;
    first.diagnostic += "prerouting rules at equal priority produced different matches\n";
    std::vector<tcp_bind_entry> safe;
    if (first.entries.size() * second.entries.size() <= max_states) {
        for (const auto &a : first.entries) {
            for (const auto &b : second.entries) {
                if (a.target_ip != b.target_ip || a.target_port != b.target_port) {
                    continue;
                }
                auto common = a;
                if (intersect(common, b)) {
                    if (safe.size() == max_output) {
                        first.entries.clear();
                        return;
                    }
                    safe.push_back(std::move(common));
                }
            }
        }
    }
    first.entries = std::move(safe);
}

struct terminal_match {
    // Final packet region for one completed path. The compiler compares its interface,
    // addresses, and ports before combining fixed-port exceptions.
    region scope;
    // TPROXY rule that owns this final region. Combining equivalent fragments clears redundant
    // owners so the compiler emits the combined match once.
    const rule *owner;
};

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
        if (s.excluded_ifaces.empty()) {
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
        terminal_match *background = nullptr;
        unsigned next = 1U;
        for (auto *m : group) {
            const auto ports = m->scope.ports;
            if (ports.lo != next) {
                next = 0;
                break;
            }
            if (ports.lo < ports.hi) {
                if (background && background->owner != m->owner) {
                    next = 0;
                    break;
                }
                background = m;
            }
            next = ports.hi + 1U;
        }
        // A zero target port selects the listener bound to each wire port. Keep the original
        // ranges so that listener cannot also claim a port assigned to an earlier redirect.
        if (!background || !background->owner->target_port || next != UINT16_MAX + 1U ||
            std::any_of(background->owner->matches.begin(), background->owner->matches.end(),
                        [](const condition &c) {
                            return c.key == field::port &&
                                (c.invert || c.lo > 1 || c.hi < UINT16_MAX);
                        }) ||
            std::none_of(group.begin(), group.end(),
                         [&](const terminal_match *m) { return m->owner != background->owner; })) {
            continue;
        }
        for (auto *m : group) {
            if (m != background && m->owner == background->owner) {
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
    // Completed capture paths saved for port reduction. The evaluator compares them before it
    // emits the final fixed-port and all-port entries.
    std::vector<terminal_match> terminal;
    // Enables combining port fragments when the hook order is unambiguous. Tied hooks need the
    // original disjoint regions to compare their outcomes.
    bool reduce_ports = false;
    // Accumulated entries, DROP restrictions, and diagnostics for the current hook order. The
    // evaluator returns this plan for comparison with other possible orders.
    tcp_bind_plan result;
    // Number of evaluation steps charged to this hook order. The evaluator stops expanding
    // paths when it reaches its work limit.
    size_t states = 0;

    void reject(const std::string &why)
    {
        result.status = tcp_bind_status::unsupported;
        if (result.diagnostic.size() < 2048 && result.diagnostic.find(why) == std::string::npos) {
            result.diagnostic += why + "\n";
        }
    }
    bool budget()
    {
        if (++states <= max_states && pending.size() < max_rules) {
            return true;
        }
        reject("prerouting expansion exceeds scanner limits");
        pending.clear();
        terminal.clear();
        result.entries.clear();
        return false;
    }
    void emit(const region &r, const rule &owner)
    {
        if (!r.excluded_ifaces.empty()) {
            reject(owner.location + ": interface complement cannot be represented");
            return;
        }
        const bool any_port = r.ports.lo == 1 && r.ports.hi == UINT16_MAX;
        const auto src = prefixes(r.src), dst = prefixes(r.dst);
        const unsigned ports = any_port ? 1U : (r.ports.hi - r.ports.lo + 1U);
        if (src.size() * dst.size() * ports > max_output - result.entries.size()) {
            reject(owner.location + ": match expansion exceeds scanner limits");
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
    void drop(const region &r)
    {
        restricted = true;
        add_drop(result,
                 {r.iface.empty() ? "*" : r.iface, r.excluded_ifaces,
                  static_cast<uint16_t>(r.ports.lo), static_cast<uint16_t>(r.ports.hi)});
    }

    void route(cursor &at, const rule &r)
    {
        if (r.unknown || r.verdict == action::unsupported) {
            reject(r.location + ": unsupported reachable expression or target");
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
                if (at.owner) {
                    if (reduce_ports) {
                        require(terminal.size() < max_rules,
                                "too many terminal prerouting regions");
                        terminal.push_back({std::move(at.scope), at.owner});
                    } else {
                        emit(at.scope, *at.owner);
                    }
                }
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
        // Reconciliation of ambiguous hook orders compares disjoint selectors. Keep
        // their original representation so a wildcard cannot hide a disputed port.
        reduce_ports = ties.empty();
        auto proven = run_order();
        const auto original = roots;
        for (unsigned order = 1; order < (1U << ties.size()); ++order) {
            roots = original;
            for (size_t bit = 0; bit < ties.size(); ++bit) {
                if (order & (1U << bit)) {
                    std::swap(roots[ties[bit] - 1], roots[ties[bit]]);
                }
            }
            common_outcome(proven, run_order());
        }
        return proven;
    }

private:
    tcp_bind_plan run_order()
    {
        result = tcp_bind_plan {};
        result.status = tcp_bind_status::complete;
        states = 0;
        pending.emplace_back();
        while (!pending.empty() && budget()) {
            auto at = std::move(pending.back());
            pending.pop_back();
            step(std::move(at));
        }
        if (reduce_ports) {
            combine_fixed_exceptions(terminal);
            for (const auto &m : terminal) {
                if (m.owner) {
                    emit(m.scope, *m.owner);
                }
            }
            terminal.clear();
        }
        return std::move(result);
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
