/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "transparent_bind_plan_policy.h"
#include <algorithm>
#include <arpa/inet.h>
#include <limits>
#include <tuple>

namespace transparent_bind_plan_discovery {
void append_address(rule &r, field key, uint32_t address, uint32_t mask, bool inverse)
{
    const uint32_t host_mask = ntohl(mask);
    if ((~host_mask & (~host_mask + 1U)) != 0U) {
        r.m_unknown = true;
        return;
    }
    const uint32_t lo = ntohl(address) & host_mask;
    r.m_matches.push_back({key, lo, lo | ~host_mask, inverse, {}});
}

namespace {
// Follow the decoded prerouting chains for IPv4 TCP packets. Build listener entries for
// packet regions whose final TPROXY target is the same in every evaluated hook order.
class evaluator {
public:
    // Borrow the decoded chains for the duration of compilation. Start with an empty plan
    // and record each restriction encountered while following the rules.
    explicit evaluator(const chains &tables)
        : m_all(tables)
    {
        m_result.m_status = transparent_bind_plan_status::complete;
    }

    // Evaluate eligible prerouting chains in priority order, including the supported
    // permutations of tied priorities. Emit the agreed redirects and return the plan.
    transparent_bind_plan run()
    {
        for (const auto &item : m_all) {
            const auto &c = item.second;
            if (c.m_base &&
                (c.m_drop || std::any_of(c.m_rules.begin(), c.m_rules.end(), [](const rule &r) {
                     return !r.m_skip && (r.m_unknown || r.m_verdict != action::next);
                 }))) {
                m_roots.push_back(&c);
            }
        }
        std::sort(m_roots.begin(), m_roots.end(),
                  [](const chain *a, const chain *b) { return a->m_priority < b->m_priority; });
        std::vector<size_t> ties;
        for (size_t i = 1; i < m_roots.size(); ++i) {
            if (m_roots[i]->m_priority != m_roots[i - 1]->m_priority) {
                continue;
            }
            if ((!ties.empty() && ties.back() + 1 == i) || ties.size() == 2) {
                reject("too many ambiguous prerouting hook orders");
                return m_result;
            }
            ties.push_back(i);
        }
        m_compare_orders = !ties.empty();
        run_order();
        auto proven = std::move(m_terminal);
        for (unsigned order = 1; order < (1U << ties.size()); ++order) {
            std::string priorities;

            // Each bit selects the order of one tied pair. Swap the pairs whose bits changed.
            const unsigned changed = order ^ (order - 1U);
            for (size_t bit = 0; bit < ties.size(); ++bit) {
                if (changed & (1U << bit)) {
                    std::swap(m_roots[ties[bit] - 1], m_roots[ties[bit]]);
                }
                if (order & (1U << bit)) {
                    if (!priorities.empty()) {
                        priorities += ",";
                    }
                    priorities += std::to_string(m_roots[ties[bit]]->m_priority);
                }
            }
            run_order();
            common_outcome(proven, priorities);
        }
        proven.erase(std::remove_if(proven.begin(), proven.end(),
                                    [](const terminal_match &m) { return m.m_disputed; }),
                     proven.end());
        combine_fixed_exceptions(proven);
        // Emit fixed exceptions first. Each exception takes as many entries as its wildcard
        // for the same address scope. If an exception cannot fit, its wildcard cannot fit later.
        std::stable_partition(proven.begin(), proven.end(), [](const terminal_match &m) {
            return m.m_scope.m_ports.m_lo == m.m_scope.m_ports.m_hi;
        });
        for (const auto &m : proven) {
            if (m.m_owner) {
                emit(m.m_scope, *m.m_owner);
            }
        }
        return std::move(m_result);
    }

private:
    // Represent an inclusive range of IPv4 addresses or ports in host byte order. The evaluator
    // intersects and splits these ranges as it follows the firewall rules.
    struct interval {
        // First value in this inclusive interval, in host byte order. The splitter uses it to
        // calculate the lower boundary of an intersection.
        uint32_t m_lo = 0;

        // Last value in this inclusive interval, in host byte order. The splitter uses it to
        // preserve the values above a match.
        uint32_t m_hi = UINT32_MAX;
    };

    // Describe packets that share one path through the rules. Each packet must meet all address,
    // port, and ingress interface restrictions in this region.
    struct region {
        // m_src holds the possible IPv4 client addresses on this path. Source tests narrow this
        // interval.
        // m_dst holds the possible service addresses on this path. Destination tests narrow this
        // interval.
        interval m_src, m_dst;

        // TCP destination ports still possible on this path. Evaluation starts with every port
        // from 1 through 65535.
        interval m_ports {1, UINT16_MAX};

        // Exact ingress interface for this path. An empty name covers all interfaces except the
        // names in m_excluded_ifaces.
        std::string m_iface;

        // Interface names removed from a wildcard region by earlier conditions. The evaluator
        // uses these exclusions when it follows later rules and compares possible hook orders.
        std::vector<std::string> m_excluded_ifaces;
    };

    // Partition a region into the packets that match one condition and its exact complement.
    static void split(const region &in, const condition &c, std::vector<region> &hit,
                      std::vector<region> &miss)
    {
        auto &yes = c.m_invert ? miss : hit;
        auto &no = c.m_invert ? hit : miss;
        if (c.m_key == field::interface) {
            if (!in.m_iface.empty()) {
                (in.m_iface == c.m_name ? yes : no).push_back(in);
            } else if (std::find(in.m_excluded_ifaces.begin(), in.m_excluded_ifaces.end(),
                                 c.m_name) != in.m_excluded_ifaces.end()) {
                no.push_back(in);
            } else {
                yes.push_back(in);
                yes.back().m_iface = c.m_name;
                yes.back().m_excluded_ifaces.clear();
                no.push_back(in);
                no.back().m_excluded_ifaces.push_back(c.m_name);
            }
            return;
        }
        auto member = c.m_key == field::source
            ? &region::m_src
            : (c.m_key == field::destination ? &region::m_dst : &region::m_ports);
        const auto range = in.*member;
        const uint32_t lo = std::max(range.m_lo, c.m_lo), hi = std::min(range.m_hi, c.m_hi);
        if (lo > hi) {
            no.push_back(in);
            return;
        }
        yes.push_back(in);
        yes.back().*member = {lo, hi};
        if (range.m_lo < lo) {
            no.push_back(in);
            no.back().*member = {range.m_lo, lo - 1U};
        }
        if (range.m_hi > hi) {
            no.push_back(in);
            no.back().*member = {hi + 1U, range.m_hi};
        }
    }

    // Represent one IPv4 network that fits entirely inside an address interval. One or more
    // of these networks can cover the interval exactly in the final steering entries.
    struct prefix {
        // First IPv4 address of a CIDR block, in network byte order. The compiler puts this
        // address into a source or destination selector.
        uint32_t m_network;

        // Number of leading bits shared by addresses in this block. The compiler uses this length
        // to represent exactly the addresses in a terminal region.
        uint8_t m_length;
    };

    static std::vector<prefix> prefixes(interval ip)
    {
        std::vector<prefix> result;
        uint64_t lo = ip.m_lo;
        while (lo <= ip.m_hi) {
            uint64_t size = lo ? (lo & (~lo + 1U)) : (UINT64_C(1) << 32);
            unsigned length = 32U - static_cast<unsigned>(__builtin_ctzll(size));
            while (size > ip.m_hi - lo + 1U) {
                size >>= 1;
                ++length;
            }
            result.push_back({htonl(static_cast<uint32_t>(lo)), static_cast<uint8_t>(length)});
            lo += size;
        }
        return result;
    }

    // Remember the current position in one chain. A jump keeps the caller frame on the stack
    // so a return can resume evaluation at the rule after the jump.
    struct frame {
        // Chain currently executing at this level of a jump. The evaluator borrows the chain from
        // the decoded tables for the duration of compilation.
        const chain *m_body;

        // Index of the next rule in this chain. A jump keeps this position so evaluation can
        // resume here when the called chain returns.
        size_t m_pc = 0;
    };

    // Keep the position and packet region for one path through prerouting. If a condition
    // splits the packets, each resulting region can continue from the same rule position.
    struct cursor {
        // Packets that took this path through the rules. Each test narrows or splits this region
        // before evaluation continues.
        region m_scope;

        // Active chain and its callers. The evaluator pushes a frame on a jump and pops it on
        // return or at chain end.
        std::vector<frame> m_stack;

        // Index of the next prerouting hook. The evaluator enters it after the current chain stack
        // empties.
        size_t m_hook = 0;

        // Most recent TPROXY rule on this path. At the end of all hooks, the compiler emits a bind
        // entry only if a rule selected a target.
        const rule *m_owner = nullptr;
    };

    // Associate a completed packet region with its final redirect decision. The evaluator compares
    // these decisions across possible orders of hooks that have equal priority.
    struct terminal_match {
        // Packets that reach the end of this path. The scanner keeps the port interval intact
        // until it has compared the results of all possible hook orders.
        region m_scope;

        // Final TPROXY rule for these packets. A null pointer means that XLIO must leave them
        // on the kernel path. Two orders can select different rules with the same target.
        const rule *m_owner;

        // True if a later hook order gave this region a different target. Keep the original
        // owner for comparison and diagnostics until all orders have been evaluated.
        bool m_disputed = false;
    };

    static auto scope_key(const region &r)
    {
        return std::tie(r.m_iface, r.m_excluded_ifaces, r.m_src.m_lo, r.m_src.m_hi, r.m_dst.m_lo,
                        r.m_dst.m_hi, r.m_ports.m_lo, r.m_ports.m_hi);
    }

    static bool same_target(const rule &a, const rule &b)
    {
        return a.m_target_ip == b.m_target_ip && a.m_target_port == b.m_target_port;
    }

    static std::string ipv4_text(in_addr_t network)
    {
        char text[INET_ADDRSTRLEN];
        return inet_ntop(AF_INET, &network, text, sizeof(text)) ? text : "<invalid>";
    }

    static std::string describe_region(const region &r)
    {
        auto addresses = [](const interval &ip) -> std::string {
            if (ip.m_lo == 0 && ip.m_hi == UINT32_MAX) {
                return "any";
            }
            auto text = ipv4_text(htonl(ip.m_lo));
            if (ip.m_lo != ip.m_hi) {
                text += "-" + ipv4_text(htonl(ip.m_hi));
            }
            return text;
        };
        auto ports = std::to_string(r.m_ports.m_lo);
        if (r.m_ports.m_lo != r.m_ports.m_hi) {
            ports += "-" + std::to_string(r.m_ports.m_hi);
        }
        auto text = "wire_port=" + ports + " interface=" + (r.m_iface.empty() ? "*" : r.m_iface) +
            " source=" + addresses(r.m_src) + " destination=" + addresses(r.m_dst);
        if (!r.m_excluded_ifaces.empty()) {
            text += " excluded_interfaces=";
            const size_t count = std::min<size_t>(4, r.m_excluded_ifaces.size());
            for (size_t i = 0; i < count; ++i) {
                if (i) {
                    text += ",";
                }
                text += r.m_excluded_ifaces[i];
            }
            if (count < r.m_excluded_ifaces.size()) {
                text +=
                    " additional_interfaces=" + std::to_string(r.m_excluded_ifaces.size() - count);
            }
        }
        return text;
    }

    static std::string describe_owner(const rule *owner)
    {
        if (!owner) {
            return "kernel (no redirect)";
        }
        return owner->m_location + " target=" + ipv4_text(owner->m_target_ip) + ":" +
            (owner->m_target_port ? std::to_string(owner->m_target_port) : "preserve-wire-port");
    }

    static bool matches_all_ports(const rule &r)
    {
        return std::none_of(r.m_matches.begin(), r.m_matches.end(), [](const condition &c) {
            return c.m_key == field::port && (c.m_invert || c.m_lo > 1 || c.m_hi < UINT16_MAX);
        });
    }

    static bool intersect(interval &a, const interval &b)
    {
        a.m_lo = std::max(a.m_lo, b.m_lo);
        a.m_hi = std::min(a.m_hi, b.m_hi);
        return a.m_lo <= a.m_hi;
    }

    static bool intersect(region &a, const region &b)
    {
        if (!intersect(a.m_ports, b.m_ports) || !intersect(a.m_src, b.m_src) ||
            !intersect(a.m_dst, b.m_dst) ||
            (!a.m_iface.empty() && !b.m_iface.empty() && a.m_iface != b.m_iface)) {
            return false;
        }
        if (a.m_iface.empty() && b.m_iface.empty()) {
            a.m_excluded_ifaces.insert(a.m_excluded_ifaces.end(), b.m_excluded_ifaces.begin(),
                                       b.m_excluded_ifaces.end());
            std::sort(a.m_excluded_ifaces.begin(), a.m_excluded_ifaces.end());
            a.m_excluded_ifaces.erase(
                std::unique(a.m_excluded_ifaces.begin(), a.m_excluded_ifaces.end()),
                a.m_excluded_ifaces.end());
        } else {
            if (a.m_iface.empty()) {
                a.m_iface = b.m_iface;
            }
            const auto &excluded = b.m_iface.empty() ? b.m_excluded_ifaces : a.m_excluded_ifaces;
            if (std::find(excluded.begin(), excluded.end(), a.m_iface) != excluded.end()) {
                return false;
            }
            a.m_excluded_ifaces.clear();
        }
        return true;
    }

    // Each terminal region is disjoint. A broad rule may replace its port fragments
    // only when higher-priority fixed redirects account for every missing wire port
    // on exactly the same address and interface scope. A drop, undecidable path,
    // or partial-scope exception leaves a hole and prevents this reduction.
    static void combine_fixed_exceptions(std::vector<terminal_match> &matches)
    {
        using address_scope = std::tuple<uint32_t, uint32_t, uint32_t, uint32_t, std::string>;
        std::map<address_scope, std::vector<terminal_match *>> groups;
        for (auto &m : matches) {
            const auto &s = m.m_scope;
            if (m.m_owner && s.m_excluded_ifaces.empty()) {
                groups[{s.m_src.m_lo, s.m_src.m_hi, s.m_dst.m_lo, s.m_dst.m_hi, s.m_iface}]
                    .push_back(&m);
            }
        }
        for (auto &item : groups) {
            auto &group = item.second;
            if (group.size() < 2) {
                continue;
            }
            std::sort(group.begin(), group.end(),
                      [](const terminal_match *a, const terminal_match *b) {
                          return a->m_scope.m_ports.m_lo < b->m_scope.m_ports.m_lo;
                      });
            const rule *range_owner = nullptr;
            unsigned next = 1U;
            for (auto *m : group) {
                const auto ports = m->m_scope.m_ports;
                if (ports.m_lo != next) {
                    next = 0;
                    break;
                }
                if (ports.m_lo < ports.m_hi) {
                    if (range_owner && !same_target(*range_owner, *m->m_owner)) {
                        next = 0;
                        break;
                    }
                    range_owner = m->m_owner;
                }
                next = ports.m_hi + 1U;
            }
            // A zero target port selects the listener bound to each wire port. Keep the original
            // ranges so that listener cannot also claim a port assigned to an earlier redirect.
            if (!range_owner || !range_owner->m_target_port || next != UINT16_MAX + 1U) {
                continue;
            }
            // Different hooks can name the same listener. Use an all-port rule for that target
            // as the origin of the wildcard entry.
            auto origin = std::find_if(group.begin(), group.end(), [&](const terminal_match *m) {
                return same_target(*range_owner, *m->m_owner) && matches_all_ports(*m->m_owner);
            });
            if (origin == group.end()) {
                continue;
            }
            auto *background = *origin;
            for (auto *m : group) {
                if (m != background && same_target(*range_owner, *m->m_owner)) {
                    m->m_owner = nullptr;
                }
            }
            background->m_scope.m_ports = {1, UINT16_MAX};
        }
    }

    // Mark the result unsupported and keep the reason in the diagnostic text. Limit the
    // size of the text when several paths report different problems.
    void reject(const std::string &why)
    {
        m_result.m_status = transparent_bind_plan_status::unsupported;
        // Keep both rule locations in each reported conflict. If another complete record
        // would exceed the budget, leave room to explain why the list ended.
        constexpr size_t diagnostic_limit = 2048;
        static const char omitted[] = "Additional scanner diagnostics omitted.\n";
        if (m_result.m_diagnostic.find(omitted) != std::string::npos ||
            m_result.m_diagnostic.find(why) != std::string::npos) {
            return;
        }
        if (m_result.m_diagnostic.size() + why.size() + sizeof(omitted) > diagnostic_limit) {
            m_result.m_diagnostic += omitted;
        } else {
            m_result.m_diagnostic += why + "\n";
        }
    }

    // Save the final owner and move the packet region into the results for this hook order.
    // Keep kernel-owned regions as well when another hook order must be compared.
    void record(region &scope, const rule *owner)
    {
        if (owner || m_compare_orders) {
            if (m_terminal.size() == max_rules) {
                throw std::length_error("too many terminal prerouting regions");
            }
            if (m_compare_orders) {
                std::sort(scope.m_excluded_ifaces.begin(), scope.m_excluded_ifaces.end());
            }
            m_terminal.push_back({std::move(scope), owner});
        }
    }

    // Compare the current hook order with earlier orders. Split differing region boundaries
    // at their intersections and mark regions whose final target depends on hook order.
    void common_outcome(std::vector<terminal_match> &proven, const std::string &priorities)
    {
        const auto less = [](const terminal_match &a, const terminal_match &b) {
            return scope_key(a.m_scope) < scope_key(b.m_scope);
        };
        std::sort(proven.begin(), proven.end(), less);
        std::sort(m_terminal.begin(), m_terminal.end(), less);
        auto compare_target = [&](terminal_match &a, const terminal_match &b) {
            if (a.m_owner != b.m_owner &&
                (!a.m_owner || !b.m_owner || !same_target(*a.m_owner, *b.m_owner))) {
                a.m_disputed = true;
                reject("prerouting rules at equal priority disagree (hook_priority=" + priorities +
                       "); left to kernel: " + describe_region(a.m_scope) +
                       "\n  first outcome: " + describe_owner(a.m_owner) +
                       "\n  other outcome: " + describe_owner(b.m_owner));
            }
        };
        if (proven.size() == m_terminal.size() &&
            std::equal(proven.begin(), proven.end(), m_terminal.begin(),
                       [](const terminal_match &a, const terminal_match &b) {
                           return scope_key(a.m_scope) == scope_key(b.m_scope);
                       })) {
            for (size_t i = 0; i < proven.size(); ++i) {
                compare_target(proven[i], m_terminal[i]);
            }
            return;
        }

        // The orders can split the same packets at different boundaries. Compare the target
        // on each intersection before any port range becomes a wildcard or individual ports.
        std::vector<terminal_match> common;
        if (proven.size() * m_terminal.size() > s_max_states) {
            reject("prerouting hook order comparison exceeds scanner limits");
        } else {
            for (const auto &a : proven) {
                for (const auto &b : m_terminal) {
                    auto part = a;
                    if (intersect(part.m_scope, b.m_scope)) {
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

    // Charge one evaluation step and check the number of pending paths. If a limit is
    // exceeded, discard the pending paths and completed regions for this order.
    bool budget()
    {
        if (++m_states <= s_max_states && m_pending.size() < max_rules) {
            return true;
        }
        reject("prerouting expansion exceeds scanner limits");
        m_pending.clear();
        m_terminal.clear();
        return false;
    }

    // Convert one resolved region to source and destination prefixes and wire ports for
    // its listener. Check the full expansion against the entry limit before adding it.
    void emit(const region &r, const rule &owner)
    {
        if (!r.m_excluded_ifaces.empty()) {
            reject("interface complement cannot be represented; left to kernel: " +
                   describe_region(r) + "\n  rule: " + describe_owner(&owner));
            return;
        }
        const bool any_port = r.m_ports.m_lo == 1 && r.m_ports.m_hi == UINT16_MAX;
        const auto src = prefixes(r.m_src), dst = prefixes(r.m_dst);
        const unsigned ports = any_port ? 1U : (r.m_ports.m_hi - r.m_ports.m_lo + 1U);
        const size_t required = src.size() * dst.size() * ports;
        const size_t remaining = s_max_output - m_result.entry_count();
        if (required > remaining) {
            reject("match expansion exceeds scanner limits; left to kernel: " + describe_region(r) +
                   "\n  rule: " + describe_owner(&owner) + "\n  required_entries=" +
                   std::to_string(required) + " remaining_entries=" + std::to_string(remaining) +
                   " limit=" + std::to_string(s_max_output));
            return;
        }
        auto &listener = m_result.listener_for(owner.m_target_ip, owner.m_target_port);
        for (const auto &s : src) {
            for (const auto &d : dst) {
                for (unsigned i = 0; i < ports; ++i) {
                    transparent_bind_plan_entry entry {};
                    entry.m_ifname = r.m_iface.empty() ? "*" : r.m_iface;
                    entry.m_src_network = s.m_network;
                    entry.m_src_prefix = s.m_length;
                    entry.m_dst_network = d.m_network;
                    entry.m_dst_prefix = d.m_length;
                    entry.m_wire_port = any_port ? 0 : static_cast<uint16_t>(r.m_ports.m_lo + i);
                    entry.m_origin = owner.m_location;
                    listener.m_entries.push_back(std::move(entry));
                }
            }
        }
    }

    // Apply the rule action to packets that passed its conditions. Queue the next position
    // if evaluation continues, or record the packets that must stay on the kernel path.
    void route(cursor &at, const rule &r)
    {
        if (r.m_unknown || r.m_verdict == action::unsupported) {
            reject(r.m_location + ": unsupported reachable expression or target");
            record(at.m_scope, nullptr);
            return;
        }
        switch (r.m_verdict) {
        case action::capture:
            at.m_owner = &r;
            if (!r.m_continues) {
                at.m_stack.clear();
            }
            break;
        case action::accept:
            at.m_stack.clear();
            break;
        case action::drop:
            record(at.m_scope, nullptr);
            return;
        case action::jump: {
            auto body = m_all.find(r.m_jump);
            if (body == m_all.end() || body->second.m_base || at.m_stack.size() >= 32 ||
                std::any_of(at.m_stack.begin(), at.m_stack.end(),
                            [&](const frame &f) { return f.m_body == &body->second; })) {
                reject(r.m_location + ": invalid or cyclic chain jump");
                record(at.m_scope, nullptr);
                return;
            }
            at.m_stack.push_back({&body->second, 0});
            break;
        }
        case action::ret:
            if (at.m_stack.size() == 1 && at.m_stack.back().m_body->m_drop) {
                record(at.m_scope, nullptr);
                return;
            }
            at.m_stack.pop_back();
            break;
        default:
            break;
        }
        m_pending.push_back(std::move(at));
    }

    // Advance one pending path through a rule or chain boundary. Packets that miss the
    // rule continue at the next rule. Packets that match follow its action.
    void step(cursor at)
    {
        if (at.m_stack.empty()) {
            if (at.m_hook == m_roots.size()) {
                record(at.m_scope, at.m_owner);
                return;
            }
            at.m_stack.push_back({m_roots[at.m_hook++], 0});
        }
        auto &f = at.m_stack.back();
        if (f.m_pc >= f.m_body->m_rules.size()) {
            if (f.m_body->m_base && f.m_body->m_drop) {
                record(at.m_scope, nullptr);
                return;
            }
            at.m_stack.pop_back();
            m_pending.push_back(std::move(at));
            return;
        }
        const auto &r = f.m_body->m_rules[f.m_pc++];
        if (r.m_skip) {
            m_pending.push_back(std::move(at));
            return;
        }
        std::vector<region> hit {at.m_scope}, miss;
        for (const auto &cond : r.m_matches) {
            std::vector<region> next;
            for (const auto &candidate : hit) {
                split(candidate, cond, next, miss);
            }
            hit.swap(next);
            if (hit.empty()) {
                break;
            }
            if (hit.size() + miss.size() > s_max_output) {
                throw std::length_error(r.m_location +
                                        ": rule predicate expansion exceeds scanner limits");
            }
        }
        for (auto &scope : miss) {
            at.m_scope = std::move(scope);
            m_pending.push_back(at);
        }
        for (auto &scope : hit) {
            cursor matched(at);
            matched.m_scope = std::move(scope);
            route(matched, r);
        }
    }

    // Start with the full IPv4 TCP packet region and an empty chain stack. Follow all
    // pending paths in the current hook order until they finish or the work limit is reached.
    void run_order()
    {
        m_terminal.clear();
        m_states = 0;
        m_pending.emplace_back();
        while (!m_pending.empty() && budget()) {
            auto at = std::move(m_pending.back());
            m_pending.pop_back();
            step(std::move(at));
        }
    }

    static constexpr unsigned s_max_output = 4096;
    static constexpr unsigned s_max_states = 131072;

    // Decoded nftables and legacy chains for this snapshot. The evaluator borrows them to find
    // base chains and jump targets.
    const chains &m_all;

    // Prerouting base chains that can affect IPv4 TCP traffic. The evaluator sorts them by
    // priority and tests the permitted orders for tied priorities.
    std::vector<const chain *> m_roots;

    // Paths that still need evaluation. The evaluator takes one path at a time and appends the
    // paths produced by a rule or chain transition.
    std::vector<cursor> m_pending;

    // Final packet regions for the hook order under evaluation. Comparison also needs regions
    // that stay on the kernel path, since another order might redirect the same packets.
    std::vector<terminal_match> m_terminal;

    // True if prerouting hooks share a priority. Only these snapshots need to compare orders.
    bool m_compare_orders = false;

    // Accumulates diagnostics from every order. The evaluator adds
    // the agreed capture entries after it compares the final regions.
    transparent_bind_plan m_result;

    // Number of evaluation steps charged to this hook order. The evaluator stops expanding
    // paths when it reaches its work limit.
    size_t m_states = 0;
};
} // namespace
transparent_bind_plan compile(const chains &tables)
{
    try {
        return evaluator(tables).run();
    } catch (const std::length_error &error) {
        // The table read succeeded. Stop this evaluation without publishing partial matches.
        transparent_bind_plan plan;
        plan.m_status = transparent_bind_plan_status::unsupported;
        plan.m_diagnostic = error.what();
        return plan;
    }
}
} //namespace transparent_bind_plan_discovery
