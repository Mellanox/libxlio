/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_TRANSPARENT_BIND_PLAN_POLICY_H
#define XLIO_TRANSPARENT_BIND_PLAN_POLICY_H

#include "transparent_bind_plan_discovery.h"
#include <map>
#include <stdexcept>

namespace transparent_bind_plan_discovery {
constexpr size_t max_rules = 16384;
constexpr size_t max_dump_bytes = 16U << 20;

// Carry a table read or reply validation error to the discovery code. Keep the numeric error
// so the caller can decide whether to retry or report a failure.
struct read_error : std::runtime_error {
    // Error number from a table operation or validation check. Discovery uses it to identify
    // an absent backend, a permission error, or a snapshot that needs a retry.
    int m_code;

    // Include the operation and the system error text in the exception message. Preserve
    // the original error number for the caller.
    read_error(const std::string &where, int ec);
};
void require(bool value, const char *reason);
bool absent(int ec);

// Own the descriptor used for one firewall backend. Its lifetime covers all requests and
// replies for that backend, including any exit caused by an exception.
class table_socket {
public:
    // Interface that opened this socket. All reads and the final close use the same interface
    // so tests can supply kernel replies.
    kernel_table_api &m_api;

    // Descriptor owned by this object. The reader sends table requests through it, and the
    // destructor closes it on success or failure.
    const int m_fd;

    // Open a close-on-exec socket through api with the supplied protocol. Throw read_error
    // with the kernel error number if the socket cannot be opened.
    table_socket(kernel_table_api &api, int domain, int type, int protocol);

    // Close the descriptor through the interface that opened it. This also releases the
    // socket when the table reader throws.
    ~table_socket();

    // Disable copying. Each instance must close its descriptor exactly once.
    table_socket(const table_socket &) = delete;

    // Disable copy assignment to keep both the descriptor and its closing interface with
    // the original owner.
    table_socket &operator=(const table_socket &) = delete;
};

// Identify the packet field for a decoded match. Address and port tests have numeric bounds.
// An interface test uses the ingress interface name.
enum class field { source, destination, port, interface };

// One test in a firewall rule. The evaluator splits the current packet region into the parts
// that pass and fail the test before it applies the next condition.
struct condition {
    // Packet field that the compiler must test. It selects an address interval, a port
    // interval, or an ingress interface name.
    field m_key;

    // m_lo is the first value that satisfies this numeric test before inversion, in host byte
    // order. m_hi is the last such value. The compiler uses both bounds to split a packet region.
    uint32_t m_lo, m_hi;

    // True for a negated test. The compiler exchanges the matching and remaining packet
    // regions before it evaluates the next condition.
    bool m_invert;

    // Exact ingress interface name for an interface test. The compiler compares this name with
    // the interfaces already included or excluded on the current path.
    std::string m_name;
};

// Identify the next step for packets that satisfy a rule. A capture records a listener target.
// Control flow then depends on whether that capture terminates the chain.
enum class action { next, accept, drop, jump, ret, capture, unsupported };

// Store the IPv4 TCP conditions and action of one kernel rule. Both firewall decoders use this
// form so the evaluator can follow jumps and apply the actions in kernel order.
struct rule {
    // Conditions that a packet must satisfy to reach the rule action. The compiler splits the
    // incoming region at each condition in sequence.
    std::vector<condition> m_matches;

    // True when the decoder can exclude all IPv4 TCP traffic from this rule. The evaluator
    // proceeds directly to the next rule.
    bool m_skip = false;

    // True when native nftables selects a TPROXY target and continues through the chain. A
    // terminating capture finishes this hook and proceeds to the next one.
    bool m_continues = false;

    // True when the decoder finds an expression it cannot model. The evaluator withholds the
    // matching region if packets can reach that expression.
    bool m_unknown = false;

    // Action for packets that satisfy all known conditions. The evaluator can advance, branch,
    // return, select a target, or stop processing this region.
    action m_verdict = action::next;

    // Destination chain for a jump. The decoder resolves its identifier so the evaluator can
    // find that chain in the combined tables.
    std::string m_jump;

    // TPROXY listener address in network byte order. The compiler copies it into each bind
    // entry that this rule produces.
    uint32_t m_target_ip = 0;

    // TPROXY listener port in host byte order. The compiler preserves zero so a later listener
    // can match the original wire port.
    uint16_t m_target_port = 0;

    // Chain and rule identifier from the source table. It identifies the rule in diagnostics
    // and records the origin of each resulting bind entry.
    std::string m_location;
};

// Store the decoded rules of a single chain. A prerouting base chain runs at its hook priority.
// A regular chain runs when another chain jumps to it.
struct chain {
    // Decoded firewall rules in kernel order. The evaluator follows this sequence and resumes
    // it after a jump returns.
    std::vector<rule> m_rules;

    // True for a prerouting hook. The evaluator starts at eligible base chains and follows
    // jumps into regular chains.
    bool m_base = false;

    // Signed hook priority from the kernel. The evaluator visits lower values first and checks
    // alternative orders for supported ties.
    int32_t m_priority = 0;

    // True for a base chain whose default policy is DROP. Reaching its end or returning
    // directly from it discards the current region.
    bool m_drop = false;
};
using chains = std::map<std::string, chain>;

void append_address(rule &r, field key, uint32_t address, uint32_t mask, bool inverse);
void xt_match(rule &r, const std::string &name, unsigned revision, const void *data, size_t size);
void xt_tproxy(rule &r, unsigned revision, const void *data, size_t size);
void read_legacy(kernel_table_api &api, chains &out);
int64_t read_nft(kernel_table_api &api, chains *snapshot);
transparent_bind_plan compile(const chains &tables);
} //namespace transparent_bind_plan_discovery
#endif
