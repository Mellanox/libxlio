/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "tcp_bind_plan_cache.h"
#include "core/config/json_object_handle.h"

#include <algorithm>
#include <arpa/inet.h>
#include <net/if.h>
#include <limits.h>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <memory>
#include <set>
#include <stdexcept>

namespace {
void require(bool ok, const char *reason)
{
    if (!ok) {
        throw std::invalid_argument(reason);
    }
}

void object_size(json_object *object, int size)
{
    require(
        json_object_is_type(object, json_type_object) && json_object_object_length(object) == size,
        "Unexpected object fields");
}

json_object *field(json_object *object, const char *name, json_type type)
{
    json_object *value = nullptr;
    require(json_object_object_get_ex(object, name, &value) && json_object_is_type(value, type),
            name);
    return value;
}

std::string string_value(json_object *item)
{
    const char *value = json_object_get_string(item);
    require(value != nullptr, "Expected a string value");
    require(static_cast<int>(strlen(value)) == json_object_get_string_len(item),
            "Embedded NUL in string");
    return value;
}

uint16_t port_number(json_object *value)
{
    require(json_object_is_type(value, json_type_int), "Expected integer port");
    const auto port = json_object_get_int64(value);
    require(port > 0 && port <= UINT16_MAX, "Port out of range");
    return static_cast<uint16_t>(port);
}

in_addr_t address(const std::string &text)
{
    in_addr addr = {};
    require(inet_pton(AF_INET, text.c_str(), &addr) == 1, "Expected IPv4 address");
    return addr.s_addr;
}

void prefix(const std::string &cidr, in_addr_t &network, uint8_t &length)
{
    auto slash = cidr.find('/');
    require(slash != std::string::npos && slash + 1 < cidr.size(), "Expected IPv4 CIDR");
    auto bits = cidr.substr(slash + 1);
    require(bits.size() <= 2 && bits.find_first_not_of("0123456789") == std::string::npos,
            "Invalid IPv4 prefix length");
    length = static_cast<uint8_t>(std::stoi(bits));
    require(length <= 32, "Invalid IPv4 prefix length");
    network = address(cidr.substr(0, slash)) & htonl(length ? UINT32_MAX << (32 - length) : 0);
}

void read_manual(tcp_bind_plan &plan, const char *path)
{
    require(path[0] == '/' && strlen(path) < PATH_MAX, "Expected absolute bind plan path");
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::ios_base::failure("Cannot open bind plan",
                                     std::error_code(errno, std::generic_category()));
    }
    constexpr size_t max_bytes = 1024U * 1024U;
    std::vector<char> bytes(max_bytes + 1);
    input.read(bytes.data(), bytes.size());
    auto size = input.gcount();
    require(!input.bad() && size > 0 && size <= static_cast<decltype(size)>(max_bytes),
            "Empty, oversized or unreadable bind plan");
    require(memchr(bytes.data(), 0, size) == nullptr, "Embedded NUL in bind plan");
    std::unique_ptr<json_tokener, decltype(&json_tokener_free)> tok(json_tokener_new(),
                                                                    json_tokener_free);
    if (!tok) {
        throw std::bad_alloc();
    }
    json_tokener_set_flags(tok.get(), JSON_TOKENER_STRICT);
    json_object_handle root(json_tokener_parse_ex(tok.get(), bytes.data(), size));
    require(root && json_tokener_get_error(tok.get()) == json_tokener_success,
            "Invalid bind plan JSON");
    object_size(root.get(), 2);
    require(json_object_get_int64(field(root.get(), "version", json_type_int)) == 1,
            "Unsupported bind plan version");
    auto *listeners = field(root.get(), "listeners", json_type_array);
    std::set<std::pair<in_addr_t, uint16_t>> owners;
    for (size_t i = 0; i < json_object_array_length(listeners); ++i) {
        auto *listener = json_object_array_get_idx(listeners, i);
        object_size(listener, 3);
        tcp_bind_entry entry;
        entry.target_ip = address(string_value(field(listener, "bind_address", json_type_string)));
        entry.target_port = port_number(field(listener, "listen_port", json_type_int));
        require(owners.emplace(entry.target_ip, entry.target_port).second, "Duplicate listener");
        auto *entries = field(listener, "entries", json_type_array);
        for (size_t j = 0; j < json_object_array_length(entries); ++j) {
            auto *item = json_object_array_get_idx(entries, j);
            object_size(item, 4);
            entry.ifname = string_value(field(item, "interface", json_type_string));
            require(!entry.ifname.empty() && entry.ifname.size() < IFNAMSIZ &&
                        (entry.ifname == "*" ||
                         (entry.ifname != "." && entry.ifname != ".." &&
                          entry.ifname.find_first_of("*/: \t\r\n\v\f") == std::string::npos)),
                    "Invalid interface");
            auto *wire_port = json_object_object_get(item, "wire_port");
            if (json_object_is_type(wire_port, json_type_string)) {
                require(string_value(wire_port) == "any", "Invalid wildcard port");
                entry.wire_port = 0;
            } else {
                entry.wire_port = port_number(wire_port);
            }
            prefix(string_value(field(item, "source", json_type_string)), entry.src_network,
                   entry.src_prefix);
            prefix(string_value(field(item, "destination", json_type_string)), entry.dst_network,
                   entry.dst_prefix);
            entry.origin =
                "listeners[" + std::to_string(i) + "].entries[" + std::to_string(j) + "]";
            require(plan.entries.size() < 4096U, "Too many bind plan entries");
            for (const auto &other : plan.entries) {
                if (other.wire_port == entry.wire_port &&
                    (other.ifname == entry.ifname || other.ifname == "*" || entry.ifname == "*")) {
                    require(other.target_ip == entry.target_ip &&
                                other.target_port == entry.target_port,
                            "Conflicting listener owners");
                }
            }
            plan.entries.push_back(entry);
        }
    }
}
} //namespace

const char *tcp_bind_status_name(tcp_bind_status status)
{
    switch (status) {
    case tcp_bind_status::complete:
        return "complete";
    case tcp_bind_status::denied:
        return "denied";
    case tcp_bind_status::unsupported:
        return "unsupported";
    case tcp_bind_status::failed:
        return "failed";
    }
    return "unknown";
}

tcp_bind_plan_cache::tcp_bind_plan_cache(bool enabled, const char *manual_file)
    : m_source(enabled ? tcp_bind_source::automatic : tcp_bind_source::disabled)
{
    if (!enabled || !*manual_file) {
        return;
    }
    m_source = tcp_bind_source::manual;
    m_plan.manual = true;
    try {
        read_manual(m_plan, manual_file);
    } catch (const std::ios_base::failure &err) {
        m_source = tcp_bind_source::unreadable_file;
        m_plan.diagnostic = err.what();
    } catch (const std::exception &err) {
        m_source = tcp_bind_source::invalid_file;
        m_plan.diagnostic = err.what();
    }
    if (m_source != tcp_bind_source::manual) {
        m_plan.entries.clear();
        m_plan.status = tcp_bind_status::failed;
    }
    m_published.store(&m_plan, std::memory_order_release);
}

const tcp_bind_plan *tcp_bind_plan_cache::get(const std::function<tcp_bind_plan()> &scan)
{
    if (m_source == tcp_bind_source::automatic) {
        std::call_once(m_scan_once, [&] {
            try {
                m_plan = scan();
            } catch (const std::exception &err) {
                m_plan.status = tcp_bind_status::failed;
                m_plan.diagnostic = err.what();
            }
            m_published.store(&m_plan, std::memory_order_release);
        });
    }
    return snapshot();
}

bool tcp_bind_fallback_allowed(const tcp_bind_plan &plan, const std::string &ifname, uint16_t port)
{
    if (plan.manual ||
        (plan.status != tcp_bind_status::complete && plan.status != tcp_bind_status::denied)) {
        return false;
    }
    for (const auto &entry : plan.entries) {
        if ((entry.ifname == "*" || entry.ifname == ifname) &&
            (!entry.wire_port || entry.wire_port == port)) {
            return false;
        }
    }
    for (const auto &drop : plan.drops) {
        if (drop.first_port <= port && port <= drop.last_port &&
            (drop.ifname == "*" || drop.ifname == ifname) &&
            std::find(drop.excluded_interfaces.begin(), drop.excluded_interfaces.end(), ifname) ==
                drop.excluded_interfaces.end()) {
            return false;
        }
    }
    return true;
}

bool tcp_bind_wire_port(const tcp_bind_entry &entry, const tcp_bind_plan &plan, in_addr_t bound_ip,
                        uint16_t bound_port, uint16_t &wire_port)
{
    // An omitted TPROXY target IP selects only the wildcard listener. A concrete target
    // can reach a wildcard socket unless the manual file requires an exact bind key.
    if (entry.target_ip != bound_ip && (plan.manual || bound_ip != INADDR_ANY)) {
        return false;
    }
    if (entry.target_port) {
        wire_port = entry.wire_port;
        return entry.target_port == bound_port;
    }
    wire_port = bound_port;
    return !entry.wire_port || entry.wire_port == bound_port;
}
