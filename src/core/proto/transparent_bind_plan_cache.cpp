/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "transparent_bind_plan_cache.h"
#include "core/config/json_object_handle.h"
#include "core/util/vtypes.h"

#include <algorithm>
#include <arpa/inet.h>
#include <net/if.h>
#include <limits.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <map>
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

uint16_t port_number(json_object *value, int minimum)
{
    require(json_object_is_type(value, json_type_int), "Expected integer port");
    const auto port = json_object_get_int64(value);
    require(port >= minimum && port <= UINT16_MAX, "Port out of range");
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
    // Keep the host bits so that validate() can reject an invalid subnet.
    network = address(cidr.substr(0, slash));
}

void read_manual(transparent_bind_plan &plan, const char *path)
{
    require(path[0] == '/' && strlen(path) < PATH_MAX,
            "Expected absolute transparent bind plan path");
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::ios_base::failure("Cannot open transparent bind plan",
                                     std::error_code(errno, std::generic_category()));
    }
    // Allow a compact export of all 4096 entries, even if each listener owns only one
    // entry and JSON must escape every byte of a maximum-length interface name.
    constexpr size_t max_bytes = 2U * 1024U * 1024U;
    std::vector<char> bytes(max_bytes + 1);
    input.read(bytes.data(), bytes.size());
    auto size = input.gcount();
    if (input.bad()) {
        throw std::ios_base::failure("Cannot read transparent bind plan");
    }
    require(size > 0 && size <= static_cast<decltype(size)>(max_bytes),
            "Empty or oversized transparent bind plan");
    require(memchr(bytes.data(), 0, size) == nullptr, "Embedded NUL in transparent bind plan");
    std::unique_ptr<json_tokener, decltype(&json_tokener_free)> tok(json_tokener_new(),
                                                                    json_tokener_free);
    if (!tok) {
        throw std::bad_alloc();
    }
    json_tokener_set_flags(tok.get(), JSON_TOKENER_STRICT);
    json_object_handle root(json_tokener_parse_ex(tok.get(), bytes.data(), size));
    require(root && json_tokener_get_error(tok.get()) == json_tokener_success,
            "Invalid transparent bind plan JSON");
    object_size(root.get(), 2);
    require(json_object_get_int64(field(root.get(), "version", json_type_int)) == 1,
            "Unsupported transparent bind plan version");
    auto *listeners = field(root.get(), "listeners", json_type_array);
    for (size_t i = 0; i < json_object_array_length(listeners); ++i) {
        auto *listener = json_object_array_get_idx(listeners, i);
        object_size(listener, 3);
        plan.m_listeners.emplace_back();
        auto &target = plan.m_listeners.back();
        target.m_target_ip =
            address(string_value(field(listener, "bind_address", json_type_string)));
        target.m_target_port = port_number(field(listener, "listen_port", json_type_int), 0);
        auto *entries = field(listener, "entries", json_type_array);
        for (size_t j = 0; j < json_object_array_length(entries); ++j) {
            transparent_bind_plan_entry entry;
            auto *item = json_object_array_get_idx(entries, j);
            object_size(item, 4);
            entry.m_ifname = string_value(field(item, "interface", json_type_string));
            auto *wire_port = json_object_object_get(item, "wire_port");
            if (json_object_is_type(wire_port, json_type_string)) {
                require(string_value(wire_port) == "any", "Invalid wildcard port");
                entry.m_wire_port = 0;
            } else {
                entry.m_wire_port = port_number(wire_port, 1);
            }
            prefix(string_value(field(item, "source", json_type_string)), entry.m_src_network,
                   entry.m_src_prefix);
            prefix(string_value(field(item, "destination", json_type_string)), entry.m_dst_network,
                   entry.m_dst_prefix);
            entry.m_origin =
                "listeners[" + std::to_string(i) + "].entries[" + std::to_string(j) + "]";
            target.m_entries.push_back(std::move(entry));
        }
    }
}
bool valid_interface(const std::string &name)
{
    return !name.empty() && name.size() < IFNAMSIZ &&
        (name == "*" ||
         (name != "." && name != ".." &&
          name.find_first_of("*/: \t\r\n\v\f") == std::string::npos &&
          name.find('\0') == std::string::npos));
}

// The parent takes ownership on success. Free the unattached value if insertion fails.
json_object *append_json(json_object *parent, const char *key, json_object *value)
{
    if (!value) {
        throw std::bad_alloc();
    }
    const int rc =
        key ? json_object_object_add(parent, key, value) : json_object_array_add(parent, value);
    if (rc < 0) {
        json_object_put(value);
        throw std::bad_alloc();
    }
    return value;
}

std::string ipv4_text(in_addr_t address)
{
    char text[INET_ADDRSTRLEN];
    std::snprintf(text, sizeof(text), "%d.%d.%d.%d", NIPQUAD(address));
    return text;
}

std::string endpoint(in_addr_t ip, uint16_t port)
{
    return ipv4_text(ip) + ":" + (port ? std::to_string(port) : "preserve-wire-port");
}

} //namespace

std::string transparent_bind_plan::to_json() const
{
    json_object_handle root(json_object_new_object());
    if (!root) {
        throw std::bad_alloc();
    }
    append_json(root.get(), "version", json_object_new_int(1));
    auto *listeners = append_json(root.get(), "listeners", json_object_new_array());
    for (const auto &listener : m_listeners) {
        auto *target = append_json(listeners, nullptr, json_object_new_object());
        append_json(target, "bind_address",
                    json_object_new_string(ipv4_text(listener.m_target_ip).c_str()));
        append_json(target, "listen_port", json_object_new_int(listener.m_target_port));
        auto *entries = append_json(target, "entries", json_object_new_array());
        for (const auto &entry : listener.m_entries) {
            auto *item = append_json(entries, nullptr, json_object_new_object());
            append_json(item, "interface", json_object_new_string(entry.m_ifname.c_str()));
            append_json(item, "wire_port",
                        entry.m_wire_port ? json_object_new_int(entry.m_wire_port)
                                          : json_object_new_string("any"));
            const auto source =
                ipv4_text(entry.m_src_network) + "/" + std::to_string(entry.m_src_prefix);
            const auto destination =
                ipv4_text(entry.m_dst_network) + "/" + std::to_string(entry.m_dst_prefix);
            append_json(item, "source", json_object_new_string(source.c_str()));
            append_json(item, "destination", json_object_new_string(destination.c_str()));
        }
    }
    const char *document = json_object_to_json_string_ext(root.get(), JSON_C_TO_STRING_PLAIN);
    if (!document) {
        throw std::bad_alloc();
    }
    return document;
}

size_t transparent_bind_plan::entry_count() const
{
    size_t count = 0;
    for (const auto &listener : m_listeners) {
        count += listener.m_entries.size();
    }
    return count;
}

transparent_bind_plan_listener &transparent_bind_plan::listener_for(in_addr_t target_ip,
                                                                    uint16_t target_port)
{
    for (auto &listener : m_listeners) {
        if (listener.m_target_ip == target_ip && listener.m_target_port == target_port) {
            return listener;
        }
    }
    m_listeners.push_back({target_ip, target_port, {}});
    return m_listeners.back();
}

void transparent_bind_plan::validate() const
{
    require(entry_count() <= 4096U, "Transparent bind plan exceeds 4096 entries");
    // Compare one representative address per listen port. Two concrete addresses can share
    // a port. A wildcard address and a concrete address on that port are ambiguous.
    std::map<uint16_t, std::pair<in_addr_t, std::string>> listeners;
    auto check_listener = [&](in_addr_t ip, uint16_t port, const std::string &origin) {
        auto compare = [&](const decltype(listeners)::value_type &other) {
            if ((other.second.first == INADDR_ANY) != (ip == INADDR_ANY)) {
                throw std::invalid_argument(
                    "Wildcard and concrete listeners share a listen port: " + other.second.second +
                    " " + endpoint(other.second.first, other.first) + " and " + origin + " " +
                    endpoint(ip, port));
            }
        };
        // A port-preserving all-port entry can select a listener on any port.
        if (!port) {
            for (const auto &other : listeners) {
                compare(other);
            }
        } else {
            auto any_port = listeners.find(0);
            if (any_port != listeners.end()) {
                compare(*any_port);
            }
        }
        auto pos = listeners.emplace(port, std::make_pair(ip, origin));
        if (!pos.second) {
            compare(*pos.first);
        }
    };
    std::map<std::pair<in_addr_t, uint16_t>, size_t> declarations;
    for (size_t i = 0; i < m_listeners.size(); ++i) {
        const auto &listener = m_listeners[i];
        const auto key = std::make_pair(listener.m_target_ip, listener.m_target_port);
        const auto origin = "listeners[" + std::to_string(i) + "]";
        auto pos = declarations.emplace(key, i);
        if (!pos.second) {
            throw std::invalid_argument("Duplicate listener " + endpoint(key.first, key.second) +
                                        " at listeners[" + std::to_string(pos.first->second) +
                                        "] and " + origin);
        }
        if (listener.m_entries.empty()) {
            check_listener(key.first, key.second, origin);
        }
    }
    auto valid_network = [](in_addr_t network, uint8_t prefix) {
        if (prefix > 32) {
            return false;
        }
        const uint32_t mask = prefix ? UINT32_MAX << (32 - prefix) : 0;
        return (ntohl(network) & ~mask) == 0;
    };
    for (auto current = m_listeners.begin(); current != m_listeners.end(); ++current) {
        const auto &listener = *current;
        for (const auto &entry : listener.m_entries) {
            if (!valid_interface(entry.m_ifname)) {
                throw std::invalid_argument(entry.m_origin + ": invalid interface '" +
                                            entry.m_ifname + "'");
            }
            if (!valid_network(entry.m_src_network, entry.m_src_prefix)) {
                throw std::invalid_argument(entry.m_origin + ".source: invalid subnet " +
                                            ipv4_text(entry.m_src_network) + "/" +
                                            std::to_string(entry.m_src_prefix));
            }
            if (!valid_network(entry.m_dst_network, entry.m_dst_prefix)) {
                throw std::invalid_argument(entry.m_origin + ".destination: invalid subnet " +
                                            ipv4_text(entry.m_dst_network) + "/" +
                                            std::to_string(entry.m_dst_prefix));
            }
            const uint16_t port =
                listener.m_target_port ? listener.m_target_port : entry.m_wire_port;
            check_listener(listener.m_target_ip, port, entry.m_origin);
            // Entries in this record all select the same endpoint. Compare each entry
            // with the entries of earlier listeners to detect conflicting owners.
            for (auto previous = m_listeners.begin(); previous != current; ++previous) {
                for (const auto &prior : previous->m_entries) {
                    const bool preserve_all = !entry.m_wire_port && !listener.m_target_port;
                    const bool prior_preserves_all = !prior.m_wire_port && !previous->m_target_port;
                    if (entry.m_wire_port != prior.m_wire_port && !preserve_all &&
                        !prior_preserves_all) {
                        continue;
                    }
                    // A port-preserving catch-all produces a fixed rule for each listener's bound
                    // port. Compare the two listener endpoints at the wire port they have in
                    // common.
                    const uint16_t wire = entry.m_wire_port ? entry.m_wire_port : prior.m_wire_port;
                    const uint16_t target = listener.m_target_port ? listener.m_target_port : wire;
                    const uint16_t prior_target =
                        previous->m_target_port ? previous->m_target_port : wire;
                    if ((entry.m_ifname == prior.m_ifname || entry.m_ifname == "*" ||
                         prior.m_ifname == "*") &&
                        (listener.m_target_ip != previous->m_target_ip || target != prior_target)) {
                        throw std::invalid_argument(
                            "Conflicting wire port " + (wire ? std::to_string(wire) : "any") +
                            ": " + prior.m_origin + " interface=" + prior.m_ifname +
                            " listener=" + endpoint(previous->m_target_ip, prior_target) + " and " +
                            entry.m_origin + " interface=" + entry.m_ifname +
                            " listener=" + endpoint(listener.m_target_ip, target));
                    }
                }
            }
        }
    }
}

const char *transparent_bind_plan_status_name(transparent_bind_plan_status status)
{
    switch (status) {
    case transparent_bind_plan_status::complete:
        return "complete";
    case transparent_bind_plan_status::denied:
        return "denied";
    case transparent_bind_plan_status::unsupported:
        return "unsupported";
    case transparent_bind_plan_status::failed:
        return "failed";
    }
    return "unknown";
}

transparent_bind_plan_cache::transparent_bind_plan_cache(bool enabled, const char *manual_file)
    : m_source(enabled ? transparent_bind_plan_source::automatic
                       : transparent_bind_plan_source::disabled)
{
    if (!enabled || !*manual_file) {
        return;
    }
    m_source = transparent_bind_plan_source::manual;
    m_plan.m_manual = true;
    try {
        read_manual(m_plan, manual_file);
        m_plan.validate();
    } catch (const std::ios_base::failure &err) {
        m_source = transparent_bind_plan_source::unreadable_file;
        m_plan.m_diagnostic = err.what();
        m_plan.m_listeners.clear();
        m_plan.m_status = transparent_bind_plan_status::failed;
    }
    m_ready.store(true, std::memory_order_release);
}

const transparent_bind_plan *transparent_bind_plan_cache::get_plan(
    const std::function<transparent_bind_plan()> &scan,
    void (*report)(const transparent_bind_plan &))
{
    if (m_source == transparent_bind_plan_source::automatic) {
        std::call_once(m_scan_once, [&] {
            bool scan_completed = false;
            try {
                m_plan = scan();
                scan_completed = true;
                m_plan.validate();
            } catch (const std::bad_alloc &) {
                m_plan = {};
                m_plan.m_scan_error = ENOMEM;
                m_plan.m_status = transparent_bind_plan_status::failed;
            } catch (const std::exception &err) {
                m_plan.m_scan_error = scan_completed ? 0 : EIO;
                m_plan.m_listeners.clear();
                m_plan.m_status = transparent_bind_plan_status::failed;
                if (!m_plan.m_diagnostic.empty()) {
                    m_plan.m_diagnostic += "\n";
                }
                m_plan.m_diagnostic += err.what();
            }
            if (report) {
                report(m_plan);
            }
            m_ready.store(true, std::memory_order_release);
        });
    }
    return snapshot();
}

bool transparent_bind_plan::match_wire_port(const transparent_bind_plan_listener &listener,
                                            const transparent_bind_plan_entry &entry,
                                            in_addr_t bound_ip, uint16_t bound_port,
                                            uint16_t &wire_port) const
{
    // An omitted TPROXY target IP selects only the wildcard listener. A concrete target
    // can reach either a wildcard socket or a socket bound to that address.
    if (listener.m_target_ip != bound_ip && bound_ip != INADDR_ANY) {
        return false;
    }
    if (listener.m_target_port) {
        wire_port = entry.m_wire_port;
        return listener.m_target_port == bound_port;
    }
    wire_port = bound_port;
    return !entry.m_wire_port || entry.m_wire_port == bound_port;
}
