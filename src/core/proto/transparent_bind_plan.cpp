/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "transparent_bind_plan.h"
#include "core/config/json_object_handle.h"
#include "core/util/vtypes.h"

#include <arpa/inet.h>
#include <net/if.h>
#include <cstdio>
#include <map>
#include <new>
#include <stdexcept>

static bool valid_interface(const std::string &name)
{
    return !name.empty() && name.size() < IFNAMSIZ &&
        (name == "*" ||
         (name != "." && name != ".." &&
          name.find_first_of("*/: \t\r\n\v\f") == std::string::npos &&
          name.find('\0') == std::string::npos));
}

// The parent takes ownership on success. Free the unattached value if insertion fails.
static json_object *append_json(json_object *parent, const char *key, json_object *value)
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

static std::string ipv4_text(in_addr_t address)
{
    char text[INET_ADDRSTRLEN];
    std::snprintf(text, sizeof(text), "%d.%d.%d.%d", NIPQUAD(address));
    return text;
}

static std::string endpoint(in_addr_t ip, uint16_t port)
{
    return ipv4_text(ip) + ":" + (port ? std::to_string(port) : "preserve-wire-port");
}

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
    if (entry_count() > 4096U) {
        throw std::invalid_argument("Transparent bind plan exceeds 4096 entries");
    }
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
