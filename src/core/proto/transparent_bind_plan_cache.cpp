/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "transparent_bind_plan_cache.h"
#include "core/config/json_object_handle.h"

#include <arpa/inet.h>
#include <limits.h>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <system_error>
#include <utility>

static void require(bool ok, const char *reason)
{
    if (!ok) {
        throw std::invalid_argument(reason);
    }
}

static void object_size(json_object *object, int size)
{
    require(
        json_object_is_type(object, json_type_object) && json_object_object_length(object) == size,
        "Unexpected object fields");
}

static json_object *field(json_object *object, const char *name, json_type type)
{
    json_object *value = nullptr;
    require(json_object_object_get_ex(object, name, &value) && json_object_is_type(value, type),
            name);
    return value;
}

static std::string string_value(json_object *item)
{
    const char *value = json_object_get_string(item);
    require(value != nullptr, "Expected a string value");
    require(static_cast<int>(strlen(value)) == json_object_get_string_len(item),
            "Embedded NUL in string");
    return value;
}

static uint16_t port_number(json_object *value, int minimum)
{
    require(json_object_is_type(value, json_type_int), "Expected integer port");
    const auto port = json_object_get_int64(value);
    require(port >= minimum && port <= UINT16_MAX, "Port out of range");
    return static_cast<uint16_t>(port);
}

static in_addr_t address(const std::string &text)
{
    in_addr addr = {};
    require(inet_pton(AF_INET, text.c_str(), &addr) == 1, "Expected IPv4 address");
    return addr.s_addr;
}

static void prefix(const std::string &cidr, in_addr_t &network, uint8_t &length)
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

static void read_manual(transparent_bind_plan &plan, const char *path)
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
