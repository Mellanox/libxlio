/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef RING_ALLOCATION_LOGIC_H_
#define RING_ALLOCATION_LOGIC_H_

#include "utils/bullseye.h"
#include "vlogger/vlogger.h"
#include "dev/net_device_table_mgr.h"
#include "util/sys_vars.h"
#include "xlio_extra.h"

#define CANDIDATE_STABILITY_ROUNDS 20
#define RAL_STR_MAX_LENGTH         100

#define MAX_CPU CPU_SETSIZE
#define NO_CPU  -1

class source_t {
public:
    int m_fd;
    ip_address m_ip;
    const void *m_object;

    source_t(int fd)
        : m_fd(fd)
        , m_ip(ip_address::any_addr())
        , m_object(nullptr)
    {
    }
    source_t(const ip_address &ip)
        : m_fd(-1)
        , m_ip(ip)
        , m_object(nullptr)
    {
    }
    source_t(const void *object)
        : m_fd(-1)
        , m_ip(ip_address::any_addr())
        , m_object(object)
    {
    }
    source_t(const source_t &other)
        : m_fd(other.m_fd)
        , m_ip(other.m_ip)
        , m_object(other.m_object)
    {
    }
    source_t &operator=(const source_t &other)
    {
        if (this == &other) {
            return *this;
        }
        m_fd = other.m_fd;
        m_ip = other.m_ip;
        m_object = other.m_object;

        return *this;
    }
    source_t(source_t &&other) noexcept
        : m_fd(std::move(other.m_fd))
        , m_ip(std::move(other.m_ip))
        , m_object(std::move(other.m_object))
    {
        other.m_fd = -1;
        other.m_object = nullptr;
    }
};

/**
 * this class is responsible for the AL (allocation logic).
 * i gets the AL from the socket\environment variable and return
 * a key which represent the resource behind the allocation logic, it can
 * be the cpu witch the thread runs on or the threadID...
 * this key is part of the ring key configured in ring_alloc_logic_attr
 */
class ring_allocation_logic {
protected:
    ring_allocation_logic();
    ring_allocation_logic(int ring_migration_ratio, source_t source,
                          const resource_allocation_key &ring_profile);

    void debug_print_type(const char *type);

public:
    /* careful, you'll lose the previous key !! */
    resource_allocation_key *create_new_key(const ip_address &addr, int suggested_cpu = NO_CPU);

    resource_allocation_key *get_key() { return &m_res_key; }

    bool should_migrate_ring();
    bool is_logic_support_migration()
    {
        return m_ring_migration_ratio > 0 &&
            m_res_key.get_ring_alloc_logic() >= RING_LOGIC_PER_THREAD &&
            m_res_key.get_ring_alloc_logic() < RING_LOGIC_PER_OBJECT;
    }
    uint64_t calc_res_key_by_logic();
    inline ring_logic_t get_alloc_logic_type() { return m_res_key.get_ring_alloc_logic(); }
    inline void disable_migration() { m_ring_migration_ratio = -1; }

    // Keep the current receive ring allocation. A listener pins the rings on which it installed
    // its registrations. A child pins the ring that admitted its SYN. This prevents automatic
    // migration and socket option changes that would move the socket to a different ring.
    void pin_ingress_ring() { m_ring_migration_ratio = m_pinned_ratio; }

    // Return true if the socket must keep this ingress ring when it processes a request
    // to change receive ring allocation.
    bool is_ingress_pinned() const { return m_ring_migration_ratio == m_pinned_ratio; }

    const std::string to_str() const;

private:
    // Private value that marks an ingress ring as fixed. Socket option handling uses it
    // to reject a new receive allocation that would move the socket away from this ring.
    static constexpr int m_pinned_ratio = -2;

    // Controls how often to check for migration. A negative setting disables automatic
    // migration. A socket that must keep its ingress ring sets this field to m_pinned_ratio.
    int m_ring_migration_ratio;
    int m_migration_try_count;
    source_t m_source;
    uint64_t m_migration_candidate;

    // Key used to reserve and release this socket's ring. For a pending child with a policy
    // other than per-IP allocation, the socket copies the listener's key to select its ingress
    // ring.
    resource_allocation_key m_res_key;
};

class ring_allocation_logic_rx : public ring_allocation_logic {
public:
    ring_allocation_logic_rx()
        : ring_allocation_logic()
    {
        debug_print_type("Rx");
    }
    ring_allocation_logic_rx(source_t source, resource_allocation_key &ring_profile)
        : ring_allocation_logic(safe_mce_sys().ring_migration_ratio_rx, std::move(source),
                                ring_profile)
    {
        debug_print_type("Rx");
    }
};

class ring_allocation_logic_tx : public ring_allocation_logic {
public:
    ring_allocation_logic_tx()
        : ring_allocation_logic()
    {
        debug_print_type("Tx");
    }
    ring_allocation_logic_tx(source_t source, resource_allocation_key &ring_profile)
        : ring_allocation_logic(safe_mce_sys().ring_migration_ratio_tx, std::move(source),
                                ring_profile)
    {
        debug_print_type("Tx");
    }
};

class cpu_manager;
extern cpu_manager g_cpu_manager;

class cpu_manager : public lock_mutex {
public:
    cpu_manager();
    void reset();
    int reserve_cpu_for_thread(pthread_t tid, int suggested_cpu = NO_CPU);

private:
    int m_cpu_thread_count[MAX_CPU];
};

#endif /* RING_ALLOCATION_LOGIC_H_ */
