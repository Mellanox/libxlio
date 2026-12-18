/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "common/def.h"

#include "mix_base.h"

#include "src/core/sock/sock-app.h"

#if defined(DEFINED_NGINX) || defined(DEFINED_ENVOY)

#include <cstdlib>
#include <set>
#include <thread>
#include <vector>

#include <sys/syscall.h>
#include <unistd.h>

#ifndef HAVE_GETTID
/* glibc < 2.30 has no gettid() wrapper and the suite links no libxlio
 * objects, so provide the syscall fallback the header-inline registry
 * methods call (the product's lives in vlogger.cpp) */
pid_t gettid(void)
{
    return syscall(__NR_gettid);
}
#endif

class app_registry : public mix_base {
protected:
    app_worker_registry m_reg;
};

TEST_F(app_registry, worker_id_unknown_is_minus_one)
{
    EXPECT_EQ(-1, m_reg.worker_id(gettid()));
    EXPECT_EQ(-1, m_reg.listen_fd_owner(42));
    EXPECT_EQ(-1, m_reg.dup_parent_fd(42));
}

TEST_F(app_registry, publish_worker_assigns_then_reuses)
{
    int first = m_reg.publish_worker(10);
    int second = m_reg.publish_worker(11);

    EXPECT_EQ(0, first);
    EXPECT_EQ(first, second);
    EXPECT_EQ(first, m_reg.worker_id(gettid()));
    EXPECT_EQ(gettid(), m_reg.listen_fd_owner(10));
    EXPECT_EQ(gettid(), m_reg.listen_fd_owner(11));
}

TEST_F(app_registry, publish_worker_ids_are_unique_per_thread)
{
    std::set<int> ids;
    int id_a = -1;
    int id_b = -1;

    std::thread ta([&] { id_a = m_reg.publish_worker(20); });
    std::thread tb([&] { id_b = m_reg.publish_worker(21); });
    ta.join();
    tb.join();

    ids.insert(id_a);
    ids.insert(id_b);
    EXPECT_EQ(2U, ids.size());
    EXPECT_TRUE(ids.count(0) && ids.count(1));
}

TEST_F(app_registry, record_and_erase_listen_fd)
{
    m_reg.record_listen_fd(30, 1234);
    EXPECT_EQ(1234, m_reg.listen_fd_owner(30));
    m_reg.erase_listen_fd(30);
    EXPECT_EQ(-1, m_reg.listen_fd_owner(30));
}

TEST_F(app_registry, dup_records_resolve_to_the_original)
{
    m_reg.record_dup(41, 40, /*orig_can_be_parent=*/true);

    EXPECT_EQ(40, m_reg.dup_parent_fd(41));
    EXPECT_EQ(40, m_reg.dup_parent_fd(40));
    EXPECT_EQ(1, m_reg.count_original_listeners());

    m_reg.record_dup(42, 40, /*orig_can_be_parent=*/true);
    EXPECT_EQ(40, m_reg.dup_parent_fd(42));
    EXPECT_EQ(1, m_reg.count_original_listeners());
}

TEST_F(app_registry, non_parent_dup_source_is_not_recorded)
{
    m_reg.record_dup(41, 40, /*orig_can_be_parent=*/false);

    EXPECT_EQ(-1, m_reg.dup_parent_fd(41));
    EXPECT_EQ(-1, m_reg.dup_parent_fd(40));
    EXPECT_EQ(0, m_reg.count_original_listeners());
}

TEST_F(app_registry, failed_dup_is_not_recorded)
{
    m_reg.record_dup(-1, 40, /*orig_can_be_parent=*/true);

    EXPECT_EQ(-1, m_reg.dup_parent_fd(-1));
    EXPECT_EQ(-1, m_reg.dup_parent_fd(40));
    EXPECT_EQ(0, m_reg.count_original_listeners());
}

TEST_F(app_registry, original_count_tracks_recorded_sources_only)
{
    m_reg.record_dup(51, 50, /*orig_can_be_parent=*/false);
    m_reg.record_dup(41, 40, /*orig_can_be_parent=*/true);

    EXPECT_EQ(1, m_reg.count_original_listeners());
}

TEST_F(app_registry, erase_dup_fd_drops_only_the_given_fd)
{
    m_reg.record_dup(41, 40, /*orig_can_be_parent=*/true);

    m_reg.erase_dup_fd(41);
    EXPECT_EQ(-1, m_reg.dup_parent_fd(41));
    EXPECT_EQ(40, m_reg.dup_parent_fd(40));
    EXPECT_EQ(1, m_reg.count_original_listeners());

    m_reg.erase_dup_fd(40);
    EXPECT_EQ(-1, m_reg.dup_parent_fd(40));
    EXPECT_EQ(0, m_reg.count_original_listeners());
}

TEST_F(app_registry, erase_worker_drops_fd_and_thread_mappings)
{
    int id = m_reg.publish_worker(50);
    EXPECT_EQ(id, m_reg.worker_id(gettid()));

    m_reg.erase_worker(50, gettid());
    EXPECT_EQ(-1, m_reg.listen_fd_owner(50));
    EXPECT_EQ(-1, m_reg.worker_id(gettid()));
}

/* Fork n children with a known pid each (pid = id + first_pid) */
static void reserve_and_bind(app_worker_registry &reg, int workers, int n, pid_t first_pid)
{
    for (int i = 0; i < n; i++) {
        int id = reg.reserve_worker_id(workers);
        ASSERT_EQ(i, id);
        reg.bind_worker_pid(id, first_pid + i);
    }
}

TEST_F(app_registry, reserve_gives_ids_in_order_up_to_workers_num)
{
    const int workers = 4;

    reserve_and_bind(m_reg, workers, workers, 1000);
    /* ids 0..N-1 only: no id N, no id of a live worker */
    EXPECT_EQ(-1, m_reg.reserve_worker_id(workers));
    EXPECT_EQ(-1, m_reg.reserve_worker_id(workers));
}

TEST_F(app_registry, release_of_a_known_pid_returns_its_id)
{
    const int workers = 4;

    reserve_and_bind(m_reg, workers, workers, 1000);
    EXPECT_EQ(2, m_reg.release_worker_pid(1002));
    /* The respawned worker gets the id of the terminated worker */
    EXPECT_EQ(2, m_reg.reserve_worker_id(workers));
    EXPECT_EQ(-1, m_reg.reserve_worker_id(workers));
}

TEST_F(app_registry, release_of_an_unknown_pid_changes_nothing)
{
    const int workers = 4;

    /* waitpid() in the master reaps also children that are not workers, and
     * the master itself is not a worker */
    EXPECT_EQ(-1, m_reg.release_worker_pid(getpid()));
    EXPECT_EQ(-1, m_reg.release_worker_pid(0));
    EXPECT_EQ(-1, m_reg.release_worker_pid(-1));

    reserve_and_bind(m_reg, workers, workers, 1000);
    EXPECT_EQ(-1, m_reg.release_worker_pid(999));
    EXPECT_EQ(-1, m_reg.release_worker_pid(getpid()));
    EXPECT_EQ(-1, m_reg.reserve_worker_id(workers));

    /* A second release of the same pid frees nothing */
    EXPECT_EQ(1, m_reg.release_worker_pid(1001));
    EXPECT_EQ(-1, m_reg.release_worker_pid(1001));
    EXPECT_EQ(1, m_reg.reserve_worker_id(workers));
    EXPECT_EQ(-1, m_reg.reserve_worker_id(workers));
}

TEST_F(app_registry, two_releases_give_back_the_two_ids_only)
{
    const int workers = 4;

    reserve_and_bind(m_reg, workers, workers, 1000);
    EXPECT_EQ(3, m_reg.release_worker_pid(1003));
    EXPECT_EQ(2, m_reg.release_worker_pid(1002));

    std::set<int> ids;
    int id = m_reg.reserve_worker_id(workers);
    m_reg.bind_worker_pid(id, 2000);
    ids.insert(id);
    id = m_reg.reserve_worker_id(workers);
    m_reg.bind_worker_pid(id, 2001);
    ids.insert(id);

    EXPECT_EQ((std::set<int> {2, 3}), ids);
    EXPECT_EQ(-1, m_reg.reserve_worker_id(workers));
}

TEST_F(app_registry, reserved_id_is_not_given_twice)
{
    const int workers = 2;

    /* Between reserve and bind the id belongs to the fork in progress */
    EXPECT_EQ(0, m_reg.reserve_worker_id(workers));
    EXPECT_EQ(1, m_reg.reserve_worker_id(workers));
    EXPECT_EQ(-1, m_reg.reserve_worker_id(workers));
}

TEST_F(app_registry, cancel_frees_a_reserved_id_only)
{
    const int workers = 2;

    reserve_and_bind(m_reg, workers, 1, 1000);
    EXPECT_EQ(1, m_reg.reserve_worker_id(workers));
    /* fork() failed */
    m_reg.cancel_worker_id(1);
    EXPECT_EQ(1, m_reg.reserve_worker_id(workers));
    m_reg.bind_worker_pid(1, 1001);

    /* A bound id stays with its pid */
    m_reg.cancel_worker_id(0);
    m_reg.cancel_worker_id(-1);
    m_reg.cancel_worker_id(workers);
    EXPECT_EQ(-1, m_reg.reserve_worker_id(workers));
    EXPECT_EQ(0, m_reg.release_worker_pid(1000));
}

TEST_F(app_registry, kill_cycles_keep_the_ids_a_permutation)
{
    const int workers = 3;
    const int cycles = 1000;
    std::vector<pid_t> pid_of(workers);
    pid_t next_pid = 1000;
    unsigned int seed = 5517538U;

    for (int i = 0; i < workers; i++) {
        int id = m_reg.reserve_worker_id(workers);
        ASSERT_EQ(i, id);
        pid_of[id] = next_pid++;
        m_reg.bind_worker_pid(id, pid_of[id]);
    }

    for (int c = 0; c < cycles; c++) {
        /* Terminate 1..N workers, then respawn the same number */
        int kills = 1 + rand_r(&seed) % workers;
        std::set<int> killed;
        while (static_cast<int>(killed.size()) < kills) {
            killed.insert(rand_r(&seed) % workers);
        }
        for (int id : killed) {
            ASSERT_EQ(id, m_reg.release_worker_pid(pid_of[id]));
            pid_of[id] = 0;
        }
        /* A reaped child that is not a worker */
        ASSERT_EQ(-1, m_reg.release_worker_pid(next_pid++));

        std::set<int> respawned;
        for (int k = 0; k < kills; k++) {
            int id = m_reg.reserve_worker_id(workers);
            ASSERT_GE(id, 0);
            ASSERT_LT(id, workers);
            ASSERT_EQ(0, pid_of[id]) << "id " << id << " of a live worker";
            pid_of[id] = next_pid++;
            m_reg.bind_worker_pid(id, pid_of[id]);
            respawned.insert(id);
        }
        ASSERT_EQ(killed, respawned);
        ASSERT_EQ(-1, m_reg.reserve_worker_id(workers));
    }
}

TEST_F(app_registry, worker_ids_do_not_touch_the_thread_map)
{
    reserve_and_bind(m_reg, 2, 2, 1000);

    /* The master stays the master, a child pid is not a thread of it */
    EXPECT_EQ(-1, m_reg.worker_id(gettid()));
    EXPECT_EQ(-1, m_reg.worker_id(1000));

    m_reg.publish_thread_worker(777, 1);
    EXPECT_EQ(-1, m_reg.release_worker_pid(777));
    EXPECT_EQ(1, m_reg.worker_id(777));
}

TEST_F(app_registry, concurrent_ops_stay_consistent)
{
    const int threads = 4;
    const int iters = 5000;
    std::vector<std::thread> workers;

    for (int t = 0; t < threads; t++) {
        workers.emplace_back([&, t] {
            for (int i = 0; i < iters; i++) {
                int fd = t * iters + i;
                m_reg.record_listen_fd(fd, t + 1);
                m_reg.publish_thread_worker(t + 1, t);
                (void)m_reg.worker_id(t + 1);
                (void)m_reg.listen_fd_owner(fd);
                m_reg.erase_listen_fd(fd);
            }
        });
    }
    for (auto &w : workers) {
        w.join();
    }

    for (int t = 0; t < threads; t++) {
        EXPECT_EQ(t, m_reg.worker_id(t + 1));
        EXPECT_EQ(-1, m_reg.listen_fd_owner(t * iters));
    }
}

#endif /* DEFINED_NGINX || DEFINED_ENVOY */
