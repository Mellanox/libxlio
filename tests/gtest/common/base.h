/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef TESTS_GTEST_COMMON_BASE_H_
#define TESTS_GTEST_COMMON_BASE_H_

#include <functional>

#include "src/core/util/sock_addr.h"

#define DO_WHILE0(x)                                                                               \
    do {                                                                                           \
        x                                                                                          \
    } while (0)

#define EXPECT_LE_ERRNO(val1, val2)                                                                \
    DO_WHILE0(EXPECT_LE((val1), (val2));                                                           \
              if (val1 > val2) { log_trace("Failed. errno = %d\n", errno); })

#define EXPECT_EQ_ERRNO(val1, val2)                                                                \
    DO_WHILE0(EXPECT_EQ((val1), (val2));                                                           \
              if (val1 != val2) { log_trace("Failed. errno = %d\n", errno); })

#define EXPECT_EQ_MAPPED_IPV4(addr6, sin_addr)                                                     \
    DO_WHILE0(EXPECT_EQ(AF_INET6, (addr6).sin6_family);                                            \
              const in_addr_t *addrp = reinterpret_cast<const in_addr_t *>(&(addr6).sin6_addr);    \
              EXPECT_EQ(0U, addrp[0]); EXPECT_EQ(0U, addrp[1]);                                    \
              EXPECT_EQ(0xFFFFU, ntohl(addrp[2])); EXPECT_EQ(sin_addr, addrp[3]);)

#define EXPECT_EQ_IPV6(addr6_1, addr6_2)                                                           \
    DO_WHILE0(EXPECT_EQ((addr6_1).sin6_family, (addr6_2).sin6_family);                             \
              const uint64_t *addrp1 = reinterpret_cast<const uint64_t *>(&(addr6_1).sin6_addr);   \
              const uint64_t *addrp2 = reinterpret_cast<const uint64_t *>(&(addr6_2).sin6_addr);   \
              EXPECT_EQ(addrp1[0], addrp2[0]); EXPECT_EQ(addrp1[1], addrp2[1]);)

#define SOCK_STR(x) sockaddr2str(reinterpret_cast<const sockaddr *>(&x), sizeof(x)).c_str()

/*
 * Exit status of a forked child that escaped its test body, see fork_guard_init(). It must not
 * collide with the exit(testing::Test::HasFailure()) statuses used by the child processes.
 */
#define GTEST_FORK_ESCAPE_STATUS 111

/*
 * Safety net for the forked tests. Records the pid of the main process and appends a listener
 * that terminates any process which starts a test it doesn't own, i.e. a child that returned
 * from its test body instead of calling exit().
 *
 * Call it from main() after all the reporting listeners are appended and before
 * RUN_ALL_TESTS(): the End events are delivered in the reverse order of registration, so the
 * guard must be the last listener to be notified before the reporting ones.
 */
void fork_guard_init(void);

/*
 * Upper bound for a single barrier_fork() wait. Deliberately generous: tests can be slow
 * (TIME_WAIT, drains, migrate pacing). The death of the peer is detected within a tick, the
 * deadline only backstops a peer which is alive but wedged.
 */
#define TEST_BARRIER_TIMEOUT_SEC 120
#define TEST_BARRIER_TICK_MSEC   100

class test_base_sock {
public:
    virtual int get_sock_type() const = 0;

    int sock_create_fa(sa_family_t family, bool reuse_addr = false) const
    {
        return sock_create_typed(family, get_sock_type(), reuse_addr);
    }

    int sock_create_fa_nb(sa_family_t family) const;
    int sock_create_to(sa_family_t family, bool reuse_addr, int timeout_sec) const;

protected:
    static int sock_create_typed(sa_family_t family, int type, bool reuse_addr);
    static int set_socket_rcv_timeout(int fd, int timeout_sec);
    static int bind_to_device(int fd, const sockaddr_store_t &addr_store);
};

/**
 * Base class for tests
 */
class test_base {
public:
    static int sock_noblock(int fd);
    static int event_wait(struct epoll_event *event);
    // Run assertions inside body: a fatal ASSERT_* returns from the callback,
    // then this helper exits the child with failure status. It cannot skip the
    // child's exit and fall through into subsequent tests. The parent continues
    // normally; assertions in the child are reported through its exit status.
    // Returns the child PID (or -1) to the parent, which owns waiting/status checks.
    static pid_t fork_child(const std::function<void()> &body);
    static int wait_fork(int pid);
    static int kill_fork(int pid);
    static void handle_signal(int signo);

protected:
    test_base();
    virtual ~test_base();

    virtual void cleanup();
    virtual void init();
    bool barrier();
    /* Returns false if the peer was lost, i.e. it died or missed the deadline. */
    bool barrier_fork(int pid, bool sync_parent = false);
    bool child_fork_exit() { return m_break_signal; }
    bool test_mapped_ipv4() const;

    static void ipv4_to_mapped(sockaddr_store_t &inout);

    sockaddr_store_t client_addr;
    sockaddr_store_t server_addr;
    sockaddr_store_t remote_unreachable_addr;
    sockaddr_store_t bogus_addr;
    static uint16_t m_port;
    static int m_family;

private:
    static void *thread_func(void *arg);
    bool barrier_fork_wait(int pid);
    bool barrier_read();
    static bool peer_alive(pid_t pid);

    pthread_barrier_t m_barrier;
    int m_efd;
    uint64_t m_efd_signal;
    static int m_break_signal;
};

#endif /* TESTS_GTEST_COMMON_BASE_H_ */
