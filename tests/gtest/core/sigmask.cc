/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include <sys/syscall.h>

#include "common/def.h"
#include "common/log.h"
#include "common/cmn.h"
#include "common/base.h"

/*
 * The threads that XLIO creates must not take the asynchronous signals of the application.
 * An application that blocks a signal in all its threads expects the signal to stay pending
 * until it accepts the signal (sigsuspend(), sigwait(), signalfd()). The expectations below
 * hold both with and without libxlio preloaded.
 *
 * A signal mask and a disposition are process wide side effects, so every test runs in a
 * child process and reports the verdict with the exit status.
 */

static volatile sig_atomic_t g_handler_tid;

static void handler_tid(int signo)
{
    UNREFERENCED_PARAMETER(signo);
    g_handler_tid = static_cast<sig_atomic_t>(syscall(SYS_gettid));
}

/*
 * Creates a socket, so XLIO is initialized and its internal thread runs. Then installs a
 * handler for the signal, blocks the signal in the calling thread and sends it to the process.
 * No other thread must run the handler.
 */
static void send_blocked_signal(int signo, sigset_t &set)
{
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);

    EXPECT_LE(0, fd);
    if (fd >= 0) {
        close(fd);
    }

    struct sigaction action = {};
    action.sa_handler = handler_tid;
    sigemptyset(&action.sa_mask);
    EXPECT_EQ(0, sigaction(signo, &action, nullptr));

    sigemptyset(&set);
    sigaddset(&set, signo);
    EXPECT_EQ(0, pthread_sigmask(SIG_BLOCK, &set, nullptr));

    EXPECT_EQ(0, kill(getpid(), signo));
    // Give another thread the time to take the signal if it can.
    usleep(200000);
    EXPECT_EQ(0, static_cast<int>(g_handler_tid));
}

/* The handler of a signal that was pending while blocked runs in the thread that unblocks it. */
static void unblock_and_check_handler_thread(const sigset_t &set)
{
    EXPECT_EQ(0, pthread_sigmask(SIG_UNBLOCK, &set, nullptr));
    EXPECT_EQ(static_cast<int>(syscall(SYS_gettid)), static_cast<int>(g_handler_tid));
}

/*
 * A process-directed signal that the application blocks after the stack initialization stays
 * pending, and sigtimedwait() accepts it.
 */
TEST(sigmask_test, blocked_signal_stays_pending)
{
    pid_t pid = test_base::fork_child([]() {
        sigset_t set;
        send_blocked_signal(SIGUSR1, set);

        sigset_t pending;
        sigemptyset(&pending);
        EXPECT_EQ(0, sigpending(&pending));
        EXPECT_EQ(1, sigismember(&pending, SIGUSR1));

        struct timespec timeout = {1, 0};
        EXPECT_EQ(SIGUSR1, sigtimedwait(&set, nullptr, &timeout));
        EXPECT_EQ(0, static_cast<int>(g_handler_tid));
    });

    ASSERT_LE(0, pid);
    EXPECT_EQ(0, test_base::wait_fork(pid));
}

/* This is the sigsuspend() pattern of a master process that waits for its children. */
TEST(sigmask_test, pending_signal_runs_in_unblocking_thread)
{
    pid_t pid = test_base::fork_child([]() {
        sigset_t set;
        send_blocked_signal(SIGUSR1, set);
        unblock_and_check_handler_thread(set);
    });

    ASSERT_LE(0, pid);
    EXPECT_EQ(0, test_base::wait_fork(pid));
}

/* XLIO interposes the SIGINT action. Its own handler must not run in an XLIO thread either. */
TEST(sigmask_test, pending_sigint_runs_in_unblocking_thread)
{
    pid_t pid = test_base::fork_child([]() {
        sigset_t set;
        send_blocked_signal(SIGINT, set);
        unblock_and_check_handler_thread(set);
    });

    ASSERT_LE(0, pid);
    EXPECT_EQ(0, test_base::wait_fork(pid));
}
