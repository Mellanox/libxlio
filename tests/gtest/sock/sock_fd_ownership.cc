/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include <sys/stat.h>

#include "common/def.h"
#include "common/log.h"
#include "common/sys.h"
#include "common/base.h"

#include "sock_base.h"

/**
 * XLIO drops a socket object when the application keeps the fd on the kernel path, or when the
 * fd number already refers to another file. Destroying the object later must not close the fd.
 * The deferred-close runner profile runs this suite with deferred close in run-to-completion mode.
 */
class sock_fd_ownership : public sock_base {
protected:
    static uint16_t connected_test_port() { return static_cast<uint16_t>(m_port + 11); }

    // The XLIO internal thread destroys dropped TCP socket objects asynchronously.
    static void wait_for_object_teardown() { usleep(300 * 1000); }

    static sockaddr_in ipv4_addr(in_addr_t addr)
    {
        sockaddr_in sin = {};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(addr);
        return sin;
    }

    // XLIO does not offload a socket bound to loopback and hands it to the kernel in bind().
    static int bind_loopback(int type, sockaddr_in &name)
    {
        int fd = socket(AF_INET, type, 0);
        EXPECT_LE(0, fd) << "errno=" << errno;
        name = ipv4_addr(INADDR_LOOPBACK);
        socklen_t len = sizeof(name);
        if (fd >= 0 &&
            (bind(fd, reinterpret_cast<sockaddr *>(&name), len) ||
             getsockname(fd, reinterpret_cast<sockaddr *>(&name), &len))) {
            ADD_FAILURE() << "bind or getsockname failed, errno=" << errno;
            close(fd);
            fd = -1;
        }
        return fd;
    }

    static void expect_name(int fd, const sockaddr_store_t &expected)
    {
        sockaddr_store_t name = {};
        socklen_t len = sizeof(name);
        ASSERT_EQ(0, getsockname(fd, &name.addr, &len)) << "fd=" << fd << " errno=" << errno;
        EXPECT_EQ(expected.addr.sa_family, name.addr.sa_family);
        EXPECT_EQ(sys_get_port(&expected.addr), sys_get_port(&name.addr));
    }

    static void expect_same_file(int fd, int reference)
    {
        struct stat st = {};
        struct stat ref = {};
        ASSERT_EQ(0, fstat(reference, &ref)) << "fd=" << reference << " errno=" << errno;
        ASSERT_EQ(0, fstat(fd, &st)) << "fd=" << fd << " errno=" << errno;
        EXPECT_EQ(ref.st_dev, st.st_dev) << "fd=" << fd;
        EXPECT_EQ(ref.st_ino, st.st_ino) << "fd=" << fd;
    }

    // Bounds blocking receive and accept calls to 5 s, so a failure cannot hang the test.
    static int set_rcv_timeout(int fd)
    {
        timeval tv = {5, 0};
        return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    static int reuseaddr_socket(int family)
    {
        int fd = socket(family, SOCK_STREAM, 0);
        int on = 1;
        if (fd >= 0 && setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on))) {
            close(fd);
            fd = -1;
        }
        return fd;
    }

    // Binds fresh sockets to addr for up to 5 s, so a loaded host can destroy a closed socket.
    static int bind_retry(int type, const sockaddr_store_t &addr)
    {
        int rc = -1;
        for (int i = 0; i < 500 && rc != 0; ++i) {
            int fd = socket(addr.addr.sa_family, type, 0);
            if (fd < 0) {
                return -1;
            }
            rc = bind(fd, &addr.addr, sizeof(addr));
            const int bind_errno = errno;
            close(fd);
            if (rc != 0) {
                usleep(10 * 1000);
            }
            errno = bind_errno;
        }
        return rc;
    }

    static void expect_byte_flow(int from, int to)
    {
        char out = 'x';
        char in = 0;
        ASSERT_EQ(1, send(from, &out, 1, MSG_NOSIGNAL)) << "fd=" << from << " errno=" << errno;
        ASSERT_EQ(0, set_rcv_timeout(to)) << "fd=" << to << " errno=" << errno;
        ASSERT_EQ(1, recv(to, &in, 1, 0)) << "fd=" << to << " errno=" << errno;
        EXPECT_EQ(out, in);
    }
};

/**
 * @test sock_fd_ownership.bind_handover_keeps_fd
 * @brief
 *    A listener bound to loopback stays usable after XLIO drops its socket object.
 */
TEST_F(sock_fd_ownership, bind_handover_keeps_fd)
{
    sockaddr_in name;
    int lfd = bind_loopback(SOCK_STREAM, name);
    ASSERT_LE(0, lfd);
    ASSERT_EQ(0, listen(lfd, 4)) << "errno=" << errno;
    wait_for_object_teardown();

    sockaddr_store_t expected = {};
    expected.addr4 = name;
    expect_name(lfd, expected);

    int cfd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_LE(0, cfd) << "errno=" << errno;
    ASSERT_EQ(0, connect(cfd, reinterpret_cast<sockaddr *>(&name), sizeof(name)))
        << "errno=" << errno;
    int afd = accept(lfd, nullptr, nullptr);
    ASSERT_LE(0, afd) << "errno=" << errno;
    expect_byte_flow(cfd, afd);

    close(afd);
    close(cfd);
    close(lfd);
}

/**
 * @test sock_fd_ownership.listen_handover_keeps_fd
 * @brief
 *    A listener that XLIO hands to the kernel in listen() keeps its fd.
 *
 * @details
 *    The deferred-close profile adds a "use os tcp_server" rule for the client address, so
 *    listen() runs on the kernel path. Other profiles offload the listener.
 */
TEST_F(sock_fd_ownership, listen_handover_keeps_fd)
{
    sockaddr_store_t addr = client_addr;
    sys_set_port(&addr.addr, 0);
    int lfd = socket(m_family, SOCK_STREAM, 0);
    ASSERT_LE(0, lfd) << "errno=" << errno;
    socklen_t len = sizeof(addr);
    ASSERT_EQ(0, bind(lfd, &addr.addr, len)) << "errno=" << errno;
    ASSERT_EQ(0, getsockname(lfd, &addr.addr, &len)) << "errno=" << errno;
    ASSERT_EQ(0, listen(lfd, 4)) << "errno=" << errno;
    wait_for_object_teardown();

    expect_name(lfd, addr);

    close(lfd);
}

/**
 * @test sock_fd_ownership.connect_handover_keeps_fd
 * @brief
 *    A client that XLIO hands to the kernel in connect() keeps its connected fd.
 */
TEST_F(sock_fd_ownership, connect_handover_keeps_fd)
{
    sockaddr_in name;
    int lfd = bind_loopback(SOCK_STREAM, name);
    ASSERT_LE(0, lfd);
    ASSERT_EQ(0, listen(lfd, 4)) << "errno=" << errno;
    int cfd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_LE(0, cfd) << "errno=" << errno;
    ASSERT_EQ(0, connect(cfd, reinterpret_cast<sockaddr *>(&name), sizeof(name)))
        << "errno=" << errno;
    int afd = accept(lfd, nullptr, nullptr);
    ASSERT_LE(0, afd) << "errno=" << errno;
    wait_for_object_teardown();

    expect_byte_flow(cfd, afd);
    expect_byte_flow(afd, cfd);

    close(afd);
    close(cfd);
    close(lfd);
}

/**
 * @test sock_fd_ownership.fcntl_dupfd_keeps_fd
 * @brief
 *    fcntl(F_DUPFD) makes XLIO drop the socket object, and the original fd stays open.
 */
TEST_F(sock_fd_ownership, fcntl_dupfd_keeps_fd)
{
    for (int type : {SOCK_STREAM, SOCK_DGRAM}) {
        SCOPED_TRACE(type == SOCK_STREAM ? "SOCK_STREAM" : "SOCK_DGRAM");
        int fd = socket(AF_INET, type, 0);
        ASSERT_LE(0, fd) << "errno=" << errno;
        int dup_fd = fcntl(fd, F_DUPFD, 0);
        ASSERT_LE(0, dup_fd) << "errno=" << errno;
        wait_for_object_teardown();

        expect_same_file(fd, dup_fd);

        close(dup_fd);
        close(fd);
    }
}

/**
 * @test sock_fd_ownership.dup2_keeps_new_fd
 * @brief
 *    dup2() over a socket fd makes XLIO drop the socket object, and the new file stays open.
 *
 * @details
 *    The internal thread destroys each dropped object, normally after dup2() returns.
 *    Several rounds make it very likely that at least one object is destroyed after dup2().
 */
TEST_F(sock_fd_ownership, dup2_keeps_new_fd)
{
    const int rounds = 16;
    int pipefd[2];
    int fds[rounds];

    ASSERT_EQ(0, pipe(pipefd)) << "errno=" << errno;
    for (int i = 0; i < rounds; ++i) {
        fds[i] = socket(AF_INET, SOCK_STREAM, 0);
        ASSERT_LE(0, fds[i]) << "errno=" << errno;
        ASSERT_EQ(fds[i], dup2(pipefd[0], fds[i])) << "errno=" << errno;
    }
    wait_for_object_teardown();

    for (int i = 0; i < rounds; ++i) {
        expect_same_file(fds[i], pipefd[0]);
        close(fds[i]);
    }
    close(pipefd[0]);
    close(pipefd[1]);
}

/**
 * @test sock_fd_ownership.stale_cleanup_keeps_new_fd
 * @brief
 *    XLIO drops a stale socket object of a reused fd number without closing the new file.
 *
 * @details
 *    dup3() is not intercepted, so the socket object stays registered after the kernel
 *    replaces the file. dup2(fd, fd) returns the fd number, and XLIO then drops that object.
 */
TEST_F(sock_fd_ownership, stale_cleanup_keeps_new_fd)
{
    int pipefd[2];

    ASSERT_EQ(0, pipe(pipefd)) << "errno=" << errno;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_LE(0, fd) << "errno=" << errno;
    ASSERT_EQ(fd, dup3(pipefd[0], fd, 0)) << "errno=" << errno;
    ASSERT_EQ(fd, dup2(fd, fd)) << "errno=" << errno;
    wait_for_object_teardown();

    expect_same_file(fd, pipefd[0]);

    close(fd);
    close(pipefd[0]);
    close(pipefd[1]);
}

/**
 * @test sock_fd_ownership.close_releases_port
 * @brief
 *    close() of an XLIO socket releases its port once the socket object is destroyed.
 *
 * @details
 *    A socket bound to the any address stays an XLIO socket. With deferred close, the
 *    socket object closes the fd: TCP on the internal thread, UDP inside close().
 */
TEST_F(sock_fd_ownership, close_releases_port)
{
    for (int type : {SOCK_STREAM, SOCK_DGRAM}) {
        SCOPED_TRACE(type == SOCK_STREAM ? "SOCK_STREAM" : "SOCK_DGRAM");
        sockaddr_store_t name = {};
        name.addr4 = ipv4_addr(INADDR_ANY);
        socklen_t len = sizeof(name.addr4);
        int fd = socket(AF_INET, type, 0);
        ASSERT_LE(0, fd) << "errno=" << errno;
        ASSERT_EQ(0, bind(fd, &name.addr, len)) << "errno=" << errno;
        ASSERT_EQ(0, getsockname(fd, &name.addr, &len)) << "errno=" << errno;
        ASSERT_EQ(0, close(fd)) << "errno=" << errno;

        EXPECT_EQ(0, bind_retry(type, name))
            << "port=" << sys_get_port(&name.addr) << " errno=" << errno;
    }
}

/**
 * @test sock_fd_ownership.connected_close_releases_port
 * @brief
 *    close() of a connected XLIO socket releases its port once the socket object is destroyed.
 *
 * @details
 *    The client closes after the server shut down its side, so the client socket object waits
 *    for the last ACK after close().
 */
TEST_F(sock_fd_ownership, connected_close_releases_port)
{
    sockaddr_store_t srv = server_addr;
    sys_set_port(&srv.addr, connected_test_port());

    pid_t pid = fork_child([&]() {
        barrier_fork(0);
        sockaddr_store_t cli = client_addr;
        sys_set_port(&cli.addr, 0);
        socklen_t len = sizeof(cli);
        int fd = socket(m_family, SOCK_STREAM, 0);
        ASSERT_LE(0, fd) << "errno=" << errno;
        ASSERT_EQ(0, set_rcv_timeout(fd)) << "errno=" << errno;
        ASSERT_EQ(0, bind(fd, &cli.addr, len)) << "errno=" << errno;
        ASSERT_EQ(0, getsockname(fd, &cli.addr, &len)) << "errno=" << errno;
        ASSERT_EQ(0, connect(fd, &srv.addr, sizeof(srv))) << "errno=" << errno;
        char c = 'x';
        ASSERT_EQ(1, send(fd, &c, 1, MSG_NOSIGNAL)) << "errno=" << errno;
        // EOF: the server shut down its sending side.
        ASSERT_EQ(0, recv(fd, &c, 1, 0)) << "errno=" << errno;
        ASSERT_EQ(0, close(fd)) << "errno=" << errno;

        EXPECT_EQ(0, bind_retry(SOCK_STREAM, cli))
            << "port=" << sys_get_port(&cli.addr) << " errno=" << errno;
    });
    ASSERT_LE(0, pid) << "errno=" << errno;

    int lfd = reuseaddr_socket(m_family);
    EXPECT_LE(0, lfd) << "errno=" << errno;
    EXPECT_EQ(0, set_rcv_timeout(lfd)) << "errno=" << errno;
    EXPECT_EQ(0, bind(lfd, &srv.addr, sizeof(srv))) << "errno=" << errno;
    EXPECT_EQ(0, listen(lfd, 4)) << "errno=" << errno;
    barrier_fork(pid);

    int afd = accept(lfd, nullptr, nullptr);
    EXPECT_LE(0, afd) << "errno=" << errno;
    if (afd >= 0) {
        char c = 0;
        EXPECT_EQ(0, set_rcv_timeout(afd)) << "errno=" << errno;
        EXPECT_EQ(1, recv(afd, &c, 1, 0)) << "errno=" << errno;
        // This side sends FIN first, so the client closes from CLOSE_WAIT.
        EXPECT_EQ(0, shutdown(afd, SHUT_WR)) << "errno=" << errno;
        // The client's FIN arrives after its close(), and this side sends the last ACK.
        EXPECT_EQ(0, recv(afd, &c, 1, 0)) << "errno=" << errno;
        close(afd);
    }

    EXPECT_EQ(0, wait_fork(pid));
    close(lfd);
}
