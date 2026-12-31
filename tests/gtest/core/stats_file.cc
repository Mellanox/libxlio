/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include <fstream>
#include <functional>
#include <sys/stat.h>

#include "common/def.h"
#include "common/sys.h"

/**
 * XLIO keeps the statistics of a process in <directory>/xliostat.<pid> and opens the file on
 * the first socket call. A forked child starts XLIO again with the current settings, so each
 * test forks a child that puts something under its own name and then opens a socket.
 */
class stats_file : public testing::Test {
protected:
    void SetUp() override
    {
        const char *preload = getenv("LD_PRELOAD");
        const char *tmp = getenv("TMPDIR");
        if (!preload || !strstr(preload, "libxlio")) {
            GTEST_SKIP() << "Requires libxlio preloaded";
        }
        m_dir = std::string(tmp ? tmp : "/tmp") + "/xlio_gtest_stats_XXXXXX";
        ASSERT_NE(nullptr, mkdtemp(&m_dir[0]));
        m_target = m_dir + "/target";
        // The directory setting, for both configuration methods.
        set_env("XLIO_STATS_SHMEM_DIR", m_dir);
        set_env("XLIO_INLINE_CONFIG", "monitor.stats.shmem_dir=" + m_dir);

        // XLIO must create its file here when the name is free. Otherwise XLIO does not use
        // this directory, and a test that expects an untouched file would pass for nothing.
        run_child([](const char *) { return true; });
        ASSERT_TRUE(S_ISREG(m_stat.st_mode)) << "XLIO did not create a file in " << m_dir;
        m_new_size = m_stat.st_size;
    }

    void TearDown() override
    {
        for (const auto &env : m_old_env) {
            if (env.was_set) {
                setenv(env.name, env.value.c_str(), 1);
            } else {
                unsetenv(env.name);
            }
        }
        unlink(m_name.c_str());
        unlink(m_target.c_str());
        rmdir(m_dir.c_str());
    }

    void set_env(const char *name, const std::string &value)
    {
        const char *old = getenv(name);
        m_old_env.push_back({name, old != nullptr, old ? old : ""});
        setenv(name, value.c_str(), 1);
    }

    static std::string read_file(const std::string &path)
    {
        std::ifstream file(path, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(file), {});
    }

    // The child prepares the name of its statistics file, opens a socket and sends what is
    // under the name then. It exits normally only when all of that worked.
    void run_child(const std::function<bool(const char *)> &prepare)
    {
        int fds[2];
        ASSERT_EQ(0, pipe(fds));
        pid_t pid = fork();
        ASSERT_LE(0, pid);
        m_name = m_dir + "/xliostat." + std::to_string(pid ? pid : getpid());
        if (pid == 0) {
            alarm(30);
            EXPECT_TRUE(prepare(m_name.c_str()));
            EXPECT_LE(0, socket(AF_INET, SOCK_DGRAM, 0));
            memset(&m_stat, 0, sizeof(m_stat));
            lstat(m_name.c_str(), &m_stat);
            EXPECT_EQ((ssize_t)sizeof(m_stat), write(fds[1], &m_stat, sizeof(m_stat)));
            exit(testing::Test::HasFailure());
        }
        int status = -1;
        close(fds[1]);
        EXPECT_EQ((ssize_t)sizeof(m_stat), read(fds[0], &m_stat, sizeof(m_stat)));
        close(fds[0]);
        EXPECT_EQ(pid, waitpid(pid, &status, 0));
        EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << "child status " << status;
    }

    std::string m_dir;
    std::string m_target; // A file that is not a statistics file
    std::string m_name; // The statistics file name of the last child
    struct stat m_stat {}; // What was under that name after the child's socket call
    off_t m_new_size {0}; // The size of a statistics file that XLIO created
    struct old_env {
        const char *name;
        bool was_set;
        std::string value;
    };
    std::vector<old_env> m_old_env; // Put back after the test
};

/**
 * @test stats_file.link_is_not_followed
 * @brief The name is a symbolic link to an existing file: XLIO does not write to that file.
 */
TEST_F(stats_file, link_is_not_followed)
{
    std::ofstream(m_target) << "not a statistics file";
    run_child([this](const char *name) { return symlink(m_target.c_str(), name) == 0; });

    EXPECT_TRUE(read_file(m_target) == "not a statistics file") << "XLIO wrote to the target";
}

/**
 * @test stats_file.file_of_another_user_is_not_used
 * @brief The name is a file of another user: XLIO does not change it and does not remove it.
 */
TEST_F(stats_file, file_of_another_user_is_not_used)
{
    if (!sys_rootuser()) {
        GTEST_SKIP() << "Requires root";
    }
    run_child([](const char *name) {
        std::ofstream(name) << "a file of another user";
        return chown(name, 65534, 65534) == 0;
    });

    EXPECT_TRUE(read_file(m_name) == "a file of another user") << "XLIO changed or removed it";
}

/**
 * @test stats_file.own_leftover_is_replaced
 * @brief The name is a leftover of the same user, too big and with mode 0600: XLIO deletes
 *        the name, does not touch the file behind it, and creates a new file.
 */
TEST_F(stats_file, own_leftover_is_replaced)
{
    const std::string leftover(2 * m_new_size, 'x');
    // The second name keeps the leftover, so the test can read it after XLIO deleted the name.
    run_child([&](const char *name) {
        std::ofstream(name) << leftover;
        return chmod(name, 0600) == 0 && link(name, m_target.c_str()) == 0;
    });

    EXPECT_EQ(0644U, m_stat.st_mode & 07777U);
    EXPECT_EQ(m_new_size, m_stat.st_size);
    EXPECT_NE(0, access(m_name.c_str(), F_OK)) << "XLIO did not remove the file at exit";
    EXPECT_TRUE(read_file(m_target) == leftover) << "XLIO changed the leftover";
}
