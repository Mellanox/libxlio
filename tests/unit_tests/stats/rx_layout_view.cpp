/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "config.h"
#include <gtest/gtest.h>
#include "stats/rx_layout_view.h"
#include "stats/rx_analysis_csv.h"
#include "core/util/rx_layout_capture.h"
#include "core/util/xlio_stats.h"
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <fstream>
#include <iterator>
#include <chrono>
#include <thread>
#include <cstring>
using namespace xlio_rx_layout;

TEST(rx_analysis_help, documents_each_csv_column_on_its_own_line)
{
    const std::string help = rx_analysis_help();
    ASSERT_NE(std::string::npos, help.find("\n\n  CSV:"));
    std::ostringstream columns;
    csv_header(columns);
    std::istringstream in(columns.str());
    std::string field;
    while (in >> std::quoted(field)) {
        EXPECT_NE(std::string::npos, help.find("\n    " + field + ":")) << field;
        if (in.peek() == ',') {
            in.get();
        }
    }
}

class rx_layout_view : public ::testing::Test {
protected:
    std::string directory, path, output;
    int fd = -1;
    void *memory = MAP_FAILED;
    size_t bytes = sizeof(region);
    region *capture = nullptr;
    pid_t child = -1;
    void SetUp() override
    {
        char name[] = "/tmp/xlio-rx-layout-XXXXXX";
        ASSERT_NE(nullptr, mkdtemp(name));
        directory = name;
        path = directory + "/xliostat-rx." + std::to_string(getpid());
        output = directory + "/output";
        fd = open(path.c_str(), O_CREAT | O_RDWR, 0600);
        ASSERT_GE(fd, 0);
        ASSERT_EQ(0, ftruncate(fd, bytes));
        memory = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        ASSERT_NE(MAP_FAILED, memory);
        capture = new (memory) region;
        ASSERT_TRUE(register_slot(capture->slots[0], 7));
    }
    void TearDown() override
    {
        if (child > 0) {
            kill(child, SIGKILL);
            waitpid(child, nullptr, 0);
        }
        if (memory != MAP_FAILED) {
            munmap(memory, bytes);
        }
        if (fd >= 0) {
            ::close(fd);
        }
        unlink(output.c_str());
        unlink(path.c_str());
        rmdir(directory.c_str());
    }
    void launch(unsigned samples, int cycles, const std::string &csv = {})
    {
        pid_t target_pid = getpid();
        fflush(nullptr);
        child = fork();
        ASSERT_GE(child, 0);
        if (child == 0) {
            int out = open(output.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0600);
            if (out < 0) {
                _exit(3);
            }
            dup2(out, STDOUT_FILENO);
            dup2(out, STDERR_FILENO);
            ::close(out);
            int result = print_rx_analysis(target_pid, directory, samples, 1, cycles, csv);
            fflush(nullptr);
            _exit(result);
        }
    }
    std::string text()
    {
        std::ifstream in(output);
        return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    bool await_text(const std::string &wanted)
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(6);
        while (std::chrono::steady_clock::now() < deadline) {
            if (text().find(wanted) != std::string::npos) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    }
    int finish()
    {
        int status = 0;
        if (waitpid(child, &status, 0) != child) {
            return -1;
        }
        child = -1;
        return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }
};
TEST_F(rx_layout_view, no_traffic_then_partial_then_complete)
{
    launch(2, 3);
    ASSERT_TRUE(await_text("No traffic"));
    auto &s = capture->slots[0];
    record r {};
    r.frame_bytes = 128;
    publish_attempt(s, begin(s), &r);
    ASSERT_TRUE(await_text("Collecting samples (1/2)"));
    publish_attempt(s, begin(s), &r);
    ASSERT_EQ(0, finish());
    EXPECT_NE(std::string::npos, text().find("2/2 samples"));
    EXPECT_NE(std::string::npos, text().find("Excluded packets"));
    EXPECT_EQ(phase::idle, state(s.control.load()));
}
TEST_F(rx_layout_view, exclusive_lock_rejects_second_reader)
{
    ASSERT_EQ(0, flock(fd, LOCK_EX | LOCK_NB));
    launch(1, 1);
    EXPECT_EQ(1, finish());
    EXPECT_NE(std::string::npos, text().find("busy"));
    EXPECT_EQ(0, flock(fd, LOCK_UN));
}
TEST_F(rx_layout_view, rejects_truncated_capture_and_wrong_version)
{
    ASSERT_EQ(0, ftruncate(fd, sizeof(region) - 1));
    launch(1, 1);
    EXPECT_EQ(1, finish());
    EXPECT_NE(std::string::npos, text().find("incomplete RX capture"));
    ASSERT_EQ(0, ftruncate(fd, bytes));
    capture = new (memory) region;
    capture->abi_version = version - 1;
    launch(1, 1);
    EXPECT_EQ(1, finish());
    EXPECT_NE(std::string::npos, text().find("unsupported RX capture version"));
}
TEST_F(rx_layout_view, new_session_releases_closed_slots)
{
    auto &s = capture->slots[0];
    ASSERT_TRUE(arm(s, s.control.load(), 1));
    record r {};
    publish_attempt(s, begin(s), &r);
    uint64_t token;
    ASSERT_TRUE(reader_claim(s, token));
    EXPECT_EQ(phase::ready, state(s.control.load()));
    xlio_rx_layout::close(s);
    launch(1, 1);
    EXPECT_EQ(0, finish());
    EXPECT_NE(std::string::npos, text().find("No traffic (no active capture rings)"));
    EXPECT_EQ(phase::free, state(s.control.load()));
}

TEST_F(rx_layout_view, unknown_fields_are_not_printed_as_zero)
{
    auto &s = capture->slots[0];
    record r {};
    r.incomplete = 1;
    launch(1, 1);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (state(s.control.load()) != phase::recording &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::yield();
    }
    ASSERT_EQ(phase::recording, state(s.control.load()));
    publish_attempt(s, begin(s), &r);
    ASSERT_EQ(0, finish());
    EXPECT_NE(std::string::npos, text().find("enable-mask=-"));
    EXPECT_NE(std::string::npos, text().find("min-mss=-"));
    EXPECT_NE(std::string::npos, text().find("LRO_PSH TS_valid TS_change ACK_change Win_change"));
}
TEST_F(rx_layout_view, csv_cannot_truncate_the_shared_mapping)
{
    launch(1, 1, path);
    EXPECT_EQ(1, finish());
    struct stat st {};
    ASSERT_EQ(0, fstat(fd, &st));
    EXPECT_EQ(bytes, static_cast<size_t>(st.st_size));
}

TEST_F(rx_layout_view, rejects_invalid_capture_signature_before_recording)
{
    capture->signature.store(0);
    EXPECT_EQ(1, print_rx_analysis(getpid(), directory, 1, 1, 1, {}));
    EXPECT_EQ(phase::idle, state(capture->slots[0].control.load()));
}

TEST_F(rx_layout_view, csv_is_created_with_owner_only_permissions)
{
    auto &s = capture->slots[0];
    ASSERT_TRUE(arm(s, s.control.load(), 1));
    record r {};
    publish_attempt(s, begin(s), &r);
    const auto csv_path = directory + "/packets.csv";
    EXPECT_EQ(0, print_rx_analysis(getpid(), directory, 1, 1, 1, csv_path));
    struct stat info {};
    ASSERT_EQ(0, stat(csv_path.c_str(), &info));
    EXPECT_EQ(0600U, info.st_mode & 0777U);
    unlink(csv_path.c_str());
}

TEST_F(rx_layout_view, csv_preserves_public_statistics_file)
{
    const auto statistics_path = directory + "/xliostat." + std::to_string(getpid());
    const auto alias = directory + "/statistics-link";
    {
        std::ofstream statistics(statistics_path);
        statistics << "public statistics";
    }
    ASSERT_EQ(0, link(statistics_path.c_str(), alias.c_str()));
    EXPECT_EQ(1, print_rx_analysis(getpid(), directory, 1, 1, 1, alias));
    std::ifstream statistics(statistics_path);
    std::string contents((std::istreambuf_iterator<char>(statistics)),
                         std::istreambuf_iterator<char>());
    EXPECT_EQ("public statistics", contents);
    unlink(alias.c_str());
    unlink(statistics_path.c_str());
}

TEST_F(rx_layout_view, finite_session_releases_pending_requests)
{
    EXPECT_EQ(0, print_rx_analysis(getpid(), directory, 2, 1, 1, {}));
    EXPECT_EQ(phase::idle, state(capture->slots[0].control.load()));
}

TEST_F(rx_layout_view, new_session_records_a_fresh_batch_with_its_sample_count)
{
    auto &s = capture->slots[0];
    ASSERT_TRUE(arm(s, s.control.load(), 256));
    record old_sample {};
    publish_attempt(s, begin(s), &old_sample);
    std::atomic<bool> fresh_request {false};
    std::thread producer([&] {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (std::chrono::steady_clock::now() < deadline) {
            auto token = s.control.load();
            if (state(token) == phase::recording && target(token) == 2) {
                record sample {};
                sample.frame_bytes = 128;
                publish_attempt(s, begin(s), &sample);
                publish_attempt(s, begin(s), &sample);
                fresh_request.store(true);
                return;
            }
            std::this_thread::yield();
        }
    });
    const int result = print_rx_analysis(getpid(), directory, 2, 1, 1, {});
    producer.join();
    EXPECT_EQ(0, result);
    EXPECT_TRUE(fresh_request.load());
    EXPECT_EQ(phase::idle, state(s.control.load()));
}
