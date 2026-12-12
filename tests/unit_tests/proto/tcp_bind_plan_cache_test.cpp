/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "core/proto/tcp_bind_plan_cache.h"
#include <gtest/gtest.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <array>
#include <fstream>
#include <future>
#include <stdexcept>

namespace {
class manual_file {
public:
    manual_file()
    {
        int fd = mkstemp(path);
        if (fd < 0) {
            throw std::runtime_error("mkstemp");
        }
        close(fd);
    }
    ~manual_file() { unlink(path); }
    void write(const std::string &contents) { std::ofstream(path) << contents; }
    // Writable file name template that mkstemp replaces with a unique path. Tests pass this
    // path to the manual reader and remove the file after use.
    char path[32] = "/tmp/xlio-plan-XXXXXX";
};

const std::string entry =
    R"({"interface":"sf-in","wire_port":443,"source":"10.1.2.3/24","destination":"10.2.0.0/16"})";
std::string listener(const std::string &ip, unsigned port, const std::string &entries)
{
    return R"({"bind_address":")" + ip + R"(","listen_port":)" + std::to_string(port) +
        R"(,"entries":[)" + entries + "]}";
}
std::string document(const std::string &listeners)
{
    return R"({"version":1,"listeners":[)" + listeners + "]}";
}

TEST(tcp_bind_plan_cache_test, simultaneous_listeners_wait_for_one_complete_plan)
{
    tcp_bind_plan_cache cache(true, "");
    std::promise<void> scanner_entered;
    std::promise<void> release_scanner;
    auto gate = release_scanner.get_future().share();
    std::atomic<unsigned> scans {0};
    auto scan = [&] {
        if (++scans == 1U) {
            scanner_entered.set_value();
        }
        gate.wait();
        tcp_bind_plan plan;
        tcp_bind_entry next;
        next.target_port = 8080;
        plan.entries.push_back(next);
        next.target_port = 8443;
        plan.entries.push_back(next);
        return plan;
    };
    EXPECT_EQ(nullptr, cache.snapshot());
    auto first = std::async(std::launch::async, [&] { return cache.get(scan); });
    scanner_entered.get_future().wait();
    const unsigned workers = 5U;
    std::array<std::promise<void>, workers> entering;
    std::vector<std::future<const tcp_bind_plan *>> waiting;
    for (unsigned i = 0; i < workers; ++i) {
        waiting.push_back(std::async(std::launch::async, [&, i] {
            entering[i].set_value();
            return cache.get(scan);
        }));
        entering[i].get_future().wait();
    }
    EXPECT_EQ(nullptr, cache.snapshot());
    for (auto &worker : waiting) {
        EXPECT_EQ(std::future_status::timeout, worker.wait_for(std::chrono::seconds(0)));
    }
    release_scanner.set_value();
    auto *plan = first.get();
    for (auto &worker : waiting) {
        EXPECT_EQ(plan, worker.get());
    }
    ASSERT_EQ(plan, cache.snapshot());
    EXPECT_EQ(plan, cache.get(scan));
    EXPECT_EQ(1U, scans.load());
    ASSERT_EQ(2U, plan->entries.size());
    EXPECT_EQ(8443U, plan->entries[1].target_port);
}
TEST(tcp_bind_plan_cache_test, empty_denied_unsupported_and_exception_are_terminal)
{
    for (auto status : {tcp_bind_status::complete, tcp_bind_status::denied,
                        tcp_bind_status::unsupported, tcp_bind_status::failed}) {
        tcp_bind_plan_cache cache(true, "");
        unsigned scans = 0;
        auto scan = [&] {
            ++scans;
            if (status == tcp_bind_status::failed) {
                throw std::runtime_error("broken fixture");
            }
            tcp_bind_plan plan;
            plan.status = status;
            return plan;
        };
        const auto *plan = cache.get(scan);
        EXPECT_EQ(status, plan->status);
        EXPECT_EQ(plan, cache.get(scan));
        EXPECT_EQ(plan, cache.snapshot());
        EXPECT_EQ(1U, scans);
        if (status == tcp_bind_status::failed) {
            EXPECT_EQ("broken fixture", plan->diagnostic);
        }
    }
}
TEST(tcp_bind_plan_cache_test, manual_plan_reads_once_and_matches_bound_endpoints_exactly)
{
    manual_file file;
    auto any =
        R"({"interface":"*","wire_port":"any","source":"0.0.0.0/0","destination":"203.0.113.9/32"})";
    file.write(document(listener("0.0.0.0", 15001, entry) + "," +
                        listener("192.0.2.1", 15001, any) + "," +
                        listener("192.0.2.2", 15001, "")));
    tcp_bind_plan_cache cache(true, file.path);
    ASSERT_NE(nullptr, cache.snapshot());
    file.write("replaced");
    unsigned scans = 0;
    const auto *plan = cache.get([&] {
        ++scans;
        return tcp_bind_plan();
    });
    EXPECT_EQ(0U, scans);
    EXPECT_EQ(tcp_bind_status::complete, plan->status) << plan->diagnostic;
    EXPECT_TRUE(plan->manual);
    ASSERT_EQ(2U, plan->entries.size());
    auto &fixed = plan->entries[0];
    uint16_t port = 0;
    EXPECT_TRUE(tcp_bind_wire_port(fixed, *plan, 0, 15001, port));
    EXPECT_EQ(443, port);
    EXPECT_EQ(inet_addr("10.1.2.0"), fixed.src_network);
    EXPECT_EQ(24, fixed.src_prefix);
    EXPECT_FALSE(tcp_bind_wire_port(fixed, *plan, inet_addr("192.0.2.1"), 15001, port));
    EXPECT_FALSE(tcp_bind_wire_port(fixed, *plan, 0, 443, port));
    auto &wild = plan->entries[1];
    EXPECT_FALSE(tcp_bind_wire_port(wild, *plan, 0, 15001, port));
    EXPECT_TRUE(tcp_bind_wire_port(wild, *plan, inet_addr("192.0.2.1"), 15001, port));
    EXPECT_EQ(0, port);
    EXPECT_EQ(0, wild.src_prefix);
    EXPECT_EQ(32, wild.dst_prefix);
}
TEST(tcp_bind_plan_cache_test, manual_errors_disable_capture_without_scanning)
{
    manual_file file;
    auto one = listener("0.0.0.0", 15001, entry);
    auto bad = [&](std::string field, std::string replacement) {
        auto s = one;
        s.replace(s.find(field), field.size(), replacement);
        return document(s);
    };
    std::vector<std::string> invalid = {"",
                                        "{}",
                                        document(one) + "{}",
                                        document(one + "," + one),
                                        bad("443", "0"),
                                        bad("443", "65536"),
                                        bad("443", "\"443\""),
                                        bad("443", "null"),
                                        bad("15001", "0"),
                                        bad("15001", "true"),
                                        bad("/24", "/33"),
                                        bad("/24", "/-1"),
                                        bad("0.0.0.0", "::1"),
                                        bad("source", "other"),
                                        bad("sf-in", "sf*"),
                                        bad("sf-in", "a/b"),
                                        bad("sf-in", "\\u0000"),
                                        bad("10.1.2.3", "bad"),
                                        bad("443", "443,\"extra\":1"),
                                        document(one + "," + listener("192.0.2.1", 1999, entry)),
                                        std::string(1024U * 1024U + 1U, ' ')};
    auto wrong_version = document(one);
    wrong_version.replace(wrong_version.find("version\":1"), 10, "version\":2");
    invalid.push_back(wrong_version);
    auto conflict = listener("192.0.2.1", 1999, entry);
    conflict.replace(conflict.find("sf-in"), 5, "*");
    conflict.replace(conflict.find("10.1.2.3"), 8, "10.4.5.6");
    invalid.push_back(document(one + "," + conflict));
    unsigned scans = 0;
    auto scan = [&] {
        ++scans;
        return tcp_bind_plan();
    };
    for (const auto &s : invalid) {
        file.write(s);
        tcp_bind_plan_cache cache(true, file.path);
        auto *plan = cache.get(scan);
        ASSERT_NE(nullptr, plan);
        EXPECT_TRUE(plan->manual);
        EXPECT_TRUE(plan->entries.empty());
        EXPECT_FALSE(plan->diagnostic.empty());
        EXPECT_EQ(tcp_bind_status::failed, plan->status) << s.substr(0, 200);
        EXPECT_EQ(tcp_bind_source::invalid_file, cache.source());
    }
    tcp_bind_plan_cache relative(true, "relative.json");
    EXPECT_EQ(tcp_bind_source::invalid_file, relative.source());
    unlink(file.path);
    tcp_bind_plan_cache missing(true, file.path);
    EXPECT_EQ(tcp_bind_source::unreadable_file, missing.source());
    EXPECT_EQ(tcp_bind_status::failed, missing.get(scan)->status);
    tcp_bind_plan_cache disabled(false, file.path);
    EXPECT_EQ(tcp_bind_source::disabled, disabled.source());
    EXPECT_EQ(nullptr, disabled.get(scan));
    EXPECT_EQ(nullptr, disabled.snapshot());
    EXPECT_EQ(0U, scans);
}
TEST(tcp_bind_plan_cache_test, automatic_ip_and_preserved_wire_port_selection)
{
    tcp_bind_plan plan;
    tcp_bind_entry policy;
    uint16_t port = 0;
    policy.wire_port = 443;
    EXPECT_TRUE(tcp_bind_wire_port(policy, plan, 0, 443, port));
    EXPECT_EQ(443, port);
    EXPECT_FALSE(tcp_bind_wire_port(policy, plan, 0, 80, port));
    EXPECT_FALSE(tcp_bind_wire_port(policy, plan, inet_addr("192.0.2.1"), 443, port));
    policy.wire_port = 0;
    EXPECT_TRUE(tcp_bind_wire_port(policy, plan, 0, 8443, port));
    EXPECT_EQ(8443, port);
    policy.target_ip = inet_addr("192.0.2.1");
    policy.target_port = 8000;
    EXPECT_TRUE(tcp_bind_wire_port(policy, plan, 0, 8000, port));
    EXPECT_TRUE(tcp_bind_wire_port(policy, plan, policy.target_ip, 8000, port));
    EXPECT_FALSE(tcp_bind_wire_port(policy, plan, inet_addr("192.0.2.2"), 8000, port));
}
TEST(tcp_bind_plan_cache_test, fallback_never_shadows_another_targets_wire_port)
{
    tcp_bind_plan plan;
    tcp_bind_entry owner;
    owner.ifname = "sf0";
    owner.wire_port = 443;
    owner.target_port = 15001;
    owner.src_prefix = 32;
    owner.src_network = inet_addr("192.0.2.7");
    plan.entries.push_back(owner);
    EXPECT_FALSE(tcp_bind_fallback_allowed(plan, "sf0", 443));
    EXPECT_TRUE(tcp_bind_fallback_allowed(plan, "sf1", 443));
    EXPECT_TRUE(tcp_bind_fallback_allowed(plan, "sf0", 80));
    plan.entries[0].wire_port = 0;
    EXPECT_FALSE(tcp_bind_fallback_allowed(plan, "sf0", 80));
    plan.entries[0].ifname = "*";
    EXPECT_FALSE(tcp_bind_fallback_allowed(plan, "sf1", 80));
    plan.entries.clear();
    plan.status = tcp_bind_status::denied;
    EXPECT_TRUE(tcp_bind_fallback_allowed(plan, "sf0", 443));
    plan.status = tcp_bind_status::unsupported;
    EXPECT_FALSE(tcp_bind_fallback_allowed(plan, "sf0", 443));
}
} // namespace
