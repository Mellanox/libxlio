/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#include "core/proto/transparent_bind_plan_cache.h"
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

TEST(transparent_bind_plan_validation, checks_interface_and_normalized_ipv4_subnets)
{
    transparent_bind_plan plan;
    plan.entries.emplace_back();
    auto &rule = plan.entries.front();
    rule.ifname = "sf-in";
    rule.target_port = 15001;
    rule.wire_port = 443;
    rule.origin = "test rule";
    rule.src_network = inet_addr("192.0.2.0");
    rule.src_prefix = 24;
    EXPECT_NO_THROW(plan.validate());
    rule.src_network = inet_addr("192.0.2.7");
    EXPECT_THROW(plan.validate(), std::invalid_argument);
    rule.src_prefix = 32;
    rule.dst_prefix = 33;
    EXPECT_THROW(plan.validate(), std::invalid_argument);
    rule.dst_prefix = 0;
    rule.ifname = "sf*";
    try {
        plan.validate();
        FAIL() << "Accepted invalid interface";
    } catch (const std::invalid_argument &err) {
        EXPECT_NE(std::string::npos,
                  std::string(err.what()).find("test rule: invalid interface 'sf*'"));
    }
}
TEST(transparent_bind_plan_validation, distinct_interfaces_and_fixed_port_exceptions_are_valid)
{
    transparent_bind_plan plan;
    transparent_bind_plan_entry rule;
    rule.ifname = "sf-in";
    rule.target_port = 15001;
    rule.wire_port = 443;
    plan.entries.push_back(rule);
    rule.target_port = 15002;
    rule.ifname = "sf-out";
    plan.entries.push_back(rule);
    rule.target_port = 15003;
    rule.ifname = "*";
    rule.wire_port = 0;
    plan.entries.push_back(rule);
    EXPECT_NO_THROW(plan.validate());
    plan.entries.back().wire_port = 443;
    EXPECT_THROW(plan.validate(), std::invalid_argument);
}
TEST(transparent_bind_plan_validation, rejects_plans_larger_than_the_entry_limit)
{
    transparent_bind_plan plan;
    plan.entries.resize(4097U);
    try {
        plan.validate();
        FAIL() << "Accepted oversized plan";
    } catch (const std::invalid_argument &err) {
        EXPECT_NE(std::string::npos, std::string(err.what()).find("4096"));
    }
}

TEST(transparent_bind_plan_cache_test, simultaneous_listeners_wait_for_one_complete_plan)
{
    transparent_bind_plan_cache cache(true, "");
    std::promise<void> scanner_entered;
    std::promise<void> release_scanner;
    auto gate = release_scanner.get_future().share();
    std::atomic<unsigned> scans {0};
    auto scan = [&] {
        if (++scans == 1U) {
            scanner_entered.set_value();
        }
        gate.wait();
        transparent_bind_plan plan;
        transparent_bind_plan_entry next;
        next.ifname = "*";
        next.wire_port = 80;
        next.target_port = 8080;
        plan.entries.push_back(next);
        next.wire_port = 443;
        next.target_port = 8443;
        plan.entries.push_back(next);
        return plan;
    };
    EXPECT_EQ(nullptr, cache.snapshot());
    auto first = std::async(std::launch::async, [&] { return cache.get_plan(scan); });
    scanner_entered.get_future().wait();
    const unsigned workers = 5U;
    std::array<std::promise<void>, workers> entering;
    std::vector<std::future<const transparent_bind_plan *>> waiting;
    for (unsigned i = 0; i < workers; ++i) {
        waiting.push_back(std::async(std::launch::async, [&, i] {
            entering[i].set_value();
            return cache.get_plan(scan);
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
    EXPECT_EQ(plan, cache.get_plan(scan));
    EXPECT_EQ(1U, scans.load());
    ASSERT_EQ(2U, plan->entries.size());
    EXPECT_EQ(8443U, plan->entries[1].target_port);
}
TEST(transparent_bind_plan_cache_test, empty_denied_unsupported_and_exception_are_terminal)
{
    for (auto status :
         {transparent_bind_plan_status::complete, transparent_bind_plan_status::denied,
          transparent_bind_plan_status::unsupported, transparent_bind_plan_status::failed}) {
        transparent_bind_plan_cache cache(true, "");
        unsigned scans = 0;
        auto scan = [&] {
            ++scans;
            if (status == transparent_bind_plan_status::failed) {
                throw std::runtime_error("broken fixture");
            }
            transparent_bind_plan plan;
            plan.status = status;
            return plan;
        };
        const auto *plan = cache.get_plan(scan);
        EXPECT_EQ(status, plan->status);
        EXPECT_EQ(plan, cache.get_plan(scan));
        EXPECT_EQ(plan, cache.snapshot());
        EXPECT_EQ(1U, scans);
        if (status == transparent_bind_plan_status::failed) {
            EXPECT_EQ("broken fixture", plan->diagnostic);
        }
    }
}
TEST(transparent_bind_plan_cache_test, manual_plan_reads_once_and_matches_bound_endpoints_exactly)
{
    manual_file file;
    auto any =
        R"({"interface":"*","wire_port":"any","source":"0.0.0.0/0","destination":"203.0.113.9/32"})";
    file.write(document(listener("0.0.0.0", 15001, entry) + "," +
                        listener("192.0.2.1", 15002, any) + "," +
                        listener("192.0.2.2", 15002, "")));
    transparent_bind_plan_cache cache(true, file.path);
    ASSERT_NE(nullptr, cache.snapshot());
    file.write("replaced");
    unsigned scans = 0;
    const auto *plan = cache.get_plan([&] {
        ++scans;
        return transparent_bind_plan();
    });
    EXPECT_EQ(0U, scans);
    EXPECT_EQ(transparent_bind_plan_status::complete, plan->status) << plan->diagnostic;
    EXPECT_TRUE(plan->manual);
    ASSERT_EQ(2U, plan->entries.size());
    auto &fixed = plan->entries[0];
    uint16_t port = 0;
    EXPECT_TRUE(plan->match_wire_port(fixed, 0, 15001, port));
    EXPECT_EQ(443, port);
    EXPECT_EQ(inet_addr("10.1.2.0"), fixed.src_network);
    EXPECT_EQ(24, fixed.src_prefix);
    EXPECT_FALSE(plan->match_wire_port(fixed, inet_addr("192.0.2.1"), 15001, port));
    EXPECT_FALSE(plan->match_wire_port(fixed, 0, 443, port));
    auto &wild = plan->entries[1];
    EXPECT_FALSE(plan->match_wire_port(wild, 0, 15002, port));
    EXPECT_TRUE(plan->match_wire_port(wild, inet_addr("192.0.2.1"), 15002, port));
    EXPECT_EQ(0, port);
    EXPECT_EQ(0, wild.src_prefix);
    EXPECT_EQ(32, wild.dst_prefix);
}
TEST(transparent_bind_plan_cache_test,
     invalid_manual_files_fail_initialization_and_unreadable_files_skip_discovery)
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
        return transparent_bind_plan();
    };
    for (const auto &s : invalid) {
        file.write(s);
        EXPECT_THROW(transparent_bind_plan_cache(true, file.path), std::invalid_argument)
            << s.substr(0, 200);
    }
    EXPECT_THROW(transparent_bind_plan_cache(true, "relative.json"), std::invalid_argument);
    unlink(file.path);
    transparent_bind_plan_cache missing(true, file.path);
    EXPECT_EQ(transparent_bind_plan_source::unreadable_file, missing.source());
    EXPECT_EQ(transparent_bind_plan_status::failed, missing.get_plan(scan)->status);
    transparent_bind_plan_cache disabled(false, file.path);
    EXPECT_EQ(transparent_bind_plan_source::disabled, disabled.source());
    EXPECT_EQ(nullptr, disabled.get_plan(scan));
    EXPECT_EQ(nullptr, disabled.snapshot());
    EXPECT_EQ(0U, scans);
}
TEST(transparent_bind_plan_cache_test,
     both_sources_reject_wildcard_and_concrete_listeners_on_one_port)
{
    manual_file file;
    file.write(
        document(listener("0.0.0.0", 15001, "") + "," + listener("192.0.2.1", 15001, entry)));
    try {
        transparent_bind_plan_cache cache(true, file.path);
        FAIL() << "Accepted conflicting listener declarations";
    } catch (const std::invalid_argument &err) {
        for (const auto *detail :
             {"listeners[0]", "listeners[1]", "0.0.0.0:15001", "192.0.2.1:15001"}) {
            EXPECT_NE(std::string::npos, std::string(err.what()).find(detail)) << err.what();
        }
    }
    transparent_bind_plan_cache cache(true, "");
    auto *plan = cache.get_plan([] {
        transparent_bind_plan candidate;
        transparent_bind_plan_entry e;
        e.ifname = "*";
        e.wire_port = 80;
        e.target_port = 15001;
        e.origin = "first kernel rule";
        candidate.entries.push_back(e);
        e.wire_port = 443;
        e.target_ip = inet_addr("192.0.2.1");
        e.origin = "second kernel rule";
        candidate.entries.push_back(e);
        return candidate;
    });
    EXPECT_EQ(transparent_bind_plan_status::failed, plan->status);
    EXPECT_TRUE(plan->entries.empty());
    EXPECT_FALSE(plan->allows_fallback("sf0", 15001));
    EXPECT_NE(std::string::npos, plan->diagnostic.find("first kernel rule"));
    EXPECT_NE(std::string::npos, plan->diagnostic.find("second kernel rule"));
}

TEST(transparent_bind_plan_cache_test,
     automatic_validation_discards_even_independent_entries_on_owner_conflict)
{
    transparent_bind_plan_cache cache(true, "");
    auto *plan = cache.get_plan([] {
        transparent_bind_plan candidate;
        transparent_bind_plan_entry e;
        e.ifname = "*";
        e.wire_port = 80;
        e.target_port = 15001;
        candidate.entries.push_back(e);
        e.wire_port = 443;
        e.origin = "rule A";
        candidate.entries.push_back(e);
        e.target_port = 15002;
        e.ifname = "sf0";
        e.origin = "rule B";
        candidate.entries.push_back(e);
        candidate.drops.push_back({"sf0", {}, 80, 80});
        return candidate;
    });
    EXPECT_EQ(transparent_bind_plan_status::failed, plan->status);
    EXPECT_TRUE(plan->entries.empty());
    EXPECT_TRUE(plan->drops.empty());
    EXPECT_FALSE(plan->allows_fallback("sf0", 443));
    for (const auto *detail : {"443", "rule A", "rule B", "15001", "15002", "sf0"}) {
        EXPECT_NE(std::string::npos, plan->diagnostic.find(detail)) << plan->diagnostic;
    }
}

TEST(transparent_bind_plan_cache_test, port_preserving_catch_all_checks_fixed_port_ownership)
{
    for (uint16_t target : {443, 8443}) {
        transparent_bind_plan_cache cache(true, "");
        auto *plan = cache.get_plan([&] {
            transparent_bind_plan candidate;
            transparent_bind_plan_entry redirect;
            redirect.ifname = "*";
            redirect.origin = "port-preserving target";
            candidate.entries.push_back(redirect);
            redirect.wire_port = 443;
            redirect.target_port = target;
            redirect.origin = "fixed redirect";
            candidate.entries.push_back(redirect);
            return candidate;
        });
        if (target == 443) {
            EXPECT_EQ(transparent_bind_plan_status::complete, plan->status);
            EXPECT_EQ(2U, plan->entries.size());
        } else {
            EXPECT_EQ(transparent_bind_plan_status::failed, plan->status);
            EXPECT_TRUE(plan->entries.empty());
            EXPECT_NE(std::string::npos, plan->diagnostic.find("Conflicting wire port 443"));
        }
    }
}

TEST(transparent_bind_plan_cache_test, automatic_ip_and_preserved_wire_port_selection)
{
    transparent_bind_plan plan;
    transparent_bind_plan_entry policy;
    uint16_t port = 0;
    policy.wire_port = 443;
    EXPECT_TRUE(plan.match_wire_port(policy, 0, 443, port));
    EXPECT_EQ(443, port);
    EXPECT_FALSE(plan.match_wire_port(policy, 0, 80, port));
    EXPECT_FALSE(plan.match_wire_port(policy, inet_addr("192.0.2.1"), 443, port));
    policy.wire_port = 0;
    EXPECT_TRUE(plan.match_wire_port(policy, 0, 8443, port));
    EXPECT_EQ(8443, port);
    policy.target_ip = inet_addr("192.0.2.1");
    policy.target_port = 8000;
    EXPECT_TRUE(plan.match_wire_port(policy, 0, 8000, port));
    EXPECT_TRUE(plan.match_wire_port(policy, policy.target_ip, 8000, port));
    EXPECT_FALSE(plan.match_wire_port(policy, inet_addr("192.0.2.2"), 8000, port));
}
TEST(transparent_bind_plan_cache_test, fallback_never_shadows_another_targets_wire_port)
{
    transparent_bind_plan plan;
    transparent_bind_plan_entry owner;
    owner.ifname = "sf0";
    owner.wire_port = 443;
    owner.target_port = 15001;
    owner.src_prefix = 32;
    owner.src_network = inet_addr("192.0.2.7");
    plan.entries.push_back(owner);
    EXPECT_FALSE(plan.allows_fallback("sf0", 443));
    EXPECT_TRUE(plan.allows_fallback("sf1", 443));
    EXPECT_TRUE(plan.allows_fallback("sf0", 80));
    plan.entries[0].wire_port = 0;
    EXPECT_FALSE(plan.allows_fallback("sf0", 80));
    plan.entries[0].ifname = "*";
    EXPECT_FALSE(plan.allows_fallback("sf1", 80));
    plan.entries.clear();
    plan.status = transparent_bind_plan_status::denied;
    EXPECT_FALSE(plan.allows_fallback("sf0", 443));
    plan.status = transparent_bind_plan_status::unsupported;
    EXPECT_FALSE(plan.allows_fallback("sf0", 443));
}
} // namespace
