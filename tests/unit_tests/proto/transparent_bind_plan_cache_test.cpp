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
// Own a temporary file for one manual bind plan. Tests pass its path to the cache to
// exercise the same file reader used at startup.
class manual_file {
public:
    // Create an empty file with a unique name. Close the initial descriptor so tests and
    // the cache can reopen the file by name.
    manual_file()
    {
        int fd = mkstemp(m_path);
        if (fd < 0) {
            throw std::runtime_error("mkstemp");
        }
        close(fd);
    }

    // Remove the temporary file at the end of the test. A test can also remove it earlier
    // to exercise a missing file.
    ~manual_file() { unlink(m_path); }

    // Replace the file contents with the supplied text. Close the output stream before
    // the cache opens the file.
    void write(const std::string &contents) { std::ofstream(m_path) << contents; }

    // Writable file name template that mkstemp replaces with a unique path. Tests pass this
    // path to the manual reader and remove the file after use.
    char m_path[32] = "/tmp/xlio-plan-XXXXXX";
};
} // namespace

static const std::string entry =
    R"({"interface":"sf-in","wire_port":443,"source":"10.1.2.0/24","destination":"10.2.0.0/16"})";
static std::string listener(const std::string &ip, unsigned port, const std::string &entries)
{
    return R"({"bind_address":")" + ip + R"(","listen_port":)" + std::to_string(port) +
        R"(,"entries":[)" + entries + "]}";
}
static std::string document(const std::string &listeners)
{
    return R"({"version":1,"listeners":[)" + listeners + "]}";
}

namespace {
TEST(transparent_bind_plan_cache_test, manual_reader_replays_large_compact_export)
{
    transparent_bind_plan discovered;
    transparent_bind_plan_entry rule;
    // A legal 15-byte interface name can occupy 90 bytes when JSON escapes its bytes.
    rule.m_ifname.assign(15, '\x01');
    rule.m_src_network = inet_addr("198.100.100.100");
    rule.m_dst_network = inet_addr("203.100.100.100");
    rule.m_src_prefix = rule.m_dst_prefix = 32;
    const auto target = inet_addr("192.100.100.100");
    for (uint16_t port = 40000; port < 40000 + 4096; ++port) {
        rule.m_wire_port = port;
        discovered.m_listeners.push_back({target, port, {rule}});
    }
    discovered.validate();
    const auto json = discovered.to_json();
    ASSERT_GT(json.size(), 1024U * 1024U);
    manual_file file;
    file.write(json);
    transparent_bind_plan_cache manual(true, file.m_path);
    ASSERT_NE(nullptr, manual.snapshot());
    EXPECT_EQ(discovered.entry_count(), manual.snapshot()->entry_count());
    EXPECT_TRUE(json == manual.snapshot()->to_json());
}

TEST(transparent_bind_plan_validation, checks_interface_and_normalized_ipv4_subnets)
{
    transparent_bind_plan plan;
    auto &listener = plan.listener_for(0, 15001);
    listener.m_entries.emplace_back();
    auto &rule = listener.m_entries.front();
    rule.m_ifname = "sf-in";
    rule.m_wire_port = 443;
    rule.m_origin = "test rule";
    rule.m_src_network = inet_addr("192.0.2.0");
    rule.m_src_prefix = 24;
    EXPECT_NO_THROW(plan.validate());
    rule.m_src_network = inet_addr("192.0.2.7");
    EXPECT_THROW(plan.validate(), std::invalid_argument);
    rule.m_src_prefix = 32;
    rule.m_dst_prefix = 33;
    EXPECT_THROW(plan.validate(), std::invalid_argument);
    rule.m_dst_prefix = 0;
    rule.m_ifname = "sf*";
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
    rule.m_ifname = "sf-in";
    rule.m_wire_port = 443;
    plan.listener_for(0, 15001).m_entries.push_back(rule);
    rule.m_ifname = "sf-out";
    plan.listener_for(0, 15002).m_entries.push_back(rule);
    rule.m_ifname = "*";
    rule.m_wire_port = 0;
    plan.listener_for(0, 15003).m_entries.push_back(rule);
    EXPECT_NO_THROW(plan.validate());
    plan.m_listeners.back().m_entries.back().m_wire_port = 443;
    EXPECT_THROW(plan.validate(), std::invalid_argument);
}
TEST(transparent_bind_plan_validation, rejects_plans_larger_than_the_entry_limit)
{
    transparent_bind_plan plan;
    plan.listener_for(0, 15001).m_entries.resize(4096U);
    plan.listener_for(0, 15002).m_entries.emplace_back();
    try {
        plan.validate();
        FAIL() << "Accepted oversized plan";
    } catch (const std::invalid_argument &err) {
        EXPECT_NE(std::string::npos, std::string(err.what()).find("4096"));
    }
}

TEST(transparent_bind_plan_cache_test, exported_partial_plan_replays_on_effective_listener_ports)
{
    transparent_bind_plan discovered;
    discovered.m_status = transparent_bind_plan_status::unsupported;
    discovered.m_diagnostic = "Another rule could not be compiled";
    transparent_bind_plan_entry selector;
    selector.m_ifname = "sf\"a";
    selector.m_wire_port = 443;
    discovered.listener_for(0, 0).m_entries.push_back(selector);
    selector.m_wire_port = 0;
    const auto target = inet_addr("192.0.2.7");
    discovered.listener_for(target, 8443).m_entries.push_back(selector);
    discovered.validate();

    manual_file file;
    file.write(discovered.to_json());
    transparent_bind_plan_cache manual(true, file.m_path);
    const auto *plan = manual.snapshot();
    ASSERT_NE(nullptr, plan);
    ASSERT_EQ(discovered.to_json(), plan->to_json());
    ASSERT_EQ(2U, plan->m_listeners.size());
    const auto &preserve = plan->m_listeners[0];
    const auto &fixed = plan->m_listeners[1];
    uint16_t wire = 0;
    EXPECT_TRUE(plan->match_wire_port(preserve, preserve.m_entries.at(0), 0, 443, wire));
    EXPECT_EQ(443U, wire);
    EXPECT_FALSE(plan->match_wire_port(preserve, preserve.m_entries.at(0), 0, 8443, wire));
    EXPECT_TRUE(plan->match_wire_port(fixed, fixed.m_entries.at(0), 0, 8443, wire));
    EXPECT_EQ(0U, wire);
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
        next.m_ifname = "*";
        next.m_wire_port = 80;
        plan.listener_for(0, 8080).m_entries.push_back(next);
        next.m_wire_port = 443;
        plan.listener_for(0, 8443).m_entries.push_back(next);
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
    ASSERT_EQ(2U, plan->entry_count());
    EXPECT_EQ(8443U, plan->m_listeners.at(1).m_target_port);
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
            plan.m_status = status;
            return plan;
        };
        const auto *plan = cache.get_plan(scan);
        EXPECT_EQ(status, plan->m_status);
        EXPECT_EQ(plan, cache.get_plan(scan));
        EXPECT_EQ(plan, cache.snapshot());
        EXPECT_EQ(1U, scans);
        if (status == transparent_bind_plan_status::failed) {
            EXPECT_EQ("broken fixture", plan->m_diagnostic);
        }
    }
}
TEST(transparent_bind_plan_cache_test, manual_plan_reads_once_and_matches_listener_addresses)
{
    manual_file file;
    auto any =
        R"({"interface":"*","wire_port":"any","source":"0.0.0.0/0","destination":"203.0.113.9/32"})";
    file.write(document(listener("0.0.0.0", 15001, entry) + "," +
                        listener("192.0.2.1", 15002, any) + "," +
                        listener("192.0.2.2", 15002, "")));
    transparent_bind_plan_cache cache(true, file.m_path);
    ASSERT_NE(nullptr, cache.snapshot());
    file.write("replaced");
    unsigned scans = 0;
    const auto *plan = cache.get_plan([&] {
        ++scans;
        return transparent_bind_plan();
    });
    EXPECT_EQ(0U, scans);
    EXPECT_EQ(transparent_bind_plan_status::complete, plan->m_status) << plan->m_diagnostic;
    EXPECT_TRUE(plan->m_manual);
    ASSERT_EQ(2U, plan->entry_count());
    ASSERT_EQ(3U, plan->m_listeners.size());
    EXPECT_TRUE(plan->m_listeners[2].m_entries.empty());
    auto &fixed = plan->m_listeners[0].m_entries.at(0);
    uint16_t port = 0;
    EXPECT_TRUE(plan->match_wire_port(plan->m_listeners[0], fixed, 0, 15001, port));
    EXPECT_EQ(443, port);
    EXPECT_EQ(inet_addr("10.1.2.0"), fixed.m_src_network);
    EXPECT_EQ(24, fixed.m_src_prefix);
    EXPECT_FALSE(
        plan->match_wire_port(plan->m_listeners[0], fixed, inet_addr("192.0.2.1"), 15001, port));
    EXPECT_FALSE(plan->match_wire_port(plan->m_listeners[0], fixed, 0, 443, port));
    auto &wild = plan->m_listeners[1].m_entries.at(0);
    EXPECT_TRUE(plan->match_wire_port(plan->m_listeners[1], wild, 0, 15002, port));
    EXPECT_TRUE(
        plan->match_wire_port(plan->m_listeners[1], wild, inet_addr("192.0.2.1"), 15002, port));
    EXPECT_EQ(0, port);
    EXPECT_EQ(0, wild.m_src_prefix);
    EXPECT_EQ(32, wild.m_dst_prefix);
}
TEST(transparent_bind_plan_cache_test, manual_reader_rejects_host_bits_in_source_and_destination)
{
    manual_file file;
    for (const char *cidr : {"1.2.3.4/24", "192.0.2.129/25", "0.0.0.1/0"}) {
        for (const std::string &original :
             {std::string("10.1.2.0/24"), std::string("10.2.0.0/16")}) {
            std::string rule = entry;
            rule.replace(rule.find(original), original.size(), cidr);
            SCOPED_TRACE(rule);
            file.write(document(listener("0.0.0.0", 15001, rule)));
            try {
                transparent_bind_plan_cache cache(true, file.m_path);
                ADD_FAILURE() << "Accepted a subnet with host bits set";
            } catch (const std::invalid_argument &err) {
                EXPECT_NE(std::string::npos, std::string(err.what()).find("invalid subnet"))
                    << err.what();
            }
        }
    }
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
                                        bad("15001", "-1"),
                                        bad("15001", "true"),
                                        bad("/24", "/33"),
                                        bad("/24", "/-1"),
                                        bad("0.0.0.0", "::1"),
                                        bad("source", "other"),
                                        bad("sf-in", "sf*"),
                                        bad("sf-in", "a/b"),
                                        bad("sf-in", "\\u0000"),
                                        bad("10.1.2.0", "bad"),
                                        bad("443", "443,\"extra\":1"),
                                        document(one + "," + listener("192.0.2.1", 1999, entry)),
                                        std::string(2U * 1024U * 1024U + 1U, ' ')};
    auto wrong_version = document(one);
    wrong_version.replace(wrong_version.find("version\":1"), 10, "version\":2");
    invalid.push_back(wrong_version);
    auto conflict = listener("192.0.2.1", 1999, entry);
    conflict.replace(conflict.find("sf-in"), 5, "*");
    conflict.replace(conflict.find("10.1.2.0"), 8, "10.4.5.0");
    invalid.push_back(document(one + "," + conflict));
    unsigned scans = 0;
    auto scan = [&] {
        ++scans;
        return transparent_bind_plan();
    };
    for (const auto &s : invalid) {
        file.write(s);
        EXPECT_THROW(transparent_bind_plan_cache(true, file.m_path), std::invalid_argument)
            << s.substr(0, 200);
    }
    EXPECT_THROW(transparent_bind_plan_cache(true, "relative.json"), std::invalid_argument);
    unlink(file.m_path);
    transparent_bind_plan_cache missing(true, file.m_path);
    EXPECT_EQ(transparent_bind_plan_source::unreadable_file, missing.source());
    EXPECT_EQ(transparent_bind_plan_status::failed, missing.get_plan(scan)->m_status);
    transparent_bind_plan_cache disabled(false, file.m_path);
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
        transparent_bind_plan_cache cache(true, file.m_path);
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
        e.m_ifname = "*";
        e.m_wire_port = 80;
        e.m_origin = "first kernel rule";
        candidate.listener_for(0, 15001).m_entries.push_back(e);
        e.m_wire_port = 443;
        e.m_origin = "second kernel rule";
        candidate.listener_for(inet_addr("192.0.2.1"), 15001).m_entries.push_back(e);
        return candidate;
    });
    EXPECT_EQ(transparent_bind_plan_status::failed, plan->m_status);
    EXPECT_TRUE(plan->m_listeners.empty());
    EXPECT_NE(std::string::npos, plan->m_diagnostic.find("first kernel rule"));
    EXPECT_NE(std::string::npos, plan->m_diagnostic.find("second kernel rule"));
}

TEST(transparent_bind_plan_cache_test,
     automatic_validation_discards_even_independent_entries_on_owner_conflict)
{
    transparent_bind_plan_cache cache(true, "");
    auto *plan = cache.get_plan([] {
        transparent_bind_plan candidate;
        transparent_bind_plan_entry e;
        e.m_ifname = "*";
        e.m_wire_port = 80;
        candidate.listener_for(0, 15001).m_entries.push_back(e);
        e.m_wire_port = 443;
        e.m_origin = "rule A";
        candidate.listener_for(0, 15001).m_entries.push_back(e);
        e.m_ifname = "sf0";
        e.m_origin = "rule B";
        candidate.listener_for(0, 15002).m_entries.push_back(e);
        return candidate;
    });
    EXPECT_EQ(transparent_bind_plan_status::failed, plan->m_status);
    EXPECT_TRUE(plan->m_listeners.empty());
    for (const auto *detail : {"443", "rule A", "rule B", "15001", "15002", "sf0"}) {
        EXPECT_NE(std::string::npos, plan->m_diagnostic.find(detail)) << plan->m_diagnostic;
    }
}

TEST(transparent_bind_plan_cache_test, port_preserving_catch_all_checks_fixed_port_ownership)
{
    for (uint16_t target : {443, 8443}) {
        transparent_bind_plan_cache cache(true, "");
        auto *plan = cache.get_plan([&] {
            transparent_bind_plan candidate;
            transparent_bind_plan_entry redirect;
            redirect.m_ifname = "*";
            redirect.m_origin = "port-preserving target";
            candidate.listener_for(0, 0).m_entries.push_back(redirect);
            redirect.m_wire_port = 443;
            redirect.m_origin = "fixed redirect";
            candidate.listener_for(0, target).m_entries.push_back(redirect);
            return candidate;
        });
        if (target == 443) {
            EXPECT_EQ(transparent_bind_plan_status::complete, plan->m_status);
            EXPECT_EQ(2U, plan->entry_count());
        } else {
            EXPECT_EQ(transparent_bind_plan_status::failed, plan->m_status);
            EXPECT_TRUE(plan->m_listeners.empty());
            EXPECT_NE(std::string::npos, plan->m_diagnostic.find("Conflicting wire port 443"));
        }
    }
}

TEST(transparent_bind_plan_cache_test, automatic_ip_and_preserved_wire_port_selection)
{
    transparent_bind_plan plan;
    transparent_bind_plan_listener listener;
    transparent_bind_plan_entry policy;
    uint16_t port = 0;
    policy.m_wire_port = 443;
    EXPECT_TRUE(plan.match_wire_port(listener, policy, 0, 443, port));
    EXPECT_EQ(443, port);
    EXPECT_FALSE(plan.match_wire_port(listener, policy, 0, 80, port));
    EXPECT_FALSE(plan.match_wire_port(listener, policy, inet_addr("192.0.2.1"), 443, port));
    policy.m_wire_port = 0;
    EXPECT_TRUE(plan.match_wire_port(listener, policy, 0, 8443, port));
    EXPECT_EQ(8443, port);
    listener.m_target_ip = inet_addr("192.0.2.1");
    listener.m_target_port = 8000;
    EXPECT_TRUE(plan.match_wire_port(listener, policy, 0, 8000, port));
    EXPECT_TRUE(plan.match_wire_port(listener, policy, listener.m_target_ip, 8000, port));
    EXPECT_FALSE(plan.match_wire_port(listener, policy, inet_addr("192.0.2.2"), 8000, port));
}
} // namespace
