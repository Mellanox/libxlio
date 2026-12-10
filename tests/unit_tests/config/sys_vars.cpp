/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "core/util/sys_vars.h"

#include <gtest/gtest.h>
#include <cstdlib>
#include <stdexcept>
#include <string>

// Exercise the real singleton, preserving the runner's configuration between tests.
class sys_vars_test : public testing::Test {
protected:
    void SetUp() override
    {
        const auto &config = mce_sys_var::safe_instance();
        m_was_frozen = config.unfreeze();
        m_heap_metadata_block = config.heap_metadata_block;
        m_worker_threads = config.worker_threads;
        m_progress_interval = config.progress_engine_interval_msec;
    }

    void TearDown() override
    {
        mce_sys_var::safe_instance().unfreeze();
        auto &config = mce_sys_var::safe_instance_non_const();
        config.heap_metadata_block = m_heap_metadata_block;
        config.worker_threads = m_worker_threads;
        config.progress_engine_interval_msec = m_progress_interval;
        if (m_was_frozen) {
            config.freeze();
        }
    }

private:
    bool m_was_frozen;
    size_t m_heap_metadata_block;
    uint16_t m_worker_threads;
    uint32_t m_progress_interval;
};

TEST_F(sys_vars_test, initializes_from_runner_configuration)
{
    const auto &config = safe_mce_sys();
    ASSERT_NE(nullptr, config.app_name);
    EXPECT_NE('\0', config.app_name[0]);
    const char *mode = std::getenv("XLIO_USE_NEW_CONFIG");
    const bool uses_registry = mode && std::string(mode) == "1";
    EXPECT_EQ(uses_registry, bool(config.get_runtime_registry()));
}

TEST_F(sys_vars_test, freeze_rejects_mutable_access_but_preserves_reads)
{
    auto &config = mce_sys_var::safe_instance_non_const();
    config.heap_metadata_block = 65536U;
    config.freeze();

    EXPECT_TRUE(config.get_frozen());
    EXPECT_THROW(mce_sys_var::safe_instance_non_const(), std::runtime_error);
    EXPECT_EQ(65536U, safe_mce_sys().heap_metadata_block);
}

TEST_F(sys_vars_test, unfreeze_reports_previous_state_and_allows_updates)
{
    const auto &config = mce_sys_var::safe_instance();
    config.freeze();
    EXPECT_TRUE(config.unfreeze());
    EXPECT_FALSE(config.get_frozen());

    mce_sys_var::safe_instance_non_const().heap_metadata_block = 131072U;
    EXPECT_EQ(131072U, safe_mce_sys().heap_metadata_block);
    EXPECT_FALSE(config.unfreeze());
}

TEST_F(sys_vars_test, worker_threads_disable_periodic_progress)
{
    auto &config = mce_sys_var::safe_instance_non_const();
    config.worker_threads = 2;
    config.progress_engine_interval_msec = 57;
    config.fixup_params();
    EXPECT_EQ(0U, config.progress_engine_interval_msec);
}

TEST_F(sys_vars_test, run_to_completion_preserves_periodic_progress)
{
    auto &config = mce_sys_var::safe_instance_non_const();
    config.worker_threads = 0;
    config.progress_engine_interval_msec = 57;
    config.fixup_params();
    EXPECT_EQ(57U, config.progress_engine_interval_msec);
}

TEST(sys_vars_cpuset, parses_list_and_ranges_without_modifying_input)
{
    char input[] = "1,3-5,9";
    cpu_set_t cpus;
    ASSERT_EQ(0, mce_sys_var::env_to_cpuset(input, &cpus));
    EXPECT_STREQ("1,3-5,9", input);
    EXPECT_EQ(5, CPU_COUNT(&cpus));
    for (int cpu : {1, 3, 4, 5, 9}) {
        EXPECT_TRUE(CPU_ISSET(cpu, &cpus));
    }
}

TEST(sys_vars_cpuset, parses_hex_mask_without_modifying_input)
{
    char input[] = "0x2a";
    cpu_set_t cpus;
    ASSERT_EQ(0, mce_sys_var::env_to_cpuset(input, &cpus));
    EXPECT_STREQ("0x2a", input);
    EXPECT_EQ(3, CPU_COUNT(&cpus));
    for (int cpu : {1, 3, 5}) {
        EXPECT_TRUE(CPU_ISSET(cpu, &cpus));
    }
}

TEST(sys_vars_cpuset, rejects_empty_masks_and_out_of_range_cpus)
{
    char empty_mask[] = "0x0";
    std::string out_of_range = std::to_string(CPU_SETSIZE);
    cpu_set_t cpus;
    EXPECT_EQ(-1, mce_sys_var::env_to_cpuset(empty_mask, &cpus));
    EXPECT_EQ(-1, mce_sys_var::env_to_cpuset(&out_of_range[0], &cpus));
}
