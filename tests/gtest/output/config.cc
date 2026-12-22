/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2022-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include <climits>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <fstream>
#include <unistd.h>
#include <utility>
#include <vector>

#include "common/subprocess_test.h"

/**
 * Base class for output/config tests.
 * Extends subprocess_test with JSON and environment configuration helpers.
 */
class output : public subprocess_test {
public:
    void SetUp() override
    {
        subprocess_test::SetUp();
        m_prefix = workspace_path("tests/gtest/output");
        m_output_file = "/tmp/xlio_gtest_config_" + std::to_string(getpid()) + ".txt";
    }

protected:
    static constexpr const char *SOCKET_CMD =
        "python3 -c 'import socket; s=socket.socket(); s.close()'";

    void check_file(const std::string &filename, const std::vector<std::string> &expected_strings,
                    const std::vector<std::string> &unexpected_strings = {})
    {
        std::string full_filename = m_prefix + "/" + filename;

        // LD_PRELOAD is already set for the gtest, it is inherited by the new process, no need
        // to do anything
        std::string cmd = "XLIO_USE_NEW_CONFIG=1 XLIO_CONFIG_FILE=" + full_filename + " ls";
        check_output(cmd, expected_strings, unexpected_strings);
    }

    // A null value unsets the variable in the child shell.
    void check_env(const std::vector<std::pair<const char *, const char *>> &env_vars,
                   const std::vector<std::string> &expected_strings,
                   const std::vector<std::string> &unexpected_strings = {})
    {
        std::string cmd;
        for (const auto &variable : env_vars) {
            if (!variable.second) {
                cmd += "unset " + std::string(variable.first) + "; ";
            }
        }
        cmd += "XLIO_USE_NEW_CONFIG=0 XLIO_TRACELEVEL=4 ";
        for (const auto &variable : env_vars) {
            if (variable.second) {
                cmd += std::string(variable.first) + "='";
                for (char ch : std::string(variable.second)) {
                    cmd += ch == '\'' ? "'\\''" : std::string(1, ch);
                }
                cmd += "' ";
            }
        }
        check_output(cmd + "ls", expected_strings, unexpected_strings);
    }

    std::string m_prefix;

private:
    void check_output(const std::string &cmd, const std::vector<std::string> &expected_strings,
                      const std::vector<std::string> &unexpected_strings)
    {
        exec_cmd_to_file(cmd, m_output_file);
        std::string text = read_file(m_output_file);

        for (const auto &expected : expected_strings) {
            // ASSERT and not EXPECT because if there are multiple failures the test output
            // becomes flooded, so we want to stop after the first failure
            ASSERT_TRUE(text.find(expected) != std::string::npos)
                << "Did not find '" << expected << "' in xlio output when running '" << cmd
                << "':" << std::endl
                << "START OF TEXT:" << std::endl
                << text << std::endl
                << "END OF TEXT";
        };
        for (const auto &unexpected : unexpected_strings) {
            ASSERT_TRUE(text.find(unexpected) == std::string::npos)
                << "Found unexpected '" << unexpected << "' in xlio output when running '" << cmd
                << "':" << std::endl
                << "START OF TEXT:" << std::endl
                << text << std::endl
                << "END OF TEXT";
        }
    }
};

/**
 * @test misc.config_show_sample_values
 * @brief
 *    Tests that various config values are shown at xlio start
 *
 * @details
 *    This test run a new process with LD_PRELOAD and captures the text output from xlio :
 *    - Various config values are set in a json config file
 *    - The test makes sure they are shown properly
 */
TEST_F(output, config_show_sample_values)
{
    check_file(
        "config-sample.json",
        {
            // We want there extra-wide lines for readability, tell clang-format to accept them
            // clang-format off

            // The config sources are shown - we check only the fixed part of the path,
            // because the full path changes depending on the WORKSPACE env var
            "output/config-sample.json",

            // Log level is always shown
            "XLIO INFO   : Log level                      INFO                       [monitor.log.level]",
        #ifdef DEFINED_UTLS
            // Simple boolean
            "Enable TLS RX offload          true                       [hardware_features.tcp.tls_offload.rx_enable, Reason: User-configured]",
        #endif
            // Simple number
            "Data threshold for flush       42                         [network.protocols.tcp.nodelay.byte_threshold, Reason: User-configured]",
            "[network.protocols.tcp.rto_floor_msec, Reason: User-configured]",
        #ifdef DEFINED_UTLS
            // 4096 is shown as 4K
            "DEK max cache size             4K                         [hardware_features.tcp.tls_offload.dek_cache_max_size, Reason: User-configured]",
        #endif
            "Enable hugepages               false                      [core.resources.hugepages.enable, Reason: User-configured]",
            // Boolean with translation from bool to multilock_t and back
            "Use mutex instead of spinlocks true                       [performance.threading.mutex_over_spinlock, Reason: User-configured]",
            // CONFIG_VAR_PROGRESS_ENGINE_INTERVAL is a special case, 0 is shown as '0 (Disabled)'
            "Periodic drain interval (msec) 0 (Disabled)               [performance.completion_queue.periodic_drain_msec, Reason: Auto-corrected (Forced when performance.threading.internal_handler.behavior=DELEGATE_TCP_TIMERS)]",
            // Another simple string
            "CPU affinity                   1,2,3                      [performance.threading.cpu_affinity, Reason: User-configured]",
            // Enum value is shown as a string
            "XLIO INFO   : Exception handling mode        log_error_undo_offload     [core.exception_handling.mode, Reason: User-configured]",
            // Not a power of 1024, hence shown in full accuracy
            "XLIO INFO   : RX poll duration (µsec)       2049                       [performance.polling.blocking_rx_poll_usec, Reason: User-configured]",
            // The accelaration rules array - Yey, recursion !
            "XLIO INFO   : Acceleration control rules                                [acceleration_control.rules]",
            "XLIO INFO   :                                0                          [acceleration_control.rules[0].id]",
            "XLIO INFO   :                                a                          [acceleration_control.rules[0].name]",
            "XLIO INFO   :                                Action 0 of rule a         [acceleration_control.rules[0].actions[0]]",
            "XLIO INFO   :                                1                          [acceleration_control.rules[1].id]",
            "XLIO INFO   :                                b                          [acceleration_control.rules[1].name]",
            "XLIO INFO   :                                Action 0 of rule b         [acceleration_control.rules[1].actions[0]]",
            "XLIO INFO   :                                xx                         [acceleration_control.rules[1].actions[1]]",
            "XLIO INFO   : 2 element(s) not shown                                    [acceleration_control.rules[2-3]]",
            "XLIO INFO   :                                4                          [acceleration_control.rules[4].id]",
            "XLIO INFO   :                                e                          [acceleration_control.rules[4].name]",
            "XLIO INFO   :                                Action 0 of rule e         [acceleration_control.rules[4].actions[0]]",
            "XLIO INFO   :                                5                          [acceleration_control.rules[5].id]",
            "XLIO INFO   :                                f                          [acceleration_control.rules[5].name]",
            "XLIO INFO   :                                Action 0 of rule f         [acceleration_control.rules[5].actions[0]]",
            // This comes from the NGINX profile, not from the .json - checks that we read runtime values and not from config registry
            "XLIO INFO   : Timer resolution (msec)        32                         [performance.threading.internal_handler.timer_msec, Reason: Profile (Nginx profile)]"
            // clang-format on
        },
        {
            // This should not be shown, despite being set in the json to 10 (= per socket), because
            // setting threading.internal_handler.behavior to "delegate" resets this value to
            // default
            "TX ring allocation logic       per_socket                 "
            "[performance.rings.tx.allocation_logic]",
        });
}

/**
 * @test output.config_show_default_values
 * @brief Tests defaults for settings omitted from JSON, sharing a single process.
 */
TEST_F(output, config_show_default_values)
{
    check_file("config-defaults.json",
               {
                   // clang-format off
                   "Ring TX buffer refill batch    256                        [performance.rings.tx.ring_tx_bufs_compensate]",
                   "Ring TX buffer reuse factor    0                          [performance.rings.tx.ring_tx_bufs_reuse_factor]"
                   // clang-format on
               });
}

TEST_F(output, ring_tx_buffers_json_values)
{
    check_file("config-ring-tx-buffers.json",
               {
                   // clang-format off
                   "Ring TX buffer refill batch    512                        [performance.rings.tx.ring_tx_bufs_compensate, Reason: User-configured]",
                   "Ring TX buffer reuse factor    7                          [performance.rings.tx.ring_tx_bufs_reuse_factor, Reason: User-configured]"
                   // clang-format on
               });
}

TEST_F(output, ring_tx_buffers_environment_validation)
{
    struct test_case {
        const char *compensate;
        const char *reuse_factor;
        unsigned expected_compensate;
        unsigned expected_reuse_factor;
        bool invalid;
    };

    static const test_case cases[] = {
        {nullptr, nullptr, 256U, 0U, false},
        {"512", "7", 512U, 7U, false},
        {"1", "1", 1U, 1U, false},
        {"1073741824", "4294967295", 1073741824U, 4294967295U, false},
        {"7", "-1", 256U, 0U, true},
        {"256", "0", 256U, 0U, false},
        {"0", "-1", 256U, 0U, true},
        {"-1", "-1", 256U, 0U, true},
        {"invalid", "invalid", 256U, 0U, true},
        {"2147483648", "4294967296", 256U, 0U, true},
        {"256tail", "100tail", 256U, 0U, true},
    };

    for (const auto &item : cases) {
        std::vector<std::string> expected_strings;
        std::vector<std::string> unexpected_strings;
        if (item.invalid) {
            expected_strings.emplace_back("Using default [256]");
            expected_strings.emplace_back("Using default [0]");
        } else {
            unexpected_strings.emplace_back("XLIO_RING_TX_BUFS_REUSE_FACTOR=0 must be");
        }

        struct expected_parameter {
            const char *label;
            const char *variable;
            unsigned value;
        };
        const expected_parameter parameters[] = {
            {"Ring TX buffer refill batch", "[XLIO_RING_TX_BUFS_COMPENSATE]",
             item.expected_compensate},
            {"Ring TX buffer reuse factor", "[XLIO_RING_TX_BUFS_REUSE_FACTOR]",
             item.expected_reuse_factor},
        };
        for (const auto &parameter : parameters) {
            char line[128];
            std::snprintf(line, sizeof(line), "%-30s %-26u %s", parameter.label, parameter.value,
                          parameter.variable);
            expected_strings.emplace_back(line);
        }

        ASSERT_NO_FATAL_FAILURE(check_env({{"XLIO_RING_TX_BUFS_COMPENSATE", item.compensate},
                                           {"XLIO_RING_TX_BUFS_REUSE_FACTOR", item.reuse_factor}},
                                          expected_strings, unexpected_strings));
    }
}

/**
 * @test output.tcp_rto_floor_environment_validation
 * @brief Environment parsing accepts both endpoints and defaults invalid values.
 */
TEST_F(output, tcp_rto_floor_environment_validation)
{
    struct test_case {
        const char *value;
        unsigned expected_msec;
        const char *warning;
    };

    static const test_case cases[] = {
        {"1", 1U, nullptr},
        {"120000", 120000U, nullptr},
        {"0", 600U, "is out of range [1, 120000]. Using default [600] msec."},
        {"120001", 600U, "is out of range [1, 120000]. Using default [600] msec."},
        {"invalid", 600U, "is not an unsigned decimal 32-bit value. Using default [600] msec."},
        {"4294967296", 600U, "is not an unsigned decimal 32-bit value. Using default [600] msec."},
    };

    for (const auto &item : cases) {
        std::string cmd = "XLIO_USE_NEW_CONFIG=0 XLIO_TRACELEVEL=4 "
                          "XLIO_TCP_RTO_FLOOR_MSEC=" +
            std::string(item.value) + " " + SOCKET_CMD;
        exec_cmd_to_file(cmd, m_output_file);

        std::ifstream ifs(m_output_file);
        std::string text(std::istreambuf_iterator<char>(ifs), {});
        ifs.close();

        if (item.warning) {
            EXPECT_NE(std::string::npos, text.find(item.warning)) << "value=" << item.value;
        }

        const std::string label = "TCP RTO Floor (msec)";
        const std::string variable = "[XLIO_TCP_RTO_FLOOR_MSEC]";
        size_t value_pos = text.find(label);
        ASSERT_NE(std::string::npos, value_pos) << "value=" << item.value << "\n" << text;
        value_pos += label.size();
        size_t variable_pos = text.find(variable, value_pos);
        ASSERT_NE(std::string::npos, variable_pos) << "value=" << item.value << "\n" << text;

        std::string value_field = text.substr(value_pos, variable_pos - value_pos);
        char *end = nullptr;
        unsigned long observed_msec = strtoul(value_field.c_str(), &end, 10);
        ASSERT_NE(value_field.c_str(), end) << "value=" << item.value << "\n" << text;
        EXPECT_EQ(item.expected_msec, observed_msec) << "value=" << item.value;
    }
}

/**
 * @test misc.config_cpu_affinity_invalid_value
 * @brief
 *    Tests that invalid cpu_affinity value triggers a WARNING
 *
 * @details
 *    When setting performance.threading.cpu_affinity to an invalid value like "sdfsdf",
 *    XLIO should emit a WARNING log message and fall back to cpu-0.
 */
TEST_F(output, config_cpu_affinity_invalid_value)
{
    check_file(
        "config-cpu-affinity-invalid.json",
        {
            // We expect a WARNING message for invalid cpu_affinity value
            // clang-format off
            "XLIO WARNING: Failed to set internal thread affinity: sdfsdf...  deferring to cpu-0."
            // clang-format on
        });
}

/**
 * @test misc.config_cpu_affinity_default_value
 * @brief
 *    Tests that default cpu_affinity value "-1" does not trigger any error or warning
 *
 * @details
 *    When setting performance.threading.cpu_affinity to "-1" (which means
 *    "disable internal thread affinity setting"), XLIO should NOT emit any
 *    error or warning. Value of -1 is a valid documented special value.
 *    Note: Since "-1" is the default, XLIO won't print it in the config output.
 */
TEST_F(output, config_cpu_affinity_default_value)
{
    check_file("config-cpu-affinity-default.json",
               {// Just verify the config file is loaded
                "config-cpu-affinity-default.json"},
               {// This should NOT appear - "-1" is a valid value meaning "disabled"
                "Failed to set internal thread affinity"});
}

/**
 * @test misc.config_show_sample_values_2rules
 * @brief
 *    With only 2 acceleration control rules, we should not see the "element(s) not shown" message
 */
TEST_F(output, config_show_sample_values_2rules)
{
    check_file(
        "config-sample-2rules.json",
        {
            // We want there extra-wide lines for readability, tell clang-format to accept them
            // clang-format off

            // The config sources are shown
            "output/config-sample-2rules.json",

            // The accelaration rules array with only 2 rules
            "XLIO INFO   : Acceleration control rules                                [acceleration_control.rules]",
            "XLIO INFO   :                                0                          [acceleration_control.rules[0].id]",
            "XLIO INFO   :                                a                          [acceleration_control.rules[0].name]",
            "XLIO INFO   :                                Action 0 of rule a         [acceleration_control.rules[0].actions[0]]",
            "XLIO INFO   :                                1                          [acceleration_control.rules[1].id]",
            "XLIO INFO   :                                b                          [acceleration_control.rules[1].name]",
            "XLIO INFO   :                                Action 0 of rule b         [acceleration_control.rules[1].actions[0]]",
            "XLIO INFO   :                                xx                         [acceleration_control.rules[1].actions[1]]"
            // clang-format on
        },
        {// This is NOT expected
         "element(s) not shown"});
}

/**
 * @test misc.config_show_sample_values_4rules
 * @brief
 *    With only 4 acceleration control rules, we should not see the "element(s) not shown" message
 */
TEST_F(output, config_show_sample_values_4rules)
{
    check_file(
        "config-sample-4rules.json",
        {
            // We want there extra-wide lines for readability, tell clang-format to accept them
            // clang-format off

            // The config sources are shown
            "output/config-sample-4rules.json",

            // The accelaration rules array with only 4 rules
            "XLIO INFO   : Acceleration control rules                                [acceleration_control.rules]",
            "XLIO INFO   :                                0                          [acceleration_control.rules[0].id]",
            "XLIO INFO   :                                a                          [acceleration_control.rules[0].name]",
            "XLIO INFO   :                                Action 0 of rule a         [acceleration_control.rules[0].actions[0]]",
            "XLIO INFO   :                                1                          [acceleration_control.rules[1].id]",
            "XLIO INFO   :                                b                          [acceleration_control.rules[1].name]",
            "XLIO INFO   :                                Action 0 of rule b         [acceleration_control.rules[1].actions[0]]",
            "XLIO INFO   :                                xx                         [acceleration_control.rules[1].actions[1]]",
            "XLIO INFO   :                                2                          [acceleration_control.rules[2].id]",
            "XLIO INFO   :                                c                          [acceleration_control.rules[2].name]",
            "XLIO INFO   :                                Action 0 of rule c         [acceleration_control.rules[2].actions[0]]",
            "XLIO INFO   :                                3                          [acceleration_control.rules[3].id]",
            "XLIO INFO   :                                d                          [acceleration_control.rules[3].name]",
            "XLIO INFO   :                                Action 0 of rule d         [acceleration_control.rules[3].actions[0]]"
            // clang-format on
        },
        {// This is NOT expected
         "element(s) not shown"});
}

/**
 * @test misc.config_show_sample_values_5rules
 * @brief
 *    With 5 acceleration control rules, we should  see the "element(s) not shown" message with a
 * single element [2]
 */
TEST_F(output, config_show_sample_values_5rules)
{
    check_file(
        "config-sample-5rules.json",
        {
            // We want there extra-wide lines for readability, tell clang-format to accept them
            // clang-format off

            // The config sources are shown
            "output/config-sample-5rules.json",

            // The accelaration rules array with 5 rules
            "XLIO INFO   : Acceleration control rules                                [acceleration_control.rules]",
            "XLIO INFO   :                                0                          [acceleration_control.rules[0].id]",
            "XLIO INFO   :                                a                          [acceleration_control.rules[0].name]",
            "XLIO INFO   :                                Action 0 of rule a         [acceleration_control.rules[0].actions[0]]",
            "XLIO INFO   :                                1                          [acceleration_control.rules[1].id]",
            "XLIO INFO   :                                b                          [acceleration_control.rules[1].name]",
            "XLIO INFO   :                                Action 0 of rule b         [acceleration_control.rules[1].actions[0]]",
            "XLIO INFO   :                                xx                         [acceleration_control.rules[1].actions[1]]",
            "XLIO INFO   : 1 element(s) not shown                                    [acceleration_control.rules[2]]",
            "XLIO INFO   :                                3                          [acceleration_control.rules[3].id]",
            "XLIO INFO   :                                d                          [acceleration_control.rules[3].name]",
            "XLIO INFO   :                                Action 0 of rule d         [acceleration_control.rules[3].actions[0]]",
            "XLIO INFO   :                                4                          [acceleration_control.rules[4].id]",
            "XLIO INFO   :                                e                          [acceleration_control.rules[4].name]",
            "XLIO INFO   :                                Action 0 of rule e         [acceleration_control.rules[4].actions[0]]"
            // clang-format on
        });
}

/**
 * @test misc.config_show_negative_values
 * @brief
 *    Tests that negative config values are displayed correctly (not as huge unsigned values)
 *
 * @details
 *    When setting negative values (like -1 or -2) on integer config parameters that allow them,
 *    XLIO should display the actual negative value, not a huge number from signed-to-unsigned
 *    conversion.
 */
TEST_F(output, config_show_negative_values)
{
    check_file("config-negative-values.json",
               {
                   // clang-format off
            // Negative values should be displayed as-is, not as huge unsigned values
            // -1 should appear as "-1", not as "18446744073709551615"
            "XLIO INFO   : RX poll duration (µsec)       -1                         [performance.polling.blocking_rx_poll_usec, Reason: User-configured]",
            "XLIO INFO   : Select/poll duration (µsec)   -1                         [performance.polling.iomux.poll_usec, Reason: User-configured]",
            "XLIO INFO   : Offload transition poll count  -1                         [performance.polling.offload_transition_poll_count, Reason: User-configured]"
                   // clang-format on
               },
               {// These huge values should NOT appear - they indicate the signed-to-unsigned bug
                "18446744073709551614", "18446744073709551615"});
}

/**
 * @test output.config_pid_substitution_legacy
 * @brief %d in XLIO_REPORT_FILE (legacy env vars) is replaced with the process PID.
 */
TEST_F(output, config_pid_substitution_legacy)
{
    std::string report_dir = "/tmp/xlio_test_pid_" + std::to_string(getpid());
    ASSERT_EQ(system(("mkdir -p " + report_dir).c_str()), 0) << "Failed to create test directory";

    std::string report_pattern = "xlio_report_";

    // Use legacy env vars: XLIO_INLINE_CONFIG's parser rejects '%' in values.
    // Force legacy config path — CI may inherit XLIO_USE_NEW_CONFIG=1 which
    // would skip get_env_params() and ignore XLIO_PRINT_REPORT/XLIO_REPORT_FILE.
    std::string cmd = "XLIO_USE_NEW_CONFIG=0 XLIO_PRINT_REPORT=1 XLIO_REPORT_FILE=" + report_dir +
        "/" + report_pattern + "%d.txt " + SOCKET_CMD + " > " + m_output_file + " 2>&1";
    int rc = system(cmd.c_str());
    ASSERT_EQ(rc, 0) << "Command failed: " << cmd;

    std::string find_cmd = "ls " + report_dir + "/" + report_pattern + "*.txt 2>/dev/null";
    FILE *pipe = popen(find_cmd.c_str(), "r");
    ASSERT_NE(pipe, nullptr);
    char found_path[PATH_MAX];
    bool found = (fgets(found_path, sizeof(found_path), pipe) != nullptr);
    pclose(pipe);

    ASSERT_TRUE(found) << "No report file matching " << report_pattern << "*.txt found in "
                       << report_dir;

    size_t len = strlen(found_path);
    if (len > 0 && found_path[len - 1] == '\n') {
        found_path[len - 1] = '\0';
    }

    std::string found_str(found_path);
    ASSERT_TRUE(found_str.find("%d") == std::string::npos)
        << "Report filename still contains literal %d: " << found_str;

    std::ifstream ifs(found_path);
    ASSERT_TRUE(ifs.is_open()) << "Cannot open report file: " << found_str;
    std::string text(std::istreambuf_iterator<char>(ifs), {});
    ASSERT_TRUE(text.find("# XLIO Tuning Report") != std::string::npos)
        << "Report file is missing preamble";

    int unused __attribute__((unused)) = system(("rm -rf " + report_dir).c_str());
}

/**
 * @test output.config_pid_substitution_new_config
 * @brief %d in monitor.report.file_path (new config system) is replaced with the process PID.
 */
TEST_F(output, config_pid_substitution_new_config)
{
    std::string report_dir = "/tmp/xlio_test_pid_nc_" + std::to_string(getpid());
    ASSERT_EQ(system(("mkdir -p " + report_dir).c_str()), 0) << "Failed to create test directory";

    std::string report_pattern = "xlio_report_";

    // Write a JSON config with %d in the report path.
    // Unlike XLIO_INLINE_CONFIG (which rejects '%'), JSON config files
    // handle '%d' in string values without issue.
    std::string config_file = m_prefix + "/pid_test_config.json";
    {
        std::ofstream cfg(config_file);
        cfg << R"({ "monitor": { "report": { "mode": "enable", "file_path": ")" << report_dir << "/"
            << report_pattern << R"(%d.txt" } } })";
    }

    std::string cmd = "XLIO_USE_NEW_CONFIG=1 XLIO_CONFIG_FILE=" + config_file + " " +
        std::string(SOCKET_CMD) + " > " + m_output_file + " 2>&1";
    int rc = system(cmd.c_str());
    ASSERT_EQ(rc, 0) << "Command failed: " << cmd;

    std::string find_cmd = "ls " + report_dir + "/" + report_pattern + "*.txt 2>/dev/null";
    FILE *pipe = popen(find_cmd.c_str(), "r");
    ASSERT_NE(pipe, nullptr);
    char found_path[PATH_MAX];
    bool found = (fgets(found_path, sizeof(found_path), pipe) != nullptr);
    pclose(pipe);

    ASSERT_TRUE(found) << "No report file matching " << report_pattern << "*.txt found in "
                       << report_dir;

    size_t len = strlen(found_path);
    if (len > 0 && found_path[len - 1] == '\n') {
        found_path[len - 1] = '\0';
    }

    std::string found_str(found_path);
    ASSERT_TRUE(found_str.find("%d") == std::string::npos)
        << "Report filename still contains literal %d: " << found_str;

    std::ifstream ifs(found_path);
    ASSERT_TRUE(ifs.is_open()) << "Cannot open report file: " << found_str;
    std::string text(std::istreambuf_iterator<char>(ifs), {});
    ASSERT_TRUE(text.find("# XLIO Tuning Report") != std::string::npos)
        << "Report file is missing preamble";

    unlink(config_file.c_str());
    int unused __attribute__((unused)) = system(("rm -rf " + report_dir).c_str());
}

/**
 * @test output.config_stats_file_pid_substitution_after_fork_new_config
 * @brief monitor.stats.file_path with %d is reopened with the child PID after fork.
 */
TEST_F(output, config_stats_file_pid_substitution_after_fork_new_config)
{
    std::string stats_dir = "/tmp/xlio_test_stats_pid_nc_" + std::to_string(getpid());
    ASSERT_EQ(system(("mkdir -p " + stats_dir).c_str()), 0) << "Failed to create test directory";

    std::string stats_pattern = "xlio_stats_";
    std::string config_file = m_prefix + "/stats_pid_test_config.json";
    {
        std::ofstream cfg(config_file);
        cfg << R"({ "monitor": { "stats": { "fd_num": 16, "file_path": ")" << stats_dir << "/"
            << stats_pattern << R"(%d.log" } } })";
    }

    std::string cmd = "XLIO_USE_NEW_CONFIG=1 XLIO_CONFIG_FILE=" + config_file +
        " python3 -c 'import os, socket; s=socket.socket(); pid=os.fork(); "
        "os._exit(0) if pid == 0 else os.waitpid(pid, 0)' > " +
        m_output_file + " 2>&1";
    int rc = system(cmd.c_str());
    ASSERT_EQ(rc, 0) << "Command failed: " << cmd;

    DIR *dir = opendir(stats_dir.c_str());
    ASSERT_NE(dir, nullptr) << "Cannot open stats directory: " << stats_dir;

    size_t file_count = 0;
    while (dirent *entry = readdir(dir)) {
        std::string filename = entry->d_name;
        const std::string stats_suffix = ".log";
        bool is_stats_file = filename.find(stats_pattern) == 0 &&
            filename.size() >= stats_suffix.size() &&
            filename.compare(filename.size() - stats_suffix.size(), stats_suffix.size(),
                             stats_suffix) == 0;
        if (is_stats_file) {
            ++file_count;
            unlink((stats_dir + "/" + filename).c_str());
        }
    }
    closedir(dir);

    ASSERT_EQ(file_count, 2U) << "Expected separate parent and child stats files under "
                              << stats_dir;

    unlink(config_file.c_str());
    ASSERT_EQ(0, rmdir(stats_dir.c_str())) << "Failed to remove stats directory: " << stats_dir;
}

/**
 * @test misc.config_periodic_drain_max_cqes_zero
 * @brief
 *    Tests that periodic_drain_max_cqes=0 shows the correct parameter in output
 *
 * @details
 *    When user sets periodic_drain_max_cqes to 0, the log should show that specific
 *    parameter with value 0 and the correct config key, not a different parameter name.
 */
TEST_F(output, config_periodic_drain_max_cqes_zero)
{
    check_file("config-periodic-drain-max-cqes-zero.json",
               {
                   // clang-format off
            // Should show the parameter that was explicitly set to 0 with correct key
            "Max CQEs per periodic drain",
            "0 (Disabled)",
            "[performance.completion_queue.periodic_drain_max_cqes, Reason: User-configured]"
                   // clang-format on
               },
               {// Should NOT show the old combined "CQ Drain Thread" message
                "CQ Drain Thread"});
}

#if defined(DEFINED_ENVOY)
/**
 * @test output.config_envoy_workers_num
 * @brief
 *    Tests that configuring Envoy workers selects the Envoy application and profile.
 *
 * @details
 *    The configuration supplies the worker count and explicitly sets the profile to none.
 *    Verify that automatic Envoy profile selection and its change reason survive the
 *    user-settings pass, and that effective settings come from the Envoy profile.
 */
TEST_F(output, config_envoy_workers_num)
{
    check_file(
        "config-envoy-workers.json",
        {
            // clang-format off
            "Number of Envoy workers        4",
            "[applications.envoy.workers_num, Reason: User-configured]",
            "Application spec profile       envoy",
            "[profiles.spec, Reason: Auto-corrected (applications.envoy.workers_num > 0)]",
            "Timer resolution (msec)        32                         [performance.threading.internal_handler.timer_msec, Reason: Profile (Envoy profile)]",
            "TCP timer interval (msec)      256                        [network.protocols.tcp.timer_msec, Reason: Profile (Envoy profile)]",
            "Write buffer size (bytes)      2M                         [network.protocols.tcp.wmem, Reason: Profile (Envoy profile)]",
            "Max RX buffers per poll        128                        [performance.polling.max_rx_poll_batch, Reason: Profile (Envoy profile)]",
            "Periodic drain interval (msec) 0 (Disabled)               [performance.completion_queue.periodic_drain_msec, Reason: Profile (Envoy profile)]"
            // clang-format on
        },
        {"Nginx profile"});
}

/**
 * @test output.config_envoy_workers_env
 * @brief
 *    Tests that XLIO_ENVOY_WORKERS_NUM selects the Envoy application type on the
 *    environment path.
 *
 * @details
 *    Same selection contract as config_envoy_workers_num on the environment path: the
 *    parse commits the value only when it is positive, and a positive value selects
 *    APP_ENVOY, so the banner reports the worker count against the environment key.
 */
TEST_F(output, config_envoy_workers_env)
{
    std::string cmd = "XLIO_USE_NEW_CONFIG=0 XLIO_ENVOY_WORKERS_NUM=4 ls";
    exec_cmd_to_file(cmd, m_output_file);
    std::string text = read_file(m_output_file);

    ASSERT_NE(std::string::npos, text.find("Number of Envoy workers        4")) << text;
    ASSERT_NE(std::string::npos, text.find("[XLIO_ENVOY_WORKERS_NUM]")) << text;
    ASSERT_EQ(std::string::npos, text.find("mutually exclusive")) << text;
}
#endif /* DEFINED_ENVOY */

#if defined(DEFINED_NGINX)
/**
 * @test output.config_nginx_workers_num
 * @brief
 *    Tests that applications.nginx.workers_num selects the Nginx application type
 *    and auto-applies the Nginx spec profile through the new configuration system.
 *
 * @details
 *    Nginx and Envoy coexist in one binary, each with its own worker-count key.
 *    print_nginx_workers_num emits the worker count, at INFO level, only when the
 *    application type is APP_NGINX and the value is non-default. So the banner line
 *    appears iff detect_application_profile() read applications.nginx.workers_num and
 *    set APP_NGINX; the spec reason line confirms the Nginx profile was auto-applied.
 */
TEST_F(output, config_nginx_workers_num)
{
    check_file("config-nginx-workers.json",
               {
                   // clang-format off
            "Number of Nginx workers        4",
            "[applications.nginx.workers_num, Reason: User-configured]",
            "Reason: Auto-corrected (applications.nginx.workers_num > 0)"
                   // clang-format on
               });
}
#endif /* DEFINED_NGINX */

#if defined(DEFINED_ENVOY) && defined(DEFINED_NGINX)
/**
 * @test output.config_envoy_and_nginx_workers_num_both_set
 * @brief
 *    Tests that XLIO exits when both worker-count keys are set in one configuration.
 *
 * @details
 *    Nginx and Envoy are mutually exclusive application types in one binary, so supplying
 *    both worker-count keys is a contradictory configuration. detect_application_profile()
 *    emits an error and exits the process before selecting an application, so neither the
 *    Nginx nor the Envoy worker count is applied. This test runs the command directly
 *    (not through check_file) because a non-zero exit is the expected outcome.
 */
TEST_F(output, config_envoy_and_nginx_workers_num_both_set)
{
    std::string full_filename = m_prefix + "/config-envoy-nginx-workers.json";
    // Run through system() (not exec_cmd_to_file, which raises on a non-zero exit) and keep the
    // raw status, because a non-zero exit is this test's expected outcome. The conflicting config
    // must be scoped to an inner shell: LD_PRELOAD carries libxlio into the outer redirecting
    // shell too, and if that shell saw the conflict it would exit before opening the output file
    // (bash execs a lone command in place), losing the captured error.
    std::string cmd = "sh -c \"XLIO_USE_NEW_CONFIG=1 XLIO_CONFIG_FILE=" + full_filename +
        " ls\" > " + m_output_file + " 2>&1";
    int rc = system(cmd.c_str());
    std::string text = read_file(m_output_file);

    // XLIO must reject the contradictory configuration with a non-zero exit.
    ASSERT_NE(0, rc) << "Expected a non-zero exit when both worker-count keys are set:" << std::endl
                     << text;
    ASSERT_NE(std::string::npos,
              text.find("applications.nginx.workers_num and applications.envoy.workers_num are "
                        "mutually exclusive"))
        << text;
    // Neither application may be selected: the process exits before any worker count is applied.
    ASSERT_EQ(std::string::npos, text.find("Number of Nginx workers")) << text;
    ASSERT_EQ(std::string::npos, text.find("Number of Envoy workers")) << text;
}

/**
 * @test output.config_envoy_and_nginx_workers_env_both_set
 * @brief
 *    Tests that XLIO exits when both worker-count environment variables are set.
 *
 * @details
 *    Same contract as config_envoy_and_nginx_workers_num_both_set on the environment path:
 *    XLIO_NGINX_WORKERS_NUM and XLIO_ENVOY_WORKERS_NUM select mutually exclusive application
 *    types, so get_env_params() emits an error and exits the process before an application is
 *    selected.
 */
TEST_F(output, config_envoy_and_nginx_workers_env_both_set)
{
    // Same system()-with-raw-status and inner-shell scoping as
    // config_envoy_and_nginx_workers_num_both_set: the conflicting variables must stay off the
    // outer redirecting shell, which also has libxlio preloaded, so it opens the output file
    // before any conflict exit.
    std::string cmd = "sh -c \"XLIO_USE_NEW_CONFIG=0 XLIO_NGINX_WORKERS_NUM=2 "
                      "XLIO_ENVOY_WORKERS_NUM=4 ls\" > " +
        m_output_file + " 2>&1";
    int rc = system(cmd.c_str());
    std::string text = read_file(m_output_file);

    // XLIO must reject the contradictory configuration with a non-zero exit.
    ASSERT_NE(0, rc) << "Expected a non-zero exit when both worker-count variables are set:"
                     << std::endl
                     << text;
    ASSERT_NE(std::string::npos,
              text.find("XLIO_NGINX_WORKERS_NUM and XLIO_ENVOY_WORKERS_NUM are mutually "
                        "exclusive"))
        << text;
    // Neither application may be selected: the process exits before any worker count is applied.
    ASSERT_EQ(std::string::npos, text.find("Number of Nginx workers")) << text;
    ASSERT_EQ(std::string::npos, text.find("Number of Envoy workers")) << text;
}
#endif /* DEFINED_ENVOY && DEFINED_NGINX */

/**
 * @test output.config_ring_elements_count_warning
 * @brief
 *    Tests that a warning is shown when ring_elements_count is set too low
 *
 * @details
 *    When ring_elements_count is set to a value < batch_size * 2, it must be
 *    increased. This test verifies that a warning is logged when this happens.
 */
TEST_F(output, config_ring_elements_count_warning)
{
    check_file(
        "config-ring-elements-warning.json",
        {
            // clang-format off
            // TX: ring_elements_count=2 auto-corrected to completion_batch_size * 2 (128)
            "Config key performance.rings.tx.ring_elements_count changed from 2 to 128: "
            "reason=Auto-corrected; performance.rings.tx.ring_elements_count must be at least "
            "performance.rings.tx.completion_batch_size * 2",
            // RX: ring_elements_count=0 auto-corrected to post_batch_size * 2 (2)
            "Config key performance.rings.rx.ring_elements_count changed from 0 to 2: "
            "reason=Auto-corrected; performance.rings.rx.ring_elements_count must be at least "
            "performance.rings.rx.post_batch_size * 2"
            // clang-format on
        });
}

/**
 * @test output.config_tx_ring_elements_count_below_minimum
 * @brief
 *    Tests that XLIO refuses a TX ring_elements_count below the schema minimum
 *
 * @details
 *    The TX ring_elements_count must be at least completion_batch_size * 2, and the smallest
 *    completion_batch_size is 1, so 0 and 1 can never be used. So XLIO must refuse values
 *    smaller than 2.
 */
TEST_F(output, config_tx_ring_elements_count_below_minimum)
{
    for (const char *value : {"0", "1"}) {
        SCOPED_TRACE(std::string("ring_elements_count=") + value);

        std::string full_filename =
            m_prefix + "/config-tx-ring-elements-below-minimum-" + value + ".json";
        std::string cmd = "sh -c \"XLIO_USE_NEW_CONFIG=1 XLIO_CONFIG_FILE=" + full_filename +
            " ls\" > " + m_output_file + " 2>&1";

        int rc = system(cmd.c_str());
        std::string text = read_file(m_output_file);

        ASSERT_NE(0, rc) << text;
        ASSERT_NE(std::string::npos,
                  text.find(std::string("Value ") + value + " is less than minimum 2"))
            << text;
    }
}
