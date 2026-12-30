/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include <gtest/gtest.h>
#include "loaders/json_loader.h"
#include "loaders/inline_loader.h"
#include "descriptor_providers/json_descriptor_provider.h"
#include "descriptors/config_descriptor.h"
#include "xlio_exception.h"
#include "config_registry.h"
#include "string_utils.h"
#include "utils.h"

// Helper function to create config_descriptor from schema string
static config_descriptor load_descriptor(const char *schema)
{
    json_descriptor_provider provider(schema);
    return provider.load_descriptors();
}

static const char *sample_descriptor = R"({
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "XLIO Configuration Schema",
    "description": "Schema for XLIO configuration",
    "type": "object",
    "properties": {
        "core": {
            "description": "controls the core functionality of libxlio.",
            "type": "object",
            "properties": {
                "append_pid_to_path": {
                    "type": "boolean",
                    "default": false,
                    "title": "Append PID to core.stats.shmem_dir, core.stats.file_path, core.log.file_path.",
                    "description": "Append PID to core.stats.shmem_dir, core.stats.file_path, core.log.file_path."
                },
                "log": {
                    "description": "controls logging behavior.",
                    "type": "object",
                    "properties": {
                        "level": {
                            "oneOf": [
                                {
                                    "type": "integer",
                                    "enum": [-2, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8],
                                    "default": 3
                                },
                                {
                                    "type": "string",
                                    "enum": [
                                        "init",
                                        "none",
                                        "panic",
                                        "error",
                                        "warn",
                                        "info",
                                        "details",
                                        "debug",
                                        "fine",
                                        "finer",
                                        "all"
                                    ],
                                    "default": "info"
                                }
                            ],
                            "description": "Sets level according to desired logging verbosity.",
                            "title": "Sets level according to desired logging verbosity."
                        }
                    }
                }
            }
        }
    }
})";

static const char *sample_json_config = R"({ "core": { "log": { "level": "debug" } } })";

TEST(config, config_registry_sanity)
{
    conf_file_writer json_config = conf_file_writer(sample_json_config);

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));
    config_registry registry(std::move(loaders), load_descriptor(sample_descriptor));

    ASSERT_EQ(5, registry.get_value<int64_t>("core.log.level"));
}

TEST(config, config_registry_value_not_respecting_constraints_throws)
{
    conf_file_writer json_config = conf_file_writer(R"({ "core": { "log": { "level": 5000 } } })");

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));
    ASSERT_THROW(config_registry(std::move(loaders), load_descriptor(sample_descriptor)),
                 xlio_exception);
}

TEST(config, config_registry_value_last_loader_prioritized)
{
    conf_file_writer json_config = conf_file_writer(R"({ "core": { "log": { "level": -2 } } })");
    conf_file_writer json_config2 = conf_file_writer(R"({ "core": { "log": { "level": 0 } } })");
    conf_file_writer json_config3 = conf_file_writer(R"({ "core": { "log": { "level": 1 } } })");

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));
    loaders.push(std::make_unique<json_loader>(json_config2.get()));
    loaders.push(std::make_unique<json_loader>(json_config3.get()));

    config_registry registry(std::move(loaders), load_descriptor(sample_descriptor));

    ASSERT_EQ(1, registry.get_value<int64_t>("core.log.level"));
}

TEST(config, config_registry_missing_gets_defaults)
{
    conf_file_writer json_config(sample_json_config);

    const char *descriptor_with_missing_property = R"({
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "XLIO Configuration Schema",
    "description": "Schema for XLIO configuration",
    "type": "object",
    "properties": {
        "core": {
            "description": "controls the core functionality of libxlio.",
            "type": "object",
            "properties": {
                "missing": {
                    "type": "string",
                    "default": "hello",
                    "title": "A missing property",
                    "description": "A missing property"
                },
                "log": {
                    "description": "controls logging behavior.",
                    "type": "object",
                    "properties": {
                        "level": {
                            "oneOf": [
                                {
                                    "type": "integer",
                                    "enum": [-2, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8],
                                    "default": 3
                                },
                                {
                                    "type": "string",
                                    "enum": [
                                        "init",
                                        "none",
                                        "panic",
                                        "error",
                                        "warn",
                                        "info",
                                        "details",
                                        "debug",
                                        "fine",
                                        "finer",
                                        "all"
                                    ],
                                    "default": "info"
                                }
                            ],
                            "title": "Sets level according to desired logging verbosity.",
                            "description": "Sets level according to desired logging verbosity."
                        }
                    }
                }
            }
        }
    }
})";

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));

    config_registry registry(std::move(loaders), load_descriptor(descriptor_with_missing_property));

    ASSERT_EQ("hello", registry.get_value<std::string>("core.missing"));
}

TEST(config, config_registry_get_value_wrong_type_throws)
{
    conf_file_writer json_config(sample_json_config);

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));

    config_registry registry(std::move(loaders), load_descriptor(sample_descriptor));

    ASSERT_THROW(registry.get_value<std::string>("core.log.level"), xlio_exception);
}

TEST(config, config_registry_missing_descriptor_for_key_throws)
{
    conf_file_writer json_config(sample_json_config);

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));

    config_registry registry(std::move(loaders), load_descriptor(sample_descriptor));

    // Attempting to get a key that neither exists in the loaded data nor in the descriptor
    // should result in an exception.
    ASSERT_THROW(registry.get_value<bool>("nonexistent.key"), xlio_exception);
}

TEST(config, config_registry_empty_loaders_throw)
{
    std::queue<std::unique_ptr<loader>> empty_loaders;

    ASSERT_THROW(config_registry(std::move(empty_loaders), load_descriptor(sample_descriptor)),
                 xlio_exception);
}

TEST(config, config_registry_boundary_constraint)
{
    conf_file_writer json_config1(R"({ "core": { "log": { "level": -2 } } })");

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config1.get()));

    config_registry registry(std::move(loaders), load_descriptor(sample_descriptor));

    ASSERT_EQ(-2, registry.get_value<int64_t>("core.log.level"));

    // Now test with a value equal to the maximum.
    conf_file_writer json_config2(R"({ "core": { "log": { "level": 8 } } })");

    std::queue<std::unique_ptr<loader>> loaders2;
    loaders2.push(std::make_unique<json_loader>(json_config2.get()));

    config_registry registry2(std::move(loaders2), load_descriptor(sample_descriptor));

    ASSERT_EQ(8, registry2.get_value<int64_t>("core.log.level"));
}

TEST(config, config_registry_mixed_loaders_merge)
{
    conf_file_writer json_config(R"({
        "core": {
            "json_only": "from_json"
        }
    })");

    env_setter inline_setter("XLIO_INLINE_CONFIG", "core.inline_only=from_inline");

    const char *descriptor = R"({
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "XLIO Configuration Schema",
    "description": "Schema for XLIO configuration",
    "type": "object",
    "properties": {
        "core": {
            "description": "controls the core functionality of libxlio.",
            "type": "object",
            "properties": {
                "json_only": {
                    "type": "string",
                    "default": "from_json",
                    "title": "Json only",
                    "description": "dummy description"
                },
                "inline_only": {
                    "type": "string",
                    "default": "from_inline",
                    "title": "Inline only",
                    "description": "dummy description"
                }
            }
        }
    }
})";

    // Load descriptor first, then create loaders with it
    config_descriptor config_desc = load_descriptor(descriptor);

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));
    loaders.push(std::make_unique<inline_loader>("XLIO_INLINE_CONFIG", config_desc));

    config_registry registry(std::move(loaders), std::move(config_desc));

    ASSERT_EQ("from_json", registry.get_value<std::string>("core.json_only"));
    ASSERT_EQ("from_inline", registry.get_value<std::string>("core.inline_only"));
}

TEST(config, config_registry_default_ctr_inline_has_precedence)
{
    conf_file_writer json_config(R"({ "monitor": { "log": { "level": 2 } } })");
    // Note: semicolon is now the delimiter for XLIO_INLINE_CONFIG
    env_setter inline_setter("XLIO_INLINE_CONFIG", "monitor.log.level=5");
    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    config_registry registry;

    ASSERT_EQ(5, registry.get_value<int64_t>("monitor.log.level"));
}

TEST(config, config_registry_defaults_tcp_rto_floor_to_600_msec)
{
    conf_file_writer json_config(R"({})");
    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    config_registry registry;

    EXPECT_EQ(600, registry.get_value<int64_t>("network.protocols.tcp.rto_floor_msec"));
}

TEST(config, config_registry_loads_tcp_rto_floor_override)
{
    conf_file_writer json_config(
        R"({ "network": { "protocols": { "tcp": { "rto_floor_msec": 200 } } } })");
    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    config_registry registry;

    EXPECT_EQ(200, registry.get_value<int64_t>("network.protocols.tcp.rto_floor_msec"));
}

TEST(config, config_registry_accepts_tcp_rto_floor_endpoints)
{
    conf_file_writer minimum_config(
        R"({ "network": { "protocols": { "tcp": { "rto_floor_msec": 1 } } } })");
    env_setter minimum_config_file("XLIO_CONFIG_FILE", minimum_config.get());
    config_registry minimum_registry;
    EXPECT_EQ(1, minimum_registry.get_value<int64_t>("network.protocols.tcp.rto_floor_msec"));

    conf_file_writer maximum_config(
        R"({ "network": { "protocols": { "tcp": { "rto_floor_msec": 120000 } } } })");
    env_setter maximum_config_file("XLIO_CONFIG_FILE", maximum_config.get());
    config_registry maximum_registry;
    EXPECT_EQ(120000,
              maximum_registry.get_value<int64_t>("network.protocols.tcp.rto_floor_msec"));
}

TEST(config, config_registry_rejects_tcp_rto_floor_outside_range)
{
    conf_file_writer below_minimum_config(
        R"({ "network": { "protocols": { "tcp": { "rto_floor_msec": 0 } } } })");
    env_setter below_minimum_config_file("XLIO_CONFIG_FILE", below_minimum_config.get());
    EXPECT_THROW(config_registry(), xlio_exception);

    conf_file_writer above_maximum_config(
        R"({ "network": { "protocols": { "tcp": { "rto_floor_msec": 120001 } } } })");
    env_setter above_maximum_config_file("XLIO_CONFIG_FILE", above_maximum_config.get());
    EXPECT_THROW(config_registry(), xlio_exception);
}

TEST(config, parse_uint32_decimal_is_strict_and_overflow_safe)
{
    uint32_t value = 77;

    EXPECT_TRUE(string_utils::parse_uint32_decimal("0", value));
    EXPECT_EQ(0U, value);
    EXPECT_TRUE(string_utils::parse_uint32_decimal("120000", value));
    EXPECT_EQ(120000U, value);
    EXPECT_TRUE(string_utils::parse_uint32_decimal("4294967295", value));
    EXPECT_EQ(UINT32_MAX, value);

    static const char *invalid[] = {nullptr, "",          "-1",         "+1", " 1",
                                    "1 ",    "1x",        "4294967296", "999999999999999999999"};
    for (const char *input : invalid) {
        value = 77;
        EXPECT_FALSE(string_utils::parse_uint32_decimal(input, value));
        EXPECT_EQ(77U, value) << "failed parse modified its output";
    }
}

TEST(config, ring_tx_bufs_compensate_requires_a_power_of_two)
{
    const auto load_batch_size = [](uint32_t batch_size) {
        const std::string json = R"({"performance":{"rings":{"tx":{"ring_tx_bufs_compensate":)" +
            std::to_string(batch_size) + "}}}}";
        conf_file_writer json_config(json.c_str());
        std::queue<std::unique_ptr<loader>> loaders;
        loaders.push(std::make_unique<json_loader>(json_config.get()));
        config_registry registry(std::move(loaders), json_descriptor_provider().load_descriptors());
        return registry.get_value<int64_t>("performance.rings.tx.ring_tx_bufs_compensate");
    };

    // Check both valid endpoints and a non-power of two within the range.
    EXPECT_EQ(1, load_batch_size(1));
    EXPECT_EQ(1U << 30, load_batch_size(1U << 30));
    EXPECT_THROW(load_batch_size(0), xlio_exception);
    EXPECT_THROW(load_batch_size(7), xlio_exception);
    EXPECT_THROW(load_batch_size(1U << 31), xlio_exception);
}

TEST(config, config_registry_pattern_transformer_applied)
{
    conf_file_writer json_config(
        R"({ "core": { "syscall": { "sendfile_cache_limit": "10GB" } } })");

    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    config_registry registry;

    ASSERT_EQ(10737418240LL, registry.get_value<int64_t>("core.syscall.sendfile_cache_limit"));
}

TEST(config, config_registry_default_ctr_inline_corrupted_json_ok_throws)
{
    conf_file_writer json_config(R"({ "core": { "log": { "level": 2 } } })");
    env_setter inline_setter("XLIO_INLINE_CONFIG", "core.log.level5");
    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    ASSERT_THROW(config_registry(), xlio_exception);
}

// Build-independent (the schema is embedded regardless of --enable-envoy): the Envoy worker count
// must be configurable through the new configuration system (XLIO_USE_NEW_CONFIG=1), not only
// through the legacy XLIO_ENVOY_WORKERS_NUM environment variable. See RM #4541726.
TEST(config, config_registry_envoy_workers_num_from_inline)
{
    conf_file_writer json_config(R"({})");
    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());
    env_setter inline_setter("XLIO_INLINE_CONFIG", "applications.envoy.workers_num=4");

    config_registry registry;

    ASSERT_EQ(4, registry.get_value<int64_t>("applications.envoy.workers_num"));
}

TEST(config, config_registry_envoy_workers_num_defaults_to_zero)
{
    conf_file_writer json_config(R"({})");
    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    config_registry registry;

    ASSERT_EQ(0, registry.get_value<int64_t>("applications.envoy.workers_num"));
}

TEST(config, config_registry_memory_size_transformer_gb_suffix)
{
    const char *memory_schema = R"({
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "XLIO Configuration Schema",
    "description": "Schema for XLIO configuration",
    "type": "object",
    "properties": {
        "core": {
            "description": "controls the core functionality of libxlio.",
            "type": "object",
            "properties": {
                "memory_limit": {
                    "oneOf": [
                        {
                            "type": "integer",
                            "minimum": 0,
                            "default": 2147483648
                        },
                        {
                            "type": "string",
                            "default": "2GB",
                            "pattern": "^[0-9]+[KMGkmg]?[B]?$"
                        }
                    ],
                    "title": "Memory limit",
               "description" : "Memory limit in bytes. Supports suffixes: B, KB, MB, GB.",
               "x-memory-size" : true
}
}
}
}
})";

    conf_file_writer json_config(R"({ "core": { "memory_limit": "4GB" } })");

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));

    config_registry registry(std::move(loaders), load_descriptor(memory_schema));

    // 4GB = 4 * 1024 * 1024 * 1024 = 4294967296 bytes
    ASSERT_EQ(4294967296LL, registry.get_value<int64_t>("core.memory_limit"));
}

TEST(config, config_registry_memory_size_transformer_mb_suffix)
{
    const char *memory_schema = R"({
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "XLIO Configuration Schema",
    "description": "Schema for XLIO configuration",
    "type": "object",
    "properties": {
        "core": {
            "description": "controls the core functionality of libxlio.",
            "type": "object",
            "properties": {
                "memory_limit": {
                    "oneOf": [
                        {
                            "type": "integer",
                            "minimum": 0,
                            "default": 2147483648
                        },
                        {
                            "type": "string",
                            "default": "2GB",
                            "pattern": "^[0-9]+[KMGkmg]?[B]?$"
                        }
                    ],
                    "title": "Memory limit",
               "description" : "Memory limit in bytes. Supports suffixes: B, KB, MB, GB.",
               "x-memory-size" : true
}
}
}
}
})";

    conf_file_writer json_config(R"({ "core": { "memory_limit": "512MB" } })");

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));

    config_registry registry(std::move(loaders), load_descriptor(memory_schema));

    // 512MB = 512 * 1024 * 1024 = 536870912 bytes
    ASSERT_EQ(536870912LL, registry.get_value<int64_t>("core.memory_limit"));
}

TEST(config, config_registry_memory_size_transformer_plain_number_backwards_compatibility)
{
    const char *memory_schema = R"({
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "XLIO Configuration Schema",
    "description": "Schema for XLIO configuration",
    "type": "object",
    "properties": {
        "core": {
            "description": "controls the core functionality of libxlio.",
            "type": "object",
            "properties": {
                "memory_limit": {
                    "oneOf": [
                        {
                            "type": "integer",
                            "minimum": 0,
                            "default": 2147483648
                        },
                        {
                            "type": "string",
                            "default": "2GB",
                            "pattern": "^[0-9]+[KMGkmg]?[B]?$"
                        }
                    ],
                    "title": "Memory limit",
               "description" : "Memory limit in bytes. Supports suffixes: B, KB, MB, GB.",
               "x-memory-size" : true
}
}
}
}
})";

    conf_file_writer json_config(R"({ "core": { "memory_limit": 1073741824 } })");

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));

    config_registry registry(std::move(loaders), load_descriptor(memory_schema));

    // Plain number should work as before (1GB in bytes)
    ASSERT_EQ(1073741824LL, registry.get_value<int64_t>("core.memory_limit"));
}

TEST(config, config_registry_memory_size_transformer_inline_config)
{
    // Test with the inline config loader to ensure memory size suffixes work there too
    env_setter inline_setter("XLIO_INLINE_CONFIG", "core.memory_limit=2GB");

    const char *memory_schema = R"({
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "XLIO Configuration Schema",
    "description": "Schema for XLIO configuration",
    "type": "object",
    "properties": {
        "core": {
            "description": "controls the core functionality of libxlio.",
            "type": "object",
            "properties": {
                "memory_limit": {
                    "oneOf": [
                        {
                            "type": "integer",
                            "minimum": 0,
                            "default": 2147483648
                        },
                        {
                            "type": "string",
                            "default": "2GB",
                            "pattern": "^[0-9]+[KMGkmg]?[B]?$"
                        }
                    ],
                    "title": "Memory limit",
               "description" : "Memory limit in bytes. Supports suffixes: B, KB, MB, GB.",
               "x-memory-size" : true
}
}
}
}
})";

    // Load descriptor first, then create loaders with it
    config_descriptor config_desc = load_descriptor(memory_schema);

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<inline_loader>("XLIO_INLINE_CONFIG", config_desc));

    config_registry registry(std::move(loaders), std::move(config_desc));

    // 2GB = 2 * 1024 * 1024 * 1024 = 2147483648 bytes
    ASSERT_EQ(2147483648LL, registry.get_value<int64_t>("core.memory_limit"));
}

// Helper descriptor for type validation tests
static const char *sample_type_validation_descriptor = R"({
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "XLIO Configuration Schema",
    "description": "Schema for XLIO configuration",
    "type": "object",
    "properties": {
        "performance": {
            "type": "object",
            "description": "Performance-related settings",
            "properties": {
                "rings": {
                    "type": "object",
                    "description": "Ring configuration",
                    "properties": {
                        "tx": {
                            "type": "object",
                            "description": "Transmission ring settings",
                            "properties": {
                                "udp_buffer_batch": {
                                    "type": "integer",
                                    "default": 16,
                                    "minimum": 1,
                                    "title": "TX buffer batch size",
                                    "description": "Number of TX buffers fetched by a UDP socket at once"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
})";

TEST(config, config_registry_boolean_type_mismatch_throws)
{
    // Test that boolean values are rejected for integer parameters during loading
    // This test specifically catches the bug where boolean values were accepted for integer
    // parameters

    conf_file_writer json_config(R"({
        "performance": {
            "rings": {
                "tx": {
                    "udp_buffer_batch": true
                }
            }
        }
    })");

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));

    ASSERT_THROW(
        config_registry(std::move(loaders), load_descriptor(sample_type_validation_descriptor)),
        xlio_exception);
}

TEST(config, config_registry_string_type_mismatch_throws)
{
    // Test that string values are rejected for integer parameters during loading

    conf_file_writer json_config(R"({
        "performance": {
            "rings": {
                "tx": {
                    "udp_buffer_batch": "invalid"
                }
            }
        }
    })");

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));

    ASSERT_THROW(
        config_registry(std::move(loaders), load_descriptor(sample_type_validation_descriptor)),
        xlio_exception);
}

TEST(config, config_registry_valid_integer_works)
{
    // Test that valid integer values work correctly
    conf_file_writer json_config(R"({
        "performance": {
            "rings": {
                "tx": {
                    "udp_buffer_batch": 32
                }
            }
        }
    })");

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));

    config_registry registry(std::move(loaders),
                             load_descriptor(sample_type_validation_descriptor));

    ASSERT_EQ(32LL, registry.get_value<int64_t>("performance.rings.tx.udp_buffer_batch"));
}

TEST(config, config_registry_missing_uses_default)
{
    // Test that missing parameters use their default values

    conf_file_writer json_config(R"({
        "performance": {
            "rings": {
                "tx": {}
            }
        }
    })");

    std::queue<std::unique_ptr<loader>> loaders;
    loaders.push(std::make_unique<json_loader>(json_config.get()));

    config_registry registry(std::move(loaders),
                             load_descriptor(sample_type_validation_descriptor));

    ASSERT_EQ(16LL, registry.get_value<int64_t>("performance.rings.tx.udp_buffer_batch"));
}

TEST(config, config_registry_power_of_2_validation_valid_integers)
{
    // Test valid power-of-2 configurations with integer values
    conf_file_writer json_config(R"({
        "core": {
            "resources": {
                "hugepages": {
                    "size": 2048
                }
            }
        },
        "hardware_features": {
            "striding_rq": {
                "strides_num": 1024,
                "stride_size": 128
            }
        }
    })");

    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    config_registry registry;

    // All values should be accepted (valid powers of 2)
    ASSERT_EQ(2048LL, registry.get_value<int64_t>("core.resources.hugepages.size"));
    ASSERT_EQ(1024LL, registry.get_value<int64_t>("hardware_features.striding_rq.strides_num"));
    ASSERT_EQ(128LL, registry.get_value<int64_t>("hardware_features.striding_rq.stride_size"));
}

TEST(config, config_registry_power_of_2_validation_valid_strings)
{
    // Test valid power-of-2 configurations with string values (memory sizes)
    conf_file_writer json_config(R"({
        "core": {
            "resources": {
                "hugepages": {
                    "size": "2KB"
                }
            }
        },
        "hardware_features": {
            "striding_rq": {
                "strides_num": 2048,
                "stride_size": 64
            }
        }
    })");

    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    config_registry registry;

    // All values should be accepted (valid powers of 2)
    ASSERT_EQ(2048LL,
              registry.get_value<int64_t>("core.resources.hugepages.size")); // 2KB = 2048 bytes
    ASSERT_EQ(2048LL, registry.get_value<int64_t>("hardware_features.striding_rq.strides_num"));
    ASSERT_EQ(64LL, registry.get_value<int64_t>("hardware_features.striding_rq.stride_size"));
}

TEST(config, config_registry_power_of_2_validation_invalid_integers)
{
    // Test invalid power-of-2 configurations with integer values - should throw exceptions
    conf_file_writer json_config(R"({
        "core": {
            "resources": {
                "hugepages": {
                    "size": 1000
                }
            }
        },
        "hardware_features": {
            "striding_rq": {
                "strides_num": 1000,
                "stride_size": 100
            }
        }
    })");

    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    // Should throw exception due to invalid power-of-2 values
    ASSERT_THROW(config_registry(), xlio_exception);
}

TEST(config, config_registry_power_of_2_validation_invalid_strings)
{
    // Test invalid power-of-2 configurations with string values - should throw exceptions
    conf_file_writer json_config(R"({
        "core": {
            "resources": {
                "hugepages": {
                    "size": "3KB"
                }
            }
        },
        "hardware_features": {
            "striding_rq": {
                "strides_num": 2048,
                "stride_size": 64
            }
        }
    })");

    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    // Should throw exception due to invalid power-of-2 values (3KB = 3072 bytes, not power of 2)
    ASSERT_THROW(config_registry(), xlio_exception);
}

TEST(config, config_registry_power_of_2_validation_zero_values)
{
    // Test zero values - should be valid (zero is explicitly allowed for hugepages.size)
    conf_file_writer json_config(R"({
        "core": {
            "resources": {
                "hugepages": {
                    "size": 0
                }
            }
        },
        "hardware_features": {
            "striding_rq": {
                "strides_num": 512,
                "stride_size": 64
            }
        }
    })");

    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    config_registry registry;

    // Zero should be accepted for hugepages.size (explicitly allowed)
    ASSERT_EQ(0LL, registry.get_value<int64_t>("core.resources.hugepages.size"));
    ASSERT_EQ(512LL, registry.get_value<int64_t>("hardware_features.striding_rq.strides_num"));
    ASSERT_EQ(64LL, registry.get_value<int64_t>("hardware_features.striding_rq.stride_size"));
}

TEST(config, config_registry_bad_enum_string)
{
    conf_file_writer json_config(R"({
        "monitor":{
            "log":{
                "level":"invalid-value"
          }
        }
    })");

    env_setter config_file_setter("XLIO_CONFIG_FILE", json_config.get());

    try {
        config_registry registry;
        FAIL() << "Expected exception was not thrown";
    } catch (const xlio_exception &e) {
        std::string msg = e.what();
        // Make sure exception contains proper error message
        EXPECT_NE(msg.find("Invalid value for Log level: invalid-value, not one of: "
                           "[all,debug,details,error,fine,finer,info,init,none,panic,warn]"),
                  std::string::npos)
            << msg;
    }
}
