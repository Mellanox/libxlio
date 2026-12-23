/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#pragma once

namespace vm_detection {
enum hyper_t { HYPER_NONE = 0, HYPER_XEN, HYPER_KVM, HYPER_MSHV, HYPER_VMWARE, HYPER_OTHER };

struct arm_firmware_paths {
    const char *hypervisor = "/proc/device-tree/hypervisor/compatible";
    const char *machine = "/proc/device-tree/compatible";
    const char *vendor = "/sys/class/dmi/id/sys_vendor";
    const char *product = "/sys/class/dmi/id/product_name";
    const char *bios = "/sys/firmware/dmi/entries/0-0/raw";
};

using warning_handler = void (*)(const char *path, const char *reason);
hyper_t detect_arm(const arm_firmware_paths &paths, warning_handler warn);
hyper_t classify_x86_vendor(const char *vendor);
hyper_t detect(warning_handler warn);
} // namespace vm_detection
