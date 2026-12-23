/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "vm_detection.h"

#if defined(__x86_64__)
#include <cpuid.h>
#endif
#include <cerrno>
#include <fstream>
#include <string>
#include <string.h>

namespace vm_detection {
hyper_t detect_arm(const arm_firmware_paths &paths, warning_handler warn)
{
    auto result = HYPER_NONE;
    bool microsoft_vendor = false;
    bool virtual_machine_product = false;
    for (const auto *source : {&paths.hypervisor, &paths.machine, &paths.vendor, &paths.product}) {
        std::ifstream firmware(*source);
        // Device-tree properties contain NUL-separated strings. SMBIOS attributes
        // contain one line of text.
        std::string value;
        while (std::getline(firmware, value, '\0')) {
            bool dmi = source == &paths.vendor || source == &paths.product;
            if (dmi) {
                value.erase(value.find_last_not_of("\r\n") + 1);
            }
            const char *id = value.c_str();
            if (strcasestr(id, "xen")) {
                return HYPER_XEN;
            }
            if (strcasestr(id, "kvm")) {
                return HYPER_KVM;
            }
            if (strcasestr(id, "vmware")) {
                return HYPER_VMWARE;
            }
            // An explicit Hyper-V signature identifies the guest immediately.
            // Otherwise, infer Hyper-V only when SMBIOS reports both the vendor
            // "Microsoft Corporation" and the product "Virtual Machine".
            if (strcasestr(id, "hyper-v") || strcasestr(id, "microsoft hv") ||
                strcasestr(id, "microsoft,hyperv")) {
                return HYPER_MSHV;
            }

            if (source == &paths.vendor) {
                microsoft_vendor = strcasestr(id, "Microsoft Corporation") != nullptr;
            }
            if (source == &paths.product) {
                virtual_machine_product = strcasestr(id, "Virtual Machine") != nullptr;
            }

            // These firmware IDs identify a VM. A later ID can identify its hypervisor.
            if ((source == &paths.hypervisor && !value.empty()) || virtual_machine_product ||
                strcasestr(id, "qemu") || strcasestr(id, "linux,dummy-virt") ||
                (dmi &&
                 (!strcasecmp(id, "OpenStack") || !strcasecmp(id, "OpenStack Foundation") ||
                  !strcasecmp(id, "OpenStack Nova") || !strcasecmp(id, "Google Compute Engine") ||
                  !strcasecmp(id, "Cloud Hypervisor")))) {
                result = HYPER_OTHER;
            }
        }
    }
    if (microsoft_vendor && virtual_machine_product) {
        return HYPER_MSHV;
    }
    if (result != HYPER_NONE) {
        return result;
    }

    // SMBIOS Type 0, BIOS Characteristics Extension Byte 2, bit 4 indicates a VM.
    std::ifstream bios(paths.bios, std::ios::binary);
    if (!bios) {
        warn(paths.bios, strerror(errno));
        return HYPER_NONE;
    }
    unsigned char header[0x14];
    if (!bios.read(reinterpret_cast<char *>(header), sizeof(header))) {
        warn(paths.bios, bios.bad() ? "read failed" : "SMBIOS Type 0 record is too short");
    } else if (header[0] != 0 || header[1] < sizeof(header)) {
        warn(paths.bios, "SMBIOS record has no Type 0 VM flag");
    } else if (header[0x13] & 0x10) {
        return HYPER_OTHER;
    }
    return HYPER_NONE;
}

hyper_t classify_x86_vendor(const char *vendor)
{
    if (!strncmp(vendor, "XenVMMXenVMM", 12)) {
        return HYPER_XEN;
    }
    if (!strncmp(vendor, "KVMKVMKVM", 9)) {
        return HYPER_KVM;
    }
    if (!strncmp(vendor, "Microsoft Hv", 12)) {
        return HYPER_MSHV;
    }
    if (!strncmp(vendor, "VMwareVMware", 12)) {
        return HYPER_VMWARE;
    }
    // The caller already checked the CPUID hypervisor-present bit.
    return HYPER_OTHER;
}

hyper_t detect(warning_handler warn)
{
    (void)warn;
#if defined(__aarch64__)
    return detect_arm(arm_firmware_paths {}, warn);
#elif defined(__x86_64__)
    unsigned int eax, ebx, ecx, edx;
    __cpuid(1, eax, ebx, ecx, edx);
    if (ecx & (1U << 31)) {
        // The hypervisor leaf returns the 12-byte vendor ID in EBX, ECX, EDX order.
        __cpuid(0x40000000U, eax, ebx, ecx, edx);
        char vendor[13] = {};
        memcpy(vendor, &ebx, 4);
        memcpy(vendor + 4, &ecx, 4);
        memcpy(vendor + 8, &edx, 4);
        return classify_x86_vendor(vendor);
    }
#endif
    return HYPER_NONE;
}
} // namespace vm_detection
