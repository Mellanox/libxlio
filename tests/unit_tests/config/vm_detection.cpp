/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "core/util/vm_detection.h"
#include <gtest/gtest.h>
#include <cstdlib>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {
class arm_firmware : public testing::Test {
protected:
    char directory[32] = "/tmp/xlio-vm-XXXXXX";
    std::string hypervisor, machine, vendor, product, bios;
    static std::vector<std::string> warnings;

    void SetUp() override
    {
        ASSERT_NE(nullptr, mkdtemp(directory));
        std::string prefix = std::string(directory) + "/";
        hypervisor = prefix + "hypervisor";
        machine = prefix + "machine";
        vendor = prefix + "vendor";
        product = prefix + "product";
        bios = prefix + "bios";
        warnings.clear();
    }

    void TearDown() override
    {
        for (auto path : {&hypervisor, &machine, &vendor, &product, &bios}) {
            unlink(path->c_str());
        }
        rmdir(directory);
    }

    void write_file(const std::string &path, const std::string &data)
    {
        std::ofstream file(path, std::ios::binary);
        file.write(data.data(), data.size());
        file.close();
        ASSERT_TRUE(file.good());
    }

    vm_detection::hyper_t detect()
    {
        vm_detection::arm_firmware_paths paths;
        paths.hypervisor = hypervisor.c_str();
        paths.machine = machine.c_str();
        paths.vendor = vendor.c_str();
        paths.product = product.c_str();
        paths.bios = bios.c_str();
        return vm_detection::detect_arm(
            paths, [](const char *path, const char *) { warnings.emplace_back(path); });
    }
};

std::vector<std::string> arm_firmware::warnings;

TEST_F(arm_firmware, reads_all_device_tree_entries)
{
    const char ids[] = "vendor,board\0qemu,virt\0xen,xenvm-4.17\0";
    write_file(machine, std::string(ids, sizeof(ids) - 1));
    EXPECT_EQ(vm_detection::HYPER_XEN, detect());
}

TEST_F(arm_firmware, specific_smbios_match_overrides_generic_device_tree)
{
    write_file(machine, "linux,dummy-virt");
    write_file(product, "Arm kVm guest\n");
    EXPECT_EQ(vm_detection::HYPER_KVM, detect());
}

TEST_F(arm_firmware, recognizes_hyperv_from_both_smbios_fields)
{
    write_file(vendor, "Microsoft Corporation\n");
    write_file(product, "Virtual Machine\n");
    EXPECT_EQ(vm_detection::HYPER_MSHV, detect());
}

TEST_F(arm_firmware, generic_product_alone)
{
    write_file(product, "Virtual Machine\n");
    EXPECT_EQ(vm_detection::HYPER_OTHER, detect());
}

TEST_F(arm_firmware, bare_metal_identifiers)
{
    write_file(machine, "nvidia,bluefield");
    write_file(vendor, "Microsoft Corporation\n");
    write_file(product, "Surface\n");
    EXPECT_EQ(vm_detection::HYPER_NONE, detect());
}

TEST_F(arm_firmware, missing_firmware_files)
{
    EXPECT_EQ(vm_detection::HYPER_NONE, detect());
    EXPECT_EQ((std::vector<std::string> {bios}), warnings);
}

TEST_F(arm_firmware, missing_device_tree_with_vmware_smbios)
{
    write_file(vendor, "VMware, Inc.\n");
    EXPECT_EQ(vm_detection::HYPER_VMWARE, detect());
    EXPECT_TRUE(warnings.empty());
}

TEST_F(arm_firmware, unreadable_source_silently_checks_next_source)
{
    write_file(hypervisor, "xen");
    ASSERT_EQ(0, chmod(hypervisor.c_str(), 0));
    if (access(hypervisor.c_str(), R_OK) == 0) {
        // A privileged process can read mode-000 files. Use a directory to force a read error.
        ASSERT_EQ(0, unlink(hypervisor.c_str()));
        ASSERT_EQ(0, symlink(directory, hypervisor.c_str()));
    }
    write_file(machine, "linux,kvm");
    EXPECT_EQ(vm_detection::HYPER_KVM, detect());
    EXPECT_TRUE(warnings.empty());
}

TEST_F(arm_firmware, explicit_hyperv_signature)
{
    write_file(hypervisor, "microsoft,hyperv");
    EXPECT_EQ(vm_detection::HYPER_MSHV, detect());
}

TEST_F(arm_firmware, generic_qemu_platform)
{
    write_file(machine, "linux,dummy-virt");
    EXPECT_EQ(vm_detection::HYPER_OTHER, detect());
}

TEST_F(arm_firmware, unknown_hypervisor_node_identifies_a_guest)
{
    write_file(hypervisor, "vendor,unknown");
    EXPECT_EQ(vm_detection::HYPER_OTHER, detect());
    write_file(product, "KVM");
    EXPECT_EQ(vm_detection::HYPER_KVM, detect());
}

TEST_F(arm_firmware, recognizes_specific_cloud_signatures)
{
    for (const char *name : {"OpenStack", "OpenStack Foundation", "OpenStack Nova",
                             "Google Compute Engine", "Cloud Hypervisor"}) {
        write_file(product, std::string(name) + "\n");
        EXPECT_EQ(vm_detection::HYPER_OTHER, detect()) << name;
    }
}

TEST_F(arm_firmware, ec2_vendor_alone_does_not_identify_a_guest)
{
    write_file(vendor, "Amazon EC2\n");
    EXPECT_EQ(vm_detection::HYPER_NONE, detect());
}

TEST_F(arm_firmware, smbios_type_zero_vm_bit)
{
    std::string record(20, '\0');
    record[1] = 20;
    record[19] = 0x08;
    write_file(bios, record);
    EXPECT_EQ(vm_detection::HYPER_NONE, detect());
    EXPECT_TRUE(warnings.empty());
    record[19] |= 0x10;
    write_file(bios, record);
    EXPECT_EQ(vm_detection::HYPER_OTHER, detect());
    EXPECT_TRUE(warnings.empty());
}

TEST_F(arm_firmware, malformed_smbios_record_warns)
{
    std::string record(20, '\0');
    record[19] = 0x10;
    for (auto data : {record, record.substr(0, 19)}) {
        write_file(bios, data);
        EXPECT_EQ(vm_detection::HYPER_NONE, detect());
        EXPECT_EQ((std::vector<std::string> {bios}), warnings);
        warnings.clear();
    }
}

TEST(x86_hypervisor, cpuid_vendor_signatures)
{
    EXPECT_EQ(vm_detection::HYPER_XEN, vm_detection::classify_x86_vendor("XenVMMXenVMM"));
    EXPECT_EQ(vm_detection::HYPER_KVM, vm_detection::classify_x86_vendor("KVMKVMKVM"));
    EXPECT_EQ(vm_detection::HYPER_VMWARE, vm_detection::classify_x86_vendor("VMwareVMware"));
    EXPECT_EQ(vm_detection::HYPER_MSHV, vm_detection::classify_x86_vendor("Microsoft Hv"));
    EXPECT_EQ(vm_detection::HYPER_OTHER, vm_detection::classify_x86_vendor("Unknown"));
}
} // namespace
