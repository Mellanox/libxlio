/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_L4_RX_DEVICE_SELECTION_H
#define XLIO_L4_RX_DEVICE_SELECTION_H

#include <set>
#include <string>

class sock_addr;

// Record which devices need additional rules for one listener. The socket uses this
// selection to check that its ring reservations cover all required devices.
class l4_rx_device_selection {
public:
    // Resolve the process-wide discovery result before the public listen call succeeds.
    // On failure, return -1 and set errno to the error from the scanner.
    static int prepare();

    // Collect the device names from plan entries that match this bound address and port.
    // An entry with a wildcard interface makes every eligible device a candidate.
    void select(const sock_addr &bound);

    // Count an installation failure for this listener and log its file descriptor.
    // Report the simple-ring requirement when the selected ring type prevents installation.
    static void report_failure(int fd, bool unsupported_ring = false);

    // Return true if this device matches a named interface or a wildcard in the selection.
    bool includes(const std::string &device) const;

    // Check the devices for which the socket reserved rings. Each named device must be
    // present. A wildcard entry requires at least one reserved device.
    bool covered_by(const std::set<std::string> &devices) const;

    // Return true if any matching plan entry requests rules beyond the local bind.
    bool has_additional_rules() const { return m_any_device || !m_required.empty(); }

private:
    // Names of devices required by entries for this bound endpoint. The socket checks
    // coverage after reserving rings, so a missing device also counts as a failure.
    std::set<std::string> m_required;

    // A wildcard interface selects every eligible device. At least one must be available.
    bool m_any_device = false;
};

#endif
