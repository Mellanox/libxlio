/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifndef RELAXED_ORDERING_H
#define RELAXED_ORDERING_H

#include <config.h>
#include <infiniband/verbs.h>
#include "utils/types.h"

// Per device decision for mkey relaxed ordering. No hardware, logging, or configuration access.
enum class ro_decision {
    RO,
    NOT_REQUESTED,
    // Requested, and the device does not report the write capability. Pass the flag:
    // it covers the read direction too.
    RO_WRITE_CAP_NOT_REPORTED,
    RO_REQUIRED_BY_DEVICE,
};

static inline ro_decision decide_relaxed_ordering(bool requested, bool caps_ro_write,
                                                  bool caps_ro_only)
{
    if (!requested && !caps_ro_only) {
        return ro_decision::NOT_REQUESTED;
    }
    if (!requested) {
        return ro_decision::RO_REQUIRED_BY_DEVICE;
    }
    if (!caps_ro_write) {
        return ro_decision::RO_WRITE_CAP_NOT_REPORTED;
    }
    return ro_decision::RO;
}

static inline bool ro_decision_passes_flag(ro_decision verdict)
{
    return verdict == ro_decision::RO || verdict == ro_decision::RO_WRITE_CAP_NOT_REPORTED ||
        verdict == ro_decision::RO_REQUIRED_BY_DEVICE;
}

#ifdef DEFINED_IBV_DM
// The kernel can reject relaxed ordering on a device memory registration.
// A device that accepts only relaxed ordering memory keys gets the flag.
static inline unsigned int ro_dm_mr_access(bool caps_ro_only)
{
    unsigned int access = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_ZERO_BASED;
#ifdef DEFINED_IBV_ACCESS_RELAXED_ORDERING
    if (caps_ro_only) {
        access |= IBV_ACCESS_RELAXED_ORDERING;
    }
#else
    NOT_IN_USE(caps_ro_only);
#endif
    return access;
}
#endif /* DEFINED_IBV_DM */

#endif /* RELAXED_ORDERING_H */
