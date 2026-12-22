/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "utils.h"

#include <errno.h>
#include <fstream>

#define MODULE_NAME "utils:"

// Read a kernel or device integer setting without depending on XLIO runtime state.
int read_file_to_int(const char *path, int default_value, vlog_levels_t log_level /*VLOG_WARNING*/)
{
    int value = -1;
    std::ifstream file_stream(path);
    if (!file_stream || !(file_stream >> value)) {
        VLOG_PRINTF(log_level,
                    "Couldn't read an integer from file %s (errno %d %m), we'll use default %d",
                    path, errno, default_value);
        return default_value;
    }
    return value;
}
