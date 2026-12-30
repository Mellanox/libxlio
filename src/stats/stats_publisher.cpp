/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "stats/stats_data_reader.h"
#include "core/util/xlio_stats.h"
#include "core/sock/sock-redirect.h"
#include "core/event/event_handler_manager.h"

#define MODULE_NAME "STATS: "

static lock_spin g_lock_mc_info("g_lock_mc_info");
static lock_spin g_lock_skt_inst_arr("g_lock_skt_inst_arr");
static lock_spin g_lock_ring_inst_arr("g_lock_ring_inst_arr");
static lock_spin g_lock_cq_inst_arr("g_lock_cq_inst_arr");
static lock_spin g_lock_ent_ctx_arr("g_lock_ent_ctx_arr");
static lock_spin g_lock_bpool_inst_arr("g_lock_bpool_inst_arr");
static lock_spin g_lock_global_inst("g_lock_global_inst");
static lock_spin g_lock_iomux("g_lock_iomux");

static sh_mem_info_t g_sh_mem_info;
static sh_mem_t *g_sh_mem;
static sh_mem_t g_local_sh_mem;

// statistic file
FILE *g_stats_file = NULL;
stats_data_reader *g_p_stats_data_reader = NULL;

// keep writing statistics after a request for "duration" with "interval"
#define STATS_PUBLISH_DURATION (10 * 1000) // 10 sec
#define STATS_PUBLISH_INTERVAL 500 // 500 msec

#define TIMERS_IN_STATS_PUBLISH_DURATION (STATS_PUBLISH_DURATION / STATS_PUBLISHER_TIMER_PERIOD)
#define TIMERS_IN_STATS_PUBLISH_INTERVAL (STATS_PUBLISH_INTERVAL / STATS_PUBLISHER_TIMER_PERIOD)

bool printed_sock_limit_info = false;
bool printed_ring_limit_info = false;
bool printed_cq_limit_info = false;
bool printed_ent_ctx_limit_info = false;
bool printed_bpool_limit_info = false;
bool printed_global_limit_info = false;

stats_data_reader::stats_data_reader()
    : m_timer_handler(NULL)
    , m_lock_data_map("m_lock_data_map")
{
}

#define LOCAL_OBJECT_DATA iter->first
#define SHM_DATA_ADDRESS  iter->second.first
#define COPY_SIZE         iter->second.second

bool should_write()
{
    // initial value that will prevent write to shmem before an explicit request
    static int timers_counter = TIMERS_IN_STATS_PUBLISH_DURATION + 1;

    static int reader_counter = 0;
    int prev_reader_counter = reader_counter;
    reader_counter = g_sh_mem->reader_counter;

    if (prev_reader_counter != reader_counter) {
        timers_counter = 0; // will allow writing without new request for "duration"
        return true;
    }

    if (timers_counter > TIMERS_IN_STATS_PUBLISH_DURATION) {
        return false; // don't write until we'll see explicit request
    }

    ++timers_counter;

    return (timers_counter % TIMERS_IN_STATS_PUBLISH_INTERVAL == 0); // write once in interval
}

void stats_data_reader::handle_timer_expired(void *ctx)
{
    NOT_IN_USE(ctx);

    if (!should_write()) {
        return;
    }

    if (unlikely(g_sh_mem->dump != DUMP_DISABLED)) {
        if (g_p_event_handler_manager) {
            g_p_event_handler_manager->statistics_print(g_sh_mem->dump, g_sh_mem->fd_dump,
                                                        g_sh_mem->fd_dump_log_level);
        }
        g_sh_mem->dump = DUMP_DISABLED;
        g_sh_mem->fd_dump = 0;
        g_sh_mem->fd_dump_log_level = STATS_FD_STATISTICS_LOG_LEVEL_DEFAULT;
    }
    stats_read_map_t::iterator iter;
    m_lock_data_map.lock();
    for (iter = m_data_map.begin(); iter != m_data_map.end(); iter++) {
        memcpy(SHM_DATA_ADDRESS, LOCAL_OBJECT_DATA, COPY_SIZE);
    }
    m_lock_data_map.unlock();
}

void stats_data_reader::register_to_timer()
{
    m_timer_handler = g_p_event_handler_manager->register_timer_event(
        STATS_PUBLISHER_TIMER_PERIOD, g_p_stats_data_reader, PERIODIC_TIMER, 0);
}

void stats_data_reader::add_data_reader(void *local_addr, void *shm_addr, int size)
{
    m_lock_data_map.lock();
    m_data_map[local_addr] = std::make_pair(shm_addr, size);
    m_lock_data_map.unlock();
}

void *stats_data_reader::pop_data_reader(void *local_addr)
{
    void *rv = NULL;
    m_lock_data_map.lock();
    stats_read_map_t::iterator iter = m_data_map.find(local_addr);
    if (iter != m_data_map.end()) { // found
        rv = SHM_DATA_ADDRESS;
        m_data_map.erase(local_addr);
    }
    m_lock_data_map.unlock();
    return rv;
}

void write_version_details_to_shmem(version_info_t *p_ver_info)
{
    p_ver_info->xlio_lib_maj = PRJ_LIBRARY_MAJOR;
    p_ver_info->xlio_lib_min = PRJ_LIBRARY_MINOR;
    p_ver_info->xlio_lib_rev = PRJ_LIBRARY_REVISION;
    p_ver_info->xlio_lib_rel = PRJ_LIBRARY_RELEASE;
}

// Create a fresh statistics file. O_EXCL means an existing name, including a symbolic link, is
// never opened. A leftover of this user from an earlier run with the same pid is removed and the
// file recreated; any other existing name is left as is (a process in another container can share
// the pid and still use its own file, so it is not touched).
// Returns the file descriptor, or -1 with errno set. EEXIST: the name exists and is not a plain
// file of this user.
static int open_stats_file(const char *filename)
{
    const mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    struct stat st;

    int fd = open(filename, O_CREAT | O_EXCL | O_RDWR, mode);
    if (fd < 0 && errno == EEXIST && lstat(filename, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_uid == geteuid() && unlink(filename) == 0) {
        fd = open(filename, O_CREAT | O_EXCL | O_RDWR, mode);
    }
    return fd;
}

void xlio_shmem_stats_open(vlog_levels_t **p_p_xlio_log_level, uint8_t **p_p_xlio_log_details)
{
    void *buf = NULL;
    void *p_shmem = NULL;
    int ret;
    size_t shmem_size = 0;
    mode_t saved_mode;
    const char *dir_path = safe_mce_sys().stats_shmem_dirname;

    g_p_stats_data_reader = new stats_data_reader();

    BULLSEYE_EXCLUDE_BLOCK_START
    if (NULL == g_p_stats_data_reader) {
        vlog_printf(VLOG_ERROR, "%s:%d: Can't allocate g_p_stats_data_reader\n", __func__,
                    __LINE__);
        goto shmem_error;
    }
    BULLSEYE_EXCLUDE_BLOCK_END

    shmem_size = SHMEM_STATS_SIZE(safe_mce_sys().stats_fd_num_monitor);
    buf = malloc(shmem_size);
    if (buf == NULL) {
        goto shmem_error;
    }
    memset(buf, 0, shmem_size);

    p_shmem = buf;

    if (strlen(dir_path) == 0) {
        goto no_shmem;
    }

    if ((mkdir(dir_path, 0777) != 0) && (errno != EEXIST)) {
        vlog_printf(VLOG_DEBUG, "Failed to create folder %s (errno = %d)\n", dir_path, errno);
        goto no_shmem;
    }

    g_sh_mem_info.filename_sh_stats[0] = '\0';
    g_sh_mem_info.p_sh_stats = MAP_FAILED;
    ret = snprintf(g_sh_mem_info.filename_sh_stats, sizeof(g_sh_mem_info.filename_sh_stats),
                   "%s/xliostat.%d", dir_path, getpid());
    if (!((0 < ret) && (ret < (int)sizeof(g_sh_mem_info.filename_sh_stats)))) {
        vlog_printf(VLOG_ERROR, "%s: Could not create file under %s %s\n", __func__, dir_path,
                    strerror(errno));
        goto no_shmem;
    }
    saved_mode = umask(0);
    g_sh_mem_info.fd_sh_stats = open_stats_file(g_sh_mem_info.filename_sh_stats);
    umask(saved_mode);

    if (g_sh_mem_info.fd_sh_stats < 0) {
        if (errno == EEXIST) {
            vlog_printf(VLOG_WARNING,
                        "Cannot replace the existing file %s. " PRODUCT_NAME
                        " statistics are not shared and xlio_stats will not show this process\n",
                        g_sh_mem_info.filename_sh_stats);
        } else {
            vlog_printf(VLOG_ERROR, "%s: Could not open %s %s\n", __func__,
                        g_sh_mem_info.filename_sh_stats, strerror(errno));
        }
        goto no_shmem;
    }

    ret = write(g_sh_mem_info.fd_sh_stats, buf, shmem_size);

    BULLSEYE_EXCLUDE_BLOCK_START
    if (ret < 0) {
        vlog_printf(VLOG_ERROR, "%s: Could not write to %s - %s\n", __func__,
                    g_sh_mem_info.filename_sh_stats, strerror(errno));
        goto no_shmem;
    }
    BULLSEYE_EXCLUDE_BLOCK_END

    g_sh_mem_info.p_sh_stats =
        mmap(0, shmem_size, PROT_WRITE | PROT_READ, MAP_SHARED, g_sh_mem_info.fd_sh_stats, 0);

    BULLSEYE_EXCLUDE_BLOCK_START
    if (g_sh_mem_info.p_sh_stats == MAP_FAILED) {
        vlog_printf(VLOG_ERROR, "%s: MAP_FAILED for %s - %s\n", __func__,
                    g_sh_mem_info.filename_sh_stats, strerror(errno));
        goto no_shmem;
    }
    BULLSEYE_EXCLUDE_BLOCK_END

    p_shmem = g_sh_mem_info.p_sh_stats;

    free(buf);
    /* coverity[assigned_pointer] */
    buf = NULL;

    goto success;

no_shmem:
    if (g_sh_mem_info.p_sh_stats == MAP_FAILED) {
        if (g_sh_mem_info.fd_sh_stats > 0) {
            close(g_sh_mem_info.fd_sh_stats);
            unlink(g_sh_mem_info.filename_sh_stats);
        }
    }

    g_sh_mem_info.p_sh_stats = 0;

success:

    MAP_SH_MEM(g_sh_mem, p_shmem);

    write_version_details_to_shmem(&g_sh_mem->ver_info);
    memcpy(g_sh_mem->stats_protocol_ver, STATS_PROTOCOL_VER,
           std::min(sizeof(g_sh_mem->stats_protocol_ver), sizeof(STATS_PROTOCOL_VER)));
    g_sh_mem->max_skt_inst_num = safe_mce_sys().stats_fd_num_monitor;
    g_sh_mem->reader_counter = 0;
    __log_dbg("file '%s' fd %d shared memory at %p with %d max blocks",
              g_sh_mem_info.filename_sh_stats, g_sh_mem_info.fd_sh_stats, g_sh_mem_info.p_sh_stats,
              safe_mce_sys().stats_fd_num_monitor);

    // Update the shmem initial log values
    g_sh_mem->log_level = **p_p_xlio_log_level;
    g_sh_mem->log_details_level = **p_p_xlio_log_details;

    // Update the shmem with initial fd dump values
    g_sh_mem->dump = DUMP_DISABLED;
    g_sh_mem->fd_dump = 0;
    g_sh_mem->fd_dump_log_level = STATS_FD_STATISTICS_LOG_LEVEL_DEFAULT;

    // ReMap internal log level to ShMem area
    *p_p_xlio_log_level = &g_sh_mem->log_level;
    *p_p_xlio_log_details = &g_sh_mem->log_details_level;

    g_p_stats_data_reader->register_to_timer();

    return;

shmem_error:

    BULLSEYE_EXCLUDE_BLOCK_START
    g_sh_mem_info.fd_sh_stats = -1;
    g_sh_mem_info.p_sh_stats = MAP_FAILED;
    g_sh_mem = &g_local_sh_mem;
    g_sh_mem->reset();
    *p_p_xlio_log_level = &g_sh_mem->log_level;
    *p_p_xlio_log_details = &g_sh_mem->log_details_level;
    BULLSEYE_EXCLUDE_BLOCK_END
}

void xlio_shmem_stats_close()
{
    if (g_sh_mem_info.p_sh_stats && g_sh_mem_info.p_sh_stats != MAP_FAILED) {
        __log_dbg("file '%s' fd %d shared memory at %p with %d max blocks",
                  g_sh_mem_info.filename_sh_stats, g_sh_mem_info.fd_sh_stats,
                  g_sh_mem_info.p_sh_stats, safe_mce_sys().stats_fd_num_monitor);

        BULLSEYE_EXCLUDE_BLOCK_START
        if (munmap(g_sh_mem_info.p_sh_stats,
                   SHMEM_STATS_SIZE(safe_mce_sys().stats_fd_num_monitor)) != 0) {
            vlog_printf(VLOG_ERROR,
                        "%s: file [%s] fd [%d] error while unmap shared memory at [%p]\n", __func__,
                        g_sh_mem_info.filename_sh_stats, g_sh_mem_info.fd_sh_stats,
                        g_sh_mem_info.p_sh_stats);
        }
        BULLSEYE_EXCLUDE_BLOCK_END

        g_sh_mem_info.p_sh_stats = MAP_FAILED;

        if (g_sh_mem_info.fd_sh_stats) {
            close(g_sh_mem_info.fd_sh_stats);
        }

        if (!g_is_forked_child) {
            unlink(g_sh_mem_info.filename_sh_stats);
        }
    } else if (g_sh_mem_info.p_sh_stats != MAP_FAILED) {
        free(g_sh_mem);
    }
    g_sh_mem = NULL;
    g_p_vlogger_level = NULL;
    g_p_vlogger_details = NULL;
    delete g_p_stats_data_reader;
    g_p_stats_data_reader = NULL;
}

void xlio_stats_instance_create_socket_block(socket_stats_t *local_stats_addr)
{
    socket_stats_t *p_skt_stats = NULL;
    g_lock_skt_inst_arr.lock();

    // search the first free sh_mem block
    for (uint32_t i = 0; i < g_sh_mem->max_skt_inst_num; i++) {
        if (g_sh_mem->skt_inst_arr[i].b_enabled == false) {
            // found free slot ,enabled and returning to the user
            p_skt_stats = &g_sh_mem->skt_inst_arr[i].skt_stats;
            g_sh_mem->skt_inst_arr[i].b_enabled = true;
            goto out;
        }
    }
    if (g_sh_mem->max_skt_inst_num + 1 < safe_mce_sys().stats_fd_num_monitor) {
        // allocate next sh_mem block
        p_skt_stats = &g_sh_mem->skt_inst_arr[g_sh_mem->max_skt_inst_num].skt_stats;
        g_sh_mem->skt_inst_arr[g_sh_mem->max_skt_inst_num].b_enabled = true;
        g_sh_mem->max_skt_inst_num++;
        goto out;
    } else {
        if (!printed_sock_limit_info) {
            printed_sock_limit_info = true;
            if (safe_mce_sys().stats_fd_num_monitor < MAX_STATS_FD_NUM) {
                vlog_printf(VLOG_INFO, "Statistics can monitor up to %d sockets - increase %s\n",
                            safe_mce_sys().stats_fd_num_monitor, SYS_VAR_STATS_FD_NUM);
            }
        }
        goto out;
    }

out:
    if (p_skt_stats) {
        p_skt_stats->reset();
        g_p_stats_data_reader->add_data_reader(local_stats_addr, p_skt_stats,
                                               sizeof(socket_stats_t));
    }
    g_lock_skt_inst_arr.unlock();
}

void xlio_stats_instance_remove_socket_block(socket_stats_t *local_addr)
{

    g_lock_skt_inst_arr.lock();

    print_full_stats(local_addr, NULL, g_stats_file);
    socket_stats_t *p_skt_stats =
        (socket_stats_t *)g_p_stats_data_reader->pop_data_reader(local_addr);

    if (p_skt_stats == NULL) {
        __log_dbg("application xlio_stats pointer is NULL");
        g_lock_skt_inst_arr.unlock();
        return;
    }

    // coverity - g_sh_mem->skt_inst_arr cannot be null
    /*BULLSEYE_EXCLUDE_BLOCK_START
    if (g_sh_mem->skt_inst_arr == NULL) {
        vlog_printf(VLOG_ERROR,"%s:%d: g_sh_mem->instances_arr not init\n", __func__, __LINE__);
        g_lock_skt_stats.unlock();
        return;
    }
    BULLSEYE_EXCLUDE_BLOCK_END*/

    // Search sh_mem block to release
    for (uint32_t i = 0; i < g_sh_mem->max_skt_inst_num; i++) {
        if (&g_sh_mem->skt_inst_arr[i].skt_stats == p_skt_stats) {
            g_sh_mem->skt_inst_arr[i].b_enabled = false;
            g_lock_skt_inst_arr.unlock();
            return;
        }
    }

    vlog_printf(VLOG_ERROR, "%s:%d: Could not find user pointer (%p)\n", __func__, __LINE__,
                p_skt_stats);
    g_lock_skt_inst_arr.unlock();
}

void xlio_stats_mc_group_add(const ip_address &mc_grp, socket_stats_t *p_socket_stats)
{
    int empty_entry = -1;
    int index_to_insert = -1;

    if (!p_socket_stats) {
        return;
    }

    g_lock_mc_info.lock();
    for (int grp_idx = 0; grp_idx < g_sh_mem->mc_info.max_grp_num && index_to_insert == -1;
         grp_idx++) {
        if (g_sh_mem->mc_info.mc_grp_tbl[grp_idx].sock_num == 0 && empty_entry == -1) {
            empty_entry = grp_idx;
        } else if (g_sh_mem->mc_info.mc_grp_tbl[grp_idx].sock_num &&
                   g_sh_mem->mc_info.mc_grp_tbl[grp_idx].mc_grp ==
                       ip_addr(mc_grp, p_socket_stats->sa_family)) {
            index_to_insert = grp_idx;
        }
    }

    if (index_to_insert == -1 && empty_entry != -1) {
        index_to_insert = empty_entry;
    } else if (index_to_insert == -1 && g_sh_mem->mc_info.max_grp_num < MC_TABLE_SIZE) {
        index_to_insert = g_sh_mem->mc_info.max_grp_num;
        g_sh_mem->mc_info.mc_grp_tbl[index_to_insert].mc_grp =
            ip_addr(mc_grp, p_socket_stats->sa_family);
        g_sh_mem->mc_info.max_grp_num++;
    }

    if (index_to_insert != -1) {
        g_sh_mem->mc_info.mc_grp_tbl[index_to_insert].sock_num++;
        p_socket_stats->mc_grp_map.set((size_t)index_to_insert, 1);
    }
    g_lock_mc_info.unlock();
    if (index_to_insert == -1) {
        vlog_printf(VLOG_INFO, "Statistics can monitor up to %d mc groups\n", MC_TABLE_SIZE);
    }
}

void xlio_stats_mc_group_remove(const ip_address &mc_grp, socket_stats_t *p_socket_stats)
{
    if (!p_socket_stats) {
        return;
    }

    g_lock_mc_info.lock();
    for (int grp_idx = 0; grp_idx < g_sh_mem->mc_info.max_grp_num; grp_idx++) {
        if (g_sh_mem->mc_info.mc_grp_tbl[grp_idx].sock_num &&
            g_sh_mem->mc_info.mc_grp_tbl[grp_idx].mc_grp ==
                ip_addr(mc_grp, p_socket_stats->sa_family)) {
            p_socket_stats->mc_grp_map.set((size_t)grp_idx, 0);
            g_sh_mem->mc_info.mc_grp_tbl[grp_idx].sock_num--;
            if (!g_sh_mem->mc_info.mc_grp_tbl[grp_idx].sock_num) {
                g_sh_mem->mc_info.max_grp_num--;
            }
        }
    }
    g_lock_mc_info.unlock();
}

void xlio_stats_instance_create_ring_block(ring_stats_t *local_stats_addr)
{
    ring_stats_t *p_instance_ring = NULL;
    g_lock_ring_inst_arr.lock();
    for (int i = 0; i < NUM_OF_SUPPORTED_RINGS; i++) {
        if (!g_sh_mem->ring_inst_arr[i].b_enabled) {
            g_sh_mem->ring_inst_arr[i].b_enabled = true;
            p_instance_ring = &g_sh_mem->ring_inst_arr[i].ring_stats;
            memset(p_instance_ring, 0, sizeof(*p_instance_ring));
            break;
        }
    }
    if (p_instance_ring == NULL) {
        if (!printed_ring_limit_info) {
            printed_ring_limit_info = true;
            vlog_printf(VLOG_INFO, "Statistics can monitor up to %d ring elements\n",
                        NUM_OF_SUPPORTED_RINGS);
        }
    } else {
        g_p_stats_data_reader->add_data_reader(local_stats_addr, p_instance_ring,
                                               sizeof(ring_stats_t));
        __log_dbg("Added ring local=%p shm=%p", local_stats_addr, p_instance_ring);
    }
    g_lock_ring_inst_arr.unlock();
}

void xlio_stats_instance_remove_ring_block(ring_stats_t *local_stats_addr)
{
    g_lock_ring_inst_arr.lock();
    __log_dbg("Remove ring local=%p", local_stats_addr);

    ring_stats_t *p_ring_stats =
        (ring_stats_t *)g_p_stats_data_reader->pop_data_reader(local_stats_addr);

    if (p_ring_stats == NULL) { // happens on the tx cq (why don't we keep tx cq stats?)
        __log_dbg("application xlio_stats pointer is NULL");
        g_lock_ring_inst_arr.unlock();
        return;
    }

    // coverity - g_sh_mem->ring_inst_arr cannot be null
    /*BULLSEYE_EXCLUDE_BLOCK_START
    if (g_sh_mem->ring_inst_arr == NULL) {
        vlog_printf(VLOG_ERROR,"%s:%d: g_sh_mem->instances_arr not init\n", __func__, __LINE__);
                g_lock_skt_stats.unlock();
        return;
    }
    BULLSEYE_EXCLUDE_BLOCK_END*/

    // Search sh_mem block to release
    for (int i = 0; i < NUM_OF_SUPPORTED_RINGS; i++) {
        if (&g_sh_mem->ring_inst_arr[i].ring_stats == p_ring_stats) {
            g_sh_mem->ring_inst_arr[i].b_enabled = false;
            g_lock_ring_inst_arr.unlock();
            return;
        }
    }

    vlog_printf(VLOG_ERROR, "%s:%d: Could not find user pointer (%p)\n", __func__, __LINE__,
                p_ring_stats);
    g_lock_ring_inst_arr.unlock();
}

void xlio_stats_instance_create_cq_block(cq_stats_t *local_stats_addr)
{
    cq_stats_t *p_instance_cq = NULL;
    g_lock_cq_inst_arr.lock();
    for (int i = 0; i < NUM_OF_SUPPORTED_CQS; i++) {
        if (!g_sh_mem->cq_inst_arr[i].b_enabled) {
            g_sh_mem->cq_inst_arr[i].b_enabled = true;
            p_instance_cq = &g_sh_mem->cq_inst_arr[i].cq_stats;
            memset(p_instance_cq, 0, sizeof(*p_instance_cq));
            break;
        }
    }
    if (p_instance_cq == NULL) {
        if (!printed_cq_limit_info) {
            printed_cq_limit_info = true;
            vlog_printf(VLOG_INFO, "Statistics can monitor up to %d cq elements\n",
                        NUM_OF_SUPPORTED_CQS);
        }
    } else {
        g_p_stats_data_reader->add_data_reader(local_stats_addr, p_instance_cq, sizeof(cq_stats_t));
        __log_dbg("Added cq local=%p shm=%p", local_stats_addr, p_instance_cq);
    }
    g_lock_cq_inst_arr.unlock();
}

void xlio_stats_instance_remove_cq_block(cq_stats_t *local_stats_addr)
{
    g_lock_cq_inst_arr.lock();
    __log_dbg("Remove cq local=%p", local_stats_addr);

    cq_stats_t *p_cq_stats = (cq_stats_t *)g_p_stats_data_reader->pop_data_reader(local_stats_addr);

    if (p_cq_stats == NULL) { // happens on the tx cq (why don't we keep tx cq stats?)
        __log_dbg("application xlio_stats pointer is NULL");
        g_lock_cq_inst_arr.unlock();
        return;
    }

    // coverity - g_sh_mem->cq_inst_arr cannot be null
    /*BULLSEYE_EXCLUDE_BLOCK_START
    if (g_sh_mem->cq_inst_arr == NULL) {
        vlog_printf(VLOG_ERROR,"%s:%d: g_sh_mem->instances_arr not init\n", __func__, __LINE__);
                g_lock_skt_stats.unlock();
        return;
    }
    BULLSEYE_EXCLUDE_BLOCK_END*/

    // Search sh_mem block to release
    for (int i = 0; i < NUM_OF_SUPPORTED_CQS; i++) {
        if (&g_sh_mem->cq_inst_arr[i].cq_stats == p_cq_stats) {
            g_sh_mem->cq_inst_arr[i].b_enabled = false;
            g_lock_cq_inst_arr.unlock();
            return;
        }
    }

    vlog_printf(VLOG_ERROR, "%s:%d: Could not find user pointer (%p)\n", __func__, __LINE__,
                p_cq_stats);
    g_lock_cq_inst_arr.unlock();
}

void xlio_stats_instance_create_ent_ctx_block(entity_context_stats_t *local_stats_addr)
{
    entity_context_stats_t *p_instance_ent_ctx = NULL;
    g_lock_ent_ctx_arr.lock();
    for (int i = 0; i < NUM_OF_SUPPORTED_ENTITY_CTX; i++) {
        if (!g_sh_mem->ent_ctx_inst_arr[i].b_enabled) {
            g_sh_mem->ent_ctx_inst_arr[i].b_enabled = true;
            p_instance_ent_ctx = &g_sh_mem->ent_ctx_inst_arr[i].entity_ctx_stats;
            memset(p_instance_ent_ctx, 0, sizeof(*p_instance_ent_ctx));
            break;
        }
    }
    if (p_instance_ent_ctx == NULL) {
        if (!printed_ent_ctx_limit_info) {
            printed_ent_ctx_limit_info = true;
            vlog_printf(VLOG_INFO, "Statistics can monitor up to %d entity context elements\n",
                        NUM_OF_SUPPORTED_ENTITY_CTX);
        }
    } else {
        g_p_stats_data_reader->add_data_reader(local_stats_addr, p_instance_ent_ctx,
                                               sizeof(entity_context_stats_t));
        __log_dbg("Added ent_ctx local=%p shm=%p", local_stats_addr, p_instance_ent_ctx);
    }
    g_lock_ent_ctx_arr.unlock();
}

void xlio_stats_instance_remove_ent_ctx_block(entity_context_stats_t *local_stats_addr)
{
    g_lock_ent_ctx_arr.lock();
    __log_dbg("Remove ent_ctx local=%p", local_stats_addr);

    entity_context_stats_t *p_ent_ctx_stats =
        (entity_context_stats_t *)g_p_stats_data_reader->pop_data_reader(local_stats_addr);

    if (p_ent_ctx_stats == NULL) {
        __log_dbg("application xlio_stats pointer is NULL");
        g_lock_ent_ctx_arr.unlock();
        return;
    }

    // Search sh_mem block to release
    for (int i = 0; i < NUM_OF_SUPPORTED_ENTITY_CTX; i++) {
        if (&g_sh_mem->ent_ctx_inst_arr[i].entity_ctx_stats == p_ent_ctx_stats) {
            g_sh_mem->ent_ctx_inst_arr[i].b_enabled = false;
            g_lock_ent_ctx_arr.unlock();
            return;
        }
    }

    vlog_printf(VLOG_ERROR, "%s:%d: Could not find user pointer (%p)\n", __func__, __LINE__,
                p_ent_ctx_stats);
    g_lock_ent_ctx_arr.unlock();
}

void xlio_stats_instance_create_bpool_block(bpool_stats_t *local_stats_addr)
{
    bpool_stats_t *p_instance_bpool = NULL;
    g_lock_bpool_inst_arr.lock();
    for (int i = 0; i < NUM_OF_SUPPORTED_BPOOLS; i++) {
        if (!g_sh_mem->bpool_inst_arr[i].b_enabled) {
            g_sh_mem->bpool_inst_arr[i].b_enabled = true;
            p_instance_bpool = &g_sh_mem->bpool_inst_arr[i].bpool_stats;
            memset(p_instance_bpool, 0, sizeof(bpool_stats_t));
            break;
        }
    }
    if (p_instance_bpool == NULL) {
        if (!printed_bpool_limit_info) {
            printed_bpool_limit_info = true;
            vlog_printf(VLOG_INFO, "Statistics can monitor up to %d buffer pools\n",
                        NUM_OF_SUPPORTED_BPOOLS);
        }
    } else {
        g_p_stats_data_reader->add_data_reader(local_stats_addr, p_instance_bpool,
                                               sizeof(bpool_stats_t));
        __log_dbg("Added bpool local=%p shm=%p", local_stats_addr, p_instance_bpool);
    }
    g_lock_bpool_inst_arr.unlock();
}

void xlio_stats_instance_remove_bpool_block(bpool_stats_t *local_stats_addr)
{
    g_lock_bpool_inst_arr.lock();
    __log_dbg("Remove bpool local=%p", local_stats_addr);

    bpool_stats_t *p_bpool_stats =
        (bpool_stats_t *)g_p_stats_data_reader->pop_data_reader(local_stats_addr);

    if (p_bpool_stats == NULL) {
        __log_dbg("application xlio_stats pointer is NULL");
        g_lock_bpool_inst_arr.unlock();
        return;
    }

    // Search sh_mem block to release
    for (int i = 0; i < NUM_OF_SUPPORTED_BPOOLS; i++) {
        if (&g_sh_mem->bpool_inst_arr[i].bpool_stats == p_bpool_stats) {
            g_sh_mem->bpool_inst_arr[i].b_enabled = false;
            g_lock_bpool_inst_arr.unlock();
            return;
        }
    }

    vlog_printf(VLOG_ERROR, "%s:%d: Could not find user pointer (%p)\n", __func__, __LINE__,
                p_bpool_stats);
    g_lock_bpool_inst_arr.unlock();
}

void xlio_stats_instance_create_global_block(global_stats_t *local_stats_addr)
{
    global_stats_t *p_instance_global = NULL;
    g_lock_global_inst.lock();
    for (int i = 0; i < NUM_OF_SUPPORTED_GLOBALS; i++) {
        if (!g_sh_mem->global_inst_arr[i].b_enabled) {
            g_sh_mem->global_inst_arr[i].b_enabled = true;
            p_instance_global = &g_sh_mem->global_inst_arr[i].global_stats;
            p_instance_global->init();
            break;
        }
    }

    if (p_instance_global == NULL) {
        if (!printed_global_limit_info) {
            printed_global_limit_info = true;
            vlog_printf(VLOG_INFO, "Statistics can monitor up to %d globals\n",
                        NUM_OF_SUPPORTED_GLOBALS);
        }
    } else {
        g_p_stats_data_reader->add_data_reader(local_stats_addr, p_instance_global,
                                               sizeof(global_stats_t));
        __log_dbg("Added global local=%p shm=%p", local_stats_addr, p_instance_global);
    }
    g_lock_global_inst.unlock();
}

void xlio_stats_instance_remove_global_block(global_stats_t *local_stats_addr)
{
    g_lock_global_inst.lock();
    __log_dbg("Remove global local=%p", local_stats_addr);

    global_stats_t *p_global_stats =
        (global_stats_t *)g_p_stats_data_reader->pop_data_reader(local_stats_addr);

    if (p_global_stats == NULL) {
        __log_dbg("application p_global_stats pointer is NULL");
        g_lock_global_inst.unlock();
        return;
    }

    // Search sh_mem block to release
    for (int i = 0; i < NUM_OF_SUPPORTED_GLOBALS; i++) {
        if (&g_sh_mem->global_inst_arr[i].global_stats == p_global_stats) {
            g_sh_mem->global_inst_arr[i].b_enabled = false;
            g_lock_global_inst.unlock();
            return;
        }
    }

    vlog_printf(VLOG_ERROR, "%s:%d: Could not find user pointer (%p)\n", __func__, __LINE__,
                p_global_stats);
    g_lock_global_inst.unlock();
}

void xlio_stats_instance_get_poll_block(iomux_func_stats_t *local_stats_addr)
{
    g_p_stats_data_reader->add_data_reader(local_stats_addr, &g_sh_mem->iomux.poll,
                                           sizeof(iomux_func_stats_t));
}

void xlio_stats_instance_get_select_block(iomux_func_stats_t *local_stats_addr)
{
    g_p_stats_data_reader->add_data_reader(local_stats_addr, &g_sh_mem->iomux.select,
                                           sizeof(iomux_func_stats_t));
}

void xlio_stats_instance_create_epoll_block(int fd, iomux_func_stats_t *local_stats_addr)
{
    g_lock_iomux.lock();

    for (unsigned i = 0; i < NUM_OF_SUPPORTED_EPFDS; ++i) {
        epoll_stats_t *ep_stats = &g_sh_mem->iomux.epoll[i];
        if (!ep_stats->enabled) {
            ep_stats->enabled = true;
            ep_stats->epfd = fd;
            g_p_stats_data_reader->add_data_reader(local_stats_addr, &ep_stats->stats,
                                                   sizeof(iomux_func_stats_t));
            g_lock_iomux.unlock();
            return;
        }
    }

    vlog_printf(VLOG_INFO, "Statistics can monitor up to %d epoll fds\n", NUM_OF_SUPPORTED_EPFDS);
    g_lock_iomux.unlock();
    return;
}

void xlio_stats_instance_remove_epoll_block(iomux_func_stats_t *local_stats_addr)
{
    g_lock_iomux.lock();
    iomux_func_stats_t *ep_func_stats =
        (iomux_func_stats_t *)g_p_stats_data_reader->pop_data_reader(local_stats_addr);

    if (NULL == ep_func_stats) {
        __log_dbg("application xlio_stats pointer is NULL");
        g_lock_iomux.unlock();
        return;
    }

    // Search ep_mem block to release
    for (int i = 0; i < NUM_OF_SUPPORTED_EPFDS; i++) {
        if (&g_sh_mem->iomux.epoll[i].stats == ep_func_stats) {
            g_sh_mem->iomux.epoll[i].enabled = false;
            g_lock_iomux.unlock();
            return;
        }
    }

    vlog_printf(VLOG_ERROR, "%s:%d: Could not find user pointer (%p)\n", __func__, __LINE__,
                ep_func_stats);
    g_lock_iomux.unlock();
    return;
}
