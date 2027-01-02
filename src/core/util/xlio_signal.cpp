/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2021-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */

#include "xlio_signal.h"

#include <errno.h>

#include "sock/sock-redirect.h"
#include "util/instrumentation.h"
#include "util/sys_vars.h"
#include "vlogger/vlogger.h"

#define MODULE_NAME "signal:"

// The SIGINT action of the application. XLIO chains it from its own handler.
static struct sigaction g_act_prev;

static void dispatch_sigint_action(int sig, siginfo_t *info, void *context)
{
    /* NOTE:
     * 1. Don't print logs in the signal handlers, XLIO logs aren't async-signal-safe.
     * 2. XLIO mustn't change errno.
     * 3. XLIO mustn't restore errno changed by the application handler, this is the native
     *    behavior without the trampoline.
     */

    g_b_exit = true;

    struct sigaction action = g_act_prev;

    if ((action.sa_flags & SA_RESETHAND) != 0) {
        g_act_prev.sa_handler = SIG_DFL;
    }

    // sa_handler and sa_sigaction share the same storage, so the special dispositions must
    // be excluded before the calling convention is selected.
    if (action.sa_handler == SIG_DFL || action.sa_handler == SIG_IGN ||
        action.sa_handler == SIG_ERR) {
        return;
    }
    if ((action.sa_flags & SA_SIGINFO) != 0) {
        action.sa_sigaction(sig, info, context);
    } else {
        action.sa_handler(sig);
    }
}

static void handler_sigint(int sig)
{
    dispatch_sigint_action(sig, nullptr, nullptr);
}

static void handler_sigint_siginfo(int sig, siginfo_t *info, void *context)
{
    dispatch_sigint_action(sig, info, context);
}

int sigaction_internal(int signum, const struct sigaction *act, struct sigaction *oldact)
{
    int ret = 0;

    PROFILE_FUNC

    __log_entry_dbg("signum=%d, act=%p, oldact=%p", signum, act, oldact);

    if (signum == SIGINT && safe_mce_sys().handle_sigintr) {
        __log_dbg("SIGINT is intercepted by XLIO");

        if (oldact) {
            *oldact = g_act_prev;
        }
        if (act) {
            struct sigaction xlio_action = *act;
            // SIG_ERR isn't a callback, but the kernel installs it as a regular handler and
            // jumps to it. Install it as is, so the process faults on delivery exactly as it
            // does without XLIO.
            bool special_action = act->sa_handler == SIG_DFL || act->sa_handler == SIG_IGN ||
                act->sa_handler == SIG_ERR;

            if (!special_action) {
                if ((act->sa_flags & SA_SIGINFO) != 0) {
                    xlio_action.sa_sigaction = handler_sigint_siginfo;
                } else {
                    xlio_action.sa_handler = handler_sigint;
                }
            }
            ret = SYSCALL(sigaction, SIGINT, &xlio_action, nullptr);
            if (ret == 0) {
                g_act_prev = *act;
            }
        }
    } else {
        ret = SYSCALL(sigaction, signum, act, oldact);
    }

    __log_exit_dbg("ret=%d (errno=%d)", ret, errno);
    return ret;
}

static bool is_xlio_sigint_action(const struct sigaction &action)
{
    return ((action.sa_flags & SA_SIGINFO) != 0 && action.sa_sigaction == handler_sigint_siginfo) ||
        (action.sa_handler == handler_sigint);
}

void xlio_sigint_init()
{
    struct sigaction oldact = {};

    if (SYSCALL(sigaction, SIGINT, nullptr, &oldact) != 0) {
        oldact = {};
        oldact.sa_handler = SIG_DFL;
        sigemptyset(&oldact.sa_mask);
    }

    // SIGINT may be intercepted before initialization, g_act_prev already holds the application
    // action in this case.
    if (!is_xlio_sigint_action(oldact)) {
        g_act_prev = oldact;
    }
}

void xlio_sigint_exit()
{
    // Check whether XLIO has registered own SIGINT handler and replace it with the user handler.
    struct sigaction oldact = {};
    if (SYSCALL(sigaction, SIGINT, nullptr, &oldact) == 0 && is_xlio_sigint_action(oldact)) {
        SYSCALL(sigaction, SIGINT, &g_act_prev, nullptr);
    }
}
