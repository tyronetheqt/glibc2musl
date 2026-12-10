/*
 * libsigsegv.so.2 companion shim.
 *
 * Provides the small SIGSEGV API used by gawk: a fault handler and a stack
 * overflow handler.  Stack overflow detection is a heuristic: a fault is
 * reported as overflow only when its address is within one MiB below, or one
 * page above, the interrupted stack pointer.  If no handler claims the fault,
 * the previous disposition is restored and the faulting instruction is
 * retried under it.
 *
 * The alternate signal stack is supplied by the caller and never freed here.
 * State is process-wide and not thread-safe, like the original library.
 *
 * Copyright (c) 2026 glibc2musl contributors
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

typedef void (*g2m_sigsegv_handler_t)(void *fault_address, int serious);
typedef void (*g2m_stackoverflow_handler_t)(int emergency, void *context,
					    void *extra);

static struct sigaction old_segv;
static struct sigaction old_bus;
static int actions_installed;
static g2m_sigsegv_handler_t segv_handler;
static g2m_stackoverflow_handler_t overflow_handler;
static stack_t old_altstack;
static int altstack_installed;

static int stack_fault(void *addr, ucontext_t *uc)
{
	uintptr_t a = (uintptr_t)addr;
	uintptr_t sp;

	if (!addr || !uc)
		return 0;
	sp = (uintptr_t)uc->uc_mcontext.gregs[REG_RSP];
	if (a > sp + 4096)
		return 0;
	if (a <= sp)
		return sp - a <= 1024 * 1024;
	return 1;
}

static void fault_handler(int sig, siginfo_t *info, void *context)
{
	void *addr = info ? info->si_addr : NULL;
	ucontext_t *uc = context;

	if (overflow_handler && stack_fault(addr, uc))
		overflow_handler(0, uc, NULL);
	else if (segv_handler)
		segv_handler(addr, 1);

	/* The handler returned without recovering: chain to what was there. */
	if (actions_installed) {
		struct sigaction *old = sig == SIGBUS ? &old_bus : &old_segv;

		/*
		 * Returning retries the faulting instruction with the old
		 * disposition installed.  The signal is blocked while this
		 * handler runs, so kill() below could never deliver it.
		 */
		if (sigaction(sig, old, NULL) == 0)
			return;
	}
	kill(getpid(), sig);
	_exit(127);
}

static int install_actions(void)
{
	struct sigaction sa;

	if (actions_installed)
		return 0;
	memset(&sa, 0, sizeof sa);
	sa.sa_sigaction = fault_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
	if (sigaction(SIGSEGV, &sa, &old_segv) < 0)
		return -1;
	if (sigaction(SIGBUS, &sa, &old_bus) < 0) {
		int saved = errno;

		sigaction(SIGSEGV, &old_segv, NULL);
		errno = saved;
		return -1;
	}
	actions_installed = 1;
	return 0;
}

static void uninstall_actions_if_unused(void)
{
	if (!actions_installed || segv_handler || overflow_handler)
		return;
	/* Keep the state if the old actions could not be restored. */
	if (sigaction(SIGSEGV, &old_segv, NULL) < 0 ||
	    sigaction(SIGBUS, &old_bus, NULL) < 0)
		return;
	actions_installed = 0;
}

G2M_EXPORT int sigsegv_install_handler(g2m_sigsegv_handler_t handler)
{
	if (!handler) {
		errno = EINVAL;
		return -1;
	}
	if (install_actions() < 0)
		return -1;
	segv_handler = handler;
	return 0;
}

G2M_EXPORT int sigsegv_deinstall_handler(void)
{
	segv_handler = NULL;
	uninstall_actions_if_unused();
	return 0;
}

G2M_EXPORT int stackoverflow_install_handler(
	g2m_stackoverflow_handler_t handler, void *extra_stack,
	size_t extra_stack_size)
{
	stack_t ss;

	if (!handler || !extra_stack || extra_stack_size < MINSIGSTKSZ) {
		errno = EINVAL;
		return -1;
	}
	if (altstack_installed) {
		if (sigaltstack(&old_altstack, NULL) < 0)
			return -1;
		altstack_installed = 0;
		overflow_handler = NULL;
	}
	if (install_actions() < 0)
		return -1;

	ss.ss_sp = extra_stack;
	ss.ss_size = extra_stack_size;
	ss.ss_flags = 0;
	if (sigaltstack(&ss, &old_altstack) < 0) {
		int saved = errno;

		uninstall_actions_if_unused();
		errno = saved;
		return -1;
	}
	altstack_installed = 1;
	overflow_handler = handler;
	return 0;
}

G2M_EXPORT int stackoverflow_deinstall_handler(void)
{
	if (!altstack_installed)
		return 0;
	if (sigaltstack(&old_altstack, NULL) < 0)
		return -1;
	altstack_installed = 0;
	overflow_handler = NULL;
	uninstall_actions_if_unused();
	return 0;
}
