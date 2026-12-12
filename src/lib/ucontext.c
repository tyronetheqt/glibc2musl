/*
 * glibc-compatible ucontext.
 *
 * getcontext(), setcontext() and swapcontext() are implemented in
 * ucontext_x86_64.S / ucontext_i386.S; makecontext() and the stack setup
 * live here on x86_64 and in ucontext_i386.S on i386.
 *
 * x86_64: the context layout is glibc's public x86_64 ABI.  musl's
 * <signal.h> describes the same prefix of the structure, so contexts
 * created here work with either libc's headers.  The trailing CET
 * shadow-stack area (__ssp) of glibc's ucontext_t is deliberately not
 * touched: it is zero-initialised by callers and only used when the
 * process runs with shadow stacks enabled.
 *
 * i386: Linux glibc and musl share the same prefix (uc_flags, uc_link,
 * uc_stack, uc_mcontext with 19 gregs and an fpregs pointer, uc_sigmask,
 * __fpregs_mem); glibc only appends its 16-byte CET __ssp area, which is
 * also left untouched.  One context object therefore serves both libcs
 * and no caller classification is needed.  See ucontext_i386.S for the
 * offset table.
 *
 * makecontext() is adapted from the GNU C Library's x86-64
 * <sysdeps/unix/sysv/linux/x86_64/makecontext.c>.
 * Modified for glibc2musl on 2026-12-06.
 *
 * Copyright (C) 2002-2025 Free Software Foundation, Inc.
 * This file is part of the GNU C Library.
 *
 * The GNU C Library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * The GNU C Library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with the GNU C Library; if not, see
 * <https://www.gnu.org/licenses/>.
 *
 * glibc2musl as a whole is distributed under LGPL-3.0-or-later; the
 * material adapted from the GNU C Library remains available under
 * LGPL-2.1-or-later.  See THIRD_PARTY_NOTICES.md in the source root.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "g2m.h"

#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <ucontext.h>

#if defined(__i386__)
/* glibc's greg indices (i386), shared with ucontext_i386.S. */
enum {
	G2M_REG_GS = 0,
	G2M_REG_FS,
	G2M_REG_ES,
	G2M_REG_DS,
	G2M_REG_EDI,
	G2M_REG_ESI,
	G2M_REG_EBP,
	G2M_REG_ESP,
	G2M_REG_EBX,
	G2M_REG_EDX,
	G2M_REG_ECX,
	G2M_REG_EAX,
	G2M_REG_TRAPNO,
	G2M_REG_ERR,
	G2M_REG_EIP,
	G2M_REG_CS,
	G2M_REG_EFL,
	G2M_REG_UESP,
	G2M_REG_SS
};
#else
/* glibc's greg indices (x86_64), shared with ucontext_x86_64.S. */
enum {
	G2M_REG_R8 = 0,
	G2M_REG_R9,
	G2M_REG_R10,
	G2M_REG_R11,
	G2M_REG_R12,
	G2M_REG_R13,
	G2M_REG_R14,
	G2M_REG_R15,
	G2M_REG_RDI,
	G2M_REG_RSI,
	G2M_REG_RBP,
	G2M_REG_RBX,
	G2M_REG_RDX,
	G2M_REG_RAX,
	G2M_REG_RCX,
	G2M_REG_RSP,
	G2M_REG_RIP,
	G2M_REG_RFL,
	G2M_REG_CS,
	G2M_REG_ERR,
	G2M_REG_TRAPNO,
	G2M_REG_OLDMASK,
	G2M_REG_CR2
};
#endif

#if defined(__i386__)
/* The offsets hard-coded in ucontext_i386.S must match the headers.
 * Everything up to __fpregs_mem is shared with glibc's Linux i386 ABI. */
_Static_assert(offsetof(ucontext_t, uc_mcontext) == 20,
	       "ucontext_t layout mismatch");
_Static_assert(offsetof(ucontext_t, uc_mcontext)
	       + offsetof(mcontext_t, gregs) == 20,
	       "ucontext_t gregs offset mismatch");
_Static_assert(sizeof(((mcontext_t *)0)->gregs) == 19 * sizeof(int),
	       "ucontext_t gregset_t size mismatch");
_Static_assert(offsetof(ucontext_t, uc_mcontext)
	       + offsetof(mcontext_t, fpregs) == 96,
	       "ucontext_t fpregs offset mismatch");
_Static_assert(offsetof(ucontext_t, uc_mcontext)
	       + offsetof(mcontext_t, oldmask) == 100,
	       "ucontext_t oldmask offset mismatch");
_Static_assert(offsetof(ucontext_t, uc_mcontext)
	       + offsetof(mcontext_t, cr2) == 104,
	       "ucontext_t cr2 offset mismatch");
_Static_assert(offsetof(ucontext_t, uc_sigmask) == 108,
	       "ucontext_t uc_sigmask offset mismatch");
_Static_assert(offsetof(ucontext_t, __fpregs_mem) == 236,
	       "ucontext_t __fpregs_mem offset mismatch");
_Static_assert(offsetof(ucontext_t, __fpregs_mem) + 112
	       <= sizeof(ucontext_t),
	       "ucontext_t fpstate does not fit");
#else
/* Trampoline at the base of a makecontext() stack (ucontext_x86_64.S). */
extern void __g2m_start_context(void);

/* The offsets hard-coded in ucontext_x86_64.S must match the headers. */
_Static_assert(offsetof(ucontext_t, uc_mcontext) == 40,
	       "ucontext_t layout mismatch");
_Static_assert(offsetof(ucontext_t, uc_mcontext)
	       + offsetof(mcontext_t, gregs) == 40,
	       "ucontext_t gregs offset mismatch");
_Static_assert(sizeof(((mcontext_t *)0)->gregs) == 23 * sizeof(long long),
	       "ucontext_t gregset_t size mismatch");
_Static_assert(offsetof(ucontext_t, uc_mcontext)
	       + offsetof(mcontext_t, fpregs) == 224,
	       "ucontext_t fpregs offset mismatch");
_Static_assert(offsetof(ucontext_t, uc_mcontext)
	       + offsetof(mcontext_t, __reserved1) == 232,
	       "ucontext_t __reserved1 offset mismatch");
_Static_assert(offsetof(ucontext_t, uc_sigmask) == 296,
	       "ucontext_t uc_sigmask offset mismatch");
_Static_assert(offsetof(ucontext_t, __fpregs_mem) == 424,
	       "ucontext_t __fpregs_mem offset mismatch");
#endif

#if defined(__i386__)
/*
 * Called from __g2m_start_context (ucontext_i386.S) with %ebx holding
 * argc rather than a PIC GOT base, so the trampoline cannot call
 * exit@PLT directly.  This hidden C entry point sets up its own GOT
 * base in the prologue and preserves the exit() semantics of glibc's
 * trampoline.
 */
void __g2m_context_exit(int status) __attribute__((noreturn,
						   visibility("hidden")));

void __g2m_context_exit(int status)
{
	exit(status);
}
#endif

#if defined(__x86_64__)
/*
 * void makecontext (ucontext_t *ucp, void (*func) (), int argc, ...)
 *
 * Arrange for func() to run on ucp->uc_stack when ucp is made current.
 * Up to six integer arguments are passed in registers, the rest on the
 * new stack.  When func returns, __g2m_start_context either switches to
 * ucp->uc_link or exits with status 0.
 *
 * Like glibc, arguments are fetched as 64-bit values: the standard only
 * promises int arguments, but on x86_64 this also lets callers pass
 * pointers without truncation.
 */
G2M_EXPORT void makecontext(ucontext_t *ucp, void (*func)(), int argc, ...)
{
	long long *sp;
	unsigned int idx_uc_link;
	va_list ap;
	int i;

	if (argc < 0)
		argc = 0;

	/* Make room for the arguments that do not fit in registers and
	 * for the uc_link pointer. */
	sp = (long long *)((uintptr_t)ucp->uc_stack.ss_sp
			   + ucp->uc_stack.ss_size);
	sp -= (argc > 6 ? argc - 6 : 0) + 1;
	/* Keep the stack 16-byte aligned (8 mod 16 at function entry). */
	sp = (long long *)(((uintptr_t)sp & -16L) - 8);
	idx_uc_link = (argc > 6 ? argc - 6 : 0) + 1;

	ucp->uc_mcontext.gregs[G2M_REG_RIP] = (long long)(uintptr_t)func;
	ucp->uc_mcontext.gregs[G2M_REG_RBX] = (long long)(uintptr_t)&sp[idx_uc_link];
	ucp->uc_mcontext.gregs[G2M_REG_RSP] = (long long)(uintptr_t)sp;

	sp[0] = (long long)(uintptr_t)&__g2m_start_context;
	sp[idx_uc_link] = (long long)(uintptr_t)ucp->uc_link;

	va_start(ap, argc);
	for (i = 0; i < argc; i++) {
		long long arg = va_arg(ap, long long);

		switch (i) {
		case 0:
			ucp->uc_mcontext.gregs[G2M_REG_RDI] = arg;
			break;
		case 1:
			ucp->uc_mcontext.gregs[G2M_REG_RSI] = arg;
			break;
		case 2:
			ucp->uc_mcontext.gregs[G2M_REG_RDX] = arg;
			break;
		case 3:
			ucp->uc_mcontext.gregs[G2M_REG_RCX] = arg;
			break;
		case 4:
			ucp->uc_mcontext.gregs[G2M_REG_R8] = arg;
			break;
		case 5:
			ucp->uc_mcontext.gregs[G2M_REG_R9] = arg;
			break;
		default:
			sp[i - 5] = arg;
			break;
		}
	}
	va_end(ap);
}

/* glibc exports the double-underscore names as well. */
G2M_EXPORT void __makecontext(ucontext_t *ucp, void (*func)(), int argc, ...)
	__attribute__((alias("makecontext")));
#endif /* __x86_64__ */
