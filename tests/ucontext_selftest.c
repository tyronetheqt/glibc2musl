/*
 * Self-test for src/lib/ucontext.c and src/lib/ucontext_x86_64.S.
 *
 * Exercises getcontext/setcontext round trips, nested
 * makecontext/swapcontext chains, stack arguments (7 and 8 parameters),
 * signal-mask switching and the uc_link == NULL exit path.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

static ucontext_t main_uc, a_uc, b_uc, resume_uc;
static char stack_a[64 * 1024] __attribute__((aligned(16)));
static char stack_b[64 * 1024] __attribute__((aligned(16)));
static int phase;
static int order[16];
static int order_n;

static void push(int v)
{
	if (order_n < (int)(sizeof order / sizeof order[0]))
		order[order_n++] = v;
}

static int on_stack(const void *p, const char *stack, size_t size)
{
	return (const char *)p >= stack && (const char *)p < stack + size;
}

/* Runs with 8 arguments: the last two arrive on the stack. */
static void func_b(int a1, int a2, int a3, int a4, int a5, int a6, int a7,
		   int a8)
{
	char local;
	sigset_t cur;

	CHECK(phase == 2);
	CHECK(on_stack(&local, stack_b, sizeof stack_b));
	CHECK(a1 == 10 && a2 == 11 && a3 == 12 && a4 == 13);
	CHECK(a5 == 14 && a6 == 15 && a7 == 16 && a8 == 17);
	push(2);

	/* swapcontext() installed A's mask: SIGUSR1 is unblocked. */
	sigprocmask(SIG_BLOCK, NULL, &cur);
	CHECK(sigismember(&cur, SIGUSR1) == 0);

	/* Block it again; resuming A must restore A's mask. */
	sigemptyset(&cur);
	sigaddset(&cur, SIGUSR1);
	sigprocmask(SIG_BLOCK, &cur, NULL);

	phase = 3;
	/* Returning switches to resume_uc through uc_link. */
}

/* Runs with 3 arguments on its own stack; starts B nested on another. */
static void func_a(int v1, int v2, int v3)
{
	char local;
	sigset_t cur, set;

	CHECK(phase == 1);
	CHECK(on_stack(&local, stack_a, sizeof stack_a));
	CHECK(v1 == 100 && v2 == 200 && v3 == 300);
	push(1);

	sigprocmask(SIG_BLOCK, NULL, &cur);
	CHECK(sigismember(&cur, SIGUSR1) == 1);

	/* Unblock SIGUSR1 so B observes the switched mask. */
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigprocmask(SIG_UNBLOCK, &set, NULL);

	phase = 2;
	getcontext(&b_uc);
	b_uc.uc_stack.ss_sp = stack_b;
	b_uc.uc_stack.ss_size = sizeof stack_b;
	b_uc.uc_link = &resume_uc;
	makecontext(&b_uc, (void (*)())func_b, 8, 10, 11, 12, 13, 14, 15, 16,
		    17);
	swapcontext(&resume_uc, &b_uc);

	/* Resumed by B's uc_link. */
	CHECK(phase == 3);
	sigprocmask(SIG_BLOCK, NULL, &cur);
	CHECK(sigismember(&cur, SIGUSR1) == 0);

	phase = 4;
	push(3);
	/* Returning switches to main_uc through a_uc.uc_link. */
}

/* 7 arguments: odd stack offset, exercises trampoline stack alignment. */
static void func_c(int a1, int a2, int a3, int a4, int a5, int a6, int a7)
{
	char buf[32];
	double d = 1.5;

	CHECK(phase == 6);
	CHECK(a1 == 1 && a2 == 2 && a3 == 3 && a4 == 4);
	CHECK(a5 == 5 && a6 == 6 && a7 == 7);
	CHECK(d * 2.0 == 3.0);
	snprintf(buf, sizeof buf, "%d", a7);
	CHECK(strcmp(buf, "7") == 0);
	push(5);
	phase = 7;
}

static void func_noargs(void)
{
	push(4);
	phase = 5;
}

static void func_exit(void)
{
	/* Returns with uc_link == NULL: the process must exit with 0. */
}

/* 6. getcontext()/setcontext() restore the floating-point control state.
 * i386 has no MXCSR in glibc's ucontext (the x87 environment is the whole
 * fpstate), so only the x87 control word is checked there. */
static ucontext_t fpu_uc;
static int fpu_stage;
static unsigned short fpu_cw;
#if defined(__x86_64__)
static unsigned int fpu_mxcsr;
#endif

static void func_fpu(void)
{
	unsigned short cw;
#if defined(__x86_64__)
	unsigned int mx;
#endif

	__asm__ volatile ("fnstcw %0" : "=m" (fpu_cw));
#if defined(__x86_64__)
	__asm__ volatile ("stmxcsr %0" : "=m" (fpu_mxcsr));
#endif
	getcontext(&fpu_uc);
	if (fpu_stage++ == 0) {
		/* Change the control word(s) after the context was captured. */
		__asm__ volatile ("fnstcw %0" : "=m" (cw));
		cw ^= 0x0c00;	/* rounding control */
		__asm__ volatile ("fldcw %0" : : "m" (cw));
#if defined(__x86_64__)
		__asm__ volatile ("stmxcsr %0" : "=m" (mx));
		mx ^= 1u << 13;	/* MXCSR rounding control */
		__asm__ volatile ("ldmxcsr %0" : : "m" (mx));
#endif
		setcontext(&fpu_uc);
	}
	__asm__ volatile ("fnstcw %0" : "=m" (cw));
	CHECK(cw == fpu_cw);
#if defined(__x86_64__)
	__asm__ volatile ("stmxcsr %0" : "=m" (mx));
	CHECK(mx == fpu_mxcsr);
#endif
}

/* 7. A signal handler's ucontext reports the interrupted PC and SP in the
 * arch-specific gregs slots (REG_EIP/REG_ESP on i386, REG_RIP/REG_RSP on
 * x86_64). */
static volatile sig_atomic_t sig_seen;
static void *sig_pc;
static void *sig_sp;

static void sig_handler(int sig, siginfo_t *si, void *ctx)
{
	ucontext_t *uc = ctx;

	(void)sig;
	(void)si;
	sig_seen = 1;
#if defined(__i386__)
	sig_pc = (void *)(uintptr_t)uc->uc_mcontext.gregs[REG_EIP];
	sig_sp = (void *)(uintptr_t)uc->uc_mcontext.gregs[REG_ESP];
#else
	sig_pc = (void *)(uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
	sig_sp = (void *)(uintptr_t)uc->uc_mcontext.gregs[REG_RSP];
#endif
}

static void raise_sigusr2(void)
{
	raise(SIGUSR2);
}

/* Distance check that cannot overflow on 32-bit: |a - b| < limit. */
static int nearby(const void *a, const void *b, uintptr_t limit)
{
	uintptr_t d = (uintptr_t)a - (uintptr_t)b;

	return d < limit || (uintptr_t)-d < limit;
}

int main(void)
{
	ucontext_t direct_uc;
	static int direct_count;
	sigset_t set, cur;
	int status;
	pid_t pid;

	/* 1. getcontext()/setcontext() round trip. */
	memset(&direct_uc, 0, sizeof direct_uc);
	CHECK(getcontext(&direct_uc) == 0);
	if (direct_count++ == 0)
		setcontext(&direct_uc);
	CHECK(direct_count == 2);

	/* 1b. getcontext() fills the documented fields at the documented
	 * offsets.  The i386 assembly offset table once placed uc_sigmask
	 * (and therefore __fpregs_mem) four bytes too high: a blocked
	 * signal then did not show up in uc_sigmask and fpregs pointed
	 * past __fpregs_mem. */
	{
		sigset_t block;

		sigemptyset(&block);
		sigaddset(&block, SIGUSR1);
		sigprocmask(SIG_BLOCK, &block, NULL);
		memset(&direct_uc, 0, sizeof direct_uc);
		CHECK(getcontext(&direct_uc) == 0);
		CHECK(sigismember(&direct_uc.uc_sigmask, SIGUSR1) == 1);
		CHECK((void *)direct_uc.uc_mcontext.fpregs
		      == (void *)&direct_uc.__fpregs_mem);
		sigprocmask(SIG_UNBLOCK, &block, NULL);
	}

	/* 2. Nested makecontext/swapcontext with signal masks. */
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigprocmask(SIG_BLOCK, &set, NULL);

	phase = 0;
	getcontext(&main_uc);
	if (phase == 0) {
		phase = 1;
		getcontext(&a_uc);
		a_uc.uc_stack.ss_sp = stack_a;
		a_uc.uc_stack.ss_size = sizeof stack_a;
		a_uc.uc_link = &main_uc;
		makecontext(&a_uc, (void (*)())func_a, 3, 100, 200, 300);
		CHECK(swapcontext(&main_uc, &a_uc) == 0);
	}

	CHECK(phase == 4);
	sigprocmask(SIG_BLOCK, NULL, &cur);
	CHECK(sigismember(&cur, SIGUSR1) == 1);
	CHECK(order_n == 3);
	CHECK(order[0] == 1 && order[1] == 2 && order[2] == 3);

	/* 3. Seven arguments (odd stack offset). */
	phase = 6;
	getcontext(&a_uc);
	a_uc.uc_stack.ss_sp = stack_a;
	a_uc.uc_stack.ss_size = sizeof stack_a;
	a_uc.uc_link = &main_uc;
	makecontext(&a_uc, (void (*)())func_c, 7, 1, 2, 3, 4, 5, 6, 7);
	CHECK(swapcontext(&main_uc, &a_uc) == 0);
	CHECK(phase == 7);
	CHECK(order_n == 4 && order[3] == 5);

	/* 4. Zero-argument context. */
	phase = 0;
	getcontext(&a_uc);
	a_uc.uc_stack.ss_sp = stack_a;
	a_uc.uc_stack.ss_size = sizeof stack_a;
	a_uc.uc_link = &main_uc;
	makecontext(&a_uc, func_noargs, 0);
	CHECK(swapcontext(&main_uc, &a_uc) == 0);
	CHECK(phase == 5);
	CHECK(order_n == 5 && order[4] == 4);

	/* 5. uc_link == NULL terminates the process with status 0. */
	fflush(NULL);
	pid = fork();
	if (pid == 0) {
		ucontext_t c, save;

		getcontext(&c);
		c.uc_stack.ss_sp = stack_a;
		c.uc_stack.ss_size = sizeof stack_a;
		c.uc_link = NULL;
		makecontext(&c, func_exit, 0);
		swapcontext(&save, &c);
		_exit(99);	/* swapcontext must not come back */
	}
	CHECK(pid > 0);
	status = 0;
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

	/* 6. Floating-point control state round trip. */
	func_fpu();

	/* 7. Signal handler ucontext exposes the interrupted PC/SP. */
	{
		struct sigaction sa;
		char stack_local;

		memset(&sa, 0, sizeof sa);
		sa.sa_sigaction = sig_handler;
		sa.sa_flags = SA_SIGINFO;
		sigemptyset(&sa.sa_mask);
		CHECK(sigaction(SIGUSR2, &sa, NULL) == 0);
		raise_sigusr2();
		CHECK(sig_seen == 1);
		/* The interrupted PC is in libc (inside raise/tgkill), so
		 * only require it to be a plausible code address; the SP
		 * must be on the stack this call is using. */
		CHECK(sig_pc != NULL);
		CHECK((uintptr_t)sig_pc >= 0x1000);
		CHECK(sig_sp != NULL);
		CHECK(nearby(sig_sp, &stack_local, 1024 * 1024));
	}

	sigprocmask(SIG_UNBLOCK, &set, NULL);

	if (failures) {
		printf("ucontext selftest: %d FAILURE(S)\n", failures);
		return 1;
	}
	printf("ucontext selftest: all checks passed\n");
	return 0;
}
