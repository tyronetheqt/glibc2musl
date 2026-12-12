/*
 * Tests for the glibc-compatible clone() interposer in
 * src/lib/clone_compat.c.
 *
 * This is a glibc-linked binary (built by scripts/build-glibc-test.sh) run
 * through the musl loader stub with the shim preloaded, so every clone call
 * here is a glibc caller.  musl's public clone() rejects CLONE_SETTLS with
 * EINVAL; the zygote-style test below is therefore the decisive one: it
 * only succeeds through the interposer.
 *
 * All tests are deliberately safe: no new namespaces, no privilege
 * changes, and CLONE_VM children run only under CLONE_VFORK (the parent is
 * suspended until the child exits, as with vfork).
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef ARCH_GET_FS
#define ARCH_GET_FS 0x1003
#endif

#define STACK_SIZE (128 * 1024)

static int failures;
/* Set once the SETTLS clone succeeds: proves the interposer is active. */
static int interposer_seen;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n", \
				__FILE__, __LINE__, #cond, errno, \
				strerror(errno)); \
			failures++; \
		} \
	} while (0)

static void on_alarm(int sig)
{
	static const char msg[] = "clone_compat: alarm (deadlock?)\n";

	(void)sig;
	write(2, msg, sizeof msg - 1);
	_exit(3);
}

static void *stack_alloc(void)
{
	void *p = mmap(NULL, STACK_SIZE, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	return p == MAP_FAILED ? NULL : p;
}

static void *stack_top(void *p)
{
	return (char *)p + STACK_SIZE;
}

static unsigned long get_fs(void)
{
	unsigned long v = 0;

#if defined(__x86_64__)
	if (syscall(SYS_arch_prctl, ARCH_GET_FS, &v) != 0)
		return 0;
#else
	/* i386 has no arch_prctl: the thread pointer is %gs and its TCB self
	 * pointer sits at offset 0 (musl's __get_tp is movl %gs:0). */
	__asm__ volatile ("movl %%gs:0, %0" : "=r" (v));
#endif
	return v;
}


struct fork_ctx {
	int fd;
};

static int fork_child(void *arg)
{
	struct fork_ctx *c = arg;
	int v = 1234;

	(void)!write(c->fd, &v, sizeof v);
	return 7;
}

static void test_fork_clone(void)
{
	void *st = stack_alloc();
	struct fork_ctx c;
	int p[2], got = 0, status;
	pid_t pid;

	CHECK(st != NULL);
	if (!st)
		return;
	CHECK(pipe(p) == 0);
	c.fd = p[1];
	pid = clone(fork_child, stack_top(st), SIGCHLD, &c);
	CHECK(pid > 0);
	close(p[1]);
	CHECK(read(p[0], &got, sizeof got) == (ssize_t)sizeof got);
	CHECK(got == 1234);
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 7);
	close(p[0]);
	munmap(st, STACK_SIZE);
}


static volatile int vfork_ran;

static int vfork_child(void *arg)
{
	(void)arg;
	vfork_ran = 1;
	return 0;
}

static void test_vfork_clone(void)
{
	void *st = stack_alloc();
	int status;
	pid_t pid;

	CHECK(st != NULL);
	if (!st)
		return;
	vfork_ran = 0;
	pid = clone(vfork_child, stack_top(st),
		    CLONE_VM | CLONE_VFORK | SIGCHLD, NULL);
	CHECK(pid > 0);
	/* vfork semantics: the child has already run and exited. */
	CHECK(vfork_ran == 1);
	CHECK(waitpid(pid, &status, 0) == pid);
	munmap(st, STACK_SIZE);
}

/* ---- the zygote flag set: CLONE_FS|SIGCHLD|CLONE_VM|CLONE_VFORK|SETTLS */

#if !defined(__x86_64__)
/* i386 CLONE_SETTLS takes a struct user_desc for set_thread_area (the
 * kernel ABI), not a thread pointer.  Same layout as the kernel's. */
struct g2m_user_desc {
	unsigned int entry_number;
	unsigned long base_addr;
	unsigned int limit;
	unsigned int seg_32bit:1;
	unsigned int contents:2;
	unsigned int read_exec_only:1;
	unsigned int limit_in_pages:1;
	unsigned int seg_not_present:1;
	unsigned int useable:1;
	unsigned int empty:25;
};
#endif

struct tls_ctx {
	unsigned long parent_fs;
	volatile unsigned long child_fs;
	volatile int ran;
};

static int tls_child(void *arg)
{
	struct tls_ctx *c = arg;

	c->child_fs = get_fs();
	c->ran = 1;
	return 0;
}

static void test_zygote_flags(void)
{
	void *st = stack_alloc();
	struct tls_ctx c;
	int status;
	pid_t pid;

	CHECK(st != NULL);
	if (!st)
		return;
	memset(&c, 0, sizeof c);
	c.parent_fs = get_fs();
	CHECK(c.parent_fs != 0);

	/*
	 * The child gets the parent's TLS block so fn() can run safely; what
	 * is under test is that CLONE_SETTLS is accepted and reaches the
	 * kernel (musl's clone would return EINVAL here).
	 */
#if defined(__x86_64__)
	pid = clone(tls_child, stack_top(st),
		    CLONE_FS | SIGCHLD | CLONE_VM | CLONE_VFORK | CLONE_SETTLS,
		    &c, NULL, (void *)c.parent_fs);
#else
	{
		struct g2m_user_desc ud;

		/* clone's set_thread_area cannot allocate an LDT entry, so
		 * reserve one for this very TCB first: the descriptor points
		 * at the current thread pointer, so %gs:0 keeps working. */
		memset(&ud, 0, sizeof ud);
		ud.entry_number = -1u;
		ud.base_addr = c.parent_fs;
		ud.limit = 0xfffff;
		ud.seg_32bit = 1;
		ud.limit_in_pages = 1;
		ud.useable = 1;
		if (syscall(SYS_set_thread_area, &ud) != 0) {
			fprintf(stderr, "clone_compat: set_thread_area: %s\n",
				strerror(errno));
			munmap(st, STACK_SIZE);
			return;
		}
		pid = clone(tls_child, stack_top(st),
			    CLONE_FS | SIGCHLD | CLONE_VM | CLONE_VFORK
			    | CLONE_SETTLS, &c, NULL, &ud);
	}
#endif
	CHECK(pid > 0);
	if (pid > 0)
		interposer_seen = 1;
	CHECK(c.ran == 1);
	CHECK(c.child_fs == c.parent_fs);
	CHECK(waitpid(pid, &status, 0) == pid);
	munmap(st, STACK_SIZE);
}


struct tid_ctx {
	volatile int *child_tid_ptr;
	volatile int seen;
	volatile int done;
};

static int tid_child(void *arg)
{
	struct tid_ctx *c = arg;

	/* CLONE_CHILD_SETTID wrote our tid here before entry. */
	c->seen = *c->child_tid_ptr;
	c->done = 1;
	return 0;
}

static void test_tid_pointers(void)
{
	void *st = stack_alloc();
	struct tid_ctx c;
	int ptid = 0, ctid = 0, status;
	pid_t pid;

	CHECK(st != NULL);
	if (!st)
		return;
	c.child_tid_ptr = &ctid;
	c.seen = 0;
	c.done = 0;
	pid = clone(tid_child, stack_top(st),
		    CLONE_VM | CLONE_VFORK | SIGCHLD
		    | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID
		    | CLONE_CHILD_CLEARTID,
		    &c, &ptid, NULL, &ctid);
	CHECK(pid > 0);
	CHECK(ptid == pid);       /* written in the parent */
	CHECK(c.done == 1);
	CHECK(c.seen == pid);     /* written in the child */
	CHECK(ctid == 0);         /* cleared when the child exited */
	CHECK(waitpid(pid, &status, 0) == pid);
	munmap(st, STACK_SIZE);
}


static int dummy_child(void *arg)
{
	(void)arg;
	return 0;
}

static void test_invalid(void)
{
	void *st = stack_alloc();

	CHECK(st != NULL);
	if (!st)
		return;
	/* musl's clone would hand NULL to the child, so only probe this
	 * once the interposer is known to be active. */
	if (interposer_seen) {
		errno = 0;
		CHECK(clone(NULL, stack_top(st), SIGCHLD, NULL) == -1);
		CHECK(errno == EINVAL);
	}
	errno = 0;
	CHECK(clone(dummy_child, NULL, SIGCHLD, NULL) == -1);
	CHECK(errno == EINVAL);
	munmap(st, STACK_SIZE);
}

int main(void)
{
	signal(SIGALRM, on_alarm);
	alarm(60);

	test_fork_clone();
	test_vfork_clone();
	test_zygote_flags();
	test_tid_pointers();
	test_invalid();

	alarm(0);
	if (failures) {
		fprintf(stderr, "clone_compat: %d failure(s)\n", failures);
		return 1;
	}
	puts("clone_compat OK");
	return 0;
}
