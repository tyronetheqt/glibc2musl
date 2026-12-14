/*
 * Tests for the Linux ABI additions in src/lib/linux_compat.c:
 * open_tree/move_mount/mount_setattr, epoll_pwait2,
 * pthread_attr_setaffinity_np, the glibc cancellation cleanup bridge and
 * the 16-byte atomics.
 *
 * This is a glibc-linked binary (built by scripts/build-glibc-test.sh) run
 * through the musl loader stub with the shim preloaded.  The mount tests
 * only ever open a mount or pass invalid sizes/flags: nothing is mounted,
 * moved or changed, with or without privileges.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n", \
				__FILE__, __LINE__, #cond, errno, \
				strerror(errno)); \
			failures++; \
		} \
	} while (0)

static long elapsed_ms(const struct timespec *start,
		       const struct timespec *end)
{
	return (long)((end->tv_sec - start->tv_sec) * 1000
		      + (end->tv_nsec - start->tv_nsec) / 1000000);
}


static void run_child(const char *name, void (*fn)(void))
{
	pid_t pid;
	int status;

	pid = fork();
	if (pid < 0) {
		perror("fork");
		failures++;
		return;
	}
	if (pid == 0) {
		failures = 0;
		fn();
		_exit(failures ? 1 : 0);
	}
	if (waitpid(pid, &status, 0) != pid) {
		perror("waitpid");
		failures++;
		return;
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 77) {
		fprintf(stderr, "SKIP %s (seccomp filter unavailable)\n", name);
		return;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL %s (child status 0x%x)\n", name, status);
		failures++;
	}
}


static void test_mount_api(void)
{
	int fd;

	/* Opening a mount point is unprivileged and changes nothing. */
	errno = 0;
	fd = open_tree(AT_FDCWD, "/", OPEN_TREE_CLOEXEC);
	CHECK(fd >= 0);
	if (fd >= 0) {
		CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC);
		close(fd);
	}
	errno = 0;
	fd = open_tree(AT_FDCWD, "/", 0);
	CHECK(fd >= 0);
	if (fd >= 0)
		close(fd);

	/* Argument validation happens in the kernel wrapper. */
	errno = 0;
	CHECK(open_tree(AT_FDCWD, "/no/such/g2m-path", 0) == -1
	      && errno == ENOENT);
	errno = 0;
	CHECK(open_tree(-1, "relative", 0) == -1 && errno == EBADF);
	errno = 0;
	CHECK(open_tree(AT_FDCWD, "/", 0x80000000u) == -1 && errno == EINVAL);

	fd = open("/", O_PATH | O_CLOEXEC);
	CHECK(fd >= 0);
	if (fd >= 0) {
		struct mount_attr attr;
		int r;

		memset(&attr, 0, sizeof attr);

		/* attr_size below MOUNT_ATTR_SIZE_VER0 is invalid before
		 * any permission check, so it is EINVAL even as root. */
		errno = 0;
		CHECK(mount_setattr(fd, "", AT_EMPTY_PATH, &attr, 1) == -1
		      && errno == EINVAL);

		/* Unknown flags are rejected the same way. */
		errno = 0;
		CHECK(mount_setattr(fd, "", AT_EMPTY_PATH | 0x80000000u,
				    &attr, sizeof attr) == -1
		      && errno == EINVAL);

		/* An empty attribute set is a no-op: unprivileged callers
		 * get EPERM, a privileged caller may get 0, and neither
		 * changes the mount. */
		errno = 0;
		r = mount_setattr(fd, "", AT_EMPTY_PATH, &attr, sizeof attr);
		CHECK(r == 0 || (r == -1
				 && (errno == EPERM || errno == EACCES)));
		close(fd);
	}

	/* move_mount is never asked to do anything: without CAP_SYS_ADMIN
	 * the kernel rejects it, and these arguments are invalid with it.
	 * The only assertion is that it cannot succeed. */
	errno = 0;
	CHECK(move_mount(-1, "no-such-source", -1, "no-such-target", 0) == -1);
	CHECK(errno == EBADF || errno == EPERM || errno == EINVAL
	      || errno == ENOENT);
}

/* Force the three mount syscalls to report ENOSYS: this proves the wrapper
 * uses the right syscall number and propagates the kernel's errno without
 * touching any mount. */
static void child_mount_syscalls_blocked(void)
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_open_tree, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_move_mount, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mount_setattr, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = (unsigned short)(sizeof filter / sizeof filter[0]),
		.filter = filter,
	};
	struct mount_attr attr;

	memset(&attr, 0, sizeof attr);
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
	    || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
		_exit(77);

	errno = 0;
	CHECK(open_tree(AT_FDCWD, "/", 0) == -1 && errno == ENOSYS);
	errno = 0;
	CHECK(move_mount(-1, "", AT_FDCWD, "/", 0) == -1 && errno == ENOSYS);
	errno = 0;
	CHECK(mount_setattr(-1, "", 0, &attr, sizeof attr) == -1
	      && errno == ENOSYS);
}


static void test_epoll_basic(void)
{
	int epfd, p[2];
	struct epoll_event ev;
	struct timespec ts = { 0, 0 };
	int n;

	epfd = epoll_create1(EPOLL_CLOEXEC);
	CHECK(epfd >= 0);
	if (epfd < 0)
		return;

	/* A zero timeout polls. */
	memset(&ev, 0, sizeof ev);
	errno = 0;
	CHECK(epoll_pwait2(epfd, &ev, 1, &ts, NULL) == 0);

	/* A ready event is returned with its data and flags. */
	CHECK(pipe(p) == 0);
	ev.events = EPOLLIN;
	ev.data.fd = p[0];
	CHECK(epoll_ctl(epfd, EPOLL_CTL_ADD, p[0], &ev) == 0);
	CHECK(write(p[1], "x", 1) == 1);
	ts.tv_sec = 5;
	ts.tv_nsec = 0;
	memset(&ev, 0, sizeof ev);
	n = epoll_pwait2(epfd, &ev, 1, &ts, NULL);
	CHECK(n == 1);
	CHECK(ev.data.fd == p[0]);
	CHECK(ev.events & EPOLLIN);
	{
		char c;

		CHECK(read(p[0], &c, 1) == 1);
	}
	close(p[0]);
	close(p[1]);
	close(epfd);
}

static void test_epoll_timeout(void)
{
	int epfd;
	struct epoll_event ev;
	struct timespec start, end, ts = { 0, 30 * 1000000L };
	int n;

	epfd = epoll_create1(0);
	CHECK(epfd >= 0);
	if (epfd < 0)
		return;

	clock_gettime(CLOCK_MONOTONIC, &start);
	errno = 0;
	n = epoll_pwait2(epfd, &ev, 1, &ts, NULL);
	clock_gettime(CLOCK_MONOTONIC, &end);
	CHECK(n == 0);
	CHECK(elapsed_ms(&start, &end) >= 20);
	CHECK(elapsed_ms(&start, &end) < 10000);

	/* Invalid descriptor. */
	errno = 0;
	CHECK(epoll_pwait2(-1, &ev, 1, &ts, NULL) == -1 && errno == EBADF);
	close(epfd);
}

static volatile sig_atomic_t got_alarm;

static void alarm_handler(int sig)
{
	(void)sig;
	got_alarm = 1;
}

/* Install SIGALRM without SA_RESTART and arm a one-shot timer. */
static int arm_alarm(struct sigaction *old_sa, struct itimerval *old_it)
{
	struct sigaction sa;
	struct itimerval it;

	memset(&sa, 0, sizeof sa);
	sa.sa_handler = alarm_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	if (sigaction(SIGALRM, &sa, old_sa) != 0)
		return -1;
	memset(&it, 0, sizeof it);
	it.it_value.tv_usec = 20000;
	if (setitimer(ITIMER_REAL, &it, old_it) != 0) {
		sigaction(SIGALRM, old_sa, NULL);
		return -1;
	}
	got_alarm = 0;
	return 0;
}

static void disarm_alarm(const struct sigaction *old_sa,
			 const struct itimerval *old_it)
{
	struct itimerval zero;

	memset(&zero, 0, sizeof zero);
	setitimer(ITIMER_REAL, &zero, NULL);
	setitimer(ITIMER_REAL, old_it, NULL);
	sigaction(SIGALRM, old_sa, NULL);
}

static volatile sig_atomic_t got_usr1;

static void usr1_handler(int sig)
{
	(void)sig;
	got_usr1 = 1;
}

/* The sigmask argument replaces the thread's mask for the duration of the
 * wait: a pending signal stays pending while blocked and interrupts the
 * wait once unblocked. */
static void test_epoll_sigmask(void)
{
	int epfd, n;
	struct epoll_event ev;
	struct timespec ts = { 0, 20 * 1000000L };
	struct sigaction sa, old_sa;
	sigset_t block, empty, old_mask;

	epfd = epoll_create1(0);
	CHECK(epfd >= 0);
	if (epfd < 0)
		return;

	memset(&sa, 0, sizeof sa);
	sa.sa_handler = usr1_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	CHECK(sigaction(SIGUSR1, &sa, &old_sa) == 0);

	sigemptyset(&block);
	sigaddset(&block, SIGUSR1);
	sigemptyset(&empty);
	CHECK(pthread_sigmask(SIG_BLOCK, &block, &old_mask) == 0);
	got_usr1 = 0;
	CHECK(raise(SIGUSR1) == 0);

	/* Pending but blocked by the call's mask: time out, no EINTR. */
	errno = 0;
	n = epoll_pwait2(epfd, &ev, 1, &ts, &block);
	CHECK(n == 0);
	CHECK(!got_usr1);

	/* Unblocked by the call's mask: the handler runs and interrupts. */
	errno = 0;
	n = epoll_pwait2(epfd, &ev, 1, &ts, &empty);
	CHECK(n == -1 && errno == EINTR);
	CHECK(got_usr1);

	CHECK(pthread_sigmask(SIG_SETMASK, &old_mask, NULL) == 0);
	CHECK(sigaction(SIGUSR1, &old_sa, NULL) == 0);
	close(epfd);
}

static void test_epoll_eintr(void)
{
	int epfd;
	struct epoll_event ev;
	struct sigaction old_sa;
	struct itimerval old_it;
	int n;

	epfd = epoll_create1(0);
	CHECK(epfd >= 0);
	if (epfd < 0)
		return;
	if (arm_alarm(&old_sa, &old_it) != 0) {
		fprintf(stderr, "SKIP epoll EINTR (cannot arm SIGALRM)\n");
		close(epfd);
		return;
	}
	errno = 0;
	n = epoll_pwait2(epfd, &ev, 1, NULL, NULL);
	CHECK(n == -1 && errno == EINTR);
	CHECK(got_alarm);
	disarm_alarm(&old_sa, &old_it);
	close(epfd);
}

/* With epoll_pwait2 forced to ENOSYS, only exactly representable timeouts
 * may fall back to epoll_pwait; anything else must not wait a rounded time. */
static void child_epoll_fallback(void)
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_epoll_pwait2, 0, 1),
		BPF_STMT(BPF_RET | BPF_K,
			 SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = (unsigned short)(sizeof filter / sizeof filter[0]),
		.filter = filter,
	};
	int epfd, p[2], n;
	struct epoll_event ev;
	struct timespec ts, start, end;

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
	    || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
		_exit(77);

	epfd = epoll_create1(0);
	CHECK(epfd >= 0);
	if (epfd < 0)
		return;
	memset(&ev, 0, sizeof ev);

	/* Sub-millisecond: rounding would change the wait. */
	ts.tv_sec = 0;
	ts.tv_nsec = 1500000;
	errno = 0;
	CHECK(epoll_pwait2(epfd, &ev, 1, &ts, NULL) == -1 && errno == ENOSYS);

	/* Too large for an int of milliseconds. */
	ts.tv_sec = (time_t)INT_MAX;
	ts.tv_nsec = 0;
	errno = 0;
	CHECK(epoll_pwait2(epfd, &ev, 1, &ts, NULL) == -1 && errno == ENOSYS);

	/* Negative time is not convertible either. */
	ts.tv_sec = -1;
	ts.tv_nsec = 0;
	errno = 0;
	CHECK(epoll_pwait2(epfd, &ev, 1, &ts, NULL) == -1 && errno == ENOSYS);

	/* Exact millisecond timeout falls back and still expires. */
	ts.tv_sec = 0;
	ts.tv_nsec = 20 * 1000000L;
	clock_gettime(CLOCK_MONOTONIC, &start);
	errno = 0;
	n = epoll_pwait2(epfd, &ev, 1, &ts, NULL);
	clock_gettime(CLOCK_MONOTONIC, &end);
	CHECK(n == 0);
	CHECK(elapsed_ms(&start, &end) >= 10);
	CHECK(elapsed_ms(&start, &end) < 10000);

	/* NULL timeout with a ready event must not block. */
	CHECK(pipe(p) == 0);
	ev.events = EPOLLIN;
	ev.data.fd = p[0];
	CHECK(epoll_ctl(epfd, EPOLL_CTL_ADD, p[0], &ev) == 0);
	CHECK(write(p[1], "y", 1) == 1);
	errno = 0;
	CHECK(epoll_pwait2(epfd, &ev, 1, NULL, NULL) == 1);
	{
		char c;

		CHECK(read(p[0], &c, 1) == 1);
	}
	close(p[0]);
	close(p[1]);

	/* EINTR in the fallback is reported, not retried. */
	{
		struct sigaction old_sa;
		struct itimerval old_it;

		if (arm_alarm(&old_sa, &old_it) == 0) {
			errno = 0;
			CHECK(epoll_pwait2(epfd, &ev, 1, NULL, NULL) == -1
			      && errno == EINTR);
			CHECK(got_alarm);
			disarm_alarm(&old_sa, &old_it);
		} else {
			fprintf(stderr,
				"SKIP fallback EINTR (cannot arm SIGALRM)\n");
		}
	}

	/* Invalid descriptor in the fallback path. */
	ts.tv_sec = 0;
	ts.tv_nsec = 0;
	errno = 0;
	CHECK(epoll_pwait2(-1, &ev, 1, &ts, NULL) == -1 && errno == EBADF);
	close(epfd);
}


static void *attr_thread(void *arg)
{
	(void)arg;
	return NULL;
}

static void test_attr_affinity(void)
{
	pthread_attr_t attr;
	cpu_set_t set;
	pthread_t t;

	CHECK(pthread_attr_init(&attr) == 0);
	CPU_ZERO(&set);
	CPU_SET(0, &set);

	/* musl's attribute has no CPU-set storage and pthread_create never
	 * reads one, so a real request must be refused, not forgotten. */
	CHECK(pthread_attr_setaffinity_np(&attr, sizeof set, &set) == ENOTSUP);

	/* Clearing is the one state musl can represent. */
	CHECK(pthread_attr_setaffinity_np(&attr, 0, NULL) == 0);
	CHECK(pthread_attr_setaffinity_np(&attr, sizeof set, NULL) == 0);

	/* The failed request must not have corrupted the attribute. */
	CHECK(pthread_create(&t, &attr, attr_thread, NULL) == 0);
	CHECK(pthread_join(t, NULL) == 0);
	CHECK(pthread_attr_destroy(&attr) == 0);
}


struct cleanup_log {
	int order[8];
	int n;
};

struct cleanup_rec {
	struct cleanup_log *log;
	int id;
};

static void record_cleanup(void *arg)
{
	struct cleanup_rec *r = arg;

	if (r->log->n < (int)(sizeof r->log->order
			      / sizeof r->log->order[0]))
		r->log->order[r->log->n++] = r->id;
}

/* musl's __ptcb layout, to interleave a musl cleanup with glibc ones. */
struct g2m_ptcb {
	void (*f)(void *);
	void *x;
	struct g2m_ptcb *next;
};

extern void _pthread_cleanup_push(struct g2m_ptcb *, void (*)(void *),
				 void *);
extern void _pthread_cleanup_pop(struct g2m_ptcb *, int);

static void sleep_ms(long ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

	nanosleep(&ts, NULL);
}

static void test_cleanup_normal(void)
{
	struct cleanup_log log;
	struct cleanup_rec r;

	memset(&log, 0, sizeof log);
	r.log = &log;
	r.id = 1;
	pthread_cleanup_push(record_cleanup, &r);
	pthread_cleanup_pop(1);
	CHECK(log.n == 1 && log.order[0] == 1);

	r.id = 2;
	pthread_cleanup_push(record_cleanup, &r);
	pthread_cleanup_pop(0);
	CHECK(log.n == 1);
}

struct cancel_case {
	int fd;
	struct cleanup_log log;
};

static void *cancel_nested_thread(void *arg)
{
	struct cancel_case *c = arg;
	struct cleanup_rec a = { &c->log, 1 }, b = { &c->log, 2 };
	char ch;
	ssize_t r;

	pthread_cleanup_push(record_cleanup, &a);
	pthread_cleanup_push(record_cleanup, &b);
	r = read(c->fd, &ch, 1);
	(void)r;
	pthread_cleanup_pop(0);
	pthread_cleanup_pop(0);
	return NULL;
}

static void *cancel_mixed_thread(void *arg)
{
	struct cancel_case *c = arg;
	struct cleanup_rec a = { &c->log, 1 }, b = { &c->log, 3 },
		m = { &c->log, 2 };
	struct g2m_ptcb mcb;
	char ch;
	ssize_t r;

	pthread_cleanup_push(record_cleanup, &a);
	_pthread_cleanup_push(&mcb, record_cleanup, &m);
	pthread_cleanup_push(record_cleanup, &b);
	r = read(c->fd, &ch, 1);
	(void)r;
	pthread_cleanup_pop(0);
	_pthread_cleanup_pop(&mcb, 0);
	pthread_cleanup_pop(0);
	return NULL;
}

static void run_cancel_case(const char *name, void *(*fn)(void *),
			    const int *want, int nwant)
{
	struct cancel_case c;
	pthread_t t;
	void *ret;
	int p[2], i;

	memset(&c, 0, sizeof c);
	if (pipe(p) != 0) {
		CHECK(0);
		return;
	}
	c.fd = p[0];
	CHECK(pthread_create(&t, NULL, fn, &c) == 0);
	sleep_ms(20);
	CHECK(pthread_cancel(t) == 0);
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == PTHREAD_CANCELED);
	CHECK(c.log.n == nwant);
	for (i = 0; i < nwant && i < c.log.n; i++)
		CHECK(c.log.order[i] == want[i]);
	if (c.log.n != nwant)
		fprintf(stderr, "FAIL %s: %d cleanups, wanted %d\n",
			name, c.log.n, nwant);
	close(p[0]);
	close(p[1]);
}

static void test_cleanup_cancel(void)
{
	static const int nested[] = { 2, 1 };
	static const int mixed[] = { 3, 2, 1 };

	run_cancel_case("cancel_nested", cancel_nested_thread,
			nested, 2);
	run_cancel_case("cancel_mixed", cancel_mixed_thread, mixed, 3);
}

static void *exit_thread(void *arg)
{
	struct cleanup_log *log = arg;
	struct cleanup_rec a = { log, 7 }, b = { log, 8 };

	/* Two registered glibc buffers: the first unwind_next re-enters
	 * pthread_exit, which must keep running the older cleanup and must
	 * keep the caller's exit value. */
	pthread_cleanup_push(record_cleanup, &a);
	pthread_cleanup_push(record_cleanup, &b);
	pthread_exit((void *)0x1234);
	pthread_cleanup_pop(0);
	pthread_cleanup_pop(0);
	return NULL;
}

static void test_cleanup_exit(void)
{
	struct cleanup_log log;
	pthread_t t;
	void *ret;

	memset(&log, 0, sizeof log);
	CHECK(pthread_create(&t, NULL, exit_thread, &log) == 0);
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == (void *)0x1234);
	CHECK(log.n == 2);
	CHECK(log.order[0] == 8 && log.order[1] == 7);
}

static void test_cleanup_defer(void)
{
	struct cleanup_log log;
	struct cleanup_rec r;

	memset(&log, 0, sizeof log);
	r.log = &log;
	r.id = 9;
	pthread_cleanup_push_defer_np(record_cleanup, &r);
	pthread_cleanup_pop_restore_np(1);
	CHECK(log.n == 1 && log.order[0] == 9);
}

static void *cancel_defer_thread(void *arg)
{
	struct cancel_case *c = arg;
	struct cleanup_rec a = { &c->log, 5 };
	char ch;
	ssize_t r;

	pthread_cleanup_push_defer_np(record_cleanup, &a);
	r = read(c->fd, &ch, 1);
	(void)r;
	pthread_cleanup_pop_restore_np(0);
	return NULL;
}

static void test_cleanup_defer_cancel(void)
{
	static const int want[] = { 5 };

	run_cancel_case("cancel_defer", cancel_defer_thread, want, 1);
}

/* Cancellation of a thread blocked in epoll_pwait2: the EINTR return must
 * check for cancellation, which then runs the glibc cleanup through the
 * bridge. */
struct epoll_cancel_case {
	int epfd;
	struct cleanup_log log;
};

static void *epoll_cancel_thread(void *arg)
{
	struct epoll_cancel_case *e = arg;
	struct cleanup_rec r = { &e->log, 4 };
	struct epoll_event ev;

	pthread_cleanup_push(record_cleanup, &r);
	(void)epoll_pwait2(e->epfd, &ev, 1, NULL, NULL);
	pthread_cleanup_pop(0);
	return NULL;
}

static void test_epoll_cancel(void)
{
	struct epoll_cancel_case e;
	pthread_t t;
	void *ret;

	memset(&e, 0, sizeof e);
	e.epfd = epoll_create1(0);
	CHECK(e.epfd >= 0);
	if (e.epfd < 0)
		return;
	CHECK(pthread_create(&t, NULL, epoll_cancel_thread, &e) == 0);
	sleep_ms(20);
	CHECK(pthread_cancel(t) == 0);
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == PTHREAD_CANCELED);
	CHECK(e.log.n == 1 && e.log.order[0] == 4);
	close(e.epfd);
}


typedef unsigned __int128 u128;
typedef u128 (*atomic_load_fn)(const void *, int);
typedef void (*atomic_store_fn)(void *, u128, int);
typedef u128 (*atomic_exchange_fn)(void *, u128, int);
typedef int (*atomic_cas_fn)(void *, void *, u128, int, int);

#define U128(hi, lo) (((u128)(hi) << 64) | (u128)(lo))

static u128 get128(const void *p)
{
	u128 v;

	memcpy(&v, p, sizeof v);
	return v;
}

static void put128(void *p, u128 v)
{
	memcpy(p, &v, sizeof v);
}

struct atomic_fns {
	atomic_load_fn load;
	atomic_store_fn store;
	atomic_exchange_fn exchange;
	atomic_cas_fn cas;
};

/* A load must not write: these live in read-only storage. */
static const u128 ro_atomic16 __attribute__((aligned(16))) =
	((u128)0x1234 << 64) | 0x5678;
static const unsigned char ro_unaligned16[17] = {
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
};

static int resolve_atomic_fns(struct atomic_fns *fns)
{
	memset(fns, 0, sizeof *fns);
	fns->load = (atomic_load_fn)dlsym(RTLD_DEFAULT, "__atomic_load_16");
	fns->store = (atomic_store_fn)dlsym(RTLD_DEFAULT, "__atomic_store_16");
	fns->exchange = (atomic_exchange_fn)
		dlsym(RTLD_DEFAULT, "__atomic_exchange_16");
	fns->cas = (atomic_cas_fn)
		dlsym(RTLD_DEFAULT, "__atomic_compare_exchange_16");
	return fns->load && fns->store && fns->exchange && fns->cas;
}

static void test_atomic16(void)
{
	struct atomic_fns f;
	_Alignas(16) unsigned char mem[16];
	_Alignas(16) unsigned char expected[16];
	u128 v;
	int ok;

	if (!resolve_atomic_fns(&f)) {
		fprintf(stderr,
			"FAIL atomics: __atomic_*_16 not exported by the shim\n");
		failures++;
		return;
	}

	memset(mem, 0, sizeof mem);
	f.store(mem, U128(1, 2), 5);
	CHECK(f.load(mem, 5) == U128(1, 2));

	/* Loading from read-only memory must not write (cmpxchg16b would
	 * fault here) and must work at an unaligned read-only address. */
	CHECK(f.load(&ro_atomic16, 5) == ((((u128)0x1234) << 64) | 0x5678));
	CHECK((f.load(ro_unaligned16 + 1, 5) & 0xff) == 1);

	v = f.exchange(mem, U128(3, 4), 5);
	CHECK(v == U128(1, 2));
	CHECK(f.load(mem, 5) == U128(3, 4));

	put128(expected, U128(3, 4));
	ok = f.cas(mem, expected, U128(5, 6), 5, 5);
	CHECK(ok == 1);
	CHECK(get128(expected) == U128(3, 4));
	CHECK(f.load(mem, 5) == U128(5, 6));

	put128(expected, U128(0, 0));
	ok = f.cas(mem, expected, U128(7, 8), 5, 5);
	CHECK(ok == 0);
	CHECK(get128(expected) == U128(5, 6));
	CHECK(f.load(mem, 5) == U128(5, 6));

	/* Unaligned object and unaligned expected pointer: the lock path
	 * must handle both without faulting. */
	{
		_Alignas(16) unsigned char raw[40];
		void *up = raw + 1;
		void *ue = raw + 17;

		memset(raw, 0, sizeof raw);
		f.store(up, U128(9, 10), 5);
		CHECK(f.load(up, 5) == U128(9, 10));
		v = f.exchange(up, U128(11, 12), 5);
		CHECK(v == U128(9, 10));
		put128(ue, U128(11, 12));
		ok = f.cas(up, ue, U128(13, 14), 5, 5);
		CHECK(ok == 1);
		CHECK(get128(ue) == U128(11, 12));
		CHECK(f.load(up, 5) == U128(13, 14));
		put128(ue, U128(0, 0));
		ok = f.cas(up, ue, U128(15, 16), 5, 5);
		CHECK(ok == 0);
		CHECK(get128(ue) == U128(13, 14));
	}
}

struct atomic_stress {
	void *mem;
	long iterations;
	atomic_load_fn load;
	atomic_cas_fn cas;
};

static void *atomic_worker(void *arg)
{
	struct atomic_stress *s = arg;
	long i;

	for (i = 0; i < s->iterations; i++) {
		u128 old, expected, desired;

		do {
			old = s->load(s->mem, 5);
			expected = old;
			desired = old + 1;
		} while (!s->cas(s->mem, &expected, desired, 5, 5));
	}
	return NULL;
}

static void stress_atomic16(struct atomic_fns *f, void *mem,
			    const char *name, long threads, long iterations)
{
	pthread_t t[4];
	struct atomic_stress s;
	long i;

	if (threads > 4)
		threads = 4;
	f->store(mem, 0, 5);
	s.mem = mem;
	s.iterations = iterations;
	s.load = f->load;
	s.cas = f->cas;
	for (i = 0; i < threads; i++)
		CHECK(pthread_create(&t[i], NULL, atomic_worker, &s) == 0);
	for (i = 0; i < threads; i++)
		CHECK(pthread_join(t[i], NULL) == 0);
	CHECK(f->load(mem, 5) == (u128)threads * (u128)iterations);
	if (f->load(mem, 5) != (u128)threads * (u128)iterations)
		fprintf(stderr, "FAIL atomics: %s lost updates\n", name);
}

static void test_atomic16_threads(void)
{
	struct atomic_fns f;
	_Alignas(16) unsigned char mem[16];
	_Alignas(16) unsigned char raw[32];

	if (!resolve_atomic_fns(&f)) {
		fprintf(stderr,
			"FAIL atomics: __atomic_*_16 not exported by the shim\n");
		failures++;
		return;
	}
	stress_atomic16(&f, mem, "aligned", 4, 5000);
	stress_atomic16(&f, raw + 1, "unaligned", 4, 2000);
}

/*
 * _TIME_BITS=64 socket entry points.  They are not exported by x86-64
 * glibc (its headers map them onto the plain functions), so resolve them
 * at run time; the shim provides them.
 */
static void test_socket_time64(void)
{
	typedef int (*getsockopt_fn)(int, int, int, void *, socklen_t *);
	typedef int (*setsockopt_fn)(int, int, int, const void *, socklen_t);
	typedef ssize_t (*recvmsg_fn)(int, struct msghdr *, int);
	typedef ssize_t (*sendmsg_fn)(int, const struct msghdr *, int);
	getsockopt_fn getsockopt64;
	setsockopt_fn setsockopt64;
	recvmsg_fn recvmsg64;
	sendmsg_fn sendmsg64;
	int sv[2], one = 1, got = 0;
	socklen_t len = sizeof got;
	char buf[8];
	char payload[] = "ping";
	struct iovec iov;
	struct msghdr msg;

	*(void **)(&getsockopt64) = dlsym(RTLD_DEFAULT, "__getsockopt64");
	*(void **)(&setsockopt64) = dlsym(RTLD_DEFAULT, "__setsockopt64");
	*(void **)(&recvmsg64) = dlsym(RTLD_DEFAULT, "__recvmsg64");
	*(void **)(&sendmsg64) = dlsym(RTLD_DEFAULT, "__sendmsg64");
	if (!getsockopt64 || !setsockopt64 || !recvmsg64 || !sendmsg64) {
		fprintf(stderr, "FAIL socket time64 symbols not exported\n");
		failures++;
		return;
	}

	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	CHECK(setsockopt64(sv[0], SOL_SOCKET, SO_KEEPALIVE, &one,
			   sizeof one) == 0);
	CHECK(getsockopt64(sv[0], SOL_SOCKET, SO_KEEPALIVE, &got,
			   &len) == 0);
	CHECK(got == 1);

	memset(&msg, 0, sizeof msg);
	iov.iov_base = payload;
	iov.iov_len = sizeof payload - 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	CHECK(sendmsg64(sv[0], &msg, 0) == 4);

	memset(buf, 0, sizeof buf);
	memset(&msg, 0, sizeof msg);
	iov.iov_base = buf;
	iov.iov_len = sizeof buf;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	CHECK(recvmsg64(sv[1], &msg, 0) == 4);
	CHECK(memcmp(buf, "ping", 4) == 0);
	close(sv[0]);
	close(sv[1]);
}

int main(void)
{
	test_mount_api();
	run_child("mount_syscalls_blocked", child_mount_syscalls_blocked);

	test_epoll_basic();
	test_epoll_timeout();
	test_epoll_sigmask();
	test_epoll_eintr();
	run_child("epoll_fallback", child_epoll_fallback);

	test_attr_affinity();

	test_cleanup_normal();
	test_cleanup_cancel();
	test_cleanup_exit();
	test_cleanup_defer();
	test_cleanup_defer_cancel();
	test_epoll_cancel();

	test_atomic16();
	test_atomic16_threads();
	test_socket_time64();

	if (failures) {
		fprintf(stderr, "linux_compat: %d failure(s)\n", failures);
		return 1;
	}
	puts("linux_compat OK");
	return 0;
}
