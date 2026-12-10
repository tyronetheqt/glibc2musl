/*
 * Tests for the descriptor-range, vectored I/O and CPU-set entry points
 * implemented by the shim: preadv64v2, pwritev64v2, close_range,
 * closefrom, __sched_cpualloc and __sched_cpufree.
 *
 * This is a glibc-linked binary (built by scripts/build-glibc-test.sh) run
 * through the musl loader stub with the shim preloaded.  Where musl also
 * provides the plain spelling (preadv2/pwritev2) the result is cross-checked
 * against it.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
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


static int test_vectored_io(void)
{
	char path[] = "/tmp/g2m-fd-compat.XXXXXX";
	char wdata[12] = "aaaabbbbcccc";
	char expect[18];
	char got[18];
	char rdata[12];
	char rdata2[12];
	struct iovec wiov[3], riov[3], riov2[3];
	int fd, i;
	ssize_t n;

	fd = mkstemp(path);
	if (fd < 0) {
		perror("mkstemp");
		return 1;
	}
	unlink(path);

	for (i = 0; i < 3; i++) {
		wiov[i].iov_base = wdata + 4 * i;
		wiov[i].iov_len = 4;
		riov[i].iov_base = rdata + 4 * i;
		riov[i].iov_len = 4;
		riov2[i].iov_base = rdata2 + 4 * i;
		riov2[i].iov_len = 4;
	}

	memset(expect, 0, sizeof expect);
	memcpy(expect + 5, wdata, sizeof wdata);
	memset(got, 0, sizeof got);
	n = pwritev64v2(fd, wiov, 3, 5, 0);
	CHECK(n == 12);
	CHECK(pread(fd, got, sizeof expect - 1, 0) == (ssize_t)(sizeof expect - 1));
	CHECK(memcmp(got, expect, sizeof expect - 1) == 0);

	/* Read back at the same offset without moving the file position. */
	memset(rdata, 0, sizeof rdata);
	CHECK(lseek(fd, 0, SEEK_SET) == 0);
	n = preadv64v2(fd, riov, 3, 5, 0);
	CHECK(n == 12);
	CHECK(memcmp(rdata, wdata, sizeof wdata) == 0);
	CHECK(lseek(fd, 0, SEEK_CUR) == 0);

	/* Cross-check the same operation through musl's preadv2. */
	memset(rdata2, 0, sizeof rdata2);
	n = preadv2(fd, riov2, 3, 5, 0);
	CHECK(n == 12);
	CHECK(memcmp(rdata2, rdata, sizeof rdata) == 0);

	/* offset == -1 means "current position" and advances it. */
	CHECK(lseek(fd, 5, SEEK_SET) == 5);
	n = preadv64v2(fd, riov, 3, -1, 0);
	CHECK(n == 12);
	CHECK(memcmp(rdata, wdata, sizeof wdata) == 0);
	CHECK(lseek(fd, 0, SEEK_CUR) == 17);

	CHECK(lseek(fd, 0, SEEK_SET) == 0);
	n = pwritev64v2(fd, wiov, 3, -1, 0);
	CHECK(n == 12);
	CHECK(lseek(fd, 0, SEEK_CUR) == 12);

	/* A 64-bit offset with a non-zero high word must survive the
	 * low/high syscall split.  The file stays sparse. */
	{
		off64_t big = ((off64_t)1 << 32) + 7;
		struct stat st;

		n = pwritev64v2(fd, wiov, 1, big, 0);
		CHECK(n == 4);
		/* Decisive for the high half: a truncated offset would
		 * leave the file at its old 12-byte size. */
		CHECK(fstat(fd, &st) == 0 && st.st_size == big + 4);
		memset(rdata, 0, sizeof rdata);
		n = preadv64v2(fd, riov, 1, big, 0);
		CHECK(n == 4);
		CHECK(memcmp(rdata, "aaaa", 4) == 0);
		/* Cross-check the offset through musl's preadv2. */
		memset(rdata2, 0, sizeof rdata2);
		n = preadv2(fd, riov2, 1, big, 0);
		CHECK(n == 4);
		CHECK(memcmp(rdata2, "aaaa", 4) == 0);
		n = preadv64v2(fd, riov, 1, 0, 0);
		CHECK(n == 4);
		CHECK(memcmp(rdata, "aaaa", 4) == 0);
	}

	/* Reading past EOF and an empty vector are not errors. */
	n = preadv64v2(fd, riov, 1, ((off64_t)1 << 33), 0);
	CHECK(n == 0);
	n = preadv64v2(fd, riov, 0, 0, 0);
	CHECK(n == 0);
	n = pwritev64v2(fd, wiov, 0, 0, 0);
	CHECK(n == 0);

	/* Bad descriptors are reported by the kernel. */
	errno = 0;
	n = preadv64v2(-1, riov, 1, 0, 0);
	CHECK(n == -1 && errno == EBADF);
	errno = 0;
	n = pwritev64v2(-1, wiov, 1, 0, 0);
	CHECK(n == -1 && errno == EBADF);

	/* Unsupported flags must fail, never return data with the wrong
	 * semantics.  RWF_NOWAIT may legitimately be unsupported by the
	 * kernel/filesystem, but when accepted it must return the data. */
	errno = 0;
	n = preadv64v2(fd, riov, 1, 0, 0x40000000);
	CHECK(n == -1 && (errno == EOPNOTSUPP || errno == ENOTSUP
			  || errno == EINVAL));
	errno = 0;
	n = preadv64v2(fd, riov, 1, 0, RWF_NOWAIT);
	if (n < 0 && (errno == EOPNOTSUPP || errno == ENOTSUP
		      || errno == EAGAIN))
		; /* not supported here: acceptable */
	else
		CHECK(n == 4 && memcmp(rdata, "aaaa", 4) == 0);

	close(fd);
	return 0;
}


/* Each descriptor test runs in a child so it can freely use high fd
 * numbers and even close everything without disturbing the harness. */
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
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL %s (child status 0x%x)\n", name, status);
		failures++;
	}
}

#define BASE 1000
#define NFDS 8

/*
 * Return ENOSYS for the three syscalls the shim wraps, so the fallback
 * paths can be exercised on a kernel that supports them.  This needs no
 * privilege (no_new_privs + a filter inherited by the child).
 */
#define BLOCK_SYSCALL(nr) \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
	BPF_STMT(BPF_RET | BPF_K, \
		 SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA))

static int install_enosys_filter(void)
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		BLOCK_SYSCALL(SYS_preadv2),
		BLOCK_SYSCALL(SYS_pwritev2),
		BLOCK_SYSCALL(SYS_close_range),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = (unsigned short)(sizeof filter / sizeof filter[0]),
		.filter = filter,
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return -1;
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

/* Like run_child, but the child first installs the ENOSYS filter.  A
 * child that cannot install it exits 77 and the check is skipped. */
static void run_child_filtered(const char *name, void (*fn)(void))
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
		if (install_enosys_filter() != 0)
			_exit(77);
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

static void child_close_range(void)
{
	int fds[NFDS];
	int fd, i, r;

	fd = open("/dev/null", O_RDONLY);
	if (fd < 0) {
		CHECK(0);
		return;
	}
	for (i = 0; i < NFDS; i++) {
		fds[i] = BASE + i;
		if (dup2(fd, fds[i]) != fds[i]) {
			CHECK(0);
			close(fd);
			return;
		}
	}
	close(fd);

	/* Leave gaps inside the range: they must be ignored, not fail. */
	close(fds[3]);
	close(fds[5]);
	errno = 0;
	r = close_range(BASE + 2, BASE + 6, 0);
	if (r == -1 && errno == ENOSYS) {
		/* Kernel without close_range: the wrapper must report it
		 * and leave every descriptor untouched. */
		for (i = 0; i < NFDS; i++) {
			int f = fcntl(fds[i], F_GETFD);

			if (i == 3 || i == 5)
				CHECK(f == -1 && errno == EBADF);
			else
				CHECK(f >= 0);
			if (f >= 0)
				close(fds[i]);
		}
		return;
	}
	CHECK(r == 0);
	for (i = 0; i < NFDS; i++) {
		int f = fcntl(fds[i], F_GETFD);

		if (i >= 2 && i <= 6)
			CHECK(f == -1 && errno == EBADF);
		else
			CHECK(f >= 0);
	}

	errno = 0;
	CHECK(close_range(10, 9, 0) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(close_range(10, 11, 0x40000000) == -1 && errno == EINVAL);

#ifdef CLOSE_RANGE_CLOEXEC
	/* CLOEXEC marks, it does not close. */
	CHECK(fcntl(fds[0], F_GETFD) >= 0
	      && !(fcntl(fds[0], F_GETFD) & FD_CLOEXEC));
	CHECK(close_range(BASE, BASE + 1, CLOSE_RANGE_CLOEXEC) == 0);
	CHECK(fcntl(fds[0], F_GETFD) >= 0
	      && (fcntl(fds[0], F_GETFD) & FD_CLOEXEC));
	CHECK(fcntl(fds[1], F_GETFD) >= 0);
#endif
#ifdef CLOSE_RANGE_UNSHARE
	/* UNSHARE still closes the range and must not fail. */
	CHECK(close_range(fds[1], fds[1], CLOSE_RANGE_UNSHARE) == 0);
	CHECK(fcntl(fds[1], F_GETFD) == -1 && errno == EBADF);
#endif

	for (i = 0; i < NFDS; i++)
		close(fds[i]);
}

static void child_closefrom_basic(void)
{
	int a, b, c;

	/* open() returns the lowest free descriptors, so a < b < c. */
	a = open("/dev/null", O_RDONLY);
	b = open("/dev/null", O_RDONLY);
	c = open("/dev/null", O_RDONLY);
	if (a < 0 || b < 0 || c < 0) {
		CHECK(0);
		return;
	}

	closefrom(b);
	CHECK(fcntl(a, F_GETFD) >= 0);          /* below lowfd: kept */
	CHECK(fcntl(b, F_GETFD) == -1 && errno == EBADF);
	CHECK(fcntl(c, F_GETFD) == -1 && errno == EBADF);

	/* Nothing at or above the lowfd is left: a second call is a no-op
	 * and descriptors below it still work. */
	closefrom(b);
	CHECK(fcntl(a, F_GETFD) >= 0);

	close(a);
}

static void child_closefrom_zero(void)
{
	int high, fd;

	/* Keep one descriptor far above the standard range to prove the
	 * negative lowfd is clamped to 0 and reaches everything. */
	fd = open("/dev/null", O_RDONLY);
	high = fd >= 0 ? fcntl(fd, F_DUPFD, BASE) : -1;
	if (fd >= 0)
		close(fd);

	closefrom(-17);

	CHECK(fcntl(0, F_GETFD) == -1 && errno == EBADF);
	CHECK(fcntl(1, F_GETFD) == -1 && errno == EBADF);
	CHECK(fcntl(2, F_GETFD) == -1 && errno == EBADF);
	if (high >= 0)
		CHECK(fcntl(high, F_GETFD) == -1 && errno == EBADF);

	/* With every descriptor closed, open() must hand out fd 0. */
	fd = open("/dev/null", O_RDONLY);
	CHECK(fd == 0);
	if (fd >= 0)
		close(fd);
}

/*
 * Exhaust the descriptor table so opendir("/proc/self/fd") fails with
 * EMFILE and closefrom has to free descriptors one at a time.  The retry
 * must not rescan from lowfd; this at least drives that path to completion
 * and checks that it leaves a usable descriptor table behind.
 */
static void child_closefrom_exhausted(void)
{
	struct rlimit rl;
	int fd;

	if (getrlimit(RLIMIT_NOFILE, &rl) != 0) {
		CHECK(0);
		return;
	}
	rl.rlim_cur = 64;
	if (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < 64)
		rl.rlim_cur = rl.rlim_max;
	if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
		CHECK(0);
		return;
	}
	while ((fd = open("/dev/null", O_RDONLY)) >= 0)
		;
	CHECK(errno == EMFILE || errno == ENFILE);
	CHECK(fcntl(3, F_GETFD) >= 0); /* the retry has something to close */

	closefrom(3);
	fd = open("/dev/null", O_RDONLY);
	CHECK(fd == 3);
	if (fd >= 0)
		close(fd);
}


/* The child runs with preadv2/pwritev2/close_range returning ENOSYS:
 * preadv/pwritev must fall back as glibc does, close_range must report the
 * failure, and closefrom must use its /proc/self/fd fallback. */
static void child_enosys_fallbacks(void)
{
	char path[] = "/tmp/g2m-fd-enosys.XXXXXX";
	char buf[8];
	char wbuf[5] = "WXYZ";
	struct iovec riov, wiov;
	int fd;
	ssize_t n;

	fd = mkstemp(path);
	if (fd < 0) {
		CHECK(0);
		return;
	}
	unlink(path);
	CHECK(pwrite(fd, "0123456789", 10, 0) == 10);

	riov.iov_base = buf;
	riov.iov_len = 4;
	wiov.iov_base = wbuf;
	wiov.iov_len = 4;

	/* flags == 0 falls back to preadv. */
	memset(buf, 0, sizeof buf);
	n = preadv64v2(fd, &riov, 1, 2, 0);
	CHECK(n == 4);
	CHECK(memcmp(buf, "2345", 4) == 0);

	/* flags != 0 cannot be emulated: ENOTSUP, never fake success. */
	errno = 0;
	n = preadv64v2(fd, &riov, 1, 2, RWF_NOWAIT);
	CHECK(n == -1 && errno == ENOTSUP);

	/* offset == -1 falls back to readv. */
	CHECK(lseek(fd, 1, SEEK_SET) == 1);
	memset(buf, 0, sizeof buf);
	n = preadv64v2(fd, &riov, 1, -1, 0);
	CHECK(n == 4);
	CHECK(memcmp(buf, "1234", 4) == 0);

	/* pwritev2 likewise falls back to pwritev. */
	n = pwritev64v2(fd, &wiov, 1, 4, 0);
	CHECK(n == 4);
	memset(buf, 0, sizeof buf);
	CHECK(pread(fd, buf, 4, 4) == 4);
	CHECK(memcmp(buf, "WXYZ", 4) == 0);
	errno = 0;
	n = pwritev64v2(fd, &wiov, 1, 4, RWF_NOWAIT);
	CHECK(n == -1 && errno == ENOTSUP);

	close(fd);

	/* close_range is a direct wrapper: with the syscall blocked it
	 * must report ENOSYS and close nothing. */
	{
		int a = open("/dev/null", O_RDONLY);
		int b = open("/dev/null", O_RDONLY);

		CHECK(a >= 0 && b > a);
		errno = 0;
		CHECK(close_range(a, b, 0) == -1 && errno == ENOSYS);
		CHECK(fcntl(a, F_GETFD) >= 0);
		CHECK(fcntl(b, F_GETFD) >= 0);
		close(a);
		close(b);
	}

	/* closefrom falls back from close_range to /proc/self/fd. */
	{
		int a = open("/dev/null", O_RDONLY);
		int b = open("/dev/null", O_RDONLY);
		int d;

		CHECK(a >= 0 && b > a);
		closefrom(b);
		CHECK(fcntl(a, F_GETFD) >= 0);
		CHECK(fcntl(b, F_GETFD) == -1 && errno == EBADF);
		/* The scan's /proc directory descriptor must not leak. */
		d = open("/dev/null", O_RDONLY);
		CHECK(d == b);
		if (d >= 0)
			close(d);
		close(a);
	}
}


static void test_cpu_alloc(void)
{
	static const size_t counts[] = { 1, 63, 64, 65, 127, 128, 129,
					 1024, 4097 };
	size_t i;

	for (i = 0; i < sizeof counts / sizeof counts[0]; i++) {
		size_t n = counts[i];
		size_t size = CPU_ALLOC_SIZE(n);
		cpu_set_t *set = CPU_ALLOC(n);

		CHECK(set != NULL);
		if (!set)
			continue;

		CPU_ZERO_S(size, set);
		CHECK(CPU_COUNT_S(size, set) == 0);
		CPU_SET_S(n - 1, size, set);
		CHECK(CPU_ISSET_S(n - 1, size, set));
		CHECK(CPU_COUNT_S(size, set) == 1);
		CPU_CLR_S(n - 1, size, set);
		CHECK(!CPU_ISSET_S(n - 1, size, set));
		CPU_FREE(set);
	}

	/* A count that cannot be rounded without overflow must fail cleanly
	 * instead of wrapping into a short allocation. */
	errno = 0;
	{
		cpu_set_t *huge = __sched_cpualloc(SIZE_MAX);

		CHECK(huge == NULL);
		CHECK(errno == ENOMEM);
	}
	__sched_cpufree(NULL);
}

int main(void)
{
	test_cpu_alloc();
	failures += test_vectored_io();
	run_child("close_range", child_close_range);
	run_child("closefrom_basic", child_closefrom_basic);
	run_child("closefrom_zero", child_closefrom_zero);
	run_child_filtered("closefrom_exhausted", child_closefrom_exhausted);
	run_child_filtered("enosys_fallbacks", child_enosys_fallbacks);

	if (failures) {
		fprintf(stderr, "fd_compat: %d failure(s)\n", failures);
		return 1;
	}
	puts("fd_compat OK");
	return 0;
}
