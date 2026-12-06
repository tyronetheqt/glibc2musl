/*
 * File-descriptor ranges, vectored I/O and CPU-set compatibility.
 *
 * preadv64v2/pwritev64v2 are the LFS spellings of preadv2/pwritev2, which
 * musl already implements as real cancellation points over the
 * preadv2/pwritev2 syscalls (with the kernel's low/high offset ABI handled
 * there).  Delegate to them and only add glibc's ENOSYS-to-ENOTSUP mapping
 * for non-zero flags: emulating RWF_* semantics is not reliable, so an
 * unsupported kernel must not look like success.
 *
 * close_range is a direct syscall wrapper like glibc's Linux
 * implementation: all flags go to the kernel and kernels without the
 * syscall report ENOSYS.  A best-effort emulation could claim descriptors
 * were closed when a lowered soft RLIMIT_NOFILE hid already-open ones, so
 * none is attempted.
 *
 * closefrom follows the glibc contract (void): close every descriptor >=
 * lowfd using close_range, otherwise a bounded /proc/self/fd scan that
 * checks its errors.  If the descriptors cannot be enumerated the unsafe
 * situation is reported and the process aborts, like glibc's fortify
 * failure, rather than pretending the descriptors are gone.
 *
 * __sched_cpualloc/__sched_cpufree back glibc's CPU_ALLOC/CPU_FREE.
 * CPU_ALLOC_SIZE rounds the CPU count up to a __cpu_mask word; the
 * addition is checked so a huge count cannot wrap into a short buffer.
 */
#include "g2m.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

/* glibc's off64_t; on x86-64 it is layout-identical to off_t. */
typedef long long g2m_off64_t;

/* ---- preadv2/pwritev2 with a 64-bit offset --------------------------- */

G2M_EXPORT ssize_t preadv64v2(int fd, const struct iovec *iov, int count,
			     g2m_off64_t offset, int flags)
{
	ssize_t r = preadv2(fd, iov, count, (off_t)offset, flags);

	if (r == -1 && errno == ENOSYS && flags != 0)
		errno = ENOTSUP;
	return r;
}

G2M_EXPORT ssize_t pwritev64v2(int fd, const struct iovec *iov, int count,
			      g2m_off64_t offset, int flags)
{
	ssize_t r = pwritev2(fd, iov, count, (off_t)offset, flags);

	if (r == -1 && errno == ENOSYS && flags != 0)
		errno = ENOTSUP;
	return r;
}

/* ---- close_range / closefrom ---------------------------------------- */

static int g2m_close_range_raw(unsigned int first, unsigned int last,
			       unsigned int flags)
{
#ifdef SYS_close_range
	return (int)syscall(SYS_close_range, (long)first, (long)last,
			    (long)flags);
#else
	(void)first; (void)last; (void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int close_range(unsigned int first, unsigned int last, int flags)
{
	return g2m_close_range_raw(first, last, (unsigned int)flags);
}

/* Parse a /proc/self/fd entry.  Returns -1 for "." / ".." and anything
 * that is not a plain non-negative int. */
static int g2m_parse_fd(const char *name)
{
	char *end;
	long v;

	if (name[0] < '0' || name[0] > '9')
		return -1;
	errno = 0;
	v = strtol(name, &end, 10);
	if (errno != 0 || *end != 0 || v > INT_MAX)
		return -1;
	return (int)v;
}

/*
 * Close every descriptor >= low through /proc/self/fd.  Returns 1 when the
 * scan completed, 0 when /proc could not be used or a close failed in a way
 * that does not prove the descriptor was released; the caller then reports
 * the unsafe situation.
 *
 * The descriptors are collected before any of them is closed: closing while
 * readdir walks /proc would let the kernel skip entries.  A snapshot also
 * keeps the work bounded (one pass plus the directory fd), instead of
 * rescanning until the table happens to look stable.
 */
static int g2m_closefrom_proc(int low)
{
	int retries = 2;

	for (;;) {
		DIR *dir;
		struct dirent *de;
		int *fds = NULL;
		size_t n = 0, cap = 0;
		int dfd, ok = 1;
		size_t i;

		dir = opendir("/proc/self/fd");
		if (!dir) {
			/* Only descriptor exhaustion can be helped by
			 * closing a descriptor; allocation errors cannot. */
			if (retries > 0
			    && (errno == EMFILE || errno == ENFILE)) {
				int fd;

				retries--;
				for (fd = low; fd < INT_MAX; fd++) {
					if (close(fd) == 0)
						break;
					if (errno != EBADF && errno != EINTR)
						return 0;
				}
				continue;
			}
			return 0;
		}
		dfd = dirfd(dir);

		for (;;) {
			int fd;

			errno = 0;
			de = readdir(dir);
			if (!de) {
				if (errno != 0)
					ok = 0;
				break;
			}
			fd = g2m_parse_fd(de->d_name);
			if (fd < 0 || fd == dfd || fd < low)
				continue;
			if (n == cap) {
				size_t ncap = cap ? cap * 2 : 32;
				int *grown;

				if (ncap > SIZE_MAX / sizeof *fds) {
					ok = 0;
					break;
				}
				grown = realloc(fds, ncap * sizeof *fds);
				if (!grown) {
					ok = 0;
					break;
				}
				fds = grown;
				cap = ncap;
			}
			fds[n++] = fd;
		}
		closedir(dir);
		if (!ok) {
			free(fds);
			return 0;
		}

		for (i = 0; i < n; i++) {
			if (close(fds[i]) == 0 || errno == EBADF)
				continue;
			/* On Linux the descriptor is released even when
			 * close reports EINTR or a deferred write error. */
			if (errno == EINTR || errno == EIO)
				continue;
			free(fds);
			return 0;
		}
		free(fds);
		return 1;
	}
}

G2M_EXPORT void closefrom(int lowfd)
{
	int low = lowfd < 0 ? 0 : lowfd;

	if (g2m_close_range_raw((unsigned int)low, ~0U, 0) == 0)
		return;
	if (g2m_closefrom_proc(low))
		return;

	{
		static const char msg[] =
			"glibc2musl: closefrom: cannot close all file "
			"descriptors safely; aborting\n";

		if (write(STDERR_FILENO, msg, sizeof msg - 1) < 0) {
			/* stderr may itself be closed: nothing else to do. */
		}
	}
	abort();
}

/* ---- CPU_ALLOC/CPU_FREE backing -------------------------------------- */

G2M_EXPORT cpu_set_t *__sched_cpualloc(size_t count)
{
	const size_t bits = 8 * sizeof(unsigned long);
	size_t bytes;

	if (count > SIZE_MAX - (bits - 1)) {
		errno = ENOMEM;
		return NULL;
	}
	bytes = ((count + bits - 1) / bits) * sizeof(unsigned long);
	return malloc(bytes);
}

G2M_EXPORT void __sched_cpufree(cpu_set_t *set)
{
	free(set);
}
