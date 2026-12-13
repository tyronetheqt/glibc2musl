/*
 * glibc-internal symbol aliases.
 *
 * glibc exports many double-underscore entry points that its own libraries
 * (and a few applications built against glibc internals) call directly.
 * musl exports almost none of them, even though most are exact aliases of a
 * public function.  This module provides the aliases whose semantics really
 * are identical and implements the handful of internal helpers that have no
 * single public equivalent.
 *
 * Deliberately not provided:
 *   - __strcpy_small/__stpcpy_small/__mempcpy_small: glibc's own inlined
 *     string expansion ABI.  The source bytes are packed into the remaining
 *     argument registers and the stack, with the length in a later argument;
 *     there is no ordinary C prototype that can reproduce it safely.
 *   - __libc_start_main, __libc_fatal, __libc_freeres: these need glibc
 *     loader/process state, not just a libc function.  (__libc_init_first
 *     and __libc_early_init are no-ops provided by libc_alloc.c.)
 *
 * __curbrk is a writable snapshot, not the kernel's break bookkeeping: it is
 * initialised from sbrk(0) at load time and refreshed by __sbrk below.
 * Direct sbrk/brk calls made elsewhere will not update it, so it must not be
 * used as authoritative state.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* string and memory                                                  */
/* ------------------------------------------------------------------ */

G2M_EXPORT char *__stpcpy(char *dest, const char *src)
{
	return stpcpy(dest, src);
}

G2M_EXPORT char *__stpncpy(char *dest, const char *src, size_t n)
{
	return stpncpy(dest, src, n);
}

G2M_EXPORT int __strcasecmp(const char *a, const char *b)
{
	return strcasecmp(a, b);
}

G2M_EXPORT char *__strcasestr(const char *haystack, const char *needle)
{
	return strcasestr(haystack, needle);
}

G2M_EXPORT int __strverscmp(const char *a, const char *b)
{
	return strverscmp(a, b);
}

G2M_EXPORT char *__strtok_r(char *s, const char *delim, char **save)
{
	return strtok_r(s, delim, save);
}

G2M_EXPORT void *__mempcpy(void *dest, const void *src, size_t n)
{
	return mempcpy(dest, src, n);
}

G2M_EXPORT void *__rawmemchr(const void *s, int c)
{
	const unsigned char *p = s;
	unsigned char uc = (unsigned char)c;

	/* rawmemchr assumes the byte is present, exactly like glibc. */
	while (*p != uc)
		p++;
	/* The const belongs to the read-only input contract; the glibc
	 * prototype returns a writable pointer into the caller's buffer. */
	return (void *)(uintptr_t)p;
}

G2M_EXPORT int __ffs(int i)
{
	return ffs(i);
}

G2M_EXPORT int __memcmpeq(const void *a, const void *b, size_t n)
{
	/*
	 * glibc documents __memcmpeq as a memcmp that only promises
	 * zero/nonzero equality.  Returning memcmp itself is a superset:
	 * equality is exact and the ordering is still valid.
	 */
	return memcmp(a, b, n);
}

G2M_EXPORT void __bzero(void *s, size_t n)
{
	memset(s, 0, n);
}

/*
 * glibc's __strsep_?c family is strsep with a fixed delimiter set.  The
 * single-character variant uses strchr (so a NUL reject char finds the
 * terminator); the multi-character variants use strpbrk over the set.
 */
G2M_EXPORT char *__strsep_1c(char **s, char reject)
{
	char *ret = *s;
	char *p;

	if (ret == NULL)
		return NULL;
	p = strchr(ret, reject);
	if (p != NULL) {
		*p = '\0';
		*s = p + 1;
	} else {
		*s = NULL;
	}
	return ret;
}

static char *g2m_strsep_set(char **s, const char *set)
{
	char *ret = *s;
	char *p;

	if (ret == NULL)
		return NULL;
	p = strpbrk(ret, set);
	if (p != NULL) {
		*p = '\0';
		*s = p + 1;
	} else {
		*s = NULL;
	}
	return ret;
}

G2M_EXPORT char *__strsep_2c(char **s, char r1, char r2)
{
	char set[3] = { r1, r2, '\0' };

	return g2m_strsep_set(s, set);
}

G2M_EXPORT char *__strsep_3c(char **s, char r1, char r2, char r3)
{
	char set[4] = { r1, r2, r3, '\0' };

	return g2m_strsep_set(s, set);
}

G2M_EXPORT size_t __strcspn_c1(const char *s, int c)
{
	const char *p = s;

	while (*p != '\0' && (int)(signed char)*p != c)
		p++;
	return (size_t)(p - s);
}

G2M_EXPORT size_t __strcspn_c3(const char *s, int c1, int c2, int c3)
{
	const char *p = s;

	while (*p != '\0') {
		int ch = (int)(signed char)*p;

		if (ch == c1 || ch == c2 || ch == c3)
			break;
		p++;
	}
	return (size_t)(p - s);
}

G2M_EXPORT size_t __strspn_c1(const char *s, int c)
{
	size_t n = 0;

	while (*s != '\0' && (int)(signed char)*s == c) {
		n++;
		s++;
	}
	return n;
}

G2M_EXPORT size_t __strspn_c2(const char *s, int c1, int c2)
{
	size_t n = 0;

	while (*s != '\0') {
		int ch = (int)(signed char)*s;

		if (ch != c1 && ch != c2)
			break;
		n++;
		s++;
	}
	return n;
}

G2M_EXPORT size_t __strspn_c3(const char *s, int c1, int c2, int c3)
{
	size_t n = 0;

	while (*s != '\0') {
		int ch = (int)(signed char)*s;

		if (ch != c1 && ch != c2 && ch != c3)
			break;
		n++;
		s++;
	}
	return n;
}

G2M_EXPORT char *__strpbrk_c2(const char *s, int c1, int c2)
{
	while (*s != '\0') {
		int ch = (int)(signed char)*s;

		if (ch == c1 || ch == c2)
			return (char *)(uintptr_t)s;
		s++;
	}
	return NULL;
}

G2M_EXPORT char *__strpbrk_c3(const char *s, int c1, int c2, int c3)
{
	while (*s != '\0') {
		int ch = (int)(signed char)*s;

		if (ch == c1 || ch == c2 || ch == c3)
			return (char *)(uintptr_t)s;
		s++;
	}
	return NULL;
}

/* ------------------------------------------------------------------ */
/* signal                                                             */
/* ------------------------------------------------------------------ */

G2M_EXPORT int __sigaction(int sig, const struct sigaction *act,
			   struct sigaction *oact)
{
	return sigaction(sig, act, oact);
}

G2M_EXPORT int __sigaddset(sigset_t *set, int sig)
{
	return sigaddset(set, sig);
}

G2M_EXPORT int __sigdelset(sigset_t *set, int sig)
{
	return sigdelset(set, sig);
}

G2M_EXPORT int __sigismember(const sigset_t *set, int sig)
{
	return sigismember(set, sig);
}

/*
 * glibc's dual-mode sigpause.  With is_sig != 0 the argument is a signal
 * number: suspend with the current mask minus that signal (BSD sigpause).
 * With is_sig == 0 the argument is an old-style single-word signal mask:
 * suspend with exactly that mask (System V sigpause).
 */
G2M_EXPORT int __sigpause(int sig_or_mask, int is_sig)
{
	sigset_t set;

	if (is_sig != 0) {
		if (sigprocmask(0, NULL, &set) < 0)
			return -1;
		if (sigdelset(&set, sig_or_mask) < 0)
			return -1;
	} else {
		memset(&set, 0, sizeof set);
		memcpy(&set, &sig_or_mask, sizeof sig_or_mask);
	}
	return sigsuspend(&set);
}

G2M_EXPORT int __sigsuspend(const sigset_t *mask)
{
	return sigsuspend(mask);
}

G2M_EXPORT int __sigtimedwait(const sigset_t *set, siginfo_t *info,
			     const struct timespec *timeout)
{
	return sigtimedwait(set, info, timeout);
}

/* ------------------------------------------------------------------ */
/* I/O and syscalls                                                   */
/* ------------------------------------------------------------------ */

G2M_EXPORT ssize_t __read(int fd, void *buf, size_t n)
{
	return read(fd, buf, n);
}

G2M_EXPORT ssize_t __write(int fd, const void *buf, size_t n)
{
	return write(fd, buf, n);
}

static int g2m_open_variadic(const char *path, int flags, va_list ap)
{
	mode_t mode = 0;

	if ((flags & O_CREAT) != 0
#ifdef O_TMPFILE
	    || (flags & O_TMPFILE) == O_TMPFILE
#endif
	    )
		mode = va_arg(ap, mode_t);
	return open(path, flags, mode);
}

G2M_EXPORT int __open(const char *path, int flags, ...)
{
	va_list ap;
	int r;

	va_start(ap, flags);
	r = g2m_open_variadic(path, flags, ap);
	va_end(ap);
	return r;
}

G2M_EXPORT int __open_nocancel(const char *path, int flags, ...)
{
	va_list ap;
	mode_t mode = 0;
	int r;

	va_start(ap, flags);
	if ((flags & O_CREAT) != 0
#ifdef O_TMPFILE
	    || (flags & O_TMPFILE) == O_TMPFILE
#endif
	    )
		mode = va_arg(ap, mode_t);
	va_end(ap);
	/*
	 * Raw syscall: the whole point of the _nocancel entry points is that
	 * they are not cancellation points, unlike musl's open() wrapper.
	 */
	r = (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
	return r;
}

G2M_EXPORT int __open64_nocancel(const char *path, int flags, ...)
{
	va_list ap;
	mode_t mode = 0;
	int r;

	va_start(ap, flags);
	if ((flags & O_CREAT) != 0
#ifdef O_TMPFILE
	    || (flags & O_TMPFILE) == O_TMPFILE
#endif
	    )
		mode = va_arg(ap, mode_t);
	va_end(ap);
	r = (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
	return r;
}

G2M_EXPORT int __close_nocancel(int fd)
{
	return (int)syscall(SYS_close, fd);
}

G2M_EXPORT ssize_t __read_nocancel(int fd, void *buf, size_t n)
{
	return (ssize_t)syscall(SYS_read, fd, buf, n);
}

G2M_EXPORT ssize_t __write_nocancel(int fd, const void *buf, size_t n)
{
	return (ssize_t)syscall(SYS_write, fd, buf, n);
}

G2M_EXPORT ssize_t __pread64_nocancel(int fd, void *buf, size_t n, off_t off)
{
	return (ssize_t)syscall(SYS_pread64, fd, buf, n, off);
}

G2M_EXPORT off_t __lseek(int fd, off_t offset, int whence)
{
	return lseek(fd, offset, whence);
}

G2M_EXPORT void *__mmap(void *addr, size_t len, int prot, int flags, int fd,
		       off_t offset)
{
	return mmap(addr, len, prot, flags, fd, offset);
}

G2M_EXPORT int __mprotect(void *addr, size_t len, int prot)
{
	return mprotect(addr, len, prot);
}

G2M_EXPORT int __munmap(void *addr, size_t len)
{
	return munmap(addr, len);
}

G2M_EXPORT int __madvise(void *addr, size_t len, int advice)
{
	return madvise(addr, len, advice);
}

G2M_EXPORT int __poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	return poll(fds, nfds, timeout);
}

G2M_EXPORT int __select(int nfds, fd_set *readfds, fd_set *writefds,
			fd_set *exceptfds, struct timeval *timeout)
{
	return select(nfds, readfds, writefds, exceptfds, timeout);
}

G2M_EXPORT int __pipe(int pipefd[2])
{
	return pipe(pipefd);
}

G2M_EXPORT int __dup2(int oldfd, int newfd)
{
	return dup2(oldfd, newfd);
}

G2M_EXPORT pid_t __fork(void)
{
	return fork();
}

/*
 * glibc-internal alias of vfork(2), including its suspend-the-parent
 * semantics.  The child runs in the caller's address space until it execs
 * or _exits, so the caller's child-side code must not return into ordinary
 * parent code, touch shared state, or call anything except exec* or _exit.
 * This wrapper deliberately just forwards the result: glibc does the same,
 * and returning in the child is how the caller regains control to exec.
 * scan-build's "return after vfork" warning describes that caller contract,
 * not a bug here; changing this to fork() or _exit() would break the ABI.
 */
G2M_EXPORT pid_t __vfork(void)
{
	return vfork();
}

/* glibc's historic prototypes: status is int *, not the POSIX siginfo form. */
G2M_EXPORT pid_t __wait(int *status)
{
	return wait(status);
}

G2M_EXPORT pid_t __waitpid(pid_t pid, int *status, int options)
{
	return waitpid(pid, status, options);
}

G2M_EXPORT pid_t __getpid(void)
{
	return getpid();
}

G2M_EXPORT int __gettimeofday(struct timeval *tv, void *tz)
{
	return gettimeofday(tv, tz);
}

G2M_EXPORT int __clock_gettime(clockid_t clock_id, struct timespec *tp)
{
	return clock_gettime(clock_id, tp);
}

G2M_EXPORT int __nanosleep(const struct timespec *req, struct timespec *rem)
{
	return nanosleep(req, rem);
}

/*
 * _TIME_BITS=64 variant: the caller's struct __timespec64 has musl's
 * 64-bit-time_t layout on both targets, so it is passed through without
 * narrowing (i386 musl redirects nanosleep to __nanosleep_time64).
 */
G2M_EXPORT int __nanosleep64(const void *req, void *rem)
{
	return nanosleep(req, rem);
}

G2M_EXPORT int __socket(int domain, int type, int protocol)
{
	return socket(domain, type, protocol);
}

G2M_EXPORT int __connect(int fd, const struct sockaddr *addr,
			 socklen_t addrlen)
{
	return connect(fd, addr, addrlen);
}

G2M_EXPORT ssize_t __recv(int fd, void *buf, size_t n, int flags)
{
	return recv(fd, buf, n, flags);
}

G2M_EXPORT ssize_t __send(int fd, const void *buf, size_t n, int flags)
{
	return send(fd, buf, n, flags);
}

G2M_EXPORT int __sendmmsg(int fd, struct mmsghdr *msgvec, unsigned int vlen,
			  int flags)
{
	return sendmmsg(fd, msgvec, vlen, flags);
}

G2M_EXPORT int __statfs(const char *path, struct statfs *buf)
{
	return statfs(path, buf);
}

G2M_EXPORT int __setpgid(pid_t pid, pid_t pgid)
{
	return setpgid(pid, pgid);
}

G2M_EXPORT int __sched_yield(void)
{
	return sched_yield();
}

G2M_EXPORT int __sched_getparam(pid_t pid, struct sched_param *param)
{
	return sched_getparam(pid, param);
}

G2M_EXPORT int __sched_getscheduler(pid_t pid)
{
	return sched_getscheduler(pid);
}

G2M_EXPORT int __sched_setscheduler(pid_t pid, int policy,
				   const struct sched_param *param)
{
	return sched_setscheduler(pid, policy, param);
}

G2M_EXPORT int __sched_get_priority_max(int policy)
{
	return sched_get_priority_max(policy);
}

G2M_EXPORT int __sched_get_priority_min(int policy)
{
	return sched_get_priority_min(policy);
}

/* ------------------------------------------------------------------ */
/* misc libc internals                                                */
/* ------------------------------------------------------------------ */

G2M_EXPORT ssize_t __libc_pread(int fd, void *buf, size_t n, off_t off)
{
	return pread(fd, buf, n, off);
}

G2M_EXPORT ssize_t __libc_pwrite(int fd, const void *buf, size_t n, off_t off)
{
	return pwrite(fd, buf, n, off);
}

G2M_EXPORT void *__libc_reallocarray(void *ptr, size_t nmemb, size_t size)
{
	return reallocarray(ptr, nmemb, size);
}

G2M_EXPORT char *__libc_secure_getenv(const char *name)
{
	return secure_getenv(name);
}

G2M_EXPORT pid_t __libc_fork(void)
{
	return fork();
}

G2M_EXPORT int __libc_sigaction(int sig, const struct sigaction *act,
				struct sigaction *oact)
{
	return sigaction(sig, act, oact);
}

/*
 * Mirrors glibc's stack-derived cutoff: the default is 64 KiB, but a
 * thread whose stack is smaller than 256 KiB uses a quarter of it.  musl
 * has no per-thread stack-size accessor here, so the process RLIMIT_STACK
 * is the best available approximation (8 MiB when unlimited).
 *
 * The return type is int, not size_t: glibc's internal declaration
 * (include/alloca.h) is "int __libc_alloca_cutoff (size_t size)" and the
 * result is only a yes/no answer.
 */
G2M_EXPORT int __libc_alloca_cutoff(size_t size)
{
	struct rlimit rl;
	size_t stack = 8 * 1024 * 1024;
	size_t cutoff;

	if (getrlimit(RLIMIT_STACK, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY)
		stack = (size_t)rl.rlim_cur;
	cutoff = stack >> 2;
	if (cutoff > 64 * 1024)
		cutoff = 64 * 1024;
	return size <= cutoff;
}

/*
 * sockaddr length by address family, for the families glibc's table covers.
 * Index AF-1; values match glibc 2.41 x86-64 (verified against the fixture
 * libc.so.6): AF_UNIX is sizeof sockaddr_un (110), AF_INET/AF_INET6 are
 * 16/28, AF_PACKET sizeof sockaddr_ll (20), AF_ASH 32 and AF_ECONET 16.
 * Families glibc does not handle are zero.
 */
G2M_EXPORT socklen_t __libc_sa_len(sa_family_t af)
{
	static const unsigned int lens[19] = {
		110, 16, 16, 16, 16, 0, 0, 0, 0, 28, 28,
		0, 0, 0, 0, 0, 20, 32, 16
	};

	if (af >= 1 && af <= 19)
		return (socklen_t)lens[af - 1];
	return 0;
}

/*
 * Writable snapshot of the program break.  glibc keeps this in sync with
 * brk; here it is refreshed only by the __sbrk alias below (and initialised
 * at load).  See the file comment.
 */
G2M_EXPORT void *__curbrk;

static void __attribute__((constructor)) g2m_curbrk_init(void)
{
	void *brk = sbrk(0);

	if (brk != (void *)-1)
		__curbrk = brk;
}

G2M_EXPORT void *__sbrk(intptr_t increment)
{
	void *r = sbrk(increment);

	if (r != (void *)-1)
		__curbrk = sbrk(0);
	return r;
}

G2M_EXPORT int __getrlimit(int resource, struct rlimit *rlim)
{
	return getrlimit(resource, rlim);
}

G2M_EXPORT struct tm *__gmtime_r(const time_t *timep, struct tm *result)
{
	return gmtime_r(timep, result);
}
