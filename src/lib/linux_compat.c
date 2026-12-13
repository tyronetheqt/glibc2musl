/*
 * Linux-specific glibc ABI additions: the new mount API, epoll_pwait2,
 * CPU-set attributes and 16-byte atomics.
 *
 * open_tree/move_mount/mount_setattr are thin syscall wrappers in glibc
 * (sysdeps/unix/sysv/linux/syscalls.list: i:isU, i:isisU and i:isUpU), so the
 * unsigned flags/size arguments are zero-extended and everything else is
 * passed through unchanged.  musl 1.2.6 has none of them.
 *
 * epoll_pwait2 takes a 64-bit timespec.  On kernels without the syscall
 * (Linux < 5.11) it falls back to epoll_pwait only when the timeout converts
 * to milliseconds exactly: rounding a sub-millisecond or overflowing timeout
 * would silently change how long the caller sleeps, so that case reports
 * ENOSYS instead.  EINTR is returned to the caller (never retried), after
 * acting on a pending cancellation like musl's cancellable syscalls do.
 *
 * pthread_attr_setaffinity_np cannot be implemented honestly: musl's
 * pthread_attr_t (56 bytes on x86-64) holds only stack size, guard size,
 * stack address and detach/scheduling fields.  It has no CPU-set pointer or
 * size, and musl's pthread_create never consults one, so a non-empty request
 * returns ENOTSUP instead of pretending the affinity will be applied.
 * Clearing (NULL/0) is accepted because "no affinity" is the only state a
 * musl attribute can represent.
 *
 * The __atomic_{load,store,exchange,compare_exchange}_16 entry points are
 * the libatomic ABI that GCC emits for 16-byte atomics.  All four use a
 * striped futex lock: cmpxchg16b is a read-modify-write, so it cannot serve
 * a pure load of a read-only object, and mixing it with a lock path would
 * make two accesses to the same object non-atomic with respect to each
 * other.  One lock for every access keeps them consistent for aligned and
 * unaligned objects alike.  The functions are written in plain C and never
 * call the 16-byte builtins, so they cannot recurse into themselves.
 *
 * The __pthread_register_cancel/__pthread_unregister_cancel pair is
 * glibc's side of the pthread_cleanup_push ABI.  glibc chains the unwind
 * buffer in its thread descriptor and on cancellation longjmps into it;
 * musl instead walks a per-thread __ptcb list from pthread_exit.  The bridge
 * below registers one musl __ptcb node per glibc buffer (using musl's
 * exported _pthread_cleanup_push/pop), longjmps into the glibc buffer when
 * musl runs the node, and implements __pthread_unwind_next by re-entering
 * pthread_exit so musl continues with the remaining list.  Because the
 * glibc buffers are nodes in musl's own LIFO list, ordering between glibc
 * and musl cleanup handlers is preserved.  The defer variants are provided
 * for pthread_cleanup_push_defer_np/pop_restore_np.  The bridge allocates
 * one node per registration, so unlike glibc's few stores it is not
 * async-signal-safe, and the buffer layout it relies on is the target
 * glibc's (x86-64: 104 bytes, i386: 44 bytes).
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* ---- new mount API -------------------------------------------------- */

/* Same layout as glibc's struct mount_attr (and the kernel's). */
struct g2m_mount_attr {
	uint64_t attr_set;
	uint64_t attr_clr;
	uint64_t propagation;
	uint64_t userns_fd;
};

G2M_EXPORT int open_tree(int dfd, const char *filename, unsigned int flags)
{
#ifdef SYS_open_tree
	return (int)syscall(SYS_open_tree, (long)dfd, filename,
			    (unsigned long)flags);
#else
	(void)dfd; (void)filename; (void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int move_mount(int from_dfd, const char *from_pathname,
			  int to_dfd, const char *to_pathname,
			  unsigned int flags)
{
#ifdef SYS_move_mount
	return (int)syscall(SYS_move_mount, (long)from_dfd, from_pathname,
			    (long)to_dfd, to_pathname, (unsigned long)flags);
#else
	(void)from_dfd; (void)from_pathname; (void)to_dfd;
	(void)to_pathname; (void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int mount_setattr(int dfd, const char *path, unsigned int flags,
			     struct g2m_mount_attr *attr, size_t size)
{
#ifdef SYS_mount_setattr
	return (int)syscall(SYS_mount_setattr, (long)dfd, path,
			    (unsigned long)flags, attr, size);
#else
	(void)dfd; (void)path; (void)flags; (void)attr; (void)size;
	errno = ENOSYS;
	return -1;
#endif
}

/* ---- epoll_pwait2 ---------------------------------------------------- */

/*
 * Convert an absolute timeout to epoll_pwait's millisecond timeout.  Only
 * exact conversions are accepted: tv_nsec must be a whole number of
 * milliseconds and the result must fit in int.  A NULL timeout is the
 * exact "wait forever" (-1).
 */
static int g2m_timeout_to_ms(const struct timespec *ts, int *ms)
{
	int64_t sec, msec;

	if (!ts) {
		*ms = -1;
		return 1;
	}
	if (ts->tv_sec < 0 || ts->tv_nsec < 0 || ts->tv_nsec >= 1000000000L)
		return 0;
	if (ts->tv_nsec % 1000000L)
		return 0;
	sec = (int64_t)ts->tv_sec;
	if (sec > INT_MAX / 1000)
		return 0;
	msec = sec * 1000 + ts->tv_nsec / 1000000L;
	if (msec > INT_MAX)
		return 0;
	*ms = (int)msec;
	return 1;
}

G2M_EXPORT int epoll_pwait2(int fd, struct epoll_event *events,
			    int maxevents, const struct timespec *timeout,
			    const sigset_t *sigmask)
{
	long r;

#ifdef SYS_epoll_pwait2
	r = syscall(SYS_epoll_pwait2, (long)fd, events, (long)maxevents,
		    timeout, sigmask, (long)(_NSIG / 8));
#else
	errno = ENOSYS;
	r = -1;
#endif
	if (r == -1 && errno == ENOSYS) {
		int ms;

		if (!g2m_timeout_to_ms(timeout, &ms))
			return -1; /* errno stays ENOSYS */
		return epoll_pwait(fd, events, maxevents, ms, sigmask);
	}
	if (r == -1 && errno == EINTR) {
		int saved = errno;

		/* A cancellable syscall checks for cancellation when a
		 * signal interrupted it; do the same before reporting
		 * EINTR, then restore errno for the non-cancelled case. */
		pthread_testcancel();
		errno = saved;
	}
	return (int)r;
}

/* ---- CPU-set attributes ---------------------------------------------- */

G2M_EXPORT int pthread_attr_setaffinity_np(pthread_attr_t *attr,
					   size_t cpusetsize,
					   const cpu_set_t *cpuset)
{
	(void)attr;
	if (!cpuset || !cpusetsize)
		return 0;
	return ENOTSUP;
}

/* ---- 16-byte atomics (libatomic ABI) --------------------------------- */

#if defined(__SIZEOF_INT128__)
typedef unsigned __int128 g2m_u128;
#else
/*
 * i386 has no 16-byte integer type.  GCC lowers 16-byte atomics there to
 * the generic size-taking __atomic_load/store/exchange/compare_exchange
 * entry points (libatomic), never to the __atomic_*_16 symbols below:
 * the i386 libatomic exports only the generic set.  A two-word struct
 * keeps the lock-protected byte copies and comparisons compiling; being a
 * 16-byte aggregate it is returned through the hidden pointer like any
 * other i386 16-byte return, so the _16 signatures stay ABI-compatible
 * with an sret caller (of which there are none on i386).
 */
typedef struct {
	uint64_t lo;
	uint64_t hi;
} g2m_u128;
#endif

#define G2M_ATOMIC_LOCKS 64

/* One futex word per lock; statically zero, i.e. unlocked.  The atomics
 * below provide the ordering, so the words do not need to be volatile. */
static int g2m_atomic_locks[G2M_ATOMIC_LOCKS];

static int g2m_atomic_lock_index(const volatile void *p)
{
	return (int)(((uintptr_t)p >> 4) & (G2M_ATOMIC_LOCKS - 1));
}

/* Futex op values; avoid depending on <linux/futex.h>. */
#define G2M_FUTEX_WAIT 0
#define G2M_FUTEX_WAKE 1

static void g2m_atomic_lock(const volatile void *p)
{
	int *lock = &g2m_atomic_locks[g2m_atomic_lock_index(p)];

	if (__atomic_exchange_n(lock, 1, __ATOMIC_ACQUIRE) == 0)
		return;
	for (;;) {
		while (__atomic_load_n(lock, __ATOMIC_RELAXED))
			syscall(SYS_futex, lock, G2M_FUTEX_WAIT, 1,
				NULL, NULL, 0);
		if (__atomic_exchange_n(lock, 1, __ATOMIC_ACQUIRE) == 0)
			return;
	}
}

static void g2m_atomic_unlock(const volatile void *p)
{
	int *lock = &g2m_atomic_locks[g2m_atomic_lock_index(p)];

	__atomic_store_n(lock, 0, __ATOMIC_RELEASE);
	syscall(SYS_futex, lock, G2M_FUTEX_WAKE, 1, NULL, NULL, 0);
}

/*
 * Plain 16-byte copies through memcpy: GCC lowers these to two 8-byte or an
 * unaligned SSE move, never to an aligned 16-byte move that would fault on
 * the unaligned objects the lock path exists to support.
 */
static g2m_u128 g2m_load16(const volatile void *p)
{
	g2m_u128 v;

	/* The atomic ABI takes volatile pointers; the byte copy does not
	 * need volatile accesses, so drop the qualifier once here.  */
	memcpy(&v, (const void *)(uintptr_t)p, sizeof v);
	return v;
}

static void g2m_store16(volatile void *p, g2m_u128 v)
{
	memcpy((void *)(uintptr_t)p, &v, sizeof v);
}

static int g2m_u128_equal(g2m_u128 a, g2m_u128 b)
{
#if defined(__SIZEOF_INT128__)
	return a == b;
#else
	return a.lo == b.lo && a.hi == b.hi;
#endif
}

/*
 * Why not cmpxchg16b: it is a read-modify-write, so it cannot implement a
 * pure load of a read-only object, and mixing it with the lock path would
 * make two accesses to the same object non-atomic with respect to each
 * other.  A single lock for every 16-byte access keeps all four operations
 * consistent for aligned and unaligned objects alike (libatomic's own
 * x86-64 16-byte implementation falls back to a lock for the same reason).
 */

G2M_EXPORT g2m_u128 g2m_atomic_load_16(const volatile void *mem, int model)
	__asm__("__atomic_load_16");

G2M_EXPORT g2m_u128 g2m_atomic_load_16(const volatile void *mem, int model)
{
	g2m_u128 v;

	(void)model;
	g2m_atomic_lock(mem);
	v = g2m_load16(mem);
	g2m_atomic_unlock(mem);
	return v;
}

G2M_EXPORT void g2m_atomic_store_16(volatile void *mem, g2m_u128 value,
				   int model)
	__asm__("__atomic_store_16");

G2M_EXPORT void g2m_atomic_store_16(volatile void *mem, g2m_u128 value,
				   int model)
{
	(void)model;
	g2m_atomic_lock(mem);
	g2m_store16(mem, value);
	g2m_atomic_unlock(mem);
}

G2M_EXPORT g2m_u128 g2m_atomic_exchange_16(volatile void *mem,
					  g2m_u128 value, int model)
	__asm__("__atomic_exchange_16");

G2M_EXPORT g2m_u128 g2m_atomic_exchange_16(volatile void *mem,
					  g2m_u128 value, int model)
{
	g2m_u128 old;

	(void)model;
	g2m_atomic_lock(mem);
	old = g2m_load16(mem);
	g2m_store16(mem, value);
	g2m_atomic_unlock(mem);
	return old;
}

G2M_EXPORT int g2m_atomic_compare_exchange_16(volatile void *mem,
					     void *expected,
					     g2m_u128 desired,
					     int success_model,
					     int failure_model)
	__asm__("__atomic_compare_exchange_16");

G2M_EXPORT int g2m_atomic_compare_exchange_16(volatile void *mem,
					     void *expected,
					     g2m_u128 desired,
					     int success_model,
					     int failure_model)
{
	g2m_u128 cur, exp = g2m_load16(expected);
	int ok;

	(void)success_model;
	(void)failure_model;
	g2m_atomic_lock(mem);
	cur = g2m_load16(mem);
	if (g2m_u128_equal(cur, exp)) {
		g2m_store16(mem, desired);
		ok = 1;
	} else {
		g2m_store16(expected, cur);
		ok = 0;
	}
	g2m_atomic_unlock(mem);
	return ok;
}

/* ---- glibc cancellation cleanup bridge ------------------------------- */

/*
 * glibc's __pthread_unwind_buf_t: a __jmp_buf followed by int
 * mask_was_saved, then a union of void *pad[4] and {prev, cleanup,
 * canceltype}.  __jmp_buf is 8 words (64 bytes) on x86-64 and 6 words
 * (24 bytes) on i386, so sizeof is 104 with pad at 72, or 44 with pad at 28.
 * musl's __sigsetjmp(...,0) writes only the __jmp_buf words (and both
 * libcs' setjmp save ebx/esi/edi/ebp/esp/eip in the same order on i386),
 * so pad is untouched and pad[3] can hold our node pointer.
 */
#if G2M_WORDSIZE == 64
#define G2M_JMP_BUF_WORDS 8
#else
#define G2M_JMP_BUF_WORDS 6
#endif

struct g2m_unwind_buf {
	struct {
		unsigned long jmp_buf[G2M_JMP_BUF_WORDS];
		int mask_was_saved;
	} cancel_jmp_buf[1];
	union {
		void *pad[4];
		struct {
			struct g2m_unwind_buf *prev;
			void *cleanup;
			int canceltype;
		} data;
	} priv;
};

#if G2M_WORDSIZE == 64
_Static_assert(offsetof(struct g2m_unwind_buf, priv) == 72,
	       "x86-64 unwind buffer pad offset");
_Static_assert(sizeof(struct g2m_unwind_buf) == 104,
	       "x86-64 unwind buffer size");
#else
_Static_assert(offsetof(struct g2m_unwind_buf, priv) == 28,
	       "i386 unwind buffer pad offset");
_Static_assert(sizeof(struct g2m_unwind_buf) == 44,
	       "i386 unwind buffer size");
#endif

struct g2m_cancel_node {
	struct __ptcb cb;
	struct g2m_unwind_buf *buf;
};

/*
 * The exit value captured by the pthread_exit interposer below.  musl's
 * cancellation path calls pthread_exit inside libc, so if that call is not
 * interposed the defaults (not captured -> PTHREAD_CANCELED) are right.
 */
static __thread void *g2m_exit_result;
static __thread int g2m_exit_captured;

#define G2M_CANCEL_NODE(buf) \
	((struct g2m_cancel_node *)(buf)->priv.pad[3])

/* Only the 64-byte register save area of the glibc buffer is live (the
 * matching __sigsetjmp was called with savemask 0); declare the exact
 * pointer ABI so GCC does not assume musl's full 200-byte jmp_buf. */
extern void g2m_longjmp(void *env, int val)
	__asm__("longjmp") __attribute__((__noreturn__));

/*
 * Runs from musl's cleanup walk (pthread_exit or cancellation).  musl has
 * already unlinked the node, so jump into the glibc buffer; its macro
 * branch calls the cleanup routine and then __pthread_unwind_next.
 *
 * This is deliberately a one-way jump.  Returning here would mean resuming
 * this frame after the older glibc frame ran: calls made from that older
 * frame reuse the stack below its SP, which overlaps this suspended frame
 * (under ASan the return address and locals are observably overwritten).
 */
static void g2m_cancel_bridge(void *arg)
{
	struct g2m_cancel_node *node = arg;

	g2m_longjmp(node->buf->cancel_jmp_buf, 1);
}

G2M_EXPORT void __pthread_register_cancel(struct g2m_unwind_buf *buf)
{
	struct g2m_cancel_node *node = malloc(sizeof *node);

	if (!node)
		abort();
	buf->priv.data.prev = NULL;
	buf->priv.data.cleanup = NULL;
	node->buf = buf;
	buf->priv.pad[3] = node;
	_pthread_cleanup_push(&node->cb, g2m_cancel_bridge, node);
}

G2M_EXPORT void __pthread_unregister_cancel(struct g2m_unwind_buf *buf)
{
	struct g2m_cancel_node *node = G2M_CANCEL_NODE(buf);

	if (!node)
		abort();
	buf->priv.pad[3] = NULL;
	_pthread_cleanup_pop(&node->cb, 0);
	free(node);
}

/*
 * musl has already unlinked this node, so thread exit will continue with the
 * next (older) cleanup handler -- exactly what glibc's unwind_next does by
 * unwinding to the previous buffer.  Re-entering pthread_exit instead of
 * resuming the bridge keeps the suspended frame suspended forever.
 */
G2M_EXPORT __attribute__((noreturn)) void
__pthread_unwind_next(struct g2m_unwind_buf *buf)
{
	struct g2m_cancel_node *node = G2M_CANCEL_NODE(buf);
	void *result;

	if (!node)
		abort();
	result = g2m_exit_captured ? g2m_exit_result : PTHREAD_CANCELED;
	buf->priv.pad[3] = NULL;
	free(node);
	pthread_exit(result);
}

/*
 * pthread_exit interposer: remember the caller's result so the re-entrant
 * exit from __pthread_unwind_next keeps pthread_join's return value.
 */
G2M_EXPORT __attribute__((__noreturn__)) void pthread_exit(void *result)
{
	static void (*real_exit)(void *);
	void (*p)(void *);

	g2m_exit_result = result;
	g2m_exit_captured = 1;
	p = real_exit;
	if (!p) {
		p = (void (*)(void *))dlsym(RTLD_NEXT, "pthread_exit");
		if (!p)
			abort();
		real_exit = p;
	}
	p(result);
	abort(); /* pthread_exit never returns */
}

G2M_EXPORT void __pthread_register_cancel_defer(struct g2m_unwind_buf *buf)
{
	int oldtype;

	pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, &oldtype);
	buf->priv.data.canceltype = oldtype;
	__pthread_register_cancel(buf);
}

G2M_EXPORT void __pthread_unregister_cancel_restore(struct g2m_unwind_buf *buf)
{
	int type = buf->priv.data.canceltype;

	__pthread_unregister_cancel(buf);
	pthread_setcanceltype(type, NULL);
	if (type == PTHREAD_CANCEL_ASYNCHRONOUS)
		pthread_testcancel();
}

/* ---- _TIME_BITS=64 socket entry points ------------------------------- */
/*
 * glibc's <sys/socket.h> routes these four through *64 names when
 * _TIME_BITS=64 because socket payloads may carry SO_TIMESTAMP/SO_RCVTIMEO
 * timeval control data.  On i386 musl's own socket functions already
 * convert those to the 64-bit layout (__convert_scm_timestamps in
 * recvmsg, the SO_*TIMEO handling in getsockopt/setsockopt), so the
 * shim's job is just to forward with no additional narrowing.
 */
G2M_EXPORT int __getsockopt64(int fd, int level, int optname, void *optval,
			      socklen_t *optlen)
{
	return getsockopt(fd, level, optname, optval, optlen);
}

G2M_EXPORT int __setsockopt64(int fd, int level, int optname,
			      const void *optval, socklen_t optlen)
{
	return setsockopt(fd, level, optname, optval, optlen);
}

G2M_EXPORT ssize_t __recvmsg64(int fd, struct msghdr *msg, int flags)
{
	return recvmsg(fd, msg, flags);
}

G2M_EXPORT ssize_t __sendmsg64(int fd, const struct msghdr *msg, int flags)
{
	return sendmsg(fd, msg, flags);
}
