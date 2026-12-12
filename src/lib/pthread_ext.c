/*
 * glibc pthread NP entry points that musl does not provide.
 *
 * The shim runs on musl, so every pthread_t/mutex/cond/rwlock/attr object is
 * musl's.  These wrappers either bridge to the equivalent musl entry point or
 * store data in attribute bytes that musl 1.2.6 never reads.  They never
 * pretend to change how a musl lock schedules waiters.
 *
 * pthread_rwlockattr storage (x86-64):
 *
 *   glibc's struct pthread_rwlockattr is { int lockkind; int pshared; } and
 *   the shim follows that ABI, because glibc-linked callers own the object.
 *   The public kind accessors below use word 0; the pshared accessors and
 *   the internal rwlock init in pthread_object.c use word 1.  Keeping the
 *   two words distinct is what lets setkind_np and setpshared round-trip
 *   independently and lets init see both requests.
 *
 *   musl's own pthread_rwlockattr_t is the same two unsigned words, but
 *   musl stores only pshared, in word 0.  The shim classifies callers: a
 *   musl caller of pthread_rwlockattr_setpshared/getpshared is forwarded to
 *   musl's implementation, while a glibc caller gets glibc's layout.
 *
 *   The reader/writer preference is metadata for the musl-backed lock:
 *   musl 1.2.6's rwlock is a futex-based reader counter (pthread_rwlock_
 *   tryrdlock only refuses at the counter limit, and writers wait for the
 *   count to reach zero), so there is no writer-preference mode to select.
 *   glibc defaults a fresh attribute to PTHREAD_RWLOCK_PREFER_READER_NP,
 *   which is also what zeroed storage reports.
 *
 * Survey of glibc 2.41 pthread exports missing from musl 1.2.6 (see
 * vendor/glibc-deb/root/usr/lib/x86_64-linux-gnu/libc.so.6):
 *
 *   Provided here, truthfully:
 *     pthread_rwlockattr_getkind_np/setkind_np  (storage documented above)
 *     pthread_mutexattr_getkind_np/setkind_np   (glibc aliases gettype/settype)
 *     pthread_mutex_consistent_np              (glibc alias of the real name)
 *     pthread_mutexattr_getrobust_np/setrobust_np (glibc aliases)
 *     pthread_yield                            (glibc's is sched_yield)
 *     pthread_clockjoin_np                     (clock conversion + musl
 *                                               pthread_timedjoin_np)
 *     __pthread_get_minstack                   (conservative constant: the
 *                                               musl PTHREAD_STACK_MIN rounded
 *                                               to a page plus a guard page,
 *                                               never below glibc's 16 KiB)
 *
 *   Provided as honest refusals or documented no-ops:
 *     pthread_attr_getaffinity_np: ENOTSUP (setaffinity_np already lives in
 *       src/lib/linux_compat.c).  musl's pthread_attr_t is seven words with
 *       no spare field (stack size, guard size, stack address, flags, policy,
 *       priority, sched param), and pthread_create would not apply a cpuset
 *       anyway.
 *     pthread_attr_getsigmask_np/setsigmask_np: ENOTSUP for the same reason.
 *     pthread_sigqueue: real delivery with SI_QUEUE siginfo for the calling
 *       thread (rt_tgsigqueueinfo); ENOSYS for any other thread, because musl
 *       has no public pthread_t -> tid mapping and the shim does not read
 *       musl's private TCB.
 *     pthread_kill_other_threads_np: documented no-op.  musl exposes no
 *       thread list to walk and the shim does not touch musl internals.
 *
 *   Already covered by src/lib/pthread_clock.c:
 *     pthread_cond_clockwait, pthread_mutex_clocklock,
 *     pthread_rwlock_clockrdlock, pthread_rwlock_clockwrlock, sem_clockwait
 *
 *   Already provided by src/lib/pthread_object.c:
 *     pthread_mutexattr_getprioceiling/setprioceiling (attribute storage; the
 *       ceiling is metadata because musl does not implement priority
 *       protection)
 *
 *   Already provided by musl (do not redefine):
 *     pthread_condattr_setclock/getclock, pthread_mutexattr_getprotocol/
 *     setprotocol, pthread_mutex_getprioceiling/setprioceiling,
 *     pthread_getname_np/setname_np, pthread_getaffinity_np/setaffinity_np,
 *     pthread_tryjoin_np/timedjoin_np, pthread_getcpuclockid,
 *     pthread_mutex_consistent, pthread_mutexattr_getrobust/setrobust
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* glibc's <pthread.h> values; musl does not define them. */
#ifndef PTHREAD_RWLOCK_PREFER_READER_NP
#define PTHREAD_RWLOCK_PREFER_READER_NP 0
#endif
#ifndef PTHREAD_RWLOCK_PREFER_WRITER_NP
#define PTHREAD_RWLOCK_PREFER_WRITER_NP 1
#endif
#ifndef PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP
#define PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP 2
#endif

/*
 * The shim is compiled with musl headers, where the type is exactly two
 * unsigned words.  glibc's x86-64 type is also 8 bytes, so a glibc caller and
 * this shim agree on the object size even though the field meanings differ.
 */
_Static_assert(sizeof(pthread_rwlockattr_t) == 2 * sizeof(unsigned),
	       "musl pthread_rwlockattr_t is no longer two unsigned words");
/* sysdeps/x86/nptl/bits/pthreadtypes-arch.h: __SIZEOF_PTHREAD_RWLOCKATTR_T
 * is 8 for both x86-64 and i386. */
_Static_assert(sizeof(pthread_rwlockattr_t) == 8,
	       "glibc x86 pthread_rwlockattr_t is 8 bytes");

/*
 * glibc layout: word 0 is lockkind, word 1 is pshared.  The shim is compiled
 * with musl headers, but both types are two unsigned words on x86-64.
 */
#define G2M_RWLOCK_LOCKKIND_WORD 0

G2M_EXPORT int pthread_rwlockattr_setkind_np(pthread_rwlockattr_t *attr,
					    int pref)
{
	if (pref != PTHREAD_RWLOCK_PREFER_READER_NP
	    && pref != PTHREAD_RWLOCK_PREFER_WRITER_NP
	    && pref != PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP)
		return EINVAL;
	attr->__attr[G2M_RWLOCK_LOCKKIND_WORD] = (unsigned)pref;
	return 0;
}

G2M_EXPORT int pthread_rwlockattr_getkind_np(
	const pthread_rwlockattr_t *attr, int *pref)
{
	*pref = (int)attr->__attr[G2M_RWLOCK_LOCKKIND_WORD];
	return 0;
}

/*
 * musl's pthread_attr_t is a union of seven unsigned longs on x86-64 and all
 * seven are used by pthread_create (stack size, guard size, stack address,
 * flags, scheduling policy, priority and sched param).  There is no cpuset or
 * signal-mask field, and even if one were hidden in padding it would not be
 * applied at thread creation.  Refuse rather than silently discard the
 * caller's request.
 */
G2M_EXPORT int pthread_attr_getaffinity_np(const pthread_attr_t *attr,
					  size_t cpusetsize, cpu_set_t *cpuset)
{
	(void)attr;
	(void)cpusetsize;
	(void)cpuset;
	return ENOTSUP;
}

G2M_EXPORT int pthread_attr_getsigmask_np(const pthread_attr_t *attr,
					 sigset_t *sigmask)
{
	(void)attr;
	(void)sigmask;
	return ENOTSUP;
}

G2M_EXPORT int pthread_attr_setsigmask_np(pthread_attr_t *attr,
					 const sigset_t *sigmask)
{
	(void)attr;
	(void)sigmask;
	return ENOTSUP;
}

/*
 * Deprecated glibc pair and the standard attribute accessors are bridged
 * in src/lib/pthread_object.c, where the glibc pthread_attr_t layout is
 * interpreted for glibc-classified callers.
 */

/*
 * The deprecated *_np names are aliases in glibc: same function, same
 * values.  Implement them as direct jumps, not C wrappers.
 *
 * The interposed entry points classify their caller from the immediate
 * return address.  A wrapper puts a shim frame in between, and unless the
 * compiler tail-calls it -- which it does at -O2 but not at -O0, and not
 * with sanitizer instrumentation -- the entry point sees a return address
 * inside the shim and treats a glibc caller as musl.  A jump has no frame,
 * so the entry point always classifies the original caller.  The aliases
 * have identical prototypes, so the argument registers pass through
 * unchanged.
 */
#define G2M_PTHREAD_ALIAS(alias, target)				\
	__asm__(".pushsection .text\n"				\
		".globl " #alias "\n"				\
		".type " #alias ", @function\n"			\
		#alias ":\n"					\
		"jmp " #target "@PLT\n"				\
		".size " #alias ", .-" #alias "\n"		\
		".popsection\n")

G2M_PTHREAD_ALIAS(pthread_mutexattr_setkind_np,
		  pthread_mutexattr_settype);
G2M_PTHREAD_ALIAS(pthread_mutexattr_getkind_np,
		  pthread_mutexattr_gettype);
G2M_PTHREAD_ALIAS(pthread_mutex_consistent_np,
		  pthread_mutex_consistent);
G2M_PTHREAD_ALIAS(pthread_mutexattr_getrobust_np,
		  pthread_mutexattr_getrobust);
G2M_PTHREAD_ALIAS(pthread_mutexattr_setrobust_np,
		  pthread_mutexattr_setrobust);

/* glibc's compatibility symbol is literally a call to sched_yield(). */
G2M_EXPORT int pthread_yield(void)
{
	return sched_yield();
}

/*
 * Signal delivery with a queued siginfo.  The kernel interface
 * (rt_tgsigqueueinfo) needs the target tid.  For the calling thread that is
 * gettid(); for another thread musl offers no public pthread_t -> tid
 * mapping, and this shim deliberately does not read musl's private TCB.
 * Returning ENOSYS is honest: the signal is not sent to the wrong thread.
 */
G2M_EXPORT int pthread_sigqueue(pthread_t thread, int sig,
				const union sigval value)
{
	siginfo_t info;

	if (thread != pthread_self())
		return ENOSYS;

	memset(&info, 0, sizeof info);
	info.si_signo = sig;
	info.si_code = SI_QUEUE;
	info.si_pid = getpid();
	info.si_uid = getuid();
	info.si_value = value;
	if (syscall(SYS_rt_tgsigqueueinfo, getpid(), gettid(), sig, &info) < 0)
		return errno;
	return 0;
}

/*
 * glibc uses this after fork to terminate every thread except the caller.  It
 * needs a walkable thread list, which musl keeps private.  Doing nothing is
 * the only behavior that neither lies nor depends on musl internals; callers
 * that need it must not rely on it.
 */
G2M_EXPORT void pthread_kill_other_threads_np(void)
{
}

/* Convert an absolute deadline on CLOCK to the CLOCK_REALTIME deadline
 * musl's timed waits use.  Shared with pthread_clock.c (same DSO). */
extern int g2m_deadline_convert(clockid_t clock, clockid_t to,
			       const struct timespec *abs,
			       struct timespec *out)
	__attribute__((visibility("hidden")));
/* Same-DSO helpers from pthread_object.c/pthread_clock.c. */
extern void g2m_timespec_from_caller(const struct timespec *in,
				    struct timespec *out, int caller_glibc)
	__attribute__((visibility("hidden")));
extern int g2m_caller_is_glibc_at(uintptr_t address)
	__attribute__((visibility("hidden")));

G2M_EXPORT int pthread_clockjoin_np(pthread_t thread, void **thread_return,
				   clockid_t clock,
				   const struct timespec *abstime)
{
	struct timespec caller_ts, rt;
	int r;

	/* glibc's futex-based join accepts only these two clocks, even when
	 * ABSTIME is NULL. */
	if (clock != CLOCK_REALTIME && clock != CLOCK_MONOTONIC)
		return EINVAL;
	if (!abstime)
		return pthread_join(thread, thread_return);
	g2m_timespec_from_caller(
		abstime, &caller_ts,
		g2m_caller_is_glibc_at((uintptr_t)__builtin_return_address(0)));
	r = g2m_deadline_convert(clock, CLOCK_REALTIME, &caller_ts, &rt);
	if (r) return r;
	return pthread_timedjoin_np(thread, thread_return, &rt);
}

/*
 * glibc's internal minimum-stack query.  musl's PTHREAD_STACK_MIN is small
 * (2048 on x86-64), so round it up to a page and add one guard page, and
 * never report less than glibc's own 16 KiB floor.  A larger answer only
 * makes callers more conservative; it cannot make a thread run out of stack.
 */
G2M_EXPORT size_t __pthread_get_minstack(const pthread_attr_t *attr)
{
	size_t page, min;

	(void)attr;
	page = (size_t)sysconf(_SC_PAGESIZE);
	if (page == 0 || page == (size_t)-1) page = 4096;
	min = ((size_t)PTHREAD_STACK_MIN + page - 1) & ~(page - 1);
	min += page;
	if (min < 16 * 1024) min = 16 * 1024;
	return min;
}
