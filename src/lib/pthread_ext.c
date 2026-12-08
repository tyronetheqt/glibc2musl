/*
 * glibc pthread NP entry points that musl does not provide.
 *
 * The shim runs on musl, so every pthread_t/mutex/cond/rwlock/attr object is
 * musl's.  These wrappers either bridge to the equivalent musl entry point or
 * store data in attribute bytes that musl 1.2.6 never reads.  They never
 * pretend to change how a musl lock schedules waiters.
 *
 * pthread_rwlockattr storage (x86-64, musl 1.2.6):
 *
 *   include/alltypes.h.in:
 *       typedef struct { unsigned __attr[2]; } pthread_rwlockattr_t;
 *
 *   src/thread/pthread_rwlockattr_init.c      zeroes both words
 *   src/thread/pthread_rwlockattr_setpshared.c writes __attr[0]
 *   src/thread/pthread_attr_get.c             reads __attr[0]
 *   src/thread/pthread_rwlock_init.c          reads __attr[0] only
 *
 * glibc's internal struct is { int lockkind; int pshared; }, also 8 bytes, but
 * the shim's accessors and initializer are musl's, so __attr[0] is musl's
 * pshared and __attr[1] is unused.  The reader/writer preference therefore
 * lives in __attr[1]; it round-trips through the attribute API and is passed
 * to pthread_rwlock_init, which ignores it.  musl 1.2.6's rwlock is a
 * futex-based reader counter (pthread_rwlock_tryrdlock only refuses at the
 * counter limit, and writers wait for the count to reach zero), so there is
 * no writer-preference mode to select: the stored kind is metadata, not a
 * scheduling promise.  glibc defaults a fresh attribute to
 * PTHREAD_RWLOCK_PREFER_READER_NP, which is also what musl's zeroed storage
 * reports.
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
 *     pthread_attr_getstackaddr/setstackaddr   (deprecated pair mapped onto
 *                                               musl's getstack/setstack; the
 *                                               stored address is the stack
 *                                               base, as glibc defines it)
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
 *     pthread_getattr_default_np, pthread_setattr_default_np,
 *     pthread_condattr_setclock/getclock, pthread_mutexattr_getprotocol/
 *     setprotocol, pthread_mutex_getprioceiling/setprioceiling,
 *     pthread_getname_np/setname_np, pthread_getaffinity_np/setaffinity_np,
 *     pthread_tryjoin_np/timedjoin_np, pthread_getcpuclockid,
 *     pthread_mutex_consistent, pthread_mutexattr_getrobust/setrobust
 */
#include "g2m.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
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
_Static_assert(sizeof(pthread_rwlockattr_t) == 8,
	       "glibc x86-64 pthread_rwlockattr_t is 8 bytes");

/* musl uses __attr[0] for pshared; __attr[1] is untouched by musl 1.2.6. */
#define G2M_RWLOCK_KIND_WORD 1

G2M_EXPORT int pthread_rwlockattr_setkind_np(pthread_rwlockattr_t *attr,
					    int pref)
{
	if (pref != PTHREAD_RWLOCK_PREFER_READER_NP
	    && pref != PTHREAD_RWLOCK_PREFER_WRITER_NP
	    && pref != PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP)
		return EINVAL;
	attr->__attr[G2M_RWLOCK_KIND_WORD] = (unsigned)pref;
	return 0;
}

G2M_EXPORT int pthread_rwlockattr_getkind_np(
	const pthread_rwlockattr_t *attr, int *pref)
{
	*pref = (int)attr->__attr[G2M_RWLOCK_KIND_WORD];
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
 * Deprecated glibc pair.  glibc stores a stack base address and a separate
 * size; musl's getstack/setstack use the same base-address convention, so the
 * mapping is direct.  setstackaddr keeps the size already in the attribute
 * (pthread_attr_init supplies the default), because musl's setstack rejects a
 * zero size.
 */
G2M_EXPORT int pthread_attr_getstackaddr(const pthread_attr_t *attr,
					void **stackaddr)
{
	size_t size;
	int r;

	if (!attr || !stackaddr) return EINVAL;
	r = pthread_attr_getstack(attr, stackaddr, &size);
	/*
	 * musl reports EINVAL while no stack address is stored; glibc's
	 * deprecated getter simply returns a null address in that case.
	 */
	if (r == EINVAL && pthread_attr_getstacksize(attr, &size) == 0) {
		*stackaddr = NULL;
		return 0;
	}
	return r;
}

G2M_EXPORT int pthread_attr_setstackaddr(pthread_attr_t *attr,
					void *stackaddr)
{
	size_t size;
	int r;

	if (!attr) return EINVAL;
	/*
	 * musl's getstack fails with EINVAL until a stack address is set, so
	 * read the size through getstacksize, which works on a fresh attr.
	 */
	r = pthread_attr_getstacksize(attr, &size);
	if (r) return r;
	return pthread_attr_setstack(attr, stackaddr, size);
}

/*
 * glibc's kind names are aliases of the type names (same function, same
 * values).  The pthread object layer accepts glibc's ADAPTIVE_NP for
 * glibc-classified callers: it maps the kind to normal locking semantics
 * (spinning is only a performance hint) while keeping the value so that
 * gettype/getkind round-trip it.  Values outside glibc's 0..3 range are
 * still rejected with EINVAL.
 */
G2M_EXPORT int pthread_mutexattr_setkind_np(pthread_mutexattr_t *attr,
					   int kind)
{
	return pthread_mutexattr_settype(attr, kind);
}

G2M_EXPORT int pthread_mutexattr_getkind_np(
	const pthread_mutexattr_t *attr, int *kind)
{
	return pthread_mutexattr_gettype(attr, kind);
}

/* Deprecated names of functions musl already implements. */
G2M_EXPORT int pthread_mutex_consistent_np(pthread_mutex_t *mutex)
{
	return pthread_mutex_consistent(mutex);
}

G2M_EXPORT int pthread_mutexattr_getrobust_np(
	const pthread_mutexattr_t *attr, int *robust)
{
	return pthread_mutexattr_getrobust(attr, robust);
}

G2M_EXPORT int pthread_mutexattr_setrobust_np(pthread_mutexattr_t *attr,
					     int robust)
{
	return pthread_mutexattr_setrobust(attr, robust);
}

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
 * musl's timed waits use. */
static int g2m_ext_to_realtime(clockid_t clock, const struct timespec *abs,
			      struct timespec *out)
{
	struct timespec now, base;
	long long sec, nsec;

	if (abs->tv_nsec < 0 || abs->tv_nsec >= 1000000000)
		return EINVAL;
	if (clock == CLOCK_REALTIME) {
		*out = *abs;
		return 0;
	}
	if (clock_gettime(clock, &now)) return errno;
	if (clock_gettime(CLOCK_REALTIME, &base)) return errno;
	sec = (long long)abs->tv_sec - now.tv_sec;
	nsec = (long long)abs->tv_nsec - now.tv_nsec;
	if (nsec < 0) {
		nsec += 1000000000;
		sec--;
	}
	sec += base.tv_sec;
	nsec += base.tv_nsec;
	if (nsec >= 1000000000) {
		nsec -= 1000000000;
		sec++;
	}
	if (sec < 0) sec = 0;
	out->tv_sec = (time_t)sec;
	out->tv_nsec = (long)nsec;
	return 0;
}

G2M_EXPORT int pthread_clockjoin_np(pthread_t thread, void **thread_return,
				   clockid_t clock,
				   const struct timespec *abstime)
{
	struct timespec rt;
	int r;

	/* glibc's futex-based join accepts only these two clocks, even when
	 * ABSTIME is NULL. */
	if (clock != CLOCK_REALTIME && clock != CLOCK_MONOTONIC)
		return EINVAL;
	if (!abstime)
		return pthread_join(thread, thread_return);
	r = g2m_ext_to_realtime(clock, abstime, &rt);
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
