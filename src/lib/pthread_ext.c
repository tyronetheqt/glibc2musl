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
 *
 *   Already covered by src/lib/pthread_clock.c:
 *     pthread_cond_clockwait, pthread_mutex_clocklock,
 *     pthread_rwlock_clockrdlock, pthread_rwlock_clockwrlock, sem_clockwait
 *
 *   Already provided by musl (do not redefine):
 *     pthread_getattr_default_np, pthread_setattr_default_np,
 *     pthread_condattr_setclock/getclock, pthread_mutexattr_getprotocol/
 *     setprotocol, pthread_mutex_getprioceiling/setprioceiling,
 *     pthread_getname_np/setname_np, pthread_getaffinity_np/setaffinity_np,
 *     pthread_tryjoin_np/timedjoin_np, pthread_getcpuclockid,
 *     pthread_mutex_consistent, pthread_mutexattr_getrobust/setrobust
 *
 *   Deliberately not provided (would be a lie without changing musl):
 *     pthread_attr_getaffinity_np/setaffinity_np, pthread_attr_getsigmask_np/
 *       setsigmask_np: musl's pthread_attr_t has no cpuset/sigmask field and
 *       musl's pthread_create would not apply one (glibc keeps them in an
 *       extension object).
 *     pthread_mutexattr_getprioceiling/setprioceiling: musl's mutexattr is a
 *       single unsigned holding type/robust/protocol/pshared; it stores no
 *       priority ceiling, and musl's mutexes do not implement priority
 *       protection.
 *     pthread_sigqueue: musl has no public pthread_t -> tid mapping, so the
 *       signal value cannot be delivered to the right thread portably.
 *     pthread_kill_other_threads_np: needs musl's internal thread list.
 *     pthread_attr_getstackaddr/setstackaddr: deprecated pair with no
 *       order-independent mapping onto musl's setstack/setstacksize.
 *     _pthread_cleanup_push_defer/_pthread_cleanup_pop_restore: cancellation
 *       bookkeeping tied to glibc's unwinder ABI.
 */
#include "g2m.h"

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <time.h>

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
