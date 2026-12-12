/*
 * glibc's clock-specific pthread/semaphore waits (glibc 2.30+).
 *
 * Most musl timed waits (mutex, rwlock, semaphore) use CLOCK_REALTIME, so an
 * absolute deadline is converted to an absolute realtime deadline.  The
 * condition variable is different: musl interprets pthread_cond_timedwait's
 * deadline in the cond's own clock (_c_clock, offset 16, set from
 * pthread_condattr_setclock), so pthread_cond_clockwait must convert to that
 * clock -- converting always to realtime turns a CLOCK_MONOTONIC cond into
 * an effectively infinite wait.
 *
 * Condition waits also route the mutex through its backing object (see
 * pthread_object.c): musl's cond wait unlocks the mutex it is handed, and a
 * shadowed glibc-layout mutex is only live in the shadow.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <time.h>

/* Hidden helpers from pthread_object.c (same DSO). */
extern int g2m_caller_is_glibc_at(uintptr_t address)
	__attribute__((visibility("hidden")));
extern pthread_mutex_t *g2m_mutex_backing(pthread_mutex_t *m, int caller_glibc,
					 int *errp)
	__attribute__((visibility("hidden")));
extern int g2m_cond_shared(const pthread_cond_t *c)
	__attribute__((visibility("hidden")));
extern int g2m_cond_clock(const pthread_cond_t *c)
	__attribute__((visibility("hidden")));
extern int g2m_musl_cond_wait(pthread_cond_t *c, pthread_mutex_t *m)
	__attribute__((visibility("hidden")));
extern int g2m_musl_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m,
				  const struct timespec *ts)
	__attribute__((visibility("hidden")));
/* Widen the caller's deadline (glibc time32 vs musl time64 on i386). */
extern void g2m_timespec_from_caller(const struct timespec *in,
				    struct timespec *out, int caller_glibc)
	__attribute__((visibility("hidden")));

/*
 * Convert an absolute deadline from one clock to another.  A deadline that
 * is already on the target clock is copied unchanged.  Shared with
 * pthread_ext.c (pthread_clockjoin_np).
 */
__attribute__((visibility("hidden")))
int g2m_deadline_convert(clockid_t from, clockid_t to,
			const struct timespec *abs, struct timespec *out)
{
	struct timespec now_from, now_to;
	int64_t sec, nsec;

	if (abs->tv_nsec < 0 || abs->tv_nsec >= 1000000000L)
		return EINVAL;
	if (from == to) {
		*out = *abs;
		return 0;
	}
	if (clock_gettime(from, &now_from))
		return errno;
	if (clock_gettime(to, &now_to))
		return errno;
	sec = (int64_t)abs->tv_sec - now_from.tv_sec;
	nsec = (int64_t)abs->tv_nsec - now_from.tv_nsec;
	if (nsec < 0) { nsec += 1000000000; sec--; }
	sec += now_to.tv_sec;
	nsec += now_to.tv_nsec;
	if (nsec >= 1000000000) { nsec -= 1000000000; sec++; }
	if (sec < 0) sec = 0;
	out->tv_sec = (time_t)sec;
	out->tv_nsec = (long)nsec;
	return 0;
}

static int g2m_to_realtime(clockid_t clock, const struct timespec *abs,
			   struct timespec *out)
{
	return g2m_deadline_convert(clock, CLOCK_REALTIME, abs, out);
}

G2M_EXPORT int pthread_cond_clockwait(pthread_cond_t *cond,
				      pthread_mutex_t *mutex,
				      clockid_t clock,
				      const struct timespec *abs)
{
	pthread_mutex_t *backing;
	struct timespec caller_ts, converted;
	int err, cond_clock;
	int caller_glibc =
		g2m_caller_is_glibc_at((uintptr_t)__builtin_return_address(0));

	/* glibc accepts exactly these two for cond clock waits. */
	if (clock != CLOCK_REALTIME && clock != CLOCK_MONOTONIC)
		return EINVAL;

	backing = g2m_mutex_backing(mutex, caller_glibc, &err);
	if (!backing)
		return err;
	if (g2m_cond_shared(cond) && backing != mutex)
		return ENOTSUP;
	if (!abs)
		return g2m_musl_cond_wait(cond, backing);

	g2m_timespec_from_caller(abs, &caller_ts, caller_glibc);
	cond_clock = g2m_cond_clock(cond);
	err = g2m_deadline_convert(clock, cond_clock, &caller_ts, &converted);
	if (err)
		return err;
	return g2m_musl_cond_timedwait(cond, backing, &converted);
}

G2M_EXPORT int pthread_mutex_clocklock(pthread_mutex_t *mutex, clockid_t clock,
				       const struct timespec *abs)
{
	struct timespec caller_ts, rt;
	int r;

	g2m_timespec_from_caller(
		abs, &caller_ts,
		g2m_caller_is_glibc_at((uintptr_t)__builtin_return_address(0)));
	r = g2m_to_realtime(clock, &caller_ts, &rt);
	if (r) return r;
	return pthread_mutex_timedlock(mutex, &rt);
}

G2M_EXPORT int pthread_rwlock_clockrdlock(pthread_rwlock_t *rw, clockid_t clock,
					  const struct timespec *abs)
{
	struct timespec caller_ts, rt;
	int r;

	g2m_timespec_from_caller(
		abs, &caller_ts,
		g2m_caller_is_glibc_at((uintptr_t)__builtin_return_address(0)));
	r = g2m_to_realtime(clock, &caller_ts, &rt);
	if (r) return r;
	return pthread_rwlock_timedrdlock(rw, &rt);
}

G2M_EXPORT int pthread_rwlock_clockwrlock(pthread_rwlock_t *rw, clockid_t clock,
					  const struct timespec *abs)
{
	struct timespec caller_ts, rt;
	int r;

	g2m_timespec_from_caller(
		abs, &caller_ts,
		g2m_caller_is_glibc_at((uintptr_t)__builtin_return_address(0)));
	r = g2m_to_realtime(clock, &caller_ts, &rt);
	if (r) return r;
	return pthread_rwlock_timedwrlock(rw, &rt);
}

G2M_EXPORT int sem_clockwait(sem_t *sem, clockid_t clock,
			     const struct timespec *abs)
{
	struct timespec caller_ts, rt;
	int r;

	g2m_timespec_from_caller(
		abs, &caller_ts,
		g2m_caller_is_glibc_at((uintptr_t)__builtin_return_address(0)));
	r = g2m_to_realtime(clock, &caller_ts, &rt);
	if (r) return r;
	return sem_timedwait(sem, &rt);
}
