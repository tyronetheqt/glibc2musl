/*
 * glibc's clock-specific pthread/semaphore waits (glibc 2.30+).
 *
 * musl's timed waits use CLOCK_REALTIME, so convert an absolute deadline
 * from the caller's clock to an absolute realtime deadline.
 */
#include "g2m.h"

#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <time.h>

static int g2m_to_realtime(clockid_t clock, const struct timespec *abs,
			   struct timespec *out)
{
	struct timespec now, base;
	int64_t sec, nsec;

	if (clock == CLOCK_REALTIME) {
		*out = *abs;
		return 0;
	}
	if (clock_gettime(clock, &now)) return errno;
	if (clock_gettime(CLOCK_REALTIME, &base)) return errno;
	sec = (int64_t)abs->tv_sec - now.tv_sec;
	nsec = (int64_t)abs->tv_nsec - now.tv_nsec;
	if (nsec < 0) { nsec += 1000000000; sec--; }
	sec += base.tv_sec;
	nsec += base.tv_nsec;
	if (nsec >= 1000000000) { nsec -= 1000000000; sec++; }
	if (sec < 0) sec = 0;
	out->tv_sec = (time_t)sec;
	out->tv_nsec = (long)nsec;
	return 0;
}

G2M_EXPORT int pthread_cond_clockwait(pthread_cond_t *cond,
				      pthread_mutex_t *mutex,
				      clockid_t clock,
				      const struct timespec *abs)
{
	struct timespec rt;
	int r = g2m_to_realtime(clock, abs, &rt);
	if (r) return r;
	return pthread_cond_timedwait(cond, mutex, &rt);
}

G2M_EXPORT int pthread_mutex_clocklock(pthread_mutex_t *mutex, clockid_t clock,
				       const struct timespec *abs)
{
	struct timespec rt;
	int r = g2m_to_realtime(clock, abs, &rt);
	if (r) return r;
	return pthread_mutex_timedlock(mutex, &rt);
}

G2M_EXPORT int pthread_rwlock_clockrdlock(pthread_rwlock_t *rw, clockid_t clock,
					  const struct timespec *abs)
{
	struct timespec rt;
	int r = g2m_to_realtime(clock, abs, &rt);
	if (r) return r;
	return pthread_rwlock_timedrdlock(rw, &rt);
}

G2M_EXPORT int pthread_rwlock_clockwrlock(pthread_rwlock_t *rw, clockid_t clock,
					  const struct timespec *abs)
{
	struct timespec rt;
	int r = g2m_to_realtime(clock, abs, &rt);
	if (r) return r;
	return pthread_rwlock_timedwrlock(rw, &rt);
}

G2M_EXPORT int sem_clockwait(sem_t *sem, clockid_t clock,
			     const struct timespec *abs)
{
	struct timespec rt;
	int r = g2m_to_realtime(clock, abs, &rt);
	if (r) return r;
	return sem_timedwait(sem, &rt);
}
