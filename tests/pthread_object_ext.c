/*
 * glibc-linked checks for src/lib/pthread_object.c beyond
 * tests/pthread_object.c.
 *
 * The shim interprets glibc-layout pthread objects for callers that come
 * from a glibc-linked object.  This fixture targets the remaining
 * attribute accessors, invalid-argument branches, robust-mutex recovery,
 * condition-variable clock/shared paths, rwlock lifecycle and the
 * diagnostic tracing enabled by G2M_DEBUG.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

#define CHECK_EQ(got, want) do {						\
	long long g_ = (long long)(got), w_ = (long long)(want);		\
	if (g_ != w_) {							\
		printf("FAIL %s:%d: %s == %lld, want %lld\n",		\
		       __FILE__, __LINE__, #got, g_, w_);		\
		failures++;						\
	}								\
} while (0)

static void deadline_past(struct timespec *ts, clockid_t clock)
{
	clock_gettime(clock, ts);
	if (ts->tv_sec > 10)
		ts->tv_sec -= 10;
	else {
		ts->tv_sec = 0;
		ts->tv_nsec = 0;
	}
}

/* Debug tracing is only active when G2M_DEBUG is set before the first
 * mutex operation; this runs first in main. */
static void test_debug_trace(void)
{
	pthread_mutex_t stack_mutex;
	pthread_mutex_t rec;
	pthread_mutexattr_t a;

	CHECK_EQ(pthread_mutex_init(&stack_mutex, NULL), 0);
	CHECK_EQ(pthread_mutex_lock(&stack_mutex), 0);
	CHECK_EQ(pthread_mutex_unlock(&stack_mutex), 0);
	CHECK_EQ(pthread_mutex_destroy(&stack_mutex), 0);

	CHECK_EQ(pthread_mutexattr_init(&a), 0);
	CHECK_EQ(pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE), 0);
	CHECK_EQ(pthread_mutex_init(&rec, &a), 0);
	CHECK_EQ(pthread_mutex_lock(&rec), 0);
	CHECK_EQ(pthread_mutex_lock(&rec), 0);
	CHECK_EQ(pthread_mutex_unlock(&rec), 0);
	CHECK_EQ(pthread_mutex_unlock(&rec), 0);
	CHECK_EQ(pthread_mutex_destroy(&rec), 0);
	CHECK_EQ(pthread_mutexattr_destroy(&a), 0);
}

static void test_mutexattr(void)
{
	pthread_mutexattr_t a;
	int v;

	CHECK_EQ(pthread_mutexattr_init(&a), 0);
	CHECK_EQ(pthread_mutexattr_gettype(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_MUTEX_NORMAL);

	CHECK_EQ(pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE), 0);
	CHECK_EQ(pthread_mutexattr_gettype(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_MUTEX_RECURSIVE);
	CHECK_EQ(pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ERRORCHECK), 0);
	CHECK_EQ(pthread_mutexattr_gettype(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_MUTEX_ERRORCHECK);
	CHECK_EQ(pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ADAPTIVE_NP), 0);
	CHECK_EQ(pthread_mutexattr_gettype(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_MUTEX_ADAPTIVE_NP);
	CHECK_EQ(pthread_mutexattr_settype(&a, 99), EINVAL);
	CHECK_EQ(pthread_mutexattr_gettype(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_MUTEX_ADAPTIVE_NP);

	CHECK_EQ(pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST), 0);
	CHECK_EQ(pthread_mutexattr_getrobust(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_MUTEX_ROBUST);
	CHECK_EQ(pthread_mutexattr_setrobust(&a, 99), EINVAL);
	CHECK_EQ(pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_STALLED), 0);
	CHECK_EQ(pthread_mutexattr_getrobust(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_MUTEX_STALLED);

	CHECK_EQ(pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED), 0);
	CHECK_EQ(pthread_mutexattr_getpshared(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_PROCESS_SHARED);
	CHECK_EQ(pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_PRIVATE), 0);
	CHECK_EQ(pthread_mutexattr_getpshared(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_PROCESS_PRIVATE);

	CHECK_EQ(pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_INHERIT), 0);
	CHECK_EQ(pthread_mutexattr_getprotocol(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_PRIO_INHERIT);
	CHECK_EQ(pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_PROTECT), 0);
	CHECK_EQ(pthread_mutexattr_getprotocol(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_PRIO_PROTECT);
	CHECK_EQ(pthread_mutexattr_setprotocol(&a, 99), EINVAL);
	CHECK_EQ(pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_NONE), 0);

	CHECK_EQ(pthread_mutexattr_setprioceiling(&a, 42), 0);
	CHECK_EQ(pthread_mutexattr_getprioceiling(&a, &v), 0);
	CHECK_EQ(v, 42);
	CHECK_EQ(pthread_mutexattr_setprioceiling(&a, -1), EINVAL);
	CHECK_EQ(pthread_mutexattr_setprioceiling(&a, 0x1000), EINVAL);
	CHECK_EQ(pthread_mutexattr_destroy(&a), 0);
}

static void *robust_owner(void *arg)
{
	pthread_mutex_t *m = arg;

	if (pthread_mutex_lock(m) == 0)
		pthread_exit(NULL);
	return NULL;
}

static void test_robust(void)
{
	pthread_mutex_t m;
	pthread_mutexattr_t a;
	pthread_t t;

	CHECK_EQ(pthread_mutexattr_init(&a), 0);
	CHECK_EQ(pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST), 0);
	CHECK_EQ(pthread_mutex_init(&m, &a), 0);
	CHECK_EQ(pthread_mutexattr_destroy(&a), 0);

	/* A live owner is not "inconsistent" yet. */
	CHECK_EQ(pthread_mutex_lock(&m), 0);
	CHECK_EQ(pthread_mutex_consistent(&m), EINVAL);
	CHECK_EQ(pthread_mutex_unlock(&m), 0);

	/* The owner dies holding it: the next lock reports EOWNERDEAD. */
	CHECK_EQ(pthread_create(&t, NULL, robust_owner, &m), 0);
	CHECK_EQ(pthread_join(t, NULL), 0);
	CHECK_EQ(pthread_mutex_lock(&m), EOWNERDEAD);
	CHECK_EQ(pthread_mutex_consistent(&m), 0);
	CHECK_EQ(pthread_mutex_unlock(&m), 0);

	/* Destroy while locked is EBUSY. */
	CHECK_EQ(pthread_mutex_lock(&m), 0);
	CHECK_EQ(pthread_mutex_destroy(&m), EBUSY);
	CHECK_EQ(pthread_mutex_unlock(&m), 0);
	CHECK_EQ(pthread_mutex_destroy(&m), 0);

	/* No shadow exists for a plain mutex: consistent is EINVAL. */
	CHECK_EQ(pthread_mutex_init(&m, NULL), 0);
	CHECK_EQ(pthread_mutex_consistent(&m), EINVAL);
	CHECK_EQ(pthread_mutex_destroy(&m), 0);
}

static void test_mutex_errors(void)
{
	pthread_mutex_t m;
	pthread_mutexattr_t a;
	struct timespec past;

	CHECK_EQ(pthread_mutex_init(&m, NULL), 0);
	CHECK_EQ(pthread_mutex_lock(&m), 0);
	CHECK_EQ(pthread_mutex_destroy(&m), EBUSY);
	CHECK_EQ(pthread_mutex_unlock(&m), 0);
	CHECK_EQ(pthread_mutex_destroy(&m), 0);

	/* Timed lock against a mutex this thread already owns expires. */
	CHECK_EQ(pthread_mutex_init(&m, NULL), 0);
	CHECK_EQ(pthread_mutex_lock(&m), 0);
	deadline_past(&past, CLOCK_REALTIME);
	CHECK_EQ(pthread_mutex_timedlock(&m, &past), ETIMEDOUT);
	CHECK_EQ(pthread_mutex_unlock(&m), 0);
	CHECK_EQ(pthread_mutex_destroy(&m), 0);

	/* Error-check mutex: relock and foreign unlock are diagnosed. */
	CHECK_EQ(pthread_mutexattr_init(&a), 0);
	CHECK_EQ(pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ERRORCHECK), 0);
	CHECK_EQ(pthread_mutex_init(&m, &a), 0);
	CHECK_EQ(pthread_mutex_unlock(&m), EPERM);
	CHECK_EQ(pthread_mutex_lock(&m), 0);
	CHECK_EQ(pthread_mutex_lock(&m), EDEADLK);
	CHECK_EQ(pthread_mutex_unlock(&m), 0);
	CHECK_EQ(pthread_mutex_destroy(&m), 0);
	CHECK_EQ(pthread_mutexattr_destroy(&a), 0);

	/* Priority-ceiling accessors are not supported on this shim. */
	CHECK_EQ(pthread_mutex_init(&m, NULL), 0);
	{
		int ceiling = -1;

		CHECK_EQ(pthread_mutex_getprioceiling(&m, &ceiling), ENOTSUP);
		CHECK_EQ(pthread_mutex_setprioceiling(&m, 1, &ceiling),
			 ENOTSUP);
	}
	CHECK_EQ(pthread_mutex_destroy(&m), 0);
}

static void test_cond(void)
{
	pthread_cond_t c;
	pthread_condattr_t ca;
	pthread_mutex_t m;
	pthread_mutexattr_t ma;
	struct timespec past;
	clockid_t clock;
	int pshared;

	CHECK_EQ(pthread_condattr_init(&ca), 0);
	CHECK_EQ(pthread_condattr_getclock(&ca, &clock), 0);
	CHECK_EQ(clock, CLOCK_REALTIME);
	CHECK_EQ(pthread_condattr_setclock(&ca, CLOCK_MONOTONIC), 0);
	CHECK_EQ(pthread_condattr_getclock(&ca, &clock), 0);
	CHECK_EQ(clock, CLOCK_MONOTONIC);
	CHECK_EQ(pthread_condattr_getpshared(&ca, &pshared), 0);
	CHECK_EQ(pshared, PTHREAD_PROCESS_PRIVATE);
	CHECK_EQ(pthread_condattr_setpshared(&ca, PTHREAD_PROCESS_SHARED), 0);
	CHECK_EQ(pthread_condattr_getpshared(&ca, &pshared), 0);
	CHECK_EQ(pshared, PTHREAD_PROCESS_SHARED);
	CHECK_EQ(pthread_condattr_setpshared(&ca, PTHREAD_PROCESS_PRIVATE), 0);

	CHECK_EQ(pthread_cond_init(&c, &ca), 0);
	CHECK_EQ(pthread_condattr_destroy(&ca), 0);
	CHECK_EQ(pthread_mutex_init(&m, NULL), 0);
	CHECK_EQ(pthread_mutex_lock(&m), 0);
	deadline_past(&past, CLOCK_MONOTONIC);
	CHECK_EQ(pthread_cond_clockwait(&c, &m, CLOCK_MONOTONIC, &past),
		 ETIMEDOUT);
	CHECK_EQ(pthread_cond_clockwait(&c, &m, CLOCK_PROCESS_CPUTIME_ID,
					&past), EINVAL);
	deadline_past(&past, CLOCK_MONOTONIC);
	CHECK_EQ(pthread_cond_timedwait(&c, &m, &past), ETIMEDOUT);
	CHECK_EQ(pthread_mutex_unlock(&m), 0);
	CHECK_EQ(pthread_mutex_destroy(&m), 0);
	CHECK_EQ(pthread_cond_destroy(&c), 0);

	/* A shared cond paired with a shadowed (robust) mutex is refused. */
	CHECK_EQ(pthread_condattr_init(&ca), 0);
	CHECK_EQ(pthread_condattr_setpshared(&ca, PTHREAD_PROCESS_SHARED), 0);
	CHECK_EQ(pthread_cond_init(&c, &ca), 0);
	CHECK_EQ(pthread_condattr_destroy(&ca), 0);
	CHECK_EQ(pthread_mutexattr_init(&ma), 0);
	CHECK_EQ(pthread_mutexattr_setrobust(&ma, PTHREAD_MUTEX_ROBUST), 0);
	CHECK_EQ(pthread_mutex_init(&m, &ma), 0);
	CHECK_EQ(pthread_mutexattr_destroy(&ma), 0);
	CHECK_EQ(pthread_mutex_lock(&m), 0);
	CHECK_EQ(pthread_cond_wait(&c, &m), ENOTSUP);
	CHECK_EQ(pthread_mutex_unlock(&m), 0);
	CHECK_EQ(pthread_mutex_destroy(&m), 0);
	CHECK_EQ(pthread_cond_destroy(&c), 0);
}

typedef int (*rw_init_fn)(pthread_rwlock_t *, const pthread_rwlockattr_t *);
typedef int (*rw_destroy_fn)(pthread_rwlock_t *);
typedef int (*rw_lock_fn)(pthread_rwlock_t *);
typedef int (*rw_trylock_fn)(pthread_rwlock_t *);
typedef int (*rw_unlock_fn)(pthread_rwlock_t *);

static void test_rwlock(void)
{
	union { void *obj; rw_init_fn fn; } init_u;
	union { void *obj; rw_destroy_fn fn; } destroy_u;
	union { void *obj; rw_lock_fn fn; } rdlock_u, wrlock_u, unlock_u;
	union { void *obj; rw_trylock_fn fn; } tryrdlock_u, trywrlock_u;
	pthread_rwlock_t rw;
	pthread_rwlockattr_t ra;
	int kind, pshared;

	init_u.obj = dlsym(RTLD_DEFAULT, "__pthread_rwlock_init");
	destroy_u.obj = dlsym(RTLD_DEFAULT, "__pthread_rwlock_destroy");
	rdlock_u.obj = dlsym(RTLD_DEFAULT, "__pthread_rwlock_rdlock");
	wrlock_u.obj = dlsym(RTLD_DEFAULT, "__pthread_rwlock_wrlock");
	tryrdlock_u.obj = dlsym(RTLD_DEFAULT, "__pthread_rwlock_tryrdlock");
	trywrlock_u.obj = dlsym(RTLD_DEFAULT, "__pthread_rwlock_trywrlock");
	unlock_u.obj = dlsym(RTLD_DEFAULT, "__pthread_rwlock_unlock");
	if (!init_u.fn || !destroy_u.fn || !rdlock_u.fn || !wrlock_u.fn
	    || !tryrdlock_u.fn || !trywrlock_u.fn || !unlock_u.fn) {
		printf("SKIP __pthread_rwlock_* not exported\n");
		return;
	}

	/* Glibc-layout rwlock attribute: [lockkind, pshared].  The public
	 * accessors in this runtime may be musl's, so the words are written
	 * directly. */
	{
		int shared[2] = { PTHREAD_RWLOCK_PREFER_READER_NP,
				  PTHREAD_PROCESS_SHARED };

		memcpy(&ra, shared, sizeof shared);
	}
	/* A shared rwlock is used directly instead of being shadowed. */
	memset(&rw, 0, sizeof rw);
	CHECK_EQ(init_u.fn(&rw, &ra), 0);
	CHECK_EQ(rdlock_u.fn(&rw), 0);
	CHECK_EQ(trywrlock_u.fn(&rw), EBUSY);
	CHECK_EQ(unlock_u.fn(&rw), 0);
	CHECK_EQ(destroy_u.fn(&rw), 0);
	/* An out-of-range kind is rejected by the init entry point. */
	{
		int bad[2] = { 99, PTHREAD_PROCESS_PRIVATE };

		memcpy(&ra, bad, sizeof bad);
		memset(&rw, 0, sizeof rw);
		CHECK_EQ(init_u.fn(&rw, &ra), EINVAL);
	}
	/* So is an out-of-range pshared word. */
	{
		int bad[2] = { PTHREAD_RWLOCK_PREFER_READER_NP, 2 };

		memcpy(&ra, bad, sizeof bad);
		memset(&rw, 0, sizeof rw);
		CHECK_EQ(init_u.fn(&rw, &ra), EINVAL);
	}

	/*
	 * setkind_np and setpshared share the glibc attribute layout with
	 * init: kind in word 0, pshared in word 1.  Setting either must be
	 * visible to init and must not disturb the other.
	 */
	CHECK_EQ(pthread_rwlockattr_init(&ra), 0);
	CHECK_EQ(pthread_rwlockattr_setkind_np(&ra,
			PTHREAD_RWLOCK_PREFER_WRITER_NP), 0);
	CHECK_EQ(pthread_rwlockattr_getkind_np(&ra, &kind), 0);
	CHECK_EQ(kind, PTHREAD_RWLOCK_PREFER_WRITER_NP);
	memset(&rw, 0, sizeof rw);
	CHECK_EQ(init_u.fn(&rw, &ra), 0);
	CHECK_EQ(wrlock_u.fn(&rw), 0);
	CHECK_EQ(tryrdlock_u.fn(&rw), EBUSY);
	CHECK_EQ(unlock_u.fn(&rw), 0);
	CHECK_EQ(destroy_u.fn(&rw), 0);

	CHECK_EQ(pthread_rwlockattr_setpshared(&ra,
					       PTHREAD_PROCESS_SHARED), 0);
	CHECK_EQ(pthread_rwlockattr_getpshared(&ra, &pshared), 0);
	CHECK_EQ(pshared, PTHREAD_PROCESS_SHARED);
	CHECK_EQ(pthread_rwlockattr_getkind_np(&ra, &kind), 0);
	CHECK_EQ(kind, PTHREAD_RWLOCK_PREFER_WRITER_NP);
	memset(&rw, 0, sizeof rw);
	CHECK_EQ(init_u.fn(&rw, &ra), 0);
	CHECK_EQ(rdlock_u.fn(&rw), 0);
	CHECK_EQ(unlock_u.fn(&rw), 0);
	CHECK_EQ(destroy_u.fn(&rw), 0);
	CHECK_EQ(pthread_rwlockattr_destroy(&ra), 0);

	CHECK_EQ(init_u.fn(&rw, NULL), 0);
	CHECK_EQ(rdlock_u.fn(&rw), 0);
	CHECK_EQ(rdlock_u.fn(&rw), 0);
	CHECK_EQ(trywrlock_u.fn(&rw), EBUSY);
	CHECK_EQ(unlock_u.fn(&rw), 0);
	CHECK_EQ(unlock_u.fn(&rw), 0);

	CHECK_EQ(wrlock_u.fn(&rw), 0);
	CHECK_EQ(tryrdlock_u.fn(&rw), EBUSY);
	CHECK_EQ(trywrlock_u.fn(&rw), EBUSY);
	CHECK_EQ(destroy_u.fn(&rw), EBUSY);
	/* Re-initialising a locked rwlock is EBUSY too. */
	CHECK_EQ(init_u.fn(&rw, NULL), EBUSY);
	CHECK_EQ(unlock_u.fn(&rw), 0);
	CHECK_EQ(destroy_u.fn(&rw), 0);

	/* The slot is a tombstone now; re-initialising reuses it. */
	CHECK_EQ(init_u.fn(&rw, NULL), 0);
	CHECK_EQ(tryrdlock_u.fn(&rw), 0);
	CHECK_EQ(unlock_u.fn(&rw), 0);
	CHECK_EQ(destroy_u.fn(&rw), 0);

	/* A foreign object with glibc state is refused, not adopted. */
	memset(&rw, 0, sizeof rw);
	{
		int readers = 1;

		memcpy(&rw, &readers, sizeof readers);
	}
	CHECK_EQ(rdlock_u.fn(&rw), EINVAL);
	CHECK_EQ(destroy_u.fn(&rw), EBUSY);
}

static void *attr_entry(void *arg)
{
	(void)arg;
	return (void *)0x42;
}

static void test_attr(void)
{
	pthread_attr_t a;
	struct sched_param sp;
	size_t size;
	void *addr, *stackaddr, *newaddr;
	int v;
	void *ret;

	CHECK_EQ(pthread_attr_init(&a), 0);

	CHECK_EQ(pthread_attr_getdetachstate(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_CREATE_JOINABLE);
	CHECK_EQ(pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED), 0);
	CHECK_EQ(pthread_attr_getdetachstate(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_CREATE_DETACHED);
	CHECK_EQ(pthread_attr_setdetachstate(&a, 7), EINVAL);
	CHECK_EQ(pthread_attr_setdetachstate(&a, PTHREAD_CREATE_JOINABLE), 0);

	CHECK_EQ(pthread_attr_getguardsize(&a, &size), 0);
	CHECK_EQ(size, (size_t)sysconf(_SC_PAGESIZE));
	CHECK_EQ(pthread_attr_setguardsize(&a, 32768), 0);
	CHECK_EQ(pthread_attr_getguardsize(&a, &size), 0);
	CHECK_EQ(size, 32768);

	memset(&sp, 0, sizeof sp);
	CHECK_EQ(pthread_attr_getschedparam(&a, &sp), 0);
	CHECK_EQ(sp.sched_priority, 0);
	sp.sched_priority = 1;
	CHECK_EQ(pthread_attr_setschedparam(&a, &sp), EINVAL);
	sp.sched_priority = 0;
	CHECK_EQ(pthread_attr_setschedparam(&a, &sp), 0);

	CHECK_EQ(pthread_attr_getschedpolicy(&a, &v), 0);
	CHECK_EQ(v, SCHED_OTHER);
	CHECK_EQ(pthread_attr_setschedpolicy(&a, SCHED_FIFO), 0);
	CHECK_EQ(pthread_attr_getschedpolicy(&a, &v), 0);
	CHECK_EQ(v, SCHED_FIFO);
	sp.sched_priority = 1;
	CHECK_EQ(pthread_attr_setschedparam(&a, &sp), 0);
	CHECK_EQ(pthread_attr_setschedpolicy(&a, 99), EINVAL);
	CHECK_EQ(pthread_attr_setschedpolicy(&a, SCHED_OTHER), 0);

	CHECK_EQ(pthread_attr_getinheritsched(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_INHERIT_SCHED);
	CHECK_EQ(pthread_attr_setinheritsched(&a, PTHREAD_EXPLICIT_SCHED), 0);
	CHECK_EQ(pthread_attr_getinheritsched(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_EXPLICIT_SCHED);
	CHECK_EQ(pthread_attr_setinheritsched(&a, 9), EINVAL);

	CHECK_EQ(pthread_attr_getscope(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_SCOPE_SYSTEM);
	CHECK_EQ(pthread_attr_setscope(&a, PTHREAD_SCOPE_PROCESS), ENOTSUP);
	CHECK_EQ(pthread_attr_setscope(&a, 7), EINVAL);

	CHECK_EQ(pthread_attr_getstacksize(&a, &size), 0);
	CHECK(size >= 128 * 1024);
	CHECK_EQ(pthread_attr_setstacksize(&a, 1024), EINVAL);
	CHECK_EQ(pthread_attr_setstacksize(&a, 256 * 1024), 0);
	CHECK_EQ(pthread_attr_getstacksize(&a, &size), 0);
	CHECK_EQ(size, 256 * 1024);

	/* No stack attached yet: glibc still reports the configured size
	 * (with an addr derived from a NULL stack top), so only size is
	 * asserted. */
	addr = (void *)(uintptr_t)1;
	size = 1;
	CHECK_EQ(pthread_attr_getstack(&a, &addr, &size), 0);
	CHECK_EQ(size, 256 * 1024);

	/* A supplied stack round-trips through getstack and getstackaddr. */
	{
		size_t stacksize = 256 * 1024;
		void *map = mmap(NULL, stacksize, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		CHECK(map != MAP_FAILED);
		if (map != MAP_FAILED) {
			CHECK_EQ(pthread_attr_setstack(&a, map, stacksize), 0);
			addr = NULL;
			size = 0;
			CHECK_EQ(pthread_attr_getstack(&a, &addr, &size), 0);
			CHECK_EQ(addr, map);
			CHECK_EQ(size, stacksize);
			CHECK_EQ(pthread_attr_getstackaddr(&a, &stackaddr), 0);
			CHECK_EQ(stackaddr, map);
			/* Keep the whole [addr, addr + stacksize) region
			 * inside the mapping: setstackaddr takes the base in
			 * this runtime, so map + 4096 would put the top past
			 * the mmap and pthread_create would write there. */
			newaddr = map;
			CHECK_EQ(pthread_attr_setstackaddr(&a, newaddr), 0);
			CHECK_EQ(pthread_attr_getstack(&a, &addr, &size), 0);
			CHECK_EQ(addr, newaddr);
			CHECK_EQ(size, stacksize);

			/* Priority 1 is still stored from the FIFO section
			 * while the policy is SCHED_OTHER: creating with
			 * that inconsistent attribute must fail. */
			CHECK_EQ(pthread_attr_setdetachstate(
					 &a, PTHREAD_CREATE_JOINABLE), 0);
			{
				pthread_t t;
				int rc;

				memset(&sp, 0, sizeof sp);
				sp.sched_priority = 1;
				rc = pthread_create(&t, &a, attr_entry,
						    NULL);
				CHECK_EQ(rc, EINVAL);
				sp.sched_priority = 0;
				CHECK_EQ(pthread_attr_setschedparam(&a, &sp),
					 0);
				rc = pthread_create(&t, &a, attr_entry,
						    NULL);
				CHECK_EQ(rc, 0);
				if (rc == 0) {
					CHECK_EQ(pthread_join(t, &ret), 0);
					CHECK_EQ((uintptr_t)ret, 0x42);
				}
			}
			munmap(map, stacksize);
		}
	}
	CHECK_EQ(pthread_attr_setstack(&a, (void *)(uintptr_t)4096, 1024),
		 EINVAL);
	CHECK_EQ(pthread_attr_destroy(&a), 0);
}

static void test_attr_default(void)
{
	pthread_attr_t a;
	size_t size;
	void *addr;
	int v;

	CHECK_EQ(pthread_getattr_default_np(&a), 0);
	CHECK_EQ(pthread_attr_getstacksize(&a, &size), 0);
	CHECK(size >= 128 * 1024);

	/* Unsupported fields are refused. */
	{
		pthread_attr_t bad;
		static char stack[256 * 1024] __attribute__((aligned(4096)));

		CHECK_EQ(pthread_attr_init(&bad), 0);
		CHECK_EQ(pthread_attr_setstack(&bad, stack, sizeof stack), 0);
		CHECK_EQ(pthread_setattr_default_np(&bad), ENOTSUP);
		CHECK_EQ(pthread_attr_destroy(&bad), 0);

		CHECK_EQ(pthread_attr_init(&bad), 0);
		CHECK_EQ(pthread_attr_setinheritsched(
				 &bad, PTHREAD_EXPLICIT_SCHED), 0);
		CHECK_EQ(pthread_setattr_default_np(&bad), ENOTSUP);
		CHECK_EQ(pthread_attr_destroy(&bad), 0);

		CHECK_EQ(pthread_attr_init(&bad), 0);
		CHECK_EQ(pthread_attr_setschedpolicy(&bad, SCHED_FIFO), 0);
		CHECK_EQ(pthread_setattr_default_np(&bad), ENOTSUP);
		CHECK_EQ(pthread_attr_destroy(&bad), 0);
	}

	/* A supported attribute updates the default and can be restored. */
	{
		pthread_attr_t saved;

		CHECK_EQ(pthread_getattr_default_np(&saved), 0);
		CHECK_EQ(pthread_attr_setstacksize(&a, 256 * 1024), 0);
		CHECK_EQ(pthread_setattr_default_np(&a), 0);
		CHECK_EQ(pthread_getattr_default_np(&a), 0);
		CHECK_EQ(pthread_attr_getstacksize(&a, &size), 0);
		/* The getter reports the size pthread_create(NULL) uses
		 * (the RLIMIT_STACK-derived default), not what was stored. */
		CHECK(size >= 128 * 1024 && size <= 32 * 1024 * 1024);
		CHECK_EQ(pthread_setattr_default_np(&saved), 0);
		CHECK_EQ(pthread_attr_destroy(&saved), 0);
	}
	CHECK_EQ(pthread_attr_destroy(&a), 0);

	/* getattr_np on the running thread reports a real stack. */
	CHECK_EQ(pthread_getattr_np(pthread_self(), &a), 0);
	addr = NULL;
	size = 0;
	CHECK_EQ(pthread_attr_getstack(&a, &addr, &size), 0);
	CHECK(addr != NULL);
	CHECK(size > 0);
	CHECK_EQ(pthread_attr_getdetachstate(&a, &v), 0);
	CHECK_EQ(v, PTHREAD_CREATE_JOINABLE);
	CHECK_EQ(pthread_attr_destroy(&a), 0);
}

static void test_create_attr_errors(void)
{
	pthread_attr_t a;
	pthread_t t;
	int rc;

	/* A non-NULL extension cannot be applied.  glibc's struct
	 * pthread_attr keeps it at offset 40 on x86-64 but 24 on i386. */
	CHECK_EQ(pthread_attr_init(&a), 0);
	{
		void *extension = (void *)(uintptr_t)1;
#if __WORDSIZE == 64
		memcpy((char *)&a + 40, &extension, sizeof extension);
#else
		memcpy((char *)&a + 24, &extension, sizeof extension);
#endif
	}
	rc = pthread_create(&t, &a, attr_entry, NULL);
	CHECK_EQ(rc, ENOTSUP);
	CHECK_EQ(pthread_attr_destroy(&a), 0);

	/* STACKADDR flag with a NULL stack address is invalid. */
	CHECK_EQ(pthread_attr_init(&a), 0);
	{
		int flags = 0x0008; /* ATTR_FLAG_STACKADDR */

		memcpy((char *)&a + 8, &flags, sizeof flags);
	}
	rc = pthread_create(&t, &a, attr_entry, NULL);
	CHECK_EQ(rc, EINVAL);
	CHECK_EQ(pthread_attr_destroy(&a), 0);

	/* A real attribute with an explicit stack size still creates. */
	CHECK_EQ(pthread_attr_init(&a), 0);
	CHECK_EQ(pthread_attr_setstacksize(&a, 256 * 1024), 0);
	rc = pthread_create(&t, &a, attr_entry, NULL);
	CHECK_EQ(rc, 0);
	if (rc == 0)
		CHECK_EQ(pthread_join(t, NULL), 0);
	CHECK_EQ(pthread_attr_destroy(&a), 0);
}

/* The glibc stack-size default follows RLIMIT_STACK, clamped to
 * [128 KiB, 32 MiB]. */
static void test_stacksize_limits(void)
{
	struct rlimit old, rl;
	pthread_attr_t a;
	size_t size;

	CHECK_EQ(getrlimit(RLIMIT_STACK, &old), 0);
	CHECK_EQ(pthread_attr_init(&a), 0);

	rl.rlim_cur = 64 * 1024;
	rl.rlim_max = old.rlim_max;
	if (setrlimit(RLIMIT_STACK, &rl) == 0) {
		CHECK_EQ(pthread_attr_getstacksize(&a, &size), 0);
		CHECK_EQ(size, 128 * 1024);
	}

	rl.rlim_cur = 64 * 1024 * 1024;
	if (setrlimit(RLIMIT_STACK, &rl) == 0) {
		CHECK_EQ(pthread_attr_getstacksize(&a, &size), 0);
		CHECK_EQ(size, 32 * 1024 * 1024);
	}

	rl.rlim_cur = RLIM_INFINITY;
	if (setrlimit(RLIMIT_STACK, &rl) == 0) {
		CHECK_EQ(pthread_attr_getstacksize(&a, &size), 0);
		CHECK_EQ(size, 8 * 1024 * 1024);
	}

	CHECK_EQ(setrlimit(RLIMIT_STACK, &old), 0);
	CHECK_EQ(pthread_attr_destroy(&a), 0);
}

int main(void)
{
	/* Enable the diagnostic trace before the first mutex operation. */
	setenv("G2M_DEBUG", "1", 1);

	test_debug_trace();
	test_mutexattr();
	test_robust();
	test_mutex_errors();
	test_cond();
	test_rwlock();
	test_attr();
	test_attr_default();
	test_create_attr_errors();
	test_stacksize_limits();

	if (failures != 0) {
		printf("pthread_object_ext: %d failure(s)\n", failures);
		return 1;
	}
	printf("pthread_object_ext: all checks passed\n");
	return 0;
}
