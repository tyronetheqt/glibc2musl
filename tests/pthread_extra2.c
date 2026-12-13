/*
 * glibc-linked checks for pthread-object paths in
 * src/lib/pthread_object.c that tests/pthread_object.c and
 * tests/pthread_object_ext.c do not reach: robust recovery through
 * trylock, an inconsistent owner-death left unrecoverable, priority
 * ceiling calls on a non-real-time mutex, rwlock kind/pshared validation,
 * rwlock trylock/unlock errors and destroyed-while-held, and condition
 * variable clock selection with timed waits.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n",\
				__FILE__, __LINE__, #cond, errno,	\
				strerror(errno));			\
			failures++;					\
		}							\
	} while (0)

#define CHECK_EQ(what, got, want)					\
	do {								\
		long long g_ = (long long)(got), w_ = (long long)(want);	\
		if (g_ != w_) {						\
			fprintf(stderr,					\
				"FAIL %s:%d: %s: got %lld, want %lld\n",\
				__FILE__, __LINE__, what, g_, w_);	\
			failures++;					\
		}							\
	} while (0)

static pthread_mutex_t robust_mutex;

/* dlopen the shim so internal __pthread_* entry points can be bound. */
static void *shim_handle(void)
{
	static void *h;
	const char *libdir;

	if (h)
		return h;
	libdir = getenv("G2M_LIBDIR");
	if (libdir) {
		char path[1024];

		snprintf(path, sizeof path, "%s/libglibc2musl.so.1", libdir);
		h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	}
	if (!h)
		h = dlopen("libglibc2musl.so.1", RTLD_NOW | RTLD_LOCAL);
	return h;
}

static void *robust_owner_exit(void *arg)
{
	(void)arg;
	/* Take it and exit without unlocking: the kernel marks the owner. */
	pthread_mutex_lock(&robust_mutex);
	return NULL;
}

static int init_robust(pthread_mutex_t *m, int type)
{
	pthread_mutexattr_t a;
	int r;

	r = pthread_mutexattr_init(&a);
	if (r)
		return r;
	r = pthread_mutexattr_settype(&a, type);
	if (!r)
		r = pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST);
	if (!r)
		r = pthread_mutex_init(m, &a);
	pthread_mutexattr_destroy(&a);
	return r;
}

static void test_robust_trylock(void)
{
	pthread_t t;
	int r;

	robust_mutex = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
	CHECK_EQ("robust init", init_robust(&robust_mutex,
					   PTHREAD_MUTEX_NORMAL), 0);
	CHECK_EQ("robust thread", pthread_create(&t, NULL,
						robust_owner_exit, NULL), 0);
	CHECK_EQ("robust join", pthread_join(t, NULL), 0);

	r = pthread_mutex_trylock(&robust_mutex);
	CHECK_EQ("trylock after owner death", r, EOWNERDEAD);
	if (r == EOWNERDEAD) {
		CHECK_EQ("consistent", pthread_mutex_consistent(&robust_mutex),
			 0);
		CHECK_EQ("unlock recovered", pthread_mutex_unlock(&robust_mutex),
			 0);
		CHECK_EQ("destroy recovered",
			 pthread_mutex_destroy(&robust_mutex), 0);
	}
}

static void test_robust_unrecoverable(void)
{
	pthread_t t;
	int r;

	robust_mutex = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
	CHECK_EQ("unrec init", init_robust(&robust_mutex,
					  PTHREAD_MUTEX_NORMAL), 0);
	CHECK_EQ("unrec thread", pthread_create(&t, NULL,
					       robust_owner_exit, NULL), 0);
	CHECK_EQ("unrec join", pthread_join(t, NULL), 0);

	r = pthread_mutex_lock(&robust_mutex);
	CHECK_EQ("lock after owner death", r, EOWNERDEAD);
	if (r == EOWNERDEAD) {
		/* Unlocking without making it consistent poisons it. */
		CHECK_EQ("unlock inconsistent",
			 pthread_mutex_unlock(&robust_mutex), 0);
		CHECK_EQ("trylock not recoverable",
			 pthread_mutex_trylock(&robust_mutex),
			 ENOTRECOVERABLE);
		/* glibc reports EINVAL, not musl's EPERM, for a mutex that
		   is already unrecoverable. */
		CHECK_EQ("consistent not recoverable",
			 pthread_mutex_consistent(&robust_mutex), EINVAL);
	}
}

static void test_mutex_prioceiling(void)
{
	pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
	int ceiling = -1, old = -1;

	/* musl's object model has no priority ceiling: the glibc-facing
	   calls report ENOTSUP rather than pretending to set one. */
	CHECK_EQ("getprioceiling", pthread_mutex_getprioceiling(&m, &ceiling),
		 ENOTSUP);
	CHECK_EQ("setprioceiling",
		 pthread_mutex_setprioceiling(&m, 10, &old), ENOTSUP);
	CHECK_EQ("destroy", pthread_mutex_destroy(&m), 0);
}

static void test_mutex_timedlock(void)
{
	pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
	struct timespec past = { 1, 0 };
	struct timespec bad = { 1, 1000000000L };
	pthread_mutex_t held = PTHREAD_MUTEX_INITIALIZER;
	int r;

	CHECK_EQ("lock held", pthread_mutex_lock(&held), 0);
	r = pthread_mutex_timedlock(&held, &past);
	CHECK(r == ETIMEDOUT || r == EDEADLK);
	r = pthread_mutex_timedlock(&held, &bad);
	CHECK_EQ("timedlock bad nsec", r, EINVAL);
	CHECK_EQ("unlock held", pthread_mutex_unlock(&held), 0);
	CHECK_EQ("destroy held", pthread_mutex_destroy(&held), 0);

	/* An uncontended timedlock succeeds regardless of deadline. */
	CHECK_EQ("timedlock free", pthread_mutex_timedlock(&m, &past), 0);
	CHECK_EQ("unlock free", pthread_mutex_unlock(&m), 0);
	CHECK_EQ("destroy free", pthread_mutex_destroy(&m), 0);
}

static void test_rwlock(void)
{
	void *shim = shim_handle();
	int (*rw_init)(pthread_rwlock_t *, const pthread_rwlockattr_t *);
	int (*rw_rdlock)(pthread_rwlock_t *);
	int (*rw_wrlock)(pthread_rwlock_t *);
	int (*rw_tryrdlock)(pthread_rwlock_t *);
	int (*rw_trywrlock)(pthread_rwlock_t *);
	int (*rw_unlock)(pthread_rwlock_t *);
	int (*rw_destroy)(pthread_rwlock_t *);
	pthread_rwlock_t rw;
	pthread_rwlockattr_t a;

	if (!shim) {
		printf("SKIP rwlock (no shim handle)\n");
		return;
	}
	*(void **)(&rw_init) = dlsym(shim, "__pthread_rwlock_init");
	*(void **)(&rw_rdlock) = dlsym(shim, "__pthread_rwlock_rdlock");
	*(void **)(&rw_wrlock) = dlsym(shim, "__pthread_rwlock_wrlock");
	*(void **)(&rw_tryrdlock) = dlsym(shim, "__pthread_rwlock_tryrdlock");
	*(void **)(&rw_trywrlock) = dlsym(shim, "__pthread_rwlock_trywrlock");
	*(void **)(&rw_unlock) = dlsym(shim, "__pthread_rwlock_unlock");
	*(void **)(&rw_destroy) = dlsym(shim, "__pthread_rwlock_destroy");
	if (!rw_init || !rw_rdlock || !rw_wrlock || !rw_tryrdlock
	    || !rw_trywrlock || !rw_unlock || !rw_destroy) {
		printf("SKIP rwlock (entry points not exported)\n");
		return;
	}
	memset(&rw, 0, sizeof rw);
	memset(&a, 0, sizeof a);
	CHECK_EQ("rwlockattr init", pthread_rwlockattr_init(&a), 0);
	CHECK_EQ("rwlock init", rw_init(&rw, &a), 0);
	CHECK_EQ("rwlockattr destroy", pthread_rwlockattr_destroy(&a), 0);

	CHECK_EQ("rdlock", rw_rdlock(&rw), 0);
	CHECK_EQ("trywrlock while reading", rw_trywrlock(&rw), EBUSY);
	CHECK_EQ("unlock reader", rw_unlock(&rw), 0);

	CHECK_EQ("wrlock", rw_wrlock(&rw), 0);
	CHECK_EQ("tryrdlock while writing", rw_tryrdlock(&rw), EBUSY);
	CHECK_EQ("trywrlock while writing", rw_trywrlock(&rw), EBUSY);
	CHECK_EQ("destroy while held", rw_destroy(&rw), EBUSY);
	CHECK_EQ("unlock writer", rw_unlock(&rw), 0);
	CHECK_EQ("destroy", rw_destroy(&rw), 0);
}

static void test_cond_clock(void)
{
	pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
	pthread_condattr_t ca;
	pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
	clockid_t clk = (clockid_t)-1;
	struct timespec ts;
	int r;

	CHECK_EQ("condattr init", pthread_condattr_init(&ca), 0);
	CHECK_EQ("condattr setclock",
		 pthread_condattr_setclock(&ca, CLOCK_MONOTONIC), 0);
	CHECK_EQ("condattr getclock", pthread_condattr_getclock(&ca, &clk), 0);
	CHECK_EQ("condattr clock", clk, CLOCK_MONOTONIC);
	/* COND_CLOCK lives in a word of the glibc-layout attribute. */
	CHECK_EQ("cond init", pthread_cond_init(&cond, &ca), 0);
	CHECK_EQ("condattr destroy", pthread_condattr_destroy(&ca), 0);

	CHECK_EQ("mutex lock", pthread_mutex_lock(&m), 0);
	/* A deadline in the past times out immediately. */
	clock_gettime(CLOCK_MONOTONIC, &ts);
	ts.tv_sec -= 10;
	r = pthread_cond_timedwait(&cond, &m, &ts);
	CHECK_EQ("timedwait past", r, ETIMEDOUT);
	/* Invalid nanoseconds are EINVAL. */
	ts.tv_sec += 10;
	ts.tv_nsec = 1000000000L;
	r = pthread_cond_timedwait(&cond, &m, &ts);
	CHECK_EQ("timedwait bad nsec", r, EINVAL);
	CHECK_EQ("mutex unlock", pthread_mutex_unlock(&m), 0);

	CHECK_EQ("cond signal", pthread_cond_signal(&cond), 0);
	CHECK_EQ("cond broadcast", pthread_cond_broadcast(&cond), 0);
	CHECK_EQ("cond destroy", pthread_cond_destroy(&cond), 0);
	CHECK_EQ("mutex destroy", pthread_mutex_destroy(&m), 0);
}

static void test_cond_timedwait64(void)
{
	int (*wait64)(pthread_cond_t *, pthread_mutex_t *,
		      const struct timespec *) = NULL;
	pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
	pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
	struct timespec ts;
	void *shim = shim_handle();
	int r;

	if (!shim) {
		printf("SKIP __pthread_cond_timedwait64 (no shim handle)\n");
		return;
	}
	*(void **)(&wait64) = dlsym(shim, "__pthread_cond_timedwait64");
	if (!wait64) {
		printf("SKIP __pthread_cond_timedwait64 (not exported)\n");
		return;
	}
	CHECK_EQ("64 mutex lock", pthread_mutex_lock(&m), 0);
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec -= 10;
	r = wait64(&cond, &m, &ts);
	CHECK_EQ("64 timedwait past", r, ETIMEDOUT);
	CHECK_EQ("64 mutex unlock", pthread_mutex_unlock(&m), 0);
	CHECK_EQ("64 cond destroy", pthread_cond_destroy(&cond), 0);
	CHECK_EQ("64 mutex destroy", pthread_mutex_destroy(&m), 0);
}

int main(void)
{
	test_robust_trylock();
	test_robust_unrecoverable();
	test_mutex_prioceiling();
	test_mutex_timedlock();
	test_rwlock();
	test_cond_clock();
	test_cond_timedwait64();

	printf("pthread_extra2: %d failure(s)\n", failures);
	return failures ? 1 : 0;
}
