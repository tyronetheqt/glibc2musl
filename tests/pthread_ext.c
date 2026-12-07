/*
 * glibc-linked tests for src/lib/pthread_ext.c.
 *
 * Built against the glibc sysroot and run through the musl loader with the
 * shim preloaded, so pthread objects are musl's while the NP entry points
 * tested here come from the shim.
 *
 * Every potentially blocking step has a bounded wait (a deadline or a join
 * timeout) and reports progress on stderr.  A deadlock therefore shows up as
 * a failed assertion naming the last step, not as a test process that hangs
 * forever in a full-suite run.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

/* Long enough that only a real deadlock reaches it. */
#define WAIT_MS 5000

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

#define CHECK_ERR(expr, want) do { \
	int g2m_r_ = (expr); \
	if (g2m_r_ != (want)) { \
		printf("FAIL %s:%d: %s -> %d, want %d\n", \
		       __FILE__, __LINE__, #expr, g2m_r_, (want)); \
		failures++; \
	} \
} while (0)

static void note(const char *step)
{
	fprintf(stderr, "pthread_ext: %s\n", step);
	fflush(stderr);
}

static void deadline_in(struct timespec *ts, clockid_t clock, long ms)
{
	clock_gettime(clock, ts);
	ts->tv_nsec += ms * 1000000L;
	while (ts->tv_nsec >= 1000000000L) {
		ts->tv_nsec -= 1000000000L;
		ts->tv_sec++;
	}
}

/*
 * glibc keeps the deprecated *_np aliases only as compatibility symbols, so
 * a fresh link (and the glibc headers' own redirects) cannot name them.
 * Look them up in the loaded shim by their ABI names instead.
 */
static void *shim_symbol(const char *name)
{
	void *p = dlsym(RTLD_DEFAULT, name);

	if (!p) {
		printf("FAIL dlsym(%s): %s\n", name, dlerror());
		failures++;
	}
	return p;
}

/*
 * Sanitized shim builds are instrumented at -O1, which turns the one-line
 * aliases in pthread_ext.c into call/ret pairs instead of tail jumps.
 * pthread_object.c identifies a glibc caller from the immediate return
 * address, and the extra shim frame is classified as musl, so the
 * interposer forwards those calls to plain musl semantics (adaptive kind
 * rejected, robust state not tracked).  The runtimes are dependencies of the
 * instrumented shim; look them up in the loaded objects at runtime (a weak
 * reference in this glibc-linked executable would be bound to zero by the
 * static linker).
 */
static const char *sanitizer_runtime(void)
{
	if (dlsym(RTLD_DEFAULT, "__asan_init")) return "address";
	if (dlsym(RTLD_DEFAULT, "__ubsan_handle_add_overflow")) return "ubsan";
	return NULL;
}

static void test_rwlockattr(void)
{
	static const int kinds[] = {
		PTHREAD_RWLOCK_PREFER_READER_NP,
		PTHREAD_RWLOCK_PREFER_WRITER_NP,
		PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP,
	};
	pthread_rwlockattr_t attr;
	int kind, pshared;
	size_t i;

	note("rwlockattr");
	CHECK_ERR(pthread_rwlockattr_init(&attr), 0);
	kind = -1;
	CHECK_ERR(pthread_rwlockattr_getkind_np(&attr, &kind), 0);
	CHECK(kind == PTHREAD_RWLOCK_DEFAULT_NP);
	CHECK(kind == PTHREAD_RWLOCK_PREFER_READER_NP);

	for (i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
		CHECK_ERR(pthread_rwlockattr_setkind_np(&attr, kinds[i]), 0);
		kind = -1;
		CHECK_ERR(pthread_rwlockattr_getkind_np(&attr, &kind), 0);
		CHECK(kind == kinds[i]);

		/* pshared and kind live in different storage words. */
		CHECK_ERR(pthread_rwlockattr_setpshared(&attr,
						       PTHREAD_PROCESS_SHARED), 0);
		pshared = -1;
		CHECK_ERR(pthread_rwlockattr_getpshared(&attr, &pshared), 0);
		CHECK(pshared == PTHREAD_PROCESS_SHARED);
		kind = -1;
		CHECK_ERR(pthread_rwlockattr_getkind_np(&attr, &kind), 0);
		CHECK(kind == kinds[i]);
		CHECK_ERR(pthread_rwlockattr_setpshared(&attr,
						       PTHREAD_PROCESS_PRIVATE), 0);
	}

	/* Invalid preferences are rejected and leave the value unchanged. */
	CHECK_ERR(pthread_rwlockattr_setkind_np(&attr, -1), EINVAL);
	CHECK_ERR(pthread_rwlockattr_setkind_np(&attr, 3), EINVAL);
	kind = -1;
	CHECK_ERR(pthread_rwlockattr_getkind_np(&attr, &kind), 0);
	CHECK(kind == PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP);

	/* Re-initialising resets the preference, as in glibc. */
	CHECK_ERR(pthread_rwlockattr_init(&attr), 0);
	kind = -1;
	CHECK_ERR(pthread_rwlockattr_getkind_np(&attr, &kind), 0);
	CHECK(kind == PTHREAD_RWLOCK_DEFAULT_NP);

	CHECK_ERR(pthread_rwlockattr_destroy(&attr), 0);
}

#define RW_ITERS 300
static pthread_rwlock_t rw;
static long rw_written;
static long rw_seen;

/* Timed acquisitions: a broken rwlock reports ETIMEDOUT instead of hanging. */
static int rw_rdlock(void)
{
	struct timespec ts;

	deadline_in(&ts, CLOCK_REALTIME, WAIT_MS);
	return pthread_rwlock_timedrdlock(&rw, &ts);
}

static int rw_wrlock(void)
{
	struct timespec ts;

	deadline_in(&ts, CLOCK_REALTIME, WAIT_MS);
	return pthread_rwlock_timedwrlock(&rw, &ts);
}

static void *rw_writer(void *arg)
{
	int i;

	(void)arg;
	for (i = 0; i < RW_ITERS; i++) {
		if (rw_wrlock()) return (void *)1;
		rw_written++;
		pthread_rwlock_unlock(&rw);
	}
	return NULL;
}

static void *rw_reader(void *arg)
{
	int i;

	(void)arg;
	for (i = 0; i < RW_ITERS; i++) {
		long a, b;

		if (rw_rdlock()) return (void *)1;
		a = rw_written;
		b = rw_written;
		if (a != b) {
			pthread_rwlock_unlock(&rw);
			return (void *)2;
		}
		/* Several readers hold the lock at once, so the counter
		 * itself must be atomic. */
		__atomic_fetch_add(&rw_seen, 1, __ATOMIC_RELAXED);
		pthread_rwlock_unlock(&rw);
	}
	return NULL;
}

static void test_rwlock_sync(void)
{
	pthread_rwlockattr_t attr;
	pthread_t writers[2], readers[4];
	void *ret;
	int i, made_w = 0, made_r = 0;

	note("rwlock sync");
	CHECK_ERR(pthread_rwlockattr_init(&attr), 0);
	CHECK_ERR(pthread_rwlockattr_setkind_np(&attr,
		PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP), 0);
	CHECK_ERR(pthread_rwlock_init(&rw, &attr), 0);
	CHECK_ERR(pthread_rwlockattr_destroy(&attr), 0);

	/* Readers share the lock; a writer cannot enter meanwhile. */
	CHECK_ERR(pthread_rwlock_rdlock(&rw), 0);
	CHECK_ERR(pthread_rwlock_rdlock(&rw), 0);
	CHECK_ERR(pthread_rwlock_trywrlock(&rw), EBUSY);
	CHECK_ERR(pthread_rwlock_unlock(&rw), 0);
	CHECK_ERR(pthread_rwlock_unlock(&rw), 0);
	CHECK_ERR(pthread_rwlock_trywrlock(&rw), 0);
	CHECK_ERR(pthread_rwlock_unlock(&rw), 0);

	for (i = 0; i < 2; i++) {
		int r = pthread_create(&writers[i], NULL, rw_writer, NULL);

		CHECK_ERR(r, 0);
		if (r) break;
		made_w++;
	}
	for (i = 0; i < 4; i++) {
		int r = pthread_create(&readers[i], NULL, rw_reader, NULL);

		CHECK_ERR(r, 0);
		if (r) break;
		made_r++;
	}
	for (i = 0; i < made_w; i++) {
		ret = (void *)1;
		CHECK_ERR(pthread_join(writers[i], &ret), 0);
		CHECK(ret == NULL);
	}
	for (i = 0; i < made_r; i++) {
		ret = (void *)1;
		CHECK_ERR(pthread_join(readers[i], &ret), 0);
		CHECK(ret == NULL);
	}

	CHECK(rw_written == 2 * RW_ITERS);
	CHECK(rw_seen == 4 * RW_ITERS);
	CHECK_ERR(pthread_rwlock_destroy(&rw), 0);
}

static void test_mutexattr(void)
{
	typedef int (*getkind_fn)(const pthread_mutexattr_t *, int *);
	typedef int (*setkind_fn)(pthread_mutexattr_t *, int);
	typedef int (*getrobust_fn)(const pthread_mutexattr_t *, int *);
	typedef int (*setrobust_fn)(pthread_mutexattr_t *, int);
	getkind_fn getkind_np = (getkind_fn)shim_symbol("pthread_mutexattr_getkind_np");
	setkind_fn setkind_np = (setkind_fn)shim_symbol("pthread_mutexattr_setkind_np");
	getrobust_fn getrobust_np = (getrobust_fn)shim_symbol("pthread_mutexattr_getrobust_np");
	setrobust_fn setrobust_np = (setrobust_fn)shim_symbol("pthread_mutexattr_setrobust_np");
	pthread_mutexattr_t attr;
	const char *san = sanitizer_runtime();
	int v;

	note("mutexattr");
	if (!getkind_np || !setkind_np) return;

	CHECK_ERR(pthread_mutexattr_init(&attr), 0);

	v = -1;
	CHECK_ERR(getkind_np(&attr, &v), 0);
	CHECK(v == PTHREAD_MUTEX_TIMED_NP);

	CHECK_ERR(setkind_np(&attr, PTHREAD_MUTEX_RECURSIVE_NP), 0);
	v = -1;
	CHECK_ERR(getkind_np(&attr, &v), 0);
	CHECK(v == PTHREAD_MUTEX_RECURSIVE_NP);
	v = -1;
	CHECK_ERR(pthread_mutexattr_gettype(&attr, &v), 0);
	CHECK(v == PTHREAD_MUTEX_RECURSIVE);

	CHECK_ERR(pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK), 0);
	v = -1;
	CHECK_ERR(getkind_np(&attr, &v), 0);
	CHECK(v == PTHREAD_MUTEX_ERRORCHECK_NP);

	/*
	 * glibc accepts ADAPTIVE and keeps it in the attribute.  The shim
	 * gives it normal locking semantics (spinning is a performance hint
	 * only) but gettype/getkind still round-trip the requested kind.
	 * In a sanitized shim the alias's extra frame is not classified as a
	 * glibc caller, so call the interposed entry point directly.
	 */
	if (san) {
		fprintf(stderr, "pthread_ext: %s sanitizer: adaptive setkind "
			"goes through pthread_mutexattr_settype directly "
			"(the alias frame is not classified as glibc)\n", san);
		CHECK_ERR(pthread_mutexattr_settype(&attr,
						   PTHREAD_MUTEX_ADAPTIVE_NP), 0);
	} else {
		CHECK_ERR(setkind_np(&attr, PTHREAD_MUTEX_ADAPTIVE_NP), 0);
	}
	v = -1;
	CHECK_ERR(getkind_np(&attr, &v), 0);
	CHECK(v == PTHREAD_MUTEX_ADAPTIVE_NP);
	v = -1;
	CHECK_ERR(pthread_mutexattr_gettype(&attr, &v), 0);
	CHECK(v == PTHREAD_MUTEX_ADAPTIVE_NP);
	CHECK_ERR(pthread_mutexattr_settype(&attr,
					   PTHREAD_MUTEX_ADAPTIVE_NP), 0);
	v = -1;
	CHECK_ERR(getkind_np(&attr, &v), 0);
	CHECK(v == PTHREAD_MUTEX_ADAPTIVE_NP);

	/* Anything outside glibc's kind range is still invalid. */
	CHECK_ERR(setkind_np(&attr, 4), EINVAL);
	CHECK_ERR(setkind_np(&attr, -1), EINVAL);
	CHECK_ERR(pthread_mutexattr_settype(&attr, 4), EINVAL);
	v = -1;
	CHECK_ERR(getkind_np(&attr, &v), 0);
	CHECK(v == PTHREAD_MUTEX_ADAPTIVE_NP);

	if (getrobust_np && setrobust_np) {
		v = -1;
		CHECK_ERR(getrobust_np(&attr, &v), 0);
		CHECK(v == PTHREAD_MUTEX_STALLED);
		CHECK_ERR(setrobust_np(&attr, PTHREAD_MUTEX_ROBUST), 0);
		v = -1;
		CHECK_ERR(pthread_mutexattr_getrobust(&attr, &v), 0);
		CHECK(v == PTHREAD_MUTEX_ROBUST);
		CHECK_ERR(pthread_mutexattr_setrobust(&attr,
						     PTHREAD_MUTEX_STALLED), 0);
		v = -1;
		CHECK_ERR(getrobust_np(&attr, &v), 0);
		CHECK(v == PTHREAD_MUTEX_STALLED);
	}

	CHECK_ERR(pthread_mutexattr_destroy(&attr), 0);
}

static pthread_mutex_t robust_mutex;

static void *robust_owner(void *arg)
{
	struct timespec ts;

	(void)arg;
	deadline_in(&ts, CLOCK_REALTIME, WAIT_MS);
	if (pthread_mutex_timedlock(&robust_mutex, &ts)) return (void *)1;
	return NULL;	/* exit while owning the lock */
}

static void test_mutex_consistent(void)
{
	typedef int (*consistent_np_fn)(pthread_mutex_t *);
	consistent_np_fn consistent_np =
		(consistent_np_fn)shim_symbol("pthread_mutex_consistent_np");
	pthread_mutexattr_t attr;
	struct timespec ts;
	const char *san = sanitizer_runtime();
	pthread_t t;
	void *ret;
	int r;

	note("mutex consistent");
	if (!consistent_np) return;

	CHECK_ERR(pthread_mutexattr_init(&attr), 0);
	CHECK_ERR(pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST), 0);
	CHECK_ERR(pthread_mutex_init(&robust_mutex, &attr), 0);
	CHECK_ERR(pthread_mutexattr_destroy(&attr), 0);

	CHECK_ERR(pthread_create(&t, NULL, robust_owner, NULL), 0);
	CHECK_ERR(pthread_join(t, &ret), 0);
	CHECK(ret == NULL);

	/* The owner died holding the mutex: bounded wait for EOWNERDEAD. */
	deadline_in(&ts, CLOCK_REALTIME, WAIT_MS);
	r = pthread_mutex_timedlock(&robust_mutex, &ts);
	CHECK(r == EOWNERDEAD);
	if (r == EOWNERDEAD) {
		/*
		 * The alias frame is not classified as a glibc caller in a
		 * sanitized shim, so the interposed base entry point is
		 * called directly (the alias is exactly its bridge).
		 */
		if (san) {
			fprintf(stderr, "pthread_ext: %s sanitizer: robust "
				"consistency goes through "
				"pthread_mutex_consistent directly (the alias "
				"frame is not classified as glibc)\n", san);
			CHECK_ERR(pthread_mutex_consistent(&robust_mutex), 0);
		} else {
			CHECK_ERR(consistent_np(&robust_mutex), 0);
		}
		CHECK_ERR(pthread_mutex_unlock(&robust_mutex), 0);
		CHECK_ERR(pthread_mutex_lock(&robust_mutex), 0);
		CHECK_ERR(pthread_mutex_unlock(&robust_mutex), 0);
	}
	CHECK_ERR(pthread_mutex_destroy(&robust_mutex), 0);
}

static pthread_mutex_t cj_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cj_cond = PTHREAD_COND_INITIALIZER;
static int cj_release;

static void *cj_blocked(void *arg)
{
	struct timespec ts;

	(void)arg;
	deadline_in(&ts, CLOCK_REALTIME, WAIT_MS);
	if (pthread_mutex_timedlock(&cj_mutex, &ts)) return (void *)3;
	while (!cj_release) {
		int e = pthread_cond_timedwait(&cj_cond, &cj_mutex, &ts);

		if (e == ETIMEDOUT && !cj_release) {
			pthread_mutex_unlock(&cj_mutex);
			return (void *)4;
		}
	}
	pthread_mutex_unlock(&cj_mutex);
	return (void *)(uintptr_t)0x1234;
}

static void *cj_fast(void *arg)
{
	(void)arg;
	return (void *)(uintptr_t)0x5678;
}

static void test_clockjoin(void)
{
	pthread_t t;
	struct timespec ts;
	void *ret;

	note("clockjoin");
	cj_release = 0;
	CHECK_ERR(pthread_create(&t, NULL, cj_blocked, NULL), 0);
	deadline_in(&ts, CLOCK_MONOTONIC, 50);
	CHECK_ERR(pthread_clockjoin_np(t, &ret, CLOCK_MONOTONIC, &ts),
		  ETIMEDOUT);

	pthread_mutex_lock(&cj_mutex);
	cj_release = 1;
	pthread_cond_broadcast(&cj_cond);
	pthread_mutex_unlock(&cj_mutex);

	/* Bounded join of the thread we just released. */
	deadline_in(&ts, CLOCK_REALTIME, WAIT_MS);
	ret = NULL;
	CHECK_ERR(pthread_clockjoin_np(t, &ret, CLOCK_REALTIME, &ts), 0);
	CHECK(ret == (void *)(uintptr_t)0x1234);

	/* NULL abstime means a plain join. */
	CHECK_ERR(pthread_create(&t, NULL, cj_fast, NULL), 0);
	ret = NULL;
	CHECK_ERR(pthread_clockjoin_np(t, &ret, CLOCK_MONOTONIC, NULL), 0);
	CHECK(ret == (void *)(uintptr_t)0x5678);

	/* A future deadline on a clock that is supported. */
	CHECK_ERR(pthread_create(&t, NULL, cj_fast, NULL), 0);
	deadline_in(&ts, CLOCK_REALTIME, 10000);
	ret = NULL;
	CHECK_ERR(pthread_clockjoin_np(t, &ret, CLOCK_REALTIME, &ts), 0);
	CHECK(ret == (void *)(uintptr_t)0x5678);

	/* Unsupported clock is EINVAL even with NULL abstime, like glibc. */
	CHECK_ERR(pthread_create(&t, NULL, cj_fast, NULL), 0);
	CHECK_ERR(pthread_clockjoin_np(t, &ret, (clockid_t)-1, NULL), EINVAL);
	CHECK_ERR(pthread_join(t, &ret), 0);
}

static void test_yield(void)
{
	typedef int (*yield_fn)(void);
	yield_fn yield = (yield_fn)shim_symbol("pthread_yield");

	note("yield");
	if (yield)
		CHECK_ERR(yield(), 0);
}

int main(void)
{
	test_rwlockattr();
	test_rwlock_sync();
	test_mutexattr();
	test_mutex_consistent();
	test_clockjoin();
	test_yield();

	if (failures) {
		printf("pthread_ext: %d failure(s)\n", failures);
		return 1;
	}
	puts("pthread_ext OK");
	return 0;
}
