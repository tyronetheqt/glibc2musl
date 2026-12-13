/*
 * Tests for the glibc-layout pthread mutex interpreter in
 * src/lib/pthread_object.c.
 *
 * This is a glibc-linked binary (built by scripts/build-glibc-test.sh) run
 * through the musl loader stub with the shim preloaded, so every
 * pthread_mutex_* call here is a glibc caller and uses the shadow mutexes.
 * The decisive case is the static PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP:
 * musl would read it as a normal mutex and self-deadlock on the second lock.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n", \
				__FILE__, __LINE__, #cond, errno, \
				strerror(errno)); \
			failures++; \
		} \
	} while (0)

static void on_alarm(int sig)
{
	(void)sig;
	_exit(3); /* a deadlock must fail the suite, not hang it */
}

static void note(const char *what)
{
	fprintf(stderr, "pthread_object: %s\n", what);
}

static void sleep_ms(long ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

	nanosleep(&ts, NULL);
}


static pthread_mutex_t recursive_static = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
static pthread_mutex_t errorcheck_static = PTHREAD_ERRORCHECK_MUTEX_INITIALIZER_NP;
static pthread_mutex_t normal_static = PTHREAD_MUTEX_INITIALIZER;

/* glibc's view of pthread_mutex_t for the fields this bridge reads.
 * __kind sits at 16 on x86-64 but at 12 on i386 (struct_mutex.h). */
struct glibc_mutex_view {
	int lock;
	unsigned int count;
	int owner;
#if __WORDSIZE == 64
	unsigned int nusers;
	int kind;
#else
	int kind;
	unsigned int nusers;
#endif
};

static void test_recursive_static(void)
{
	note("test_recursive_static");
	int i;

	/* The whole point: two locks from one thread must succeed. */
	CHECK(pthread_mutex_lock(&recursive_static) == 0);
	CHECK(pthread_mutex_lock(&recursive_static) == 0);
	CHECK(pthread_mutex_unlock(&recursive_static) == 0);
	CHECK(pthread_mutex_unlock(&recursive_static) == 0);

	for (i = 0; i < 8; i++)
		CHECK(pthread_mutex_lock(&recursive_static) == 0);
	for (i = 0; i < 8; i++)
		CHECK(pthread_mutex_unlock(&recursive_static) == 0);

	CHECK(pthread_mutex_lock(&recursive_static) == 0);
	CHECK(pthread_mutex_unlock(&recursive_static) == 0);
}

static void test_errorcheck_static(void)
{
	note("test_errorcheck_static");
	CHECK(pthread_mutex_lock(&errorcheck_static) == 0);
	CHECK(pthread_mutex_lock(&errorcheck_static) == EDEADLK);
	CHECK(pthread_mutex_unlock(&errorcheck_static) == 0);
	CHECK(pthread_mutex_unlock(&errorcheck_static) == EPERM);
}

/* Locking a shadow must not touch the glibc object: the lazy kind
 * detection depends on those bytes staying as the initializer left them. */
static void test_object_untouched(void)
{
	note("test_object_untouched");
	struct glibc_mutex_view v;
	int tid = (int)syscall(SYS_gettid);

	/* The lock word and kind stay as the initializer left them, but the
	 * owner is mirrored so glibc-layout introspectors see the truth. */
	CHECK(pthread_mutex_lock(&recursive_static) == 0);
	memcpy(&v, &recursive_static, sizeof v);
	CHECK(v.lock == 0);
	CHECK(v.owner == tid);
	CHECK(v.kind == PTHREAD_MUTEX_RECURSIVE_NP);
	CHECK(pthread_mutex_unlock(&recursive_static) == 0);
	memcpy(&v, &recursive_static, sizeof v);
	CHECK(v.owner == 0);
}

/* Chromium's MaybeUpdateGlibcTidCache(): it locks a local
 * PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP and reads glibc's __owner field to
 * learn the tid glibc has cached.  If that reads 0 it branches into glibc's
 * pthread_self() layout, which does not exist under musl. */
static void test_glibc_tid_cache(void)
{
	note("test_glibc_tid_cache");
	pthread_mutex_t lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
	int cached = -1;
	int real = (int)syscall(SYS_gettid);

	CHECK(pthread_mutex_lock(&lock) == 0);
	memcpy(&cached, (char *)&lock + 8, sizeof cached);
	CHECK(pthread_mutex_unlock(&lock) == 0);
	CHECK(pthread_mutex_destroy(&lock) == 0);
	CHECK(cached == real);
}


struct block_ctx {
	pthread_mutex_t *mutex;
	int try_result;
	int locked;
};

static void *block_worker(void *arg)
{
	struct block_ctx *c = arg;

	c->try_result = pthread_mutex_trylock(c->mutex);
	c->locked = pthread_mutex_lock(c->mutex) == 0;
	pthread_mutex_unlock(c->mutex);
	return NULL;
}

static void test_normal_blocking(void)
{
	note("test_normal_blocking");
	struct block_ctx c;
	pthread_t t;
	struct timespec abstime;

	memset(&c, 0, sizeof c);
	c.mutex = &normal_static;
	CHECK(pthread_mutex_lock(&normal_static) == 0);
	CHECK(pthread_create(&t, NULL, block_worker, &c) == 0);
	sleep_ms(30);
	CHECK(pthread_mutex_unlock(&normal_static) == 0);
	CHECK(pthread_join(t, NULL) == 0);
	CHECK(c.try_result == EBUSY); /* saw the main thread owning it */
	CHECK(c.locked);

	CHECK(pthread_mutex_lock(&normal_static) == 0);
	clock_gettime(CLOCK_REALTIME, &abstime);
	abstime.tv_nsec += 20 * 1000000L;
	if (abstime.tv_nsec >= 1000000000L) {
		abstime.tv_nsec -= 1000000000L;
		abstime.tv_sec++;
	}
	CHECK(pthread_mutex_timedlock(&normal_static, &abstime) == ETIMEDOUT);
	CHECK(pthread_mutex_unlock(&normal_static) == 0);
	CHECK(pthread_mutex_timedlock(&normal_static, &abstime) == 0);
	CHECK(pthread_mutex_unlock(&normal_static) == 0);
}

/* A recursive mutex is still exclusive between threads. */
struct recursive_ctx {
	pthread_mutex_t *mutex;
	int timed_out;
};

static void *recursive_worker(void *arg)
{
	struct recursive_ctx *c = arg;
	struct timespec abstime;

	clock_gettime(CLOCK_REALTIME, &abstime);
	abstime.tv_nsec += 30 * 1000000L;
	if (abstime.tv_nsec >= 1000000000L) {
		abstime.tv_nsec -= 1000000000L;
		abstime.tv_sec++;
	}
	c->timed_out = pthread_mutex_timedlock(c->mutex, &abstime) == ETIMEDOUT;
	return NULL;
}

static void test_recursive_exclusive(void)
{
	note("test_recursive_exclusive");
	struct recursive_ctx c;
	pthread_t t;

	memset(&c, 0, sizeof c);
	c.mutex = &recursive_static;
	CHECK(pthread_mutex_lock(&recursive_static) == 0);
	CHECK(pthread_mutex_lock(&recursive_static) == 0);
	CHECK(pthread_create(&t, NULL, recursive_worker, &c) == 0);
	CHECK(pthread_join(t, NULL) == 0);
	CHECK(c.timed_out);
	CHECK(pthread_mutex_unlock(&recursive_static) == 0);
	CHECK(pthread_mutex_unlock(&recursive_static) == 0);
	CHECK(pthread_mutex_trylock(&recursive_static) == 0);
	CHECK(pthread_mutex_unlock(&recursive_static) == 0);
}


static pthread_cond_t shadow_cond = PTHREAD_COND_INITIALIZER;
static volatile int cond_ready, cond_done;

static void deadline_from_now(struct timespec *ts, long ms)
{
	clock_gettime(CLOCK_REALTIME, ts);
	ts->tv_nsec += ms * 1000000L;
	while (ts->tv_nsec >= 1000000000L) {
		ts->tv_nsec -= 1000000000L;
		ts->tv_sec++;
	}
}

/* Waiter holds the recursive shadow mutex and sleeps on the cond.  It
 * returns the first failing code (NULL means everything worked). */
static void *recursive_cond_waiter(void *arg)
{
	struct timespec ts;
	int rc;

	(void)arg;
	deadline_from_now(&ts, 5000);
	rc = pthread_mutex_lock(&recursive_static);
	if (rc)
		return (void *)(long)rc;
	cond_ready = 1;
	while (!cond_done) {
		rc = pthread_cond_timedwait(&shadow_cond, &recursive_static,
					   &ts);
		if (rc)
			break;
	}
	if (!rc) {
		/* Recursion must still work after the wake. */
		rc = pthread_mutex_lock(&recursive_static);
		if (!rc)
			rc = pthread_mutex_unlock(&recursive_static);
	}
	pthread_mutex_unlock(&recursive_static);
	return (void *)(long)rc;
}

static void test_cond_recursive(void)
{
	note("test_cond_recursive");
	pthread_t t;
	struct timespec dl;
	void *ret;

	cond_ready = 0;
	cond_done = 0;
	CHECK(pthread_create(&t, NULL, recursive_cond_waiter, NULL) == 0);
	while (!cond_ready)
		sleep_ms(5);

	/* Decisive: the waiter is asleep, so its shadow mutex must be
	 * released and this lock immediate (it used to block forever
	 * because cond wait unlocked the glibc-layout original). */
	deadline_from_now(&dl, 1000);
	CHECK(pthread_mutex_timedlock(&recursive_static, &dl) == 0);
	cond_done = 1;
	CHECK(pthread_cond_signal(&shadow_cond) == 0);
	CHECK(pthread_mutex_unlock(&recursive_static) == 0);
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == NULL);
}

/* The same dance on a plain (forwarded) mutex must not change behaviour. */
static pthread_cond_t normal_cond = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t normal_cond_mutex = PTHREAD_MUTEX_INITIALIZER;
static volatile int normal_ready, normal_done;

static void *normal_cond_waiter(void *arg)
{
	struct timespec ts;
	int rc;

	(void)arg;
	deadline_from_now(&ts, 5000);
	rc = pthread_mutex_lock(&normal_cond_mutex);
	if (rc)
		return (void *)(long)rc;
	normal_ready = 1;
	while (!normal_done) {
		rc = pthread_cond_timedwait(&normal_cond, &normal_cond_mutex,
					   &ts);
		if (rc)
			break;
	}
	pthread_mutex_unlock(&normal_cond_mutex);
	return (void *)(long)rc;
}

static void test_cond_normal(void)
{
	note("test_cond_normal");
	pthread_t t;
	struct timespec dl;
	void *ret;

	normal_ready = 0;
	normal_done = 0;
	CHECK(pthread_create(&t, NULL, normal_cond_waiter, NULL) == 0);
	while (!normal_ready)
		sleep_ms(5);
	deadline_from_now(&dl, 1000);
	CHECK(pthread_mutex_timedlock(&normal_cond_mutex, &dl) == 0);
	normal_done = 1;
	CHECK(pthread_cond_signal(&normal_cond) == 0);
	CHECK(pthread_mutex_unlock(&normal_cond_mutex) == 0);
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == NULL);
}

/* Cancellation during a cond wait: the mutex must be re-acquired before
 * the cleanup handler runs, so the handler can unlock it. */
struct cond_cancel_ctx {
	pthread_mutex_t *mutex;
	int unlock_rc;
};

static void cond_cancel_cleanup(void *arg)
{
	struct cond_cancel_ctx *c = arg;

	c->unlock_rc = pthread_mutex_unlock(c->mutex);
}

static void *cond_cancel_waiter(void *arg)
{
	struct cond_cancel_ctx *c = arg;
	struct timespec ts;

	deadline_from_now(&ts, 10000);
	pthread_cleanup_push(cond_cancel_cleanup, c);
	if (pthread_mutex_lock(c->mutex) == 0)
		pthread_cond_timedwait(&shadow_cond, c->mutex, &ts);
	pthread_cleanup_pop(1);
	return NULL;
}

static void test_cond_cancel(void)
{
	note("test_cond_cancel");
	pthread_t t;
	struct cond_cancel_ctx c;
	void *ret;

	c.mutex = &recursive_static;
	c.unlock_rc = -1;
	CHECK(pthread_create(&t, NULL, cond_cancel_waiter, &c) == 0);
	sleep_ms(50);
	CHECK(pthread_cancel(t) == 0);
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == PTHREAD_CANCELED);
	CHECK(c.unlock_rc == 0);
	CHECK(pthread_mutex_trylock(&recursive_static) == 0);
	CHECK(pthread_mutex_unlock(&recursive_static) == 0);
}


/*
 * The zygote child can be a raw clone child whose thread pointer is a
 * caller-supplied TLS area.  musl's cached self->tid is then stale even
 * though the kernel tid is valid.  Simulate it by passing the parent's TLS
 * to CLONE_SETTLS: the child's musl tid stays the parent's, while the kernel
 * tid differs.  The glibc __owner mirror must record the kernel tid.
 */
struct foreign_tp_ctx {
	int lock_rc;
	int relock_rc;
	int owner;
	int kernel_tid;
	int unlock_rc;
	int unlock2_rc;
};

/*
 * i386 has no arch_prctl: the thread pointer is set with set_thread_area and
 * read from %gs, and clone's arguments are passed in a different order.  The
 * x86-64 test below is skipped there; the shim's i386 gettid path is the
 * same int $0x80 code either way.
 */
#if __WORDSIZE == 64
static int foreign_tp_child(void *arg)
{
	struct foreign_tp_ctx *c = arg;
	int owner = -1;

	c->lock_rc = pthread_mutex_lock(&recursive_static);
	c->relock_rc = pthread_mutex_lock(&recursive_static);
	memcpy(&owner, (char *)&recursive_static + 8, sizeof owner);
	c->owner = owner;
	c->kernel_tid = (int)syscall(SYS_gettid);
	c->unlock_rc = pthread_mutex_unlock(&recursive_static);
	c->unlock2_rc = pthread_mutex_unlock(&recursive_static);
	return 0;
}

#define G2M_STACK_SIZE (128 * 1024)
#define G2M_ARCH_GET_FS 0x1003

static unsigned long get_fs(void)
{
	unsigned long v = 0;

	if (syscall(SYS_arch_prctl, G2M_ARCH_GET_FS, &v) != 0)
		return 0;
	return v;
}

static void test_foreign_tp(void)
{
	note("test_foreign_tp");
	struct foreign_tp_ctx c;
	void *stack;
	unsigned long tls = get_fs();
	int parent_tid = (int)syscall(SYS_gettid);
	pid_t pid;
	int status;

	CHECK(tls != 0);
	if (!tls)
		return;
	stack = mmap(NULL, G2M_STACK_SIZE, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(stack != MAP_FAILED);
	if (stack == MAP_FAILED)
		return;
	memset(&c, 0, sizeof c);
	pid = clone(foreign_tp_child, (char *)stack + G2M_STACK_SIZE,
		    CLONE_VM | CLONE_VFORK | CLONE_SETTLS | SIGCHLD,
		    &c, NULL, (void *)tls, NULL);
	CHECK(pid > 0);
	if (pid > 0)
		CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(c.lock_rc == 0);
	CHECK(c.relock_rc == 0);
	/* The child really has a different kernel tid... */
	CHECK(c.kernel_tid != parent_tid);
	/* ...and that is what glibc's __owner must expose, not musl's
	 * stale cached tid. */
	CHECK(c.owner == c.kernel_tid);
	CHECK(c.unlock_rc == 0);
	CHECK(c.unlock2_rc == 0);
	munmap(stack, G2M_STACK_SIZE);
}
#else /* __WORDSIZE != 64 */
static void test_foreign_tp(void)
{
}
#endif


/*
 * musl's default stack is 128 KiB while glibc follows RLIMIT_STACK (8 MiB
 * normally).  A glibc program that puts a ~1 MiB frame on a default thread
 * overflows under musl; the shim gives glibc-classified callers a glibc-like
 * default.  The frame is touched page by page and checked with a canary so
 * corruption is reported through the join result, not only as a crash.
 */
#define BIG_FRAME (1024 * 1024)

static void *big_frame_worker(void *arg)
{
	volatile unsigned char frame[BIG_FRAME];
	unsigned char canary = (unsigned char)(long)arg;
	size_t i;
	int ok = 1;

	for (i = 0; i < sizeof frame; i += 4096)
		frame[i] = canary;
	frame[sizeof frame - 1] = canary;
	for (i = 0; i < sizeof frame; i += 4096)
		if (frame[i] != canary)
			ok = 0;
	if (frame[sizeof frame - 1] != canary)
		ok = 0;
	return (void *)(long)(ok ? 0x5a : 1);
}

static void test_default_stack(void)
{
	struct rlimit rl;
	pthread_attr_t attr;
	pthread_t t;
	void *ret;

	note("test_default_stack");
	/* A constrained limit would legitimately fail even for glibc; the
	 * fixture runs with the normal limit. */
	if (getrlimit(RLIMIT_STACK, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY
	    && rl.rlim_cur < 2 * 1024 * 1024) {
		note("test_default_stack: RLIMIT_STACK below 2 MiB, skipped");
		return;
	}

	/* attr == NULL is the plain default. */
	ret = (void *)1;
	CHECK(pthread_create(&t, NULL, big_frame_worker, (void *)0x42) == 0);
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == (void *)0x5a);

	/* An initialised attribute with no explicit stack size is the same
	 * default and must be recognised as untouched. */
	CHECK(pthread_attr_init(&attr) == 0);
	ret = (void *)1;
	CHECK(pthread_create(&t, &attr, big_frame_worker, (void *)0x24) == 0);
	CHECK(pthread_attr_destroy(&attr) == 0);
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == (void *)0x5a);
}

static void *small_frame_worker(void *arg)
{
	volatile unsigned char frame[16 * 1024];
	unsigned char canary = (unsigned char)(long)arg;
	size_t i;

	for (i = 0; i < sizeof frame; i += 4096)
		frame[i] = canary;
	return (void *)(long)(frame[sizeof frame - 4096] == canary
			      ? 0x37 : 1);
}

static void test_explicit_stacksize(void)
{
	pthread_attr_t attr, got;
	pthread_t t;
	void *ret = (void *)1;
	size_t size = 0;
	int r;

	note("test_explicit_stacksize");
	CHECK(pthread_attr_init(&attr) == 0);
	CHECK(pthread_attr_setstacksize(&attr, 64 * 1024) == 0);
	CHECK(pthread_create(&t, &attr, small_frame_worker,
			     (void *)0x37) == 0);
	CHECK(pthread_attr_destroy(&attr) == 0);

	/* The shim must leave an explicit size alone: musl reports the real
	 * stack it allocated, which is the requested 64 KiB (plus rounding),
	 * not the glibc-like default. */
	r = pthread_getattr_np(t, &got);
	CHECK(r == 0);
	if (r == 0) {
		CHECK(pthread_attr_getstacksize(&got, &size) == 0);
		CHECK(size >= 32 * 1024);
		CHECK(size <= 96 * 1024);
		CHECK(pthread_attr_destroy(&got) == 0);
	}
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == (void *)0x37);
}

/* ---- glibc pthread_attr_t layout bridge ------------------------------ */

/* glibc's struct pthread_attr, as stored in pthread_attr_t.  The internal
 * struct is 56 bytes on x86-64 but 32 on i386 (the public pthread_attr_t is
 * 36 there), with guardsize/stackaddr/stacksize/extension at 12/16/20/24. */
struct glibc_attr_view {
	int sched_priority;
	int schedpolicy;
	int flags;
#if __WORDSIZE == 64
	int pad;
	size_t guardsize;
	void *stackaddr;
	size_t stacksize;
	void *extension;
	void *unused;
#else
	size_t guardsize;
	void *stackaddr;
	size_t stacksize;
	void *extension;
	void *unused;
#endif
};

#define GA_DETACHSTATE 0x0001
#define GA_NOTINHERITSCHED 0x0002
#define GA_SCOPEPROCESS 0x0004
#define GA_STACKADDR 0x0008

struct attr_canary {
	unsigned char pre[16];
	pthread_attr_t attr;
	unsigned char post[16];
};

static void canary_fill(struct attr_canary *c)
{
	memset(c->pre, 0xa5, sizeof c->pre);
	memset(c->post, 0x5a, sizeof c->post);
}

static int canary_ok(const struct attr_canary *c)
{
	size_t i;

	for (i = 0; i < sizeof c->pre; i++)
		if (c->pre[i] != 0xa5)
			return 0;
	for (i = 0; i < sizeof c->post; i++)
		if (c->post[i] != 0x5a)
			return 0;
	return 1;
}

static void view_get(struct glibc_attr_view *v, const pthread_attr_t *a)
{
	memcpy(v, a, sizeof *v);
}

static void view_put(pthread_attr_t *a, const struct glibc_attr_view *v)
{
	memcpy(a, v, sizeof *v);
}

static void test_attr_glibc_layout(void)
{
	struct attr_canary c;
	struct glibc_attr_view v;
	size_t size = 0;
	int state = -1, inherit = -1, scope = -1;

#if __WORDSIZE == 64
	_Static_assert(sizeof(struct glibc_attr_view) == sizeof(pthread_attr_t),
		       "glibc and musl x86-64 pthread_attr_t sizes differ");
#else
	_Static_assert(sizeof(struct glibc_attr_view) == 32,
		       "glibc i386 struct pthread_attr is 32 bytes");
	_Static_assert(sizeof(pthread_attr_t) == 36,
		       "i386 pthread_attr_t is 36 bytes");
#endif

	note("test_attr_glibc_layout");
	canary_fill(&c);
	CHECK(pthread_attr_init(&c.attr) == 0);
	CHECK(canary_ok(&c));
	view_get(&v, &c.attr);
	/* glibc's pthread_attr_init zeroes everything but the guard size. */
	CHECK(v.sched_priority == 0);
	CHECK(v.schedpolicy == 0);
	CHECK(v.flags == 0);
	CHECK(v.guardsize == (size_t)sysconf(_SC_PAGESIZE));
	CHECK(v.stackaddr == NULL);
	CHECK(v.stacksize == 0);
	CHECK(v.extension == NULL);

	CHECK(pthread_attr_getdetachstate(&c.attr, &state) == 0);
	CHECK(state == PTHREAD_CREATE_JOINABLE);
	CHECK(pthread_attr_setdetachstate(&c.attr,
					 PTHREAD_CREATE_DETACHED) == 0);
	view_get(&v, &c.attr);
	CHECK((v.flags & GA_DETACHSTATE) != 0);
	CHECK(pthread_attr_getdetachstate(&c.attr, &state) == 0);
	CHECK(state == PTHREAD_CREATE_DETACHED);
	CHECK(pthread_attr_setdetachstate(&c.attr,
					 PTHREAD_CREATE_JOINABLE) == 0);
	CHECK(pthread_attr_setdetachstate(&c.attr, 7) == EINVAL);

	CHECK(pthread_attr_setguardsize(&c.attr, 32768) == 0);
	CHECK(pthread_attr_getguardsize(&c.attr, &size) == 0);
	CHECK(size == 32768);
	view_get(&v, &c.attr);
	CHECK(v.guardsize == 32768);

	CHECK(pthread_attr_getstacksize(&c.attr, &size) == 0);
	CHECK(size >= 128 * 1024 && size <= 32 * 1024 * 1024);
	CHECK(pthread_attr_setstacksize(&c.attr, 256 * 1024) == 0);
	CHECK(pthread_attr_getstacksize(&c.attr, &size) == 0);
	CHECK(size == 256 * 1024);
	view_get(&v, &c.attr);
	CHECK(v.stacksize == 256 * 1024);
	CHECK(pthread_attr_setstacksize(&c.attr, 1024) == EINVAL);

	CHECK(pthread_attr_setinheritsched(&c.attr,
					  PTHREAD_EXPLICIT_SCHED) == 0);
	view_get(&v, &c.attr);
	CHECK((v.flags & GA_NOTINHERITSCHED) != 0);
	CHECK(pthread_attr_getinheritsched(&c.attr, &inherit) == 0);
	CHECK(inherit == PTHREAD_EXPLICIT_SCHED);
	CHECK(pthread_attr_setinheritsched(&c.attr, 9) == EINVAL);

	CHECK(pthread_attr_getscope(&c.attr, &scope) == 0);
	CHECK(scope == PTHREAD_SCOPE_SYSTEM);
	view_get(&v, &c.attr);
	CHECK(pthread_attr_setscope(&c.attr, PTHREAD_SCOPE_PROCESS) == ENOTSUP);
	{
		struct glibc_attr_view after;

		view_get(&after, &c.attr);
		CHECK(memcmp(&v, &after, sizeof v) == 0);
	}

	CHECK(pthread_attr_destroy(&c.attr) == 0);
	CHECK(canary_ok(&c));
}

static void test_attr_raw_layout(void)
{
	pthread_attr_t a;
	struct glibc_attr_view v;
	struct sched_param sp;
	char stack[64 * 1024];
	void *addr = NULL;
	size_t size = 0;
	int state = -1, policy = -1, inherit = -1, scope = -1;

	note("test_attr_raw_layout");
	/* A glibc-layout object written field by field must read back through
	 * the shim's accessors. */
	memset(&v, 0, sizeof v);
	v.schedpolicy = SCHED_OTHER;
	v.flags = GA_DETACHSTATE | GA_NOTINHERITSCHED;
	v.guardsize = 0x4000;
	v.stackaddr = stack + sizeof stack;
	v.stacksize = sizeof stack;
	view_put(&a, &v);

	CHECK(pthread_attr_getdetachstate(&a, &state) == 0);
	CHECK(state == PTHREAD_CREATE_DETACHED);
	CHECK(pthread_attr_getinheritsched(&a, &inherit) == 0);
	CHECK(inherit == PTHREAD_EXPLICIT_SCHED);
	CHECK(pthread_attr_getguardsize(&a, &size) == 0);
	CHECK(size == 0x4000);
	CHECK(pthread_attr_getstacksize(&a, &size) == 0);
	CHECK(size == sizeof stack);
	CHECK(pthread_attr_getstack(&a, &addr, &size) == 0);
	CHECK(addr == stack);
	CHECK(size == sizeof stack);
	CHECK(pthread_attr_getstackaddr(&a, &addr) == 0);
	CHECK(addr == stack);
	CHECK(pthread_attr_getschedpolicy(&a, &policy) == 0);
	CHECK(policy == SCHED_OTHER);
	CHECK(pthread_attr_getscope(&a, &scope) == 0);
	CHECK(scope == PTHREAD_SCOPE_SYSTEM);
	CHECK(pthread_attr_getschedparam(&a, &sp) == 0);
	CHECK(sp.sched_priority == 0);

	/* Setters must land on those same offsets. */
	memset(&v, 0, sizeof v);
	view_put(&a, &v);
	CHECK(pthread_attr_setstack(&a, stack, sizeof stack) == 0);
	view_get(&v, &a);
	CHECK(v.stackaddr == stack + sizeof stack);
	CHECK(v.stacksize == sizeof stack);
	CHECK((v.flags & GA_STACKADDR) != 0);

	memset(&v, 0, sizeof v);
	view_put(&a, &v);
	CHECK(pthread_attr_setstackaddr(&a, stack) == 0);
	view_get(&v, &a);
	CHECK(v.stackaddr == stack);
	CHECK((v.flags & GA_STACKADDR) != 0);

	CHECK(pthread_attr_getschedpolicy(&a, &policy) == 0);
	CHECK(policy == SCHED_OTHER);
	sp.sched_priority = 0;
	CHECK(pthread_attr_setschedparam(&a, &sp) == 0);
	CHECK(pthread_attr_setschedpolicy(&a, SCHED_RR) == 0);
	view_get(&v, &a);
	CHECK(v.schedpolicy == SCHED_RR);
}

static void *attr_probe_thread(void *arg)
{
	return arg;
}

/*
 * glibc's struct sched_param is one int (4-byte alignment); musl's is much
 * larger and 8-byte aligned.  Force the caller's object to sit at 4 mod 8 so
 * an access through musl's type is caught by the alignment sanitizer.
 */
static void test_attr_schedparam_alignment(void)
{
	struct {
		int pad;
		struct sched_param param;
	} __attribute__((aligned(8))) s;
	pthread_attr_t a;

	note("test_attr_schedparam_alignment");
	memset(&s, 0, sizeof s);
	CHECK(((unsigned long)&s.param & 7) == 4);
	CHECK(pthread_attr_init(&a) == 0);
	CHECK(pthread_attr_setschedpolicy(&a, SCHED_OTHER) == 0);
	CHECK(pthread_attr_setschedparam(&a, &s.param) == 0);
	s.param.sched_priority = 0;
	CHECK(pthread_attr_getschedparam(&a, &s.param) == 0);
	CHECK(s.param.sched_priority == 0);
	CHECK(pthread_attr_destroy(&a) == 0);
}

static void test_attr_getattr_np(void)
{
	struct attr_canary got;
	pthread_attr_t a;
	pthread_t t;
	void *ret = NULL, *base = NULL;
	size_t size = 0, guard = 0;
	int state = -1;

	note("test_attr_getattr_np");
	CHECK(pthread_attr_init(&a) == 0);
	CHECK(pthread_attr_setstacksize(&a, 256 * 1024) == 0);
	CHECK(pthread_attr_setguardsize(&a, 16 * 1024) == 0);
	CHECK(pthread_create(&t, &a, attr_probe_thread, (void *)0x77) == 0);
	CHECK(pthread_attr_destroy(&a) == 0);

	canary_fill(&got);
	CHECK(pthread_getattr_np(t, &got.attr) == 0);
	CHECK(canary_ok(&got));
	CHECK(pthread_attr_getstack(&got.attr, &base, &size) == 0);
	CHECK(base != NULL);
	CHECK((char *)base + size > (char *)base);
	CHECK(size >= 128 * 1024);
	CHECK(size <= 1024 * 1024);
	CHECK(pthread_attr_getguardsize(&got.attr, &guard) == 0);
	CHECK(guard >= 4096 && guard <= 64 * 1024);
	CHECK(pthread_attr_getdetachstate(&got.attr, &state) == 0);
	CHECK(state == PTHREAD_CREATE_JOINABLE);
	CHECK(pthread_attr_destroy(&got.attr) == 0);
	CHECK(canary_ok(&got));

	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == (void *)0x77);
}

static void test_attr_create_bridge(void)
{
	struct glibc_attr_view v;
	pthread_attr_t a;
	pthread_t t;
	void *ret = NULL, *base = NULL;
	size_t size = 0;
	int r;

	note("test_attr_create_bridge");
	/* pthread_create must read the glibc layout, not musl's word 0. */
	memset(&v, 0, sizeof v);
	v.guardsize = 4096;
	v.stacksize = 512 * 1024;
	view_put(&a, &v);
	CHECK(pthread_create(&t, &a, attr_probe_thread, (void *)0x55) == 0);

	CHECK(pthread_getattr_np(t, &a) == 0);
	r = pthread_attr_getstack(&a, &base, &size);
	CHECK(r == 0);
	if (r == 0) {
		CHECK(base != NULL);
		CHECK(size >= 256 * 1024);
		CHECK(size <= 1024 * 1024);
	}
	CHECK(pthread_attr_destroy(&a) == 0);
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == (void *)0x55);
}

static void test_attr_unsupported_canaries(void)
{
	struct {
		unsigned char pre[16];
		cpu_set_t set;
		unsigned char post[16];
	} cs;
	struct {
		unsigned char pre[16];
		sigset_t mask;
		unsigned char post[16];
	} sm;
	pthread_attr_t a;
	unsigned char before[sizeof(pthread_attr_t)];
	size_t i;

	note("test_attr_unsupported_canaries");
	memset(&cs, 0x3c, sizeof cs);
	memset(&sm, 0x3c, sizeof sm);
	CHECK(pthread_attr_init(&a) == 0);
	memcpy(before, &a, sizeof a);

	CHECK(pthread_attr_getaffinity_np(&a, sizeof cs.set, &cs.set)
	      == ENOTSUP);
	CHECK(pthread_attr_setaffinity_np(&a, sizeof cs.set, &cs.set)
	      == ENOTSUP);
	CHECK(memcmp(before, &a, sizeof a) == 0);
	for (i = 0; i < sizeof cs.pre; i++) {
		CHECK(cs.pre[i] == 0x3c);
		CHECK(cs.post[i] == 0x3c);
	}

	CHECK(pthread_attr_getsigmask_np(&a, &sm.mask) == ENOTSUP);
	CHECK(pthread_attr_setsigmask_np(&a, &sm.mask) == ENOTSUP);
	CHECK(memcmp(before, &a, sizeof a) == 0);
	for (i = 0; i < sizeof sm.pre; i++) {
		CHECK(sm.pre[i] == 0x3c);
		CHECK(sm.post[i] == 0x3c);
	}

	CHECK(pthread_attr_destroy(&a) == 0);
}

static void test_attr_default_np(void)
{
	pthread_attr_t a;
	struct glibc_attr_view v;
	size_t size = 0;

	note("test_attr_default_np");
	CHECK(pthread_getattr_default_np(&a) == 0);
	view_get(&v, &a);
	CHECK(v.extension == NULL);
	CHECK(v.stackaddr == NULL);
	CHECK((v.flags & GA_STACKADDR) == 0);
	CHECK(pthread_attr_getstacksize(&a, &size) == 0);
	CHECK(size >= 128 * 1024 && size <= 32 * 1024 * 1024);
	CHECK(pthread_attr_getguardsize(&a, &size) == 0);
	CHECK(size <= 1024 * 1024);
	CHECK(pthread_attr_destroy(&a) == 0);
}


static void test_init_attr(void)
{
	note("test_init_attr");
	pthread_mutex_t m;
	pthread_mutexattr_t a;
	int type;

	CHECK(pthread_mutexattr_init(&a) == 0);
	CHECK(pthread_mutexattr_gettype(&a, &type) == 0);
	CHECK(type == PTHREAD_MUTEX_NORMAL);
	CHECK(pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE) == 0);
	CHECK(pthread_mutexattr_gettype(&a, &type) == 0);
	CHECK(type == PTHREAD_MUTEX_RECURSIVE);
	CHECK(pthread_mutex_init(&m, &a) == 0);
	CHECK(pthread_mutexattr_destroy(&a) == 0);

	CHECK(pthread_mutex_lock(&m) == 0);
	CHECK(pthread_mutex_lock(&m) == 0);
	CHECK(pthread_mutex_unlock(&m) == 0);
	CHECK(pthread_mutex_unlock(&m) == 0);
	CHECK(pthread_mutex_destroy(&m) == 0);
}

static void test_adaptive(void)
{
	pthread_mutex_t m;
	pthread_mutexattr_t a;
	int type;

	note("test_adaptive");

	/* glibc accepts ADAPTIVE and keeps it in the attribute; the shadow is
	 * a normal mutex because spinning is a performance hint only. */
	CHECK(pthread_mutexattr_init(&a) == 0);
	CHECK(pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ADAPTIVE_NP) == 0);
	CHECK(pthread_mutexattr_gettype(&a, &type) == 0);
	CHECK(type == PTHREAD_MUTEX_ADAPTIVE_NP);
	CHECK(pthread_mutex_init(&m, &a) == 0);
	CHECK(pthread_mutexattr_destroy(&a) == 0);

	CHECK(pthread_mutex_lock(&m) == 0);
	/* Normal semantics, not recursive: the same thread cannot relock. */
	CHECK(pthread_mutex_trylock(&m) == EBUSY);
	CHECK(pthread_mutex_unlock(&m) == 0);
	CHECK(pthread_mutex_trylock(&m) == 0);
	CHECK(pthread_mutex_unlock(&m) == 0);
	CHECK(pthread_mutex_destroy(&m) == 0);

	/* A statically initialized adaptive mutex is adopted as normal. */
	{
		static pthread_mutex_t adaptive_static =
			PTHREAD_ADAPTIVE_MUTEX_INITIALIZER_NP;

		CHECK(pthread_mutex_lock(&adaptive_static) == 0);
		CHECK(pthread_mutex_trylock(&adaptive_static) == EBUSY);
		CHECK(pthread_mutex_unlock(&adaptive_static) == 0);
	}

	/* Anything outside glibc's range is still invalid. */
	CHECK(pthread_mutexattr_init(&a) == 0);
	CHECK(pthread_mutexattr_settype(&a, -1) == EINVAL);
	CHECK(pthread_mutexattr_settype(&a, 4) == EINVAL);
	CHECK(pthread_mutexattr_destroy(&a) == 0);
}

static void test_destroy(void)
{
	note("test_destroy");
	pthread_mutex_t m;

	CHECK(pthread_mutex_init(&m, NULL) == 0);
	CHECK(pthread_mutex_lock(&m) == 0);
	CHECK(pthread_mutex_destroy(&m) == EBUSY);
	CHECK(pthread_mutex_unlock(&m) == 0);
	CHECK(pthread_mutex_destroy(&m) == 0);

	/* The address can be reused afterwards. */
	CHECK(pthread_mutex_init(&m, NULL) == 0);
	CHECK(pthread_mutex_lock(&m) == 0);
	CHECK(pthread_mutex_unlock(&m) == 0);
	CHECK(pthread_mutex_destroy(&m) == 0);
}

static void test_pshared_rejected(void)
{
	note("test_pshared_rejected");
	pthread_mutex_t m;
	pthread_mutexattr_t a;
	int shared;

	CHECK(pthread_mutexattr_init(&a) == 0);
	CHECK(pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED) == 0);
	CHECK(pthread_mutexattr_getpshared(&a, &shared) == 0);
	CHECK(shared == PTHREAD_PROCESS_SHARED);
	CHECK(pthread_mutex_init(&m, &a) == ENOTSUP);
	CHECK(pthread_mutexattr_destroy(&a) == 0);
}

static void *robust_owner(void *arg)
{
	pthread_mutex_t *m = arg;

	pthread_mutex_lock(m);
	return NULL; /* thread exits while holding the mutex */
}

static void test_robust(void)
{
	note("test_robust");
	pthread_mutex_t m;
	pthread_mutexattr_t a;
	pthread_t t;
	int r;

	CHECK(pthread_mutexattr_init(&a) == 0);
	CHECK(pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST) == 0);
	r = pthread_mutex_init(&m, &a);
	CHECK(pthread_mutexattr_destroy(&a) == 0);
	if (r != 0)
		return; /* kernel without robust futex support: nothing faked */

	CHECK(pthread_create(&t, NULL, robust_owner, &m) == 0);
	CHECK(pthread_join(t, NULL) == 0);

	r = pthread_mutex_lock(&m);
	CHECK(r == EOWNERDEAD);
	if (r == EOWNERDEAD) {
		CHECK(pthread_mutex_consistent(&m) == 0);
		CHECK(pthread_mutex_unlock(&m) == 0);
	}
	CHECK(pthread_mutex_destroy(&m) == 0);
}

/*
 * Chromium validates the kernel robust list before using it: it calls
 * get_robust_list for the current thread and requires glibc's shape
 * (three words, futex_offset = __lock - __list.__next).  It also relies on
 * the doubly-linked list invariant when enqueueing its own mutexes.  Hold
 * a robust mutex through the shim and check the glibc-shaped list.
 */
struct g2m_robust_list_head {
	void *list;
	long futex_offset;
	void *pending;
};

static void test_robust_list_shape(void)
{
	struct g2m_robust_list_head *head = NULL;
	size_t len = 0;
	pthread_mutex_t m, m2;
	pthread_mutexattr_t a;
	char *node;
	long expected = -(long)offsetof(pthread_mutex_t,
					__data.__list.__next);

	note("test_robust_list_shape");
	CHECK(syscall(SYS_get_robust_list, 0, &head, &len) == 0);
	CHECK(head != NULL);
	CHECK(len == sizeof *head);
	if (!head || len != sizeof *head)
		return;
	CHECK(head->futex_offset == expected);
	CHECK(head->list == &head->list);

	CHECK(pthread_mutexattr_init(&a) == 0);
	CHECK(pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST) == 0);
	CHECK(pthread_mutex_init(&m, &a) == 0);
	CHECK(pthread_mutex_init(&m2, &a) == 0);
	CHECK(pthread_mutexattr_destroy(&a) == 0);

	CHECK(pthread_mutex_lock(&m) == 0);
	node = (char *)&m + offsetof(pthread_mutex_t, __data.__list.__next);
	CHECK(head->list == node);
	CHECK(((void **)node)[-1] == &head->list);
	CHECK((char *)head->list + head->futex_offset == (char *)&m);

	/* A second lock nests; unlocking out of order must keep the
	   doubly-linked list sound. */
	CHECK(pthread_mutex_lock(&m2) == 0);
	CHECK(head->list == (char *)&m2
			    + offsetof(pthread_mutex_t, __data.__list.__next));
	CHECK(((void **)head->list)[-1] == &head->list);
	CHECK(((void **)head->list)[0] == node);
	CHECK(((void **)node)[-1] == head->list);
	CHECK(pthread_mutex_unlock(&m) == 0);
	CHECK(head->list == (char *)&m2
			    + offsetof(pthread_mutex_t, __data.__list.__next));
	CHECK(((void **)head->list)[0] == &head->list);
	CHECK(pthread_mutex_unlock(&m2) == 0);
	CHECK(head->list == &head->list);

	CHECK(pthread_mutex_destroy(&m) == 0);
	CHECK(pthread_mutex_destroy(&m2) == 0);
}

/*
 * A fork child inherits the parent's TLS, tid cache included, but has its own
 * kernel tid.  The atfork child handler must clear the cache, or the owner
 * mirror would report the parent's tid in the child.  A second thread keeps
 * creating and destroying shadowed mutexes so the fork also exercises the
 * registry lock and its child-side reset.
 */
static void *fork_registry_worker(void *arg)
{
	int i;

	(void)arg;
	for (i = 0; i < 2000; i++) {
		pthread_mutex_t m = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;

		pthread_mutex_lock(&m);
		pthread_mutex_unlock(&m);
		pthread_mutex_destroy(&m);
	}
	return NULL;
}

static void test_fork_tid(void)
{
	pthread_mutex_t m = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
	pthread_t t;
	int i, bad = 0;

	note("test_fork_tid");
	/* Prime this thread's tid cache. */
	CHECK(pthread_mutex_lock(&m) == 0);
	CHECK(pthread_mutex_unlock(&m) == 0);
	CHECK(pthread_create(&t, NULL, fork_registry_worker, NULL) == 0);
	for (i = 0; i < 25; i++) {
		pid_t pid = fork();
		int status = 0;

		CHECK(pid >= 0);
		if (pid == 0) {
			int tid = (int)syscall(SYS_gettid);
			int owner = -1, j, rc = 0;

			for (j = 0; j < 50 && !rc; j++) {
				if (pthread_mutex_lock(&m)) {
					rc = 1;
				} else {
					memcpy(&owner, (char *)&m + 8,
					       sizeof owner);
					if (owner != tid)
						rc = 2;
					if (pthread_mutex_unlock(&m))
						rc = 3;
				}
			}
			_exit(rc);
		}
		if (pid < 0)
			break;
		CHECK(waitpid(pid, &status, 0) == pid);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
			bad++;
	}
	CHECK(bad == 0);
	CHECK(pthread_join(t, NULL) == 0);
	/* The parent's cache must still name the parent. */
	CHECK(pthread_mutex_lock(&m) == 0);
	{
		int tid = (int)syscall(SYS_gettid);
		int owner = -1;

		memcpy(&owner, (char *)&m + 8, sizeof owner);
		CHECK(owner == tid);
	}
	CHECK(pthread_mutex_unlock(&m) == 0);
	CHECK(pthread_mutex_destroy(&m) == 0);
}


static void test_many_objects(void)
{
	note("test_many_objects");
	pthread_mutex_t m[64];
	int i, round;

	for (i = 0; i < 64; i++)
		CHECK(pthread_mutex_init(&m[i], NULL) == 0);
	for (i = 0; i < 64; i++) {
		CHECK(pthread_mutex_lock(&m[i]) == 0);
		CHECK(pthread_mutex_unlock(&m[i]) == 0);
	}
	for (i = 0; i < 64; i++)
		CHECK(pthread_mutex_destroy(&m[i]) == 0);

	/* Same address, init/lock/destroy cycles: registry tombstones and
	 * slot reuse must keep working. */
	for (round = 0; round < 100; round++) {
		pthread_mutex_t one;

		CHECK(pthread_mutex_init(&one, NULL) == 0);
		CHECK(pthread_mutex_lock(&one) == 0);
		CHECK(pthread_mutex_unlock(&one) == 0);
		CHECK(pthread_mutex_destroy(&one) == 0);
	}
}


/*
 * Concurrent registry churn: every thread owns a disjoint set of shadowed
 * (recursive) mutexes and repeatedly inserts, locks and tombstones them
 * while the other threads do the same.  This exercises the registry lock,
 * the lock-free slot probes and tombstone reuse under contention.
 */
#define CHURN_THREADS 8
#define CHURN_OBJECTS 16
#define CHURN_ROUNDS 200

struct churn_ctx {
	int bad;
};

static void *churn_worker(void *arg)
{
	struct churn_ctx *c = arg;
	int round, i;

	for (round = 0; round < CHURN_ROUNDS; round++) {
		pthread_mutex_t m[CHURN_OBJECTS];

		for (i = 0; i < CHURN_OBJECTS; i++) {
			m[i] = (pthread_mutex_t)
				PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
			if (pthread_mutex_lock(&m[i]) != 0)
				c->bad++;
			if (pthread_mutex_lock(&m[i]) != 0)
				c->bad++;
			if (pthread_mutex_unlock(&m[i]) != 0)
				c->bad++;
			if (pthread_mutex_unlock(&m[i]) != 0)
				c->bad++;
			if (pthread_mutex_destroy(&m[i]) != 0)
				c->bad++;
		}
	}
	return NULL;
}

/*
 * Distinct call instructions into pthread_mutex_lock.  The caller cache is
 * keyed by return address, so these populate different keys (and collide in
 * the set-associative cache); several threads hammering them at once is
 * what exercises the per-slot seqlock.
 */
#define G2M_LOCK_SITE(n)						\
	static __attribute__((noinline)) int lock_site##n(pthread_mutex_t *m) \
	{								\
		int e = pthread_mutex_lock(m);				\
		if (e == 0)						\
			e = pthread_mutex_unlock(m);			\
		return e;						\
	}
G2M_LOCK_SITE(0)
G2M_LOCK_SITE(1)
G2M_LOCK_SITE(2)
G2M_LOCK_SITE(3)
G2M_LOCK_SITE(4)
G2M_LOCK_SITE(5)
G2M_LOCK_SITE(6)
G2M_LOCK_SITE(7)

static int (*const lock_sites[])(pthread_mutex_t *) = {
	lock_site0, lock_site1, lock_site2, lock_site3,
	lock_site4, lock_site5, lock_site6, lock_site7,
};

#define CLASS_THREADS 8
#define CLASS_ROUNDS 1000

static void *class_worker(void *arg)
{
	struct churn_ctx *c = arg;
	pthread_mutex_t m = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
	size_t s;
	int round;

	for (round = 0; round < CLASS_ROUNDS; round++)
		for (s = 0; s < sizeof lock_sites / sizeof lock_sites[0]; s++)
			if (lock_sites[s](&m) != 0)
				c->bad++;
	pthread_mutex_destroy(&m);
	return NULL;
}

static void test_concurrent_registry(void)
{
	pthread_t churn[CHURN_THREADS];
	pthread_t class[CLASS_THREADS];
	struct churn_ctx cc[CHURN_THREADS];
	struct churn_ctx lc[CLASS_THREADS];
	int i;

	note("test_concurrent_registry");
	memset(cc, 0, sizeof cc);
	memset(lc, 0, sizeof lc);
	for (i = 0; i < CHURN_THREADS; i++)
		CHECK(pthread_create(&churn[i], NULL, churn_worker,
				     &cc[i]) == 0);
	for (i = 0; i < CLASS_THREADS; i++)
		CHECK(pthread_create(&class[i], NULL, class_worker,
				     &lc[i]) == 0);
	for (i = 0; i < CHURN_THREADS; i++) {
		CHECK(pthread_join(churn[i], NULL) == 0);
		CHECK(cc[i].bad == 0);
	}
	for (i = 0; i < CLASS_THREADS; i++) {
		CHECK(pthread_join(class[i], NULL) == 0);
		CHECK(lc[i].bad == 0);
	}
}


/*
 * These symbols are GLIBC_PRIVATE or carry only a non-default symbol
 * version in glibc, so the test cannot link against them directly.  Resolve
 * them at run time instead: the preloaded shim provides them unversioned,
 * ahead of libc.
 */
typedef int (*g2m_mutex_fn)(pthread_mutex_t *);
typedef int (*g2m_mutex_init_fn)(pthread_mutex_t *,
				const pthread_mutexattr_t *);
typedef int (*g2m_mutexattr_fn)(pthread_mutexattr_t *);
typedef int (*g2m_mutexattr_settype_fn)(pthread_mutexattr_t *, int);
typedef int (*g2m_rwlock_fn)(pthread_rwlock_t *);
typedef int (*g2m_rwlock_init_fn)(pthread_rwlock_t *,
				 const pthread_rwlockattr_t *);
typedef int (*g2m_once_fn)(pthread_once_t *, void (*)(void));
typedef int (*g2m_key_create_fn)(pthread_key_t *, void (*)(void *));
typedef void *(*g2m_getspecific_fn)(pthread_key_t);
typedef int (*g2m_setspecific_fn)(pthread_key_t, const void *);
typedef void (*g2m_cleanup_push_fn)(struct _pthread_cleanup_buffer *,
				   void (*)(void *), void *);
typedef void (*g2m_cleanup_pop_fn)(struct _pthread_cleanup_buffer *, int);
typedef void (*g2m_lll_fn)(int *);

#define LOAD_SYM(var, name) \
	do { \
		void *sym_ = dlsym(RTLD_DEFAULT, (name)); \
		CHECK(sym_ != NULL); \
		memset(&(var), 0, sizeof(var)); \
		memcpy(&(var), &sym_, \
		       sizeof(var) < sizeof(sym_) ? sizeof(var) : sizeof(sym_)); \
	} while (0)

static void test_internal_mutex(void)
{
	static pthread_mutex_t normal = PTHREAD_MUTEX_INITIALIZER;
	static pthread_mutex_t recursive =
		PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
	g2m_mutex_fn lock, trylock, unlock, destroy;
	g2m_mutex_init_fn init;
	g2m_mutexattr_fn attr_init, attr_destroy;
	g2m_mutexattr_settype_fn attr_settype;
	pthread_mutex_t m;
	pthread_mutexattr_t a;

	note("test_internal_mutex");
	LOAD_SYM(lock, "__pthread_mutex_lock");
	LOAD_SYM(trylock, "__pthread_mutex_trylock");
	LOAD_SYM(unlock, "__pthread_mutex_unlock");
	LOAD_SYM(destroy, "__pthread_mutex_destroy");
	LOAD_SYM(init, "__pthread_mutex_init");
	LOAD_SYM(attr_init, "__pthread_mutexattr_init");
	LOAD_SYM(attr_destroy, "__pthread_mutexattr_destroy");
	LOAD_SYM(attr_settype, "__pthread_mutexattr_settype");
	if (!lock || !trylock || !unlock || !destroy || !init
	    || !attr_init || !attr_destroy || !attr_settype)
		return;

	CHECK(lock(&normal) == 0);
	CHECK(trylock(&normal) == EBUSY);
	CHECK(unlock(&normal) == 0);

	CHECK(lock(&recursive) == 0);
	CHECK(lock(&recursive) == 0);
	CHECK(unlock(&recursive) == 0);
	CHECK(unlock(&recursive) == 0);

	CHECK(attr_init(&a) == 0);
	CHECK(attr_settype(&a, PTHREAD_MUTEX_RECURSIVE) == 0);
	CHECK(init(&m, &a) == 0);
	CHECK(attr_destroy(&a) == 0);
	CHECK(lock(&m) == 0);
	CHECK(lock(&m) == 0);
	CHECK(unlock(&m) == 0);
	CHECK(unlock(&m) == 0);
	CHECK(destroy(&m) == 0);
}

static void test_internal_rwlock(void)
{
	g2m_rwlock_fn rdlock, wrlock, tryrdlock, trywrlock, unlock, destroy;
	g2m_rwlock_init_fn init;
	pthread_rwlock_t rw;

	note("test_internal_rwlock");
	LOAD_SYM(init, "__pthread_rwlock_init");
	LOAD_SYM(destroy, "__pthread_rwlock_destroy");
	LOAD_SYM(rdlock, "__pthread_rwlock_rdlock");
	LOAD_SYM(wrlock, "__pthread_rwlock_wrlock");
	LOAD_SYM(tryrdlock, "__pthread_rwlock_tryrdlock");
	LOAD_SYM(trywrlock, "__pthread_rwlock_trywrlock");
	LOAD_SYM(unlock, "__pthread_rwlock_unlock");
	if (!init || !destroy || !rdlock || !wrlock || !tryrdlock
	    || !trywrlock || !unlock)
		return;

	CHECK(init(&rw, NULL) == 0);

	CHECK(rdlock(&rw) == 0);
	CHECK(rdlock(&rw) == 0);
	CHECK(trywrlock(&rw) == EBUSY);
	CHECK(unlock(&rw) == 0);
	CHECK(unlock(&rw) == 0);

	CHECK(wrlock(&rw) == 0);
	CHECK(tryrdlock(&rw) == EBUSY);
	CHECK(trywrlock(&rw) == EBUSY);
	CHECK(unlock(&rw) == 0);

	CHECK(tryrdlock(&rw) == 0);
	CHECK(unlock(&rw) == 0);
	CHECK(destroy(&rw) == 0);
}

static pthread_once_t internal_once = PTHREAD_ONCE_INIT;
static int internal_once_count;

static void internal_once_init(void)
{
	internal_once_count++;
}

static void test_internal_once_key(void)
{
	g2m_once_fn once;
	g2m_key_create_fn key_create;
	g2m_getspecific_fn getspecific;
	g2m_setspecific_fn setspecific;
	pthread_key_t key;
	int value = 7;

	note("test_internal_once_key");
	LOAD_SYM(once, "__pthread_once");
	LOAD_SYM(key_create, "__pthread_key_create");
	LOAD_SYM(getspecific, "__pthread_getspecific");
	LOAD_SYM(setspecific, "__pthread_setspecific");
	if (!once || !key_create || !getspecific || !setspecific)
		return;

	CHECK(once(&internal_once, internal_once_init) == 0);
	CHECK(once(&internal_once, internal_once_init) == 0);
	CHECK(internal_once_count == 1);

	CHECK(key_create(&key, NULL) == 0);
	CHECK(getspecific(key) == NULL);
	CHECK(setspecific(key, &value) == 0);
	CHECK(getspecific(key) == &value);
	CHECK(pthread_key_delete(key) == 0);
}

static g2m_cleanup_push_fn cleanup_push;
static g2m_cleanup_pop_fn cleanup_pop;

static void cleanup_count(void *arg)
{
	(*(int *)arg)++;
}

static void *cleanup_exit_thread(void *arg)
{
	struct _pthread_cleanup_buffer buf;

	cleanup_push(&buf, cleanup_count, arg);
	pthread_exit((void *)0x1234);
	cleanup_pop(&buf, 0); /* not reached */
	return NULL;
}

static void test_internal_cleanup(void)
{
	struct _pthread_cleanup_buffer buf;
	int count = 0;
	int type;
	pthread_t t;
	void *ret = NULL;

	note("test_internal_cleanup");
	LOAD_SYM(cleanup_push, "_pthread_cleanup_push_defer");
	LOAD_SYM(cleanup_pop, "_pthread_cleanup_pop_restore");
	if (!cleanup_push || !cleanup_pop)
		return;

	/* Normal pop with execute runs the routine once. */
	cleanup_push(&buf, cleanup_count, &count);
	cleanup_pop(&buf, 1);
	CHECK(count == 1);

	/* execute == 0 leaves it alone. */
	cleanup_push(&buf, cleanup_count, &count);
	cleanup_pop(&buf, 0);
	CHECK(count == 1);

	/* push_defer forces deferred cancellation and pop_restore puts the
	 * old type back. */
	CHECK(pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, &type) == 0);
	cleanup_push(&buf, cleanup_count, &count);
	{
		int now = -1;

		CHECK(pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED,
					    &now) == 0);
		CHECK(now == PTHREAD_CANCEL_DEFERRED);
	}
	cleanup_pop(&buf, 0);
	{
		int now = -1;

		CHECK(pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED,
					    &now) == 0);
		CHECK(now == PTHREAD_CANCEL_ASYNCHRONOUS);
	}
	CHECK(pthread_setcanceltype(type, NULL) == 0);

	/* The routine must run when the thread exits with it still pushed. */
	count = 0;
	CHECK(pthread_create(&t, NULL, cleanup_exit_thread, &count) == 0);
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == (void *)0x1234);
	CHECK(count == 1);
}

static void test_internal_cleanup_frame(void)
{
	struct __pthread_cleanup_frame frame;
	void (*routine)(struct __pthread_cleanup_frame *);
	int count = 0;

	note("test_internal_cleanup_frame");
	LOAD_SYM(routine, "__pthread_cleanup_routine");
	if (!routine)
		return;
	frame.__cancel_routine = cleanup_count;
	frame.__cancel_arg = &count;
	frame.__do_it = 1;
	frame.__cancel_type = 0;
	routine(&frame);
	CHECK(count == 1);
	frame.__do_it = 0;
	routine(&frame);
	CHECK(count == 1);
}

static int lll_word;
static volatile int lll_done;
static g2m_lll_fn lll_wait;

static void *lll_waiter(void *arg)
{
	(void)arg;
	lll_wait(&lll_word);
	/* It returns holding the word at 2. */
	lll_done = 1;
	__atomic_store_n(&lll_word, 0, __ATOMIC_RELEASE);
	return NULL;
}

static void test_internal_lll(void)
{
	g2m_lll_fn wake;
	pthread_t t;
	struct timespec dl;
	int joined;

	note("test_internal_lll");
	LOAD_SYM(lll_wait, "__lll_lock_wait_private");
	LOAD_SYM(wake, "__lll_lock_wake_private");
	if (!lll_wait || !wake)
		return;
	lll_word = 1; /* held by main; waiters must block */
	lll_done = 0;
	CHECK(pthread_create(&t, NULL, lll_waiter, NULL) == 0);
	sleep_ms(50);
	CHECK(!lll_done);
	__atomic_store_n(&lll_word, 0, __ATOMIC_RELEASE);
	wake(&lll_word);

	deadline_from_now(&dl, 5000);
	joined = pthread_timedjoin_np(t, NULL, &dl) == 0;
	CHECK(joined);
	CHECK(lll_done);
	CHECK(lll_word == 0);
}

/*
 * __pthread_cond_timedwait64 is glibc's _TIME_BITS=64 wait: the deadline is
 * a struct __timespec64, which has musl's 64-bit layout on both targets.
 * Only i386 glibc exports it as a symbol (x86-64 maps it to the plain
 * function), so it is resolved at run time; the shim always provides it.
 */
typedef int (*g2m_cond_timedwait64_fn)(pthread_cond_t *, pthread_mutex_t *,
				      const struct timespec *);
static g2m_cond_timedwait64_fn cond_timedwait64;
static pthread_cond_t cond64 = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t cond64_mutex = PTHREAD_MUTEX_INITIALIZER;
static volatile int cond64_ready, cond64_done;

static void *cond64_waiter(void *arg)
{
	struct timespec ts;
	int rc;

	(void)arg;
	deadline_from_now(&ts, 5000);
	rc = pthread_mutex_lock(&cond64_mutex);
	if (rc)
		return (void *)(long)rc;
	cond64_ready = 1;
	while (!cond64_done) {
		rc = cond_timedwait64(&cond64, &cond64_mutex, &ts);
		if (rc)
			break;
	}
	pthread_mutex_unlock(&cond64_mutex);
	return (void *)(long)rc;
}

static void test_cond_timedwait64(void)
{
	pthread_t t;
	struct timespec dl, bad, past;
	void *ret;

	note("test_cond_timedwait64");
	LOAD_SYM(cond_timedwait64, "__pthread_cond_timedwait64");
	if (!cond_timedwait64)
		return;

	/* Out-of-range nanoseconds are rejected like glibc's validator. */
	bad.tv_sec = 0;
	bad.tv_nsec = 1000000000;
	pthread_mutex_lock(&cond64_mutex);
	CHECK(cond_timedwait64(&cond64, &cond64_mutex, &bad) == EINVAL);
	pthread_mutex_unlock(&cond64_mutex);

	/* An already-passed deadline times out and reacquires the mutex. */
	past.tv_sec = 1;
	past.tv_nsec = 0;
	pthread_mutex_lock(&cond64_mutex);
	CHECK(cond_timedwait64(&cond64, &cond64_mutex, &past) == ETIMEDOUT);
	CHECK(pthread_mutex_trylock(&cond64_mutex) == EBUSY);
	pthread_mutex_unlock(&cond64_mutex);

	/* The wake-up path from a second thread. */
	cond64_ready = 0;
	cond64_done = 0;
	CHECK(pthread_create(&t, NULL, cond64_waiter, NULL) == 0);
	while (!cond64_ready)
		sleep_ms(5);
	deadline_from_now(&dl, 1000);
	CHECK(pthread_mutex_timedlock(&cond64_mutex, &dl) == 0);
	cond64_done = 1;
	CHECK(pthread_cond_signal(&cond64) == 0);
	CHECK(pthread_mutex_unlock(&cond64_mutex) == 0);
	CHECK(pthread_join(t, &ret) == 0);
	CHECK(ret == NULL);
}

int main(void)
{
	signal(SIGALRM, on_alarm);
	alarm(60);

	test_recursive_static();
	test_errorcheck_static();
	test_object_untouched();
	test_glibc_tid_cache();
	test_normal_blocking();
	test_recursive_exclusive();
	test_cond_recursive();
	test_cond_normal();
	test_cond_cancel();
	test_foreign_tp();
	test_default_stack();
	test_explicit_stacksize();
	test_attr_glibc_layout();
	test_attr_raw_layout();
	test_attr_schedparam_alignment();
	test_attr_getattr_np();
	test_attr_create_bridge();
	test_attr_unsupported_canaries();
	test_attr_default_np();
	test_init_attr();
	test_adaptive();
	test_destroy();
	test_pshared_rejected();
	test_robust();
	test_robust_list_shape();
	test_concurrent_registry();
	test_fork_tid();
	test_many_objects();
	test_internal_mutex();
	test_internal_rwlock();
	test_internal_once_key();
	test_internal_cleanup();
	test_internal_cleanup_frame();
	test_internal_lll();
	test_cond_timedwait64();

	alarm(0);
	if (failures) {
		fprintf(stderr, "pthread_object: %d failure(s)\n", failures);
		return 1;
	}
	puts("pthread_object OK");
	return 0;
}
