/*
 * Tests for the glibc-layout pthread mutex interpreter in
 * src/lib/pthread_object.c.
 *
 * This is a glibc-linked binary (built by scripts/build-glibc-test.sh) run
 * through the musl loader stub with the shim preloaded, so every
 * pthread_mutex_* call here is a glibc caller and uses the shadow mutexes.
 * The decisive case is the static PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP:
 * musl would read it as a normal mutex and self-deadlock on the second lock.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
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

/* ---- static initializers --------------------------------------------- */

static pthread_mutex_t recursive_static = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
static pthread_mutex_t errorcheck_static = PTHREAD_ERRORCHECK_MUTEX_INITIALIZER_NP;
static pthread_mutex_t normal_static = PTHREAD_MUTEX_INITIALIZER;

/* glibc's view of pthread_mutex_t for the fields this bridge reads. */
struct glibc_mutex_view {
	int lock;
	unsigned int count;
	int owner;
	unsigned int nusers;
	int kind;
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

	/* Nested more than once, then fully released. */
	for (i = 0; i < 8; i++)
		CHECK(pthread_mutex_lock(&recursive_static) == 0);
	for (i = 0; i < 8; i++)
		CHECK(pthread_mutex_unlock(&recursive_static) == 0);

	/* Still usable after all that. */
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

/* ---- cross-thread behaviour ------------------------------------------ */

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

	/* timedlock times out while held, then succeeds when free. */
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

/* ---- condition variables waiting on a shadowed mutex ---------------- */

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

/* ---- foreign thread pointer (raw clone with CLONE_SETTLS) ----------- */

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

/* ---- runtime initialization ----------------------------------------- */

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

/* ---- many objects, repeated reuse ----------------------------------- */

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
	test_init_attr();
	test_adaptive();
	test_destroy();
	test_pshared_rejected();
	test_robust();
	test_many_objects();

	alarm(0);
	if (failures) {
		fprintf(stderr, "pthread_object: %d failure(s)\n", failures);
		return 1;
	}
	puts("pthread_object OK");
	return 0;
}
