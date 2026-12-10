/*
 * glibc-linked checks for the asynchronous resolver API implemented by
 * src/lib/gai_compat.c: getaddrinfo_a, gai_error, gai_suspend, gai_cancel.
 *
 * Expected values are glibc 2.41's (the reference implementation in the
 * test fixture): the standard EAI_* numbers are shared with musl, and the
 * GNU completion codes are glibc's <netdb.h> values, which the shim
 * reproduces.  The same binary can be run against the real glibc runtime
 * for reference.  SIGEV_SIGNAL is only reported there, because glibc
 * 2.41's __gai_sigqueue is an ENOSYS stub while the shim delivers it with
 * sigqueue().  One deliberate difference remains: after a successful
 * gai_cancel() glibc leaves the request's __return at EAI_INPROGRESS,
 * while the shim reports EAI_CANCELED so that pollers can finish.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__,	\
			       #cond);					\
			failures++;					\
		}							\
	} while (0)

#define CHECK_INT(what, got, want)					\
	do {								\
		long long g2m_got_ = (long long)(got);			\
		long long g2m_want_ = (long long)(want);			\
		if (g2m_got_ != g2m_want_) {				\
			printf("FAIL %s: got %lld, want %lld\n",		\
			       (what), g2m_got_, g2m_want_);		\
			failures++;					\
		}							\
	} while (0)

static long long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(long ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

	nanosleep(&ts, NULL);
}

/* Poll gai_error() until the request leaves EAI_INPROGRESS. */
static int wait_error(struct gaicb *cb, long timeout_ms)
{
	long long deadline = now_ms() + timeout_ms;
	int err;

	while ((err = gai_error(cb)) == EAI_INPROGRESS && now_ms() < deadline)
		sleep_ms(1);
	return err;
}

static void init_lookup(struct gaicb *cb, struct addrinfo *hints,
			const char *name, const char *service, int family,
			int socktype, int flags)
{
	memset(cb, 0, sizeof *cb);
	memset(hints, 0, sizeof *hints);
	hints->ai_family = family;
	hints->ai_socktype = socktype;
	hints->ai_flags = flags;
	cb->ar_name = name;
	cb->ar_service = service;
	cb->ar_request = hints;
}

/*
 * The shim calls the process's getaddrinfo() to do the actual work, so this
 * executable's definition interposes on it.  The wrapper normally passes
 * straight through, but a test can park the worker inside the lookup to
 * observe a request that is unambiguously running.
 *
 * The gates are atomic: resolver workers and the test thread share them.
 */
static int hold_lookup;
static int hold_entered;
static int hold_release;
static pthread_t hold_test_thread;

int getaddrinfo(const char *node, const char *service,
		const struct addrinfo *hints, struct addrinfo **res)
{
	static int (*real)(const char *, const char *,
			   const struct addrinfo *, struct addrinfo **);

	if (!real)
		real = (__typeof__(real))dlsym(RTLD_NEXT, "getaddrinfo");
	/*
	 * Never hold the submitting thread: with no worker available,
	 * getaddrinfo_a() drains the queue synchronously on that thread.
	 */
	if (__atomic_load_n(&hold_lookup, __ATOMIC_ACQUIRE) &&
	    !pthread_equal(pthread_self(), hold_test_thread)) {
		__atomic_store_n(&hold_entered, 1, __ATOMIC_RELEASE);
		while (!__atomic_load_n(&hold_release, __ATOMIC_ACQUIRE))
			sleep_ms(1);
	}
	if (!real) {
		*res = NULL;
		return EAI_SYSTEM;
	}
	return real(node, service, hints, res);
}

/*
 * The numbers the shim must speak are glibc's.  The GNU completion codes
 * are the interesting ones: they are not part of POSIX.
 */
static void test_reference_values(void)
{
	CHECK_INT("EAI_NONAME", EAI_NONAME, -2);
	CHECK_INT("EAI_AGAIN", EAI_AGAIN, -3);
	CHECK_INT("EAI_FAIL", EAI_FAIL, -4);
	CHECK_INT("EAI_FAMILY", EAI_FAMILY, -6);
	CHECK_INT("EAI_SERVICE", EAI_SERVICE, -8);
	CHECK_INT("EAI_MEMORY", EAI_MEMORY, -10);
	CHECK_INT("EAI_SYSTEM", EAI_SYSTEM, -11);
	CHECK_INT("EAI_INPROGRESS", EAI_INPROGRESS, -100);
	CHECK_INT("EAI_CANCELED", EAI_CANCELED, -101);
	CHECK_INT("EAI_NOTCANCELED", EAI_NOTCANCELED, -102);
	CHECK_INT("EAI_ALLDONE", EAI_ALLDONE, -103);
	CHECK_INT("EAI_INTR", EAI_INTR, -104);
	CHECK_INT("GAI_WAIT", GAI_WAIT, 0);
	CHECK_INT("GAI_NOWAIT", GAI_NOWAIT, 1);
}

static void test_bad_mode(void)
{
	struct gaicb cb;
	struct addrinfo hints;
	struct gaicb *list[1] = { &cb };
	int rc;

	init_lookup(&cb, &hints, "localhost", "80", AF_INET, SOCK_STREAM, 0);
	errno = 0;
	rc = getaddrinfo_a(12345, list, 1, NULL);
	CHECK_INT("bad mode return", rc, EAI_SYSTEM);
	CHECK_INT("bad mode errno", errno, EINVAL);
}

static void test_wait_localhost(void)
{
	struct gaicb cb;
	struct addrinfo hints;
	struct gaicb *list[1] = { &cb };
	int rc;

	init_lookup(&cb, &hints, "localhost", "80", AF_INET, SOCK_STREAM, 0);
	rc = getaddrinfo_a(GAI_WAIT, list, 1, NULL);
	CHECK_INT("GAI_WAIT localhost return", rc, 0);
	CHECK_INT("GAI_WAIT localhost gai_error", gai_error(&cb), 0);
	CHECK(cb.ar_result != NULL);
	if (cb.ar_result) {
		CHECK_INT("localhost family", cb.ar_result->ai_family, AF_INET);
		CHECK(cb.ar_result->ai_addr != NULL);
		if (cb.ar_result->ai_addr) {
			struct sockaddr_in *sin =
				(struct sockaddr_in *)cb.ar_result->ai_addr;

			CHECK_INT("localhost port", ntohs(sin->sin_port), 80);
		}
		freeaddrinfo(cb.ar_result);
	}
}

static void test_wait_numeric(void)
{
	struct gaicb cb;
	struct addrinfo hints;
	struct gaicb *list[1] = { &cb };
	int rc;

	init_lookup(&cb, &hints, "127.0.0.1", "80", AF_INET, SOCK_STREAM,
		    AI_NUMERICHOST);
	rc = getaddrinfo_a(GAI_WAIT, list, 1, NULL);
	CHECK_INT("GAI_WAIT numeric return", rc, 0);
	CHECK_INT("GAI_WAIT numeric gai_error", gai_error(&cb), 0);
	CHECK(cb.ar_result != NULL);
	if (cb.ar_result && cb.ar_result->ai_addr) {
		struct sockaddr_in *sin =
			(struct sockaddr_in *)cb.ar_result->ai_addr;

		CHECK_INT("numeric family", sin->sin_family, AF_INET);
		CHECK(sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK));
	}
	if (cb.ar_result)
		freeaddrinfo(cb.ar_result);
}

static void test_wait_invalid(void)
{
	struct gaicb cb;
	struct addrinfo hints;
	struct gaicb *list[1] = { &cb };
	int rc;

	/* A name that cannot be numeric: rejected without any DNS traffic. */
	init_lookup(&cb, &hints, "not-a-number.invalid", "80", AF_INET,
		    SOCK_STREAM, AI_NUMERICHOST);
	rc = getaddrinfo_a(GAI_WAIT, list, 1, NULL);
	CHECK_INT("invalid name return", rc, 0);
	CHECK_INT("invalid name gai_error", gai_error(&cb), EAI_NONAME);
	CHECK(cb.ar_result == NULL);

	init_lookup(&cb, &hints, "127.0.0.1", "g2m-no-such-service", AF_INET,
		    SOCK_STREAM, AI_NUMERICHOST);
	rc = getaddrinfo_a(GAI_WAIT, list, 1, NULL);
	CHECK_INT("invalid service return", rc, 0);
	CHECK_INT("invalid service gai_error", gai_error(&cb), EAI_SERVICE);
	CHECK(cb.ar_result == NULL);

	init_lookup(&cb, &hints, "127.0.0.1", "80", 12345, SOCK_STREAM,
		    AI_NUMERICHOST);
	rc = getaddrinfo_a(GAI_WAIT, list, 1, NULL);
	CHECK_INT("invalid family return", rc, 0);
	CHECK_INT("invalid family gai_error", gai_error(&cb), EAI_FAMILY);
	CHECK(cb.ar_result == NULL);
}

static void test_wait_multiple(void)
{
	struct gaicb cbs[3];
	struct addrinfo hints[3];
	struct gaicb *list[4] = { &cbs[0], NULL, &cbs[1], &cbs[2] };
	int rc;

	init_lookup(&cbs[0], &hints[0], "localhost", "80", AF_INET,
		    SOCK_STREAM, 0);
	init_lookup(&cbs[1], &hints[1], "127.0.0.1", "80", AF_INET,
		    SOCK_STREAM, AI_NUMERICHOST);
	init_lookup(&cbs[2], &hints[2], "bad name", "80", AF_INET,
		    SOCK_STREAM, AI_NUMERICHOST);

	rc = getaddrinfo_a(GAI_WAIT, list, 4, NULL);
	CHECK_INT("multiple return", rc, 0);
	CHECK_INT("multiple localhost", gai_error(&cbs[0]), 0);
	CHECK_INT("multiple numeric", gai_error(&cbs[1]), 0);
	CHECK_INT("multiple invalid", gai_error(&cbs[2]), EAI_NONAME);

	for (int i = 0; i < 3; i++)
		if (cbs[i].ar_result)
			freeaddrinfo(cbs[i].ar_result);
}

static void test_nowait_poll(void)
{
	struct gaicb cb;
	struct addrinfo hints;
	struct gaicb *list[1] = { &cb };
	int rc;
	int early;

	init_lookup(&cb, &hints, "localhost", "80", AF_INET, SOCK_STREAM, 0);
	rc = getaddrinfo_a(GAI_NOWAIT, list, 1, NULL);
	CHECK_INT("GAI_NOWAIT return", rc, 0);
	early = gai_error(&cb);
	CHECK(early == EAI_INPROGRESS || early == 0);
	CHECK_INT("GAI_NOWAIT polled result", wait_error(&cb, 10000), 0);
	if (cb.ar_result)
		freeaddrinfo(cb.ar_result);

	/* A finished request is no longer cancelable. */
	CHECK_INT("cancel finished", gai_cancel(&cb), EAI_ALLDONE);
}

/*
 * gai_suspend only returns 0 for a request that was still running when it
 * was called; already finished entries give EAI_ALLDONE, exactly like
 * glibc.  Several requests are used so that at least one is still running.
 */
static void test_suspend(void)
{
	enum { N = 16 };
	struct gaicb cbs[N];
	struct addrinfo hints[N];
	struct gaicb *reqs[N];
	const struct gaicb *clist[N];
	struct timespec ten_seconds = { 10, 0 };
	int got_zero = 0;

	for (int attempt = 0; attempt < 3 && !got_zero; attempt++) {
		for (int i = 0; i < N; i++) {
			init_lookup(&cbs[i], &hints[i], "localhost", "80",
				    AF_INET, SOCK_STREAM, 0);
			reqs[i] = &cbs[i];
			clist[i] = &cbs[i];
		}
		CHECK_INT("suspend burst submit",
			  getaddrinfo_a(GAI_NOWAIT, reqs, N, NULL), 0);
		int rc = gai_suspend(clist, N, &ten_seconds);

		CHECK(rc == 0 || rc == EAI_ALLDONE);
		got_zero = (rc == 0);
		for (int i = 0; i < N; i++) {
			CHECK(wait_error(&cbs[i], 10000) != EAI_INPROGRESS);
			if (cbs[i].ar_result)
				freeaddrinfo(cbs[i].ar_result);
		}
	}
	CHECK(got_zero);

	/* Everything is finished now; glibc reports EAI_ALLDONE. */
	CHECK_INT("suspend finished", gai_suspend(clist, N, NULL),
		  EAI_ALLDONE);
	CHECK_INT("suspend empty", gai_suspend(NULL, 0, NULL), EAI_ALLDONE);
	{
		struct gaicb *none[2] = { NULL, NULL };

		CHECK_INT("suspend null entries",
			  gai_suspend((const struct gaicb *const *)none, 2,
				      NULL), EAI_ALLDONE);
	}
}

/*
 * Timeout: the last request of a long queue cannot possibly finish within
 * the timeout, so gai_suspend must report EAI_AGAIN.  Using the tail also
 * checks that completions of requests *not* in the list do not end the
 * wait: both glibc and the shim keep waiting while a listed request runs.
 */
static void test_suspend_timeout(void)
{
	enum { N = 16384 };
	struct timespec tiny = { 0, 1000000 };	/* 1 ms */
	struct gaicb *cbs = calloc(N, sizeof *cbs);
	struct addrinfo *hints = calloc(N, sizeof *hints);
	struct gaicb **reqs = calloc(N, sizeof *reqs);
	int unfinished = 0;
	int rc;

	CHECK(cbs && hints && reqs);
	if (!cbs || !hints || !reqs) {
		free(cbs);
		free(hints);
		free(reqs);
		return;
	}

	for (int i = 0; i < N; i++) {
		init_lookup(&cbs[i], &hints[i], "localhost", "80", AF_INET,
			    SOCK_STREAM, 0);
		reqs[i] = &cbs[i];
	}
	CHECK_INT("timeout burst submit",
		  getaddrinfo_a(GAI_NOWAIT, reqs, N, NULL), 0);

	rc = gai_suspend((const struct gaicb *const *)&reqs[N - 1], 1,
			 &tiny);
	CHECK_INT("suspend timeout", rc, EAI_AGAIN);

	for (int i = 0; i < N; i++) {
		if (wait_error(&cbs[i], 10000) == EAI_INPROGRESS)
			unfinished++;
		if (cbs[i].ar_result)
			freeaddrinfo(cbs[i].ar_result);
	}
	CHECK_INT("timeout burst completion", unfinished, 0);

	free(cbs);
	free(hints);
	free(reqs);
}

static void test_cancel(void)
{
	enum { N = 64 };
	struct gaicb cbs[N];
	struct addrinfo hints[N];
	struct gaicb *reqs[N];
	long long deadline;
	int rc;

	for (int i = 0; i < N; i++) {
		init_lookup(&cbs[i], &hints[i], "localhost", "80",
			    AF_INET, SOCK_STREAM, 0);
		reqs[i] = &cbs[i];
	}

	/*
	 * Park every pool worker inside getaddrinfo().  N is larger than
	 * the fixed worker pool, so the tail cannot be popped while the
	 * head is held: canceling it exercises the queued case.
	 */
	__atomic_store_n(&hold_entered, 0, __ATOMIC_RELAXED);
	__atomic_store_n(&hold_release, 0, __ATOMIC_RELAXED);
	__atomic_store_n(&hold_lookup, 1, __ATOMIC_RELEASE);

	rc = getaddrinfo_a(GAI_NOWAIT, reqs, N, NULL);
	CHECK_INT("cancel burst submit", rc, 0);
	if (rc == 0) {
		deadline = now_ms() + 10000;
		while (!__atomic_load_n(&hold_entered, __ATOMIC_ACQUIRE) &&
		       now_ms() < deadline)
			sleep_ms(1);
		CHECK(__atomic_load_n(&hold_entered, __ATOMIC_ACQUIRE));

		CHECK_INT("cancel queued",
			  gai_cancel(&cbs[N - 1]), EAI_CANCELED);
		CHECK_INT("gai_error after cancel",
			  gai_error(&cbs[N - 1]), EAI_CANCELED);
		CHECK_INT("cancel twice",
			  gai_cancel(&cbs[N - 1]), EAI_ALLDONE);
		/* FIFO: the head is one of the requests a worker runs. */
		CHECK_INT("cancel running head",
			  gai_cancel(&cbs[0]), EAI_NOTCANCELED);
	}

	/* Always release before waiting, including submission failure. */
	__atomic_store_n(&hold_release, 1, __ATOMIC_RELEASE);
	__atomic_store_n(&hold_lookup, 0, __ATOMIC_RELEASE);

	for (int i = 0; i < N; i++) {
		CHECK(wait_error(&cbs[i], 10000) != EAI_INPROGRESS);
		if (cbs[i].ar_result)
			freeaddrinfo(cbs[i].ar_result);
	}
}

/*
 * A request parked inside getaddrinfo() is running: gai_cancel() must say
 * EAI_NOTCANCELED and the lookup must still deliver its result afterwards.
 */
static void test_cancel_running(void)
{
	struct gaicb cb;
	struct addrinfo hints;
	struct gaicb *list[1] = { &cb };
	long long deadline;

	init_lookup(&cb, &hints, "localhost", "80", AF_INET, SOCK_STREAM, 0);
	__atomic_store_n(&hold_entered, 0, __ATOMIC_RELAXED);
	__atomic_store_n(&hold_release, 0, __ATOMIC_RELAXED);
	__atomic_store_n(&hold_lookup, 1, __ATOMIC_RELEASE);
	CHECK_INT("running submit",
		  getaddrinfo_a(GAI_NOWAIT, list, 1, NULL), 0);

	deadline = now_ms() + 10000;
	while (!__atomic_load_n(&hold_entered, __ATOMIC_ACQUIRE) &&
	       now_ms() < deadline)
		sleep_ms(1);
	CHECK(__atomic_load_n(&hold_entered, __ATOMIC_ACQUIRE));

	CHECK_INT("cancel running", gai_cancel(&cb), EAI_NOTCANCELED);

	__atomic_store_n(&hold_release, 1, __ATOMIC_RELEASE);
	__atomic_store_n(&hold_lookup, 0, __ATOMIC_RELEASE);
	CHECK_INT("running completes", wait_error(&cb, 10000), 0);
	if (cb.ar_result)
		freeaddrinfo(cb.ar_result);
}

static struct gaicb *notify_cb;
static int notify_count;
static int notify_error;
static int notify_value;

static void notify_callback(union sigval value)
{
	notify_value = value.sival_int;
	notify_error = gai_error(notify_cb);
	__atomic_store_n(&notify_count,
			 __atomic_load_n(&notify_count, __ATOMIC_RELAXED) + 1,
			 __ATOMIC_RELEASE);
}

/*
 * With several requests in one call the SIGEV_THREAD callback must run
 * exactly once, after the whole batch, and must already see a final
 * gai_error().  Canceling one request must not make the batch fire twice
 * or never.
 */
static void test_notify_thread(void)
{
	enum { N = 4 };
	struct gaicb cbs[N];
	struct addrinfo hints[N];
	struct gaicb *reqs[N];
	struct sigevent sev;
	long long deadline;

	notify_count = 0;
	notify_error = EAI_INPROGRESS;
	notify_value = 0;
	notify_cb = &cbs[0];

	for (int i = 0; i < N; i++) {
		init_lookup(&cbs[i], &hints[i], "localhost", "80", AF_INET,
			    SOCK_STREAM, 0);
		reqs[i] = &cbs[i];
	}
	memset(&sev, 0, sizeof sev);
	sev.sigev_notify = SIGEV_THREAD;
	sev.sigev_notify_function = notify_callback;
	sev.sigev_value.sival_int = 42;

	CHECK_INT("thread notify submit",
		  getaddrinfo_a(GAI_NOWAIT, reqs, N, &sev), 0);
	/* Canceling one request still leaves the batch to be fired once. */
	(void)gai_cancel(&cbs[N - 1]);

	for (int i = 0; i < N; i++) {
		CHECK(wait_error(&cbs[i], 10000) != EAI_INPROGRESS);
		if (cbs[i].ar_result)
			freeaddrinfo(cbs[i].ar_result);
	}

	deadline = now_ms() + 10000;
	while (__atomic_load_n(&notify_count, __ATOMIC_ACQUIRE) == 0 &&
	       now_ms() < deadline)
		sleep_ms(1);
	CHECK_INT("thread notification count", notify_count, 1);
	CHECK_INT("thread notification value", notify_value, 42);
	CHECK(notify_error != EAI_INPROGRESS);

	/* An empty list still fires the notification exactly once. */
	__atomic_store_n(&notify_count, 0, __ATOMIC_RELEASE);
	CHECK_INT("empty notify submit",
		  getaddrinfo_a(GAI_NOWAIT, NULL, 0, &sev), 0);
	deadline = now_ms() + 10000;
	while (__atomic_load_n(&notify_count, __ATOMIC_ACQUIRE) == 0 &&
	       now_ms() < deadline)
		sleep_ms(1);
	CHECK_INT("empty notify count",
		  __atomic_load_n(&notify_count, __ATOMIC_ACQUIRE), 1);
}

static volatile sig_atomic_t usr1_seen;

static void usr1_handler(int signo)
{
	(void)signo;
	usr1_seen = 1;
}

/*
 * SIGEV_SIGNAL delivery is informational: glibc 2.41's own signal
 * notification is an ENOSYS stub, so a missing signal is not a failure of
 * the shim's compatibility contract.
 */
static void test_notify_signal(void)
{
	struct gaicb cb;
	struct addrinfo hints;
	struct gaicb *list[1] = { &cb };
	struct sigevent sev;
	long long deadline;

	usr1_seen = 0;
	signal(SIGUSR1, usr1_handler);

	init_lookup(&cb, &hints, "localhost", "80", AF_INET, SOCK_STREAM, 0);
	memset(&sev, 0, sizeof sev);
	sev.sigev_notify = SIGEV_SIGNAL;
	sev.sigev_signo = SIGUSR1;
	sev.sigev_value.sival_int = 7;

	CHECK_INT("signal notify submit",
		  getaddrinfo_a(GAI_NOWAIT, list, 1, &sev), 0);
	CHECK_INT("signal notify lookup", wait_error(&cb, 10000), 0);
	deadline = now_ms() + 2000;
	while (!usr1_seen && now_ms() < deadline)
		sleep_ms(1);
	if (usr1_seen)
		printf("PASS SIGEV_SIGNAL notification\n");
	else
		printf("NOTE SIGEV_SIGNAL not delivered "
		       "(glibc 2.41 has an ENOSYS stub here)\n");

	/* Ignore instead of SIG_DFL: a late queued signal must not kill us. */
	signal(SIGUSR1, SIG_IGN);
	if (cb.ar_result)
		freeaddrinfo(cb.ar_result);
}

static void run(const char *name, void (*fn)(void))
{
	int before = failures;

	fn();
	if (failures == before)
		printf("PASS %s\n", name);
	else
		printf("FAIL %s (%d)\n", name, failures - before);
}

int main(void)
{
	hold_test_thread = pthread_self();
	setvbuf(stdout, NULL, _IONBF, 0);
	run("reference-values", test_reference_values);
	run("bad-mode", test_bad_mode);
	run("wait-localhost", test_wait_localhost);
	run("wait-numeric", test_wait_numeric);
	run("wait-invalid", test_wait_invalid);
	run("wait-multiple", test_wait_multiple);
	run("nowait-poll", test_nowait_poll);
	run("suspend", test_suspend);
	run("suspend-timeout", test_suspend_timeout);
	run("cancel", test_cancel);
	run("cancel-running", test_cancel_running);
	run("notify-thread", test_notify_thread);
	run("notify-signal", test_notify_signal);

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("gai_compat OK");
	return 0;
}
