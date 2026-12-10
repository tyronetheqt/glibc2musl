/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

static void on_alarm(int sig)
{
	(void)sig;
	_exit(3); /* a wrong-clock wait must fail, not hang forever */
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

static long elapsed_ms(const struct timespec *a, const struct timespec *b)
{
	return (long)((b->tv_sec - a->tv_sec) * 1000
		      + (b->tv_nsec - a->tv_nsec) / 1000000);
}

int main(void)
{
	pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
	pthread_cond_t c = PTHREAD_COND_INITIALIZER;
	struct timespec ts;

	signal(SIGALRM, on_alarm);
	alarm(60);

	/* Default (realtime) cond with a monotonic clockwait deadline. */
	pthread_mutex_lock(&m);
	deadline_in(&ts, CLOCK_MONOTONIC, 50);
	CHECK(pthread_cond_clockwait(&c, &m, CLOCK_MONOTONIC, &ts) == ETIMEDOUT);
	pthread_mutex_unlock(&m);

	/* A CLOCK_MONOTONIC cond: the deadline musl sees must be monotonic.
	 * Converting it to realtime (the old bug) makes it look far in the
	 * future, i.e. an effectively infinite wait. */
	{
		pthread_condattr_t ca;
		pthread_cond_t mc;
		struct timespec start, end;
		int r;

		CHECK(pthread_condattr_init(&ca) == 0);
		CHECK(pthread_condattr_setclock(&ca, CLOCK_MONOTONIC) == 0);
		CHECK(pthread_cond_init(&mc, &ca) == 0);
		CHECK(pthread_condattr_destroy(&ca) == 0);

		pthread_mutex_lock(&m);

		/* pthread_cond_timedwait already uses the cond's clock. */
		deadline_in(&ts, CLOCK_MONOTONIC, 50);
		clock_gettime(CLOCK_MONOTONIC, &start);
		r = pthread_cond_timedwait(&mc, &m, &ts);
		clock_gettime(CLOCK_MONOTONIC, &end);
		CHECK(r == ETIMEDOUT);
		CHECK(elapsed_ms(&start, &end) >= 20);
		CHECK(elapsed_ms(&start, &end) < 5000);

		/* Same clock requested: passed through unchanged. */
		deadline_in(&ts, CLOCK_MONOTONIC, 50);
		clock_gettime(CLOCK_MONOTONIC, &start);
		r = pthread_cond_clockwait(&mc, &m, CLOCK_MONOTONIC, &ts);
		clock_gettime(CLOCK_MONOTONIC, &end);
		CHECK(r == ETIMEDOUT);
		CHECK(elapsed_ms(&start, &end) >= 20);
		CHECK(elapsed_ms(&start, &end) < 5000);

		/* Realtime request converted to the cond's monotonic clock. */
		deadline_in(&ts, CLOCK_REALTIME, 50);
		clock_gettime(CLOCK_MONOTONIC, &start);
		r = pthread_cond_clockwait(&mc, &m, CLOCK_REALTIME, &ts);
		clock_gettime(CLOCK_MONOTONIC, &end);
		CHECK(r == ETIMEDOUT);
		CHECK(elapsed_ms(&start, &end) >= 20);
		CHECK(elapsed_ms(&start, &end) < 5000);

		/* Unsupported clock is rejected, not guessed. */
		deadline_in(&ts, CLOCK_MONOTONIC, 50);
		CHECK(pthread_cond_clockwait(&mc, &m, CLOCK_PROCESS_CPUTIME_ID,
					     &ts) == EINVAL);

		pthread_mutex_unlock(&m);
		CHECK(pthread_cond_destroy(&mc) == 0);
	}

	pthread_mutex_lock(&m);
	deadline_in(&ts, CLOCK_MONOTONIC, 50);
	ts.tv_nsec = 2000000000L;
	CHECK(pthread_cond_clockwait(&c, &m, CLOCK_MONOTONIC, &ts) == EINVAL);
	pthread_mutex_unlock(&m);

	alarm(0);
	if (failures) {
		printf("pthread_clock: %d failure(s)\n", failures);
		return 1;
	}
	puts("pthread_clock OK");
	return 0;
}
