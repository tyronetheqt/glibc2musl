#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <time.h>

int main(void)
{
	pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
	pthread_cond_t c = PTHREAD_COND_INITIALIZER;
	struct timespec ts;
	int r;

	pthread_mutex_lock(&m);
	clock_gettime(CLOCK_MONOTONIC, &ts);
	ts.tv_nsec += 50000000;
	if (ts.tv_nsec >= 1000000000) {
		ts.tv_nsec -= 1000000000;
		ts.tv_sec++;
	}
	r = pthread_cond_clockwait(&c, &m, CLOCK_MONOTONIC, &ts);
	pthread_mutex_unlock(&m);
	if (r != ETIMEDOUT) {
		printf("pthread_cond_clockwait -> %d\n", r);
		return 1;
	}
	puts("pthread_clock OK");
	return 0;
}
