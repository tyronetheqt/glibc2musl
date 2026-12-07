/*
 * Tests for src/lib/caller_class.c.
 *
 * This binary is glibc-linked (built by scripts/build-glibc-test.sh) but
 * runs on musl's loader with libglibc2musl.so.1 preloaded.  The process
 * therefore contains both kinds of object: this executable lists
 * libc.so.6 in DT_NEEDED and must classify as glibc, while the shim is
 * musl-linked and must classify as musl.  The primitive is reached
 * through dlsym because the test links against glibc, not the shim.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include "../include/caller_class.h"

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s\n",		\
				__FILE__, __LINE__, #cond);		\
			failures++;					\
		}							\
	} while (0)

#define CHECK_CLASS(what, address, want)				\
	do {								\
		int got_ = classify(address);				\
		if (got_ != (want)) {					\
			fprintf(stderr,					\
				"FAIL %s: got %d, want %d\n",		\
				what, got_, want);			\
			failures++;					\
		}							\
	} while (0)

typedef int (*g2m_classify_fn)(const void *);
typedef void (*g2m_reset_fn)(void);

static g2m_classify_fn classify;
static g2m_reset_fn reset_cache;
static void *shim_code;

/*
 * The return address of this function is a call site in the glibc-linked
 * test executable, which is exactly the "own frame" case.
 */
static __attribute__((noinline)) int classify_caller(void)
{
	return classify(__builtin_return_address(0));
}

static void test_glibc_caller(void)
{
	CHECK(classify_caller() == G2M_CALLER_GLIBC);
}

/*
 * The shim is musl-native code already loaded in this process: an
 * address inside it must be classified as musl, not glibc.
 */
static void test_musl_caller(void)
{
	void *musl_code;

	CHECK(shim_code != NULL);
	CHECK_CLASS("musl-linked shim", shim_code, G2M_CALLER_MUSL);

	/* The shim does not interpose write, so RTLD_NEXT reaches musl's
	 * own libc, the musl-native helper in this process. */
	musl_code = dlsym(RTLD_NEXT, "write");
	if (musl_code)
		CHECK_CLASS("musl libc", musl_code, G2M_CALLER_MUSL);
}

static void test_unknown(void)
{
	void *anon;

	CHECK_CLASS("NULL", NULL, G2M_CALLER_UNKNOWN);
	CHECK_CLASS("unmapped", (const void *)(uintptr_t)1,
		    G2M_CALLER_UNKNOWN);

	/*
	 * Anonymous memory has no ELF object to classify.  Unlike heap or
	 * stack pointers, this mapping is created explicitly, so the
	 * expectation does not depend on the allocator, ASLR or sanitizer
	 * instrumentation (the contract leaves data pointers unspecified).
	 */
	anon = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(anon != MAP_FAILED);
	if (anon != MAP_FAILED) {
		CHECK_CLASS("anonymous mapping", anon, G2M_CALLER_UNKNOWN);
		munmap(anon, 4096);
	}
}

/* ---- concurrent cache consistency ------------------------------------ */

#define WORKERS 8
#define WORKER_ITERS 400
#define RESETS 400

struct worker {
	int bad;
};

static void *worker_main(void *arg)
{
	struct worker *w = arg;
	int i;

	for (i = 0; i < WORKER_ITERS; i++) {
		if (classify_caller() != G2M_CALLER_GLIBC)
			w->bad++;
		if (classify(shim_code) != G2M_CALLER_MUSL)
			w->bad++;
		if (classify(NULL) != G2M_CALLER_UNKNOWN)
			w->bad++;
	}
	return NULL;
}

static void *reset_main(void *arg)
{
	int i;

	(void)arg;
	for (i = 0; i < RESETS; i++)
		reset_cache();
	return NULL;
}

static void test_threads(void)
{
	pthread_t workers[WORKERS];
	pthread_t resetter;
	struct worker w[WORKERS];
	int i, bad = 0;

	memset(w, 0, sizeof w);
	CHECK(pthread_create(&resetter, NULL, reset_main, NULL) == 0);
	for (i = 0; i < WORKERS; i++)
		CHECK(pthread_create(&workers[i], NULL, worker_main,
				     &w[i]) == 0);
	for (i = 0; i < WORKERS; i++) {
		CHECK(pthread_join(workers[i], NULL) == 0);
		bad += w[i].bad;
	}
	CHECK(pthread_join(resetter, NULL) == 0);
	CHECK(bad == 0);

	/* A reset must only invalidate: the answers stay the same. */
	reset_cache();
	CHECK(classify_caller() == G2M_CALLER_GLIBC);
	CHECK(classify(shim_code) == G2M_CALLER_MUSL);
	CHECK(classify(NULL) == G2M_CALLER_UNKNOWN);
}

int main(void)
{
	classify = (g2m_classify_fn)dlsym(RTLD_DEFAULT,
					  "g2m_caller_is_glibc");
	reset_cache = (g2m_reset_fn)dlsym(RTLD_DEFAULT,
					  "g2m_caller_class_reset");
	if (!classify || !reset_cache) {
		fprintf(stderr, "FAIL dlsym: %s\n",
			dlerror() ? dlerror() : "missing shim symbols");
		return 1;
	}
	shim_code = (void *)(uintptr_t)classify;

	reset_cache();
	test_glibc_caller();
	test_musl_caller();
	test_unknown();
	test_threads();

	if (failures) {
		printf("caller_class: %d failure(s)\n", failures);
		return 1;
	}
	printf("caller_class: ok\n");
	return 0;
}
