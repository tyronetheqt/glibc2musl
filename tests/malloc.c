/*
 * glibc-linked malloc/mcheck test.  Built against the glibc sysroot by
 * tests/run.sh and executed through the musl loader with libglibc2musl
 * preloaded.  It checks the shim's honest, best-effort malloc introspection:
 * XML from malloc_info, accepted-but-inert mallopt parameters, page-aligned
 * pvalloc, legacy hook storage and the documented mcheck failure.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <malloc.h>
#include <mcheck.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern void *__libc_malloc(size_t);
extern void __libc_free(void *);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

static void *dummy_malloc(size_t n, const void *caller)
{
	(void)caller;
	return malloc(n);
}

static void dummy_free(void *p, const void *caller)
{
	(void)caller;
	free(p);
}

static size_t count_char(const char *s, char c)
{
	size_t n = 0;

	for (; *s; s++)
		if (*s == c)
			n++;
	return n;
}

/* Cheap well-formedness check: tags alternate '<' ... '>' and all close. */
static int xml_balanced(const char *s)
{
	int open = 0;

	for (; *s; s++) {
		if (*s == '<') {
			if (open)
				return 0;
			open = 1;
		} else if (*s == '>') {
			if (!open)
				return 0;
			open = 0;
		}
	}
	return open == 0;
}

static size_t read_all(FILE *f, char *buf, size_t cap)
{
	size_t n;

	rewind(f);
	n = fread(buf, 1, cap - 1, f);
	buf[n] = '\0';
	return n;
}

int main(void)
{
	char *p = __libc_malloc(32);
	struct mallinfo mi;
	struct mallinfo2 mi2;
	FILE *f;
	void *q;
	char xml[8192];
	size_t n;
	int rc;
	uintptr_t page;

	if (!p) return 1;
	strcpy(p, "x");
	p = __libc_realloc(p, 64);
	__libc_free(p);

	mi = mallinfo();
	mi2 = mallinfo2();
	(void)mi;
	(void)mi2;

	/* malloc_info: glibc-shaped, well-formed XML with zeroed counters. */
	f = tmpfile();
	if (!f) return 2;
	CHECK(malloc_info(0, f) == 0);
	n = read_all(f, xml, sizeof xml);
	CHECK(n > 0);
	CHECK(strncmp(xml, "<malloc", 7) == 0);
	CHECK(count_char(xml, '<') == count_char(xml, '>'));
	CHECK(xml_balanced(xml));
	CHECK(strstr(xml, "<heap nr=\"0\">") != NULL);
	CHECK(strstr(xml, "</malloc>") != NULL);

	/* Nonzero options are rejected with -1/EINVAL. */
	errno = 0;
	CHECK(malloc_info(1, f) == -1);
	CHECK(errno == EINVAL);

	/* A null stream is rejected too, not dereferenced. */
	errno = 0;
	CHECK(malloc_info(0, NULL) == -1);
	CHECK(errno == EINVAL);
	fclose(f);

	/* mallopt: known glibc parameters are accepted no-ops, unknown fail. */
	CHECK(mallopt(M_MXFAST, 64) == 1);
	CHECK(mallopt(M_TRIM_THRESHOLD, 0) == 1);
	CHECK(mallopt(M_ARENA_MAX, 1) == 1);
	CHECK(mallopt(-99, 0) == 0);

	/* malloc_stats must be honest and must not crash. */
	malloc_stats();

	/* pvalloc: at least one page, page-aligned, and freeable. */
	q = pvalloc(1);
	CHECK(q != NULL);
	if (q) {
		page = (uintptr_t)getpagesize();
		CHECK(page != 0 && ((uintptr_t)q % page) == 0);
		memset(q, 0xab, 1);
		free(q);
	}

	/* Rounding must not wrap around on an impossible size. */
	errno = 0;
	CHECK(pvalloc((size_t)-1) == NULL);
	CHECK(errno == ENOMEM);

	/*
	 * Legacy hook variables.  They were removed from glibc's headers in
	 * 2.34 and only remain as non-default-versioned symbols, so resolve
	 * them with dlsym instead of a link-time reference.
	 */
	{
		void *(*volatile *mh)(size_t, const void *);
		void (*volatile *fh)(void *, const void *);
		void *(**rh)(void *, size_t, const void *);
		void *(**alh)(size_t, size_t, const void *);
		void (**amh)(void);
		void (**mih)(void);

		mh = (void *(*volatile *)(size_t, const void *))
			dlsym(RTLD_DEFAULT, "__malloc_hook");
		fh = (void (*volatile *)(void *, const void *))
			dlsym(RTLD_DEFAULT, "__free_hook");
		rh = (void *(**)(void *, size_t, const void *))
			dlsym(RTLD_DEFAULT, "__realloc_hook");
		alh = (void *(**)(size_t, size_t, const void *))
			dlsym(RTLD_DEFAULT, "__memalign_hook");
		amh = (void (**)(void))
			dlsym(RTLD_DEFAULT, "__after_morecore_hook");
		mih = (void (**)(void))
			dlsym(RTLD_DEFAULT, "__malloc_initialize_hook");

		CHECK(mh != NULL && *mh == NULL);
		CHECK(fh != NULL && *fh == NULL);
		CHECK(rh != NULL && *rh == NULL);
		CHECK(alh != NULL && *alh == NULL);
		CHECK(amh != NULL && *amh == NULL);
		CHECK(mih != NULL && *mih == NULL);

		if (mh) {
			*mh = dummy_malloc;
			CHECK(*mh == dummy_malloc);
			*mh = NULL;
		}
		if (fh) {
			*fh = dummy_free;
			CHECK(*fh == dummy_free);
			*fh = NULL;
		}
	}

	/* Documented behavior: no heap checking exists, so mcheck fails
	 * with ENOSYS and the allocator keeps working afterwards. */
	errno = 0;
	rc = mcheck(NULL);
	CHECK(rc == -1);
	CHECK(errno == ENOSYS);
	mcheck_check_all();
	q = malloc(16);
	CHECK(q != NULL);
	free(q);

	if (failures) {
		printf("malloc FAILED (%d failures)\n", failures);
		return 1;
	}
	puts("malloc OK");
	return 0;
}
