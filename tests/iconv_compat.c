/*
 * glibc-linked checks for src/lib/iconv_compat.c.
 *
 * The test is built against the glibc development sysroot and run through
 * the shim, so iconv_open/iconv/iconv_close are musl's implementations while
 * the __gconv_* names and iconvctl are supplied by the shim.
 *
 * iconvctl is a GNU libiconv extension that glibc never exported, so it is
 * resolved with dlsym(RTLD_DEFAULT).  The __gconv_* functions do exist in
 * glibc's libc.so.6 (GLIBC_PRIVATE); referencing them directly is fine
 * because musl's loader matches versioned references by name.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <gconv.h>
#include <iconv.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* glibc 2.41 gconv_int.h: struct gconv_spec (not installed publicly). */
struct gconv_spec {
	char *fromcode;
	char *tocode;
	bool translit;
	bool ignore;
};

/* glibc's private gconv entry points (declared here; gconv.h only has the
 * data types). */
extern struct gconv_spec *__gconv_create_spec(struct gconv_spec *,
					      const char *,
					      const char *);
extern void __gconv_destroy_spec(struct gconv_spec *);
extern void *__gconv_get_cache(void);
extern void *__gconv_get_modules_db(void);
extern void *__gconv_get_alias_db(void);
extern int __gconv_open(struct gconv_spec *, __gconv_t *, int);
extern int __gconv_transliterate(struct __gconv_step *,
				 struct __gconv_step_data *,
				 const unsigned char *,
				 const unsigned char **,
				 const unsigned char *,
				 unsigned char **, size_t *);

/* Request numbers from GNU libiconv's <iconv.h>. */
#define ICONV_TRIVIALP 0
#define ICONV_GET_TRANSLITERATE 1
#define ICONV_SET_TRANSLITERATE 2
#define ICONV_GET_DISCARD_ILSEQ 3
#define ICONV_SET_DISCARD_ILSEQ 4
#define ICONV_GET_ILSEQ_INVALID 5
#define ICONV_SET_ILSEQ_INVALID 6

typedef int (*iconvctl_fn)(iconv_t, int, void *);

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL %s:%d: %s\n",			\
			__FILE__, __LINE__, #cond);			\
		failures++;						\
	}								\
} while (0)

static iconvctl_fn get_iconvctl(void)
{
	return (iconvctl_fn)dlsym(RTLD_DEFAULT, "iconvctl");
}

static void check_iconv_and_ctl(void)
{
	iconv_t cd = iconv_open("UTF-8", "ISO-8859-1");
	char in[] = "caf\xe9";
	char out[32];
	char *inp = in;
	char *outp = out;
	size_t inleft = sizeof(in) - 1;
	size_t outleft = sizeof(out);
	size_t r;
	iconvctl_fn ctl;
	int one = 1;
	int got = -1;

	CHECK(cd != (iconv_t)-1);
	if (cd == (iconv_t)-1)
		return;

	r = iconv(cd, &inp, &inleft, &outp, &outleft);
	CHECK(r != (size_t)-1);
	CHECK(inleft == 0);
	CHECK((size_t)(outp - out) == 5);
	CHECK(memcmp(out, "caf\xc3\xa9", 5) == 0);

	ctl = get_iconvctl();
	CHECK(ctl != NULL);
	if (ctl) {
		/* Round-trip each settable option. */
		CHECK(ctl(cd, ICONV_SET_DISCARD_ILSEQ, &one) == 0);
		CHECK(ctl(cd, ICONV_GET_DISCARD_ILSEQ, &got) == 0);
		CHECK(got == 1);

		got = -1;
		CHECK(ctl(cd, ICONV_SET_TRANSLITERATE, &one) == 0);
		CHECK(ctl(cd, ICONV_GET_TRANSLITERATE, &got) == 0);
		CHECK(got == 1);

		got = -1;
		CHECK(ctl(cd, ICONV_SET_ILSEQ_INVALID, &one) == 0);
		CHECK(ctl(cd, ICONV_GET_ILSEQ_INVALID, &got) == 0);
		CHECK(got == 1);

		/* A fresh descriptor has the documented defaults. */
		{
			iconv_t cd2 = iconv_open("UTF-8", "UTF-8");
			CHECK(cd2 != (iconv_t)-1);
			if (cd2 != (iconv_t)-1) {
				got = -1;
				CHECK(ctl(cd2, ICONV_GET_DISCARD_ILSEQ,
					  &got) == 0);
				CHECK(got == 0);
				got = -1;
				CHECK(ctl(cd2, ICONV_TRIVIALP, &got) == 0);
				CHECK(got == 0); /* best effort: unknown */
				iconv_close(cd2);
			}
		}

		errno = 0;
		CHECK(ctl(cd, 9999, &got) == -1);
		CHECK(errno == EINVAL);

		errno = 0;
		CHECK(ctl((iconv_t)-1, ICONV_SET_DISCARD_ILSEQ, &one) == -1);
		CHECK(errno == EBADF);
	}

	iconv_close(cd);
}

static void check_gconv_spec(void)
{
	struct gconv_spec spec;
	struct gconv_spec spec2;
	struct gconv_spec *sp;

	memset(&spec, 0xaa, sizeof(spec));
	sp = __gconv_create_spec(&spec, "UTF-8", "ISO-8859-1");
	CHECK(sp == &spec);
	CHECK(sp != NULL);
	if (!sp)
		return;
	/* strip() upper-cases and pads to exactly two '/'. */
	CHECK(sp->fromcode != NULL);
	CHECK(sp->tocode != NULL);
	if (sp->fromcode)
		CHECK(strcmp(sp->fromcode, "UTF-8//") == 0);
	if (sp->tocode)
		CHECK(strcmp(sp->tocode, "ISO-8859-1//") == 0);
	CHECK(sp->translit == false);
	CHECK(sp->ignore == false);
	__gconv_destroy_spec(sp);
	CHECK(sp->fromcode == NULL);
	CHECK(sp->tocode == NULL);

	/* Destination suffix options set the flags and are removed. */
	memset(&spec2, 0, sizeof(spec2));
	sp = __gconv_create_spec(&spec2, "utf-8",
				 "iso-8859-1//TRANSLIT,IGNORE");
	CHECK(sp == &spec2);
	if (sp) {
		CHECK(sp->fromcode && strcmp(sp->fromcode, "UTF-8//") == 0);
		CHECK(sp->tocode && strcmp(sp->tocode, "ISO-8859-1//") == 0);
		CHECK(sp->translit == true);
		CHECK(sp->ignore == true);
		__gconv_destroy_spec(sp);
	}
}

static void check_gconv_getters(void)
{
	CHECK(__gconv_get_cache() == NULL);
	CHECK(__gconv_get_modules_db() == NULL);
	CHECK(__gconv_get_alias_db() == NULL);
}

static void check_gconv_transliterate(void)
{
	struct __gconv_step step;
	struct __gconv_step_data data;
	unsigned char in[] = { 'A', 'B', 'C', 'D' };
	const unsigned char *inp = in;
	unsigned char out[8];
	unsigned char *outp = out;
	size_t irreversible = 0;
	int r;
	size_t i;

	memset(&step, 0, sizeof(step));
	memset(&data, 0, sizeof(data));
	data.__statep = &data.__state;
	memset(out, 0x5a, sizeof(out));

	r = __gconv_transliterate(&step, &data, in, &inp, in + sizeof(in),
				  &outp, &irreversible);

	CHECK(r == __GCONV_ILLEGAL_INPUT);
	CHECK(inp == in);
	CHECK(outp == out);
	CHECK(irreversible == 0);
	for (i = 0; i < sizeof(out); i++)
		CHECK(out[i] == 0x5a);
	/* glibc's __gconv_mark_illegal_input sets this private flag. */
	CHECK((data.__flags & (int)(1U << 30)) != 0);
}

static void check_gconv_open(void)
{
	struct gconv_spec spec;
	__gconv_t handle = (__gconv_t)0x1;
	int r;

	CHECK(__gconv_create_spec(&spec, "UTF-8", "ISO-8859-1") != NULL);
	r = __gconv_open(&spec, &handle, 0);
	CHECK(r == __GCONV_NOCONV);
	CHECK(handle == NULL);
	__gconv_destroy_spec(&spec);
}

int main(void)
{
	check_iconv_and_ctl();
	check_gconv_spec();
	check_gconv_getters();
	check_gconv_transliterate();
	check_gconv_open();

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	puts("iconv_compat: all checks passed");
	return 0;
}
