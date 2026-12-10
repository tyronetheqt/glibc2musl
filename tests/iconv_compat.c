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
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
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

/* GNU libiconv 1.19 <iconv.h>: iconvctl() requests are contiguous from
 * ICONV_TRIVIALP (0) to ICONV_SET_DISCARD_NON_IDENTICAL (14).  Requests 5
 * and 6 take struct pointers, 7-10 unsigned int pointers, and the rest int
 * pointers. */
#define ICONV_LAST_REQUEST 14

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

/* Pass an aligned raw canary large enough for any libiconv argument: if the
 * shim wrote to a control's argument (including the struct pointers used by
 * requests 5 and 6), the bytes would change. */
static void check_ctl_error(iconvctl_fn ctl, iconv_t cd, int request,
			    int expected_errno)
{
	union {
		max_align_t align;
		unsigned char bytes[64];
	} arg;
	unsigned char expected[sizeof(arg)];

	memset(&arg, 0x5a, sizeof(arg));
	memset(expected, 0x5a, sizeof(expected));
	errno = 0;
	CHECK(ctl(cd, request, &arg) == -1);
	CHECK(errno == expected_errno);
	CHECK(memcmp(&arg, expected, sizeof(arg)) == 0);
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
	int request;

	CHECK(cd != (iconv_t)-1);
	if (cd == (iconv_t)-1)
		return;

	/* The shim must not get in the way of a real musl conversion. */
	r = iconv(cd, &inp, &inleft, &outp, &outleft);
	CHECK(r != (size_t)-1);
	CHECK(inleft == 0);
	CHECK((size_t)(outp - out) == 5);
	CHECK(memcmp(out, "caf\xc3\xa9", 5) == 0);

	ctl = get_iconvctl();
	CHECK(ctl != NULL);
	if (!ctl) {
		iconv_close(cd);
		return;
	}

	/*
	 * musl's descriptor is opaque to the shim, so every documented
	 * control is recognized but unsupported.  None may report success or
	 * touch its argument.
	 */
	for (request = 0; request <= ICONV_LAST_REQUEST; request++)
		check_ctl_error(ctl, cd, request, ENOTSUP);

	/* Even a NULL argument is rejected without being dereferenced. */
	for (request = 0; request <= ICONV_LAST_REQUEST; request++) {
		errno = 0;
		CHECK(ctl(cd, request, NULL) == -1);
		CHECK(errno == ENOTSUP);
	}

	/* Values outside the documented range are unknown requests. */
	check_ctl_error(ctl, cd, -1, EINVAL);
	check_ctl_error(ctl, cd, ICONV_LAST_REQUEST + 1, EINVAL);
	check_ctl_error(ctl, cd, 9999, EINVAL);

	/* Only the detectable invalid descriptors are EBADF. */
	check_ctl_error(ctl, (iconv_t)-1, 4, EBADF); /* SET_DISCARD_ILSEQ */
	check_ctl_error(ctl, NULL, 0, EBADF); /* TRIVIALP */

	iconv_close(cd);

	/*
	 * An attempted SET must not leave state behind: invalid input still
	 * fails, and a reopened descriptor still reports the control as
	 * unsupported instead of returning a remembered value.
	 */
	{
		iconv_t cd2 = iconv_open("UTF-8", "UTF-8");
		char bad[] = "\xff"; /* never valid UTF-8 */
		char small[8];
		char *badp = bad;
		char *smallp = small;
		size_t badleft = sizeof(bad) - 1;
		size_t smallleft = sizeof(small);

		CHECK(cd2 != (iconv_t)-1);
		if (cd2 == (iconv_t)-1)
			return;
		/* ICONV_SET_DISCARD_ILSEQ */
		check_ctl_error(ctl, cd2, 4, ENOTSUP);
		errno = 0;
		r = iconv(cd2, &badp, &badleft, &smallp, &smallleft);
		CHECK(r == (size_t)-1);
		CHECK(errno == EILSEQ);
		CHECK(badleft == sizeof(bad) - 1);
		iconv_close(cd2);

		cd2 = iconv_open("UTF-8", "UTF-8");
		CHECK(cd2 != (iconv_t)-1);
		if (cd2 != (iconv_t)-1) {
			/* ICONV_GET_DISCARD_ILSEQ */
			check_ctl_error(ctl, cd2, 3, ENOTSUP);
			iconv_close(cd2);
		}
	}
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
