/*
 * glibc-linked smoke test for the shim's __mbrlen, __strftime_l and
 * arc4random entry points.  Built against the glibc sysroot by tests/run.sh
 * and executed through the musl loader with libglibc2musl preloaded.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <locale.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

extern size_t __strftime_l(char *, size_t, const char *, const struct tm *,
			   locale_t);

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

static void check_mbrlen(const char *s, size_t n)
{
	mbstate_t a, b;
	size_t ra, rb;
	int ea, eb;

	memset(&a, 0, sizeof a);
	memset(&b, 0, sizeof b);

	errno = 0;
	ra = __mbrlen(s, n, &a);
	ea = errno;

	errno = 0;
	rb = mbrlen(s, n, &b);
	eb = errno;

	CHECK(ra == rb);
	if (ra == (size_t)-1)
		CHECK(ea == eb);
	CHECK(memcmp(&a, &b, sizeof a) == 0);
}

static void check_mbrlen_all(void)
{
	static const struct {
		const char *s;
		size_t n;
	} cases[] = {
		{ "A", 1 },
		{ "A", 0 },
		{ "", 1 },
		{ "\xc3\xa9", 2 },
		{ "\xc3", 1 },
		{ "\xc3\xa9", 1 },
		{ "\xff", 1 },
		{ "hello", 5 },
	};
	size_t i;

	for (i = 0; i < sizeof cases / sizeof cases[0]; i++)
		check_mbrlen(cases[i].s, cases[i].n);

	/* NULL state uses the function's internal state, as in glibc. */
	CHECK(__mbrlen("A", 1, NULL) == 1);
	CHECK(__mbrlen("", 1, NULL) == 0);
}

static struct tm sample_tm(void)
{
	struct tm tm;

	memset(&tm, 0, sizeof tm);
	tm.tm_year = 124;	/* 2024 */
	tm.tm_mon = 1;		/* February */
	tm.tm_mday = 29;
	tm.tm_hour = 13;
	tm.tm_min = 37;
	tm.tm_sec = 5;
	tm.tm_wday = 4;
	tm.tm_yday = 59;
	tm.tm_isdst = 0;
	return tm;
}

static void check_strftime_one(locale_t loc, const char *fmt)
{
	struct tm tm = sample_tm();
	char a[256], b[256];

	memset(a, 'A', sizeof a);
	memset(b, 'B', sizeof b);
	CHECK(__strftime_l(a, sizeof a, fmt, &tm, loc)
	      == strftime_l(b, sizeof b, fmt, &tm, loc));
	CHECK(strcmp(a, b) == 0);
}

static void check_strftime(locale_t loc)
{
	static const char *const formats[] = {
		"%Y-%m-%d %H:%M:%S",
		"%a %A %b %B",
		"%C %e %j %U %W",
		"%g %G %u %V",
		"%% %n %t",
	};
	struct tm tm = sample_tm();
	char small_a[4], small_b[4];
	size_t i;

	for (i = 0; i < sizeof formats / sizeof formats[0]; i++)
		check_strftime_one(loc, formats[i]);

	/* Too-small buffers must agree on failure (a zero return). */
	CHECK(__strftime_l(small_a, sizeof small_a, "%Y-%m-%d", &tm, loc)
	      == strftime_l(small_b, sizeof small_b, "%Y-%m-%d", &tm, loc));
}

static void check_random(void)
{
	unsigned char a[512], b[512], zero[16];
	uint32_t n, k;
	int counts[3] = { 0, 0, 0 };
	int i, varied;

	memset(zero, 0xa5, sizeof zero);
	arc4random_buf(zero, 0);
	for (i = 0; i < (int)sizeof zero; i++)
		CHECK(zero[i] == 0xa5);

	arc4random_buf(a, sizeof a);
	arc4random_buf(b, sizeof b);
	CHECK(memcmp(a, b, sizeof a) != 0);

	varied = 0;
	for (i = 1; i < (int)sizeof a; i++)
		if (a[i] != a[0]) {
			varied = 1;
			break;
		}
	CHECK(varied);

	/* The two degenerate bounds are defined by glibc. */
	CHECK(arc4random_uniform(0) == 0);
	CHECK(arc4random_uniform(1) == 0);

	for (n = 2; n < 1000; n++)
		for (k = 0; k < 32; k++)
			CHECK(arc4random_uniform(n) < n);

	/* Bounds that are not powers of two exercise the rejection loop. */
	for (n = 0x80000000u; n < 0x80000010u; n++)
		for (k = 0; k < 64; k++)
			CHECK(arc4random_uniform(n) < n);

	for (i = 0; i < 30000; i++)
		counts[arc4random_uniform(3)]++;
	for (i = 0; i < 3; i++)
		CHECK(counts[i] > 9000 && counts[i] < 11000);

	CHECK(arc4random() != arc4random());
}

int main(void)
{
	locale_t loc;

	check_mbrlen_all();
	if (setlocale(LC_CTYPE, "C.UTF-8"))
		check_mbrlen_all();

	loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
	if (!loc) {
		printf("FAIL: newlocale(C)\n");
		return 1;
	}
	check_strftime(loc);
	check_strftime_one(loc, "%F %T %r");
	freelocale(loc);

	check_random();

	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	puts("glibc_extras OK");
	return 0;
}
