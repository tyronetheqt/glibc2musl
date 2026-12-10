/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wchar.h>

extern long __isoc23_strtol(const char *, char **, int);
extern unsigned long __isoc23_strtoul(const char *, char **, int);
extern long long __isoc23_strtoll(const char *, char **, int);
extern unsigned long long __isoc23_strtoull(const char *, char **, int);
extern intmax_t __isoc23_strtoimax(const char *, char **, int);
extern uintmax_t __isoc23_strtoumax(const char *, char **, int);
extern long __isoc23_wcstol(const wchar_t *, wchar_t **, int);
extern unsigned long __isoc23_wcstoul(const wchar_t *, wchar_t **, int);
extern long long __isoc23_wcstoll(const wchar_t *, wchar_t **, int);
extern unsigned long long __isoc23_wcstoull(const wchar_t *, wchar_t **, int);
extern intmax_t __isoc23_wcstoimax(const wchar_t *, wchar_t **, int);
extern uintmax_t __isoc23_wcstoumax(const wchar_t *, wchar_t **, int);
extern long __isoc23_strtol_l(const char *, char **, int, locale_t);
extern unsigned long __isoc23_strtoul_l(const char *, char **, int, locale_t);
extern long __isoc23_wcstol_l(const wchar_t *, wchar_t **, int, locale_t);
extern long long __isoc23_wcstoll_l(const wchar_t *, wchar_t **, int, locale_t);
extern unsigned long __isoc23_wcstoul_l(const wchar_t *, wchar_t **, int,
					locale_t);
extern unsigned long long __isoc23_wcstoull_l(const wchar_t *, wchar_t **, int,
					      locale_t);
extern int __isoc23_vfwscanf(FILE *, const wchar_t *, va_list);
extern int __isoc23_vwscanf(const wchar_t *, va_list);
extern int __isoc23_vswscanf(const wchar_t *, const wchar_t *, va_list);

/* endptr was not written by the call. */
#define END_UNTOUCHED (-999L)
#define SENTINEL ((char *)1)
#define WSENTINEL ((wchar_t *)1)

static int failures;

static void check(const char *label, unsigned long long got,
		  unsigned long long want, long end_got, long end_want,
		  int err_got, int err_want)
{
	if (got == want && end_got == end_want && err_got == err_want)
		return;
	printf("FAIL %s: got value=%llu end=%ld errno=%d, "
	       "want value=%llu end=%ld errno=%d\n",
	       label, got, end_got, err_got, want, end_want, err_want);
	failures++;
}

#define DEFINE_NARROW_TEST(fn, type) \
static void t_##fn(const char *s, int base, type want, long endwant, \
		   int errwant) \
{ \
	char *e = SENTINEL; \
	type v; \
	errno = 0; \
	v = __isoc23_##fn(s, &e, base); \
	check(#fn, (unsigned long long)v, (unsigned long long)want, \
	      e == SENTINEL ? END_UNTOUCHED : (long)(e - s), endwant, \
	      errno, errwant); \
}

#define DEFINE_WIDE_TEST(fn, type) \
static void t_##fn(const wchar_t *s, int base, type want, long endwant, \
		   int errwant) \
{ \
	wchar_t *e = WSENTINEL; \
	type v; \
	errno = 0; \
	v = __isoc23_##fn(s, &e, base); \
	check(#fn, (unsigned long long)v, (unsigned long long)want, \
	      e == WSENTINEL ? END_UNTOUCHED : (long)(e - s), endwant, \
	      errno, errwant); \
}

DEFINE_NARROW_TEST(strtol, long)
DEFINE_NARROW_TEST(strtoul, unsigned long)
DEFINE_NARROW_TEST(strtoll, long long)
DEFINE_NARROW_TEST(strtoull, unsigned long long)
DEFINE_NARROW_TEST(strtoimax, intmax_t)
DEFINE_NARROW_TEST(strtoumax, uintmax_t)
DEFINE_WIDE_TEST(wcstol, long)
DEFINE_WIDE_TEST(wcstoul, unsigned long)
DEFINE_WIDE_TEST(wcstoll, long long)
DEFINE_WIDE_TEST(wcstoull, unsigned long long)
DEFINE_WIDE_TEST(wcstoimax, intmax_t)
DEFINE_WIDE_TEST(wcstoumax, uintmax_t)

/* The same checks for the locale-taking C23 forms; the locale is "C" and
 * must not change the result. */
#define DEFINE_NARROW_L_TEST(fn, type) \
static void t_##fn##_l(const char *s, int base, type want, long endwant, \
		      int errwant, locale_t loc) \
{ \
	char *e = SENTINEL; \
	type v; \
	errno = 0; \
	v = __isoc23_##fn##_l(s, &e, base, loc); \
	check(#fn "_l", (unsigned long long)v, (unsigned long long)want, \
	      e == SENTINEL ? END_UNTOUCHED : (long)(e - s), endwant, \
	      errno, errwant); \
}

#define DEFINE_WIDE_L_TEST(fn, type) \
static void t_##fn##_l(const wchar_t *s, int base, type want, long endwant, \
		      int errwant, locale_t loc) \
{ \
	wchar_t *e = WSENTINEL; \
	type v; \
	errno = 0; \
	v = __isoc23_##fn##_l(s, &e, base, loc); \
	check(#fn "_l", (unsigned long long)v, (unsigned long long)want, \
	      e == WSENTINEL ? END_UNTOUCHED : (long)(e - s), endwant, \
	      errno, errwant); \
}

DEFINE_NARROW_L_TEST(strtol, long)
DEFINE_NARROW_L_TEST(strtoul, unsigned long)
DEFINE_WIDE_L_TEST(wcstol, long)
DEFINE_WIDE_L_TEST(wcstoll, long long)
DEFINE_WIDE_L_TEST(wcstoul, unsigned long)
DEFINE_WIDE_L_TEST(wcstoull, unsigned long long)

/* "[-]0b" followed by NDIGITS digits: a leading 1, then FILL. */
static char *make_bin(char *buf, int neg, int ndigits, char fill)
{
	char *p = buf;
	int i;

	if (neg)
		*p++ = '-';
	*p++ = '0';
	*p++ = 'b';
	*p++ = '1';
	for (i = 1; i < ndigits; i++)
		*p++ = fill;
	*p = '\0';
	return buf;
}

static wchar_t *make_wbin(wchar_t *buf, int neg, int ndigits, wchar_t fill)
{
	wchar_t *p = buf;
	int i;

	if (neg)
		*p++ = L'-';
	*p++ = L'0';
	*p++ = L'b';
	*p++ = L'1';
	for (i = 1; i < ndigits; i++)
		*p++ = fill;
	*p = 0;
	return buf;
}

static void test_prefix_and_delegation(void)
{
	const char *s;

	s = "0b101";
	t_strtol(s, 0, 5, 5, 0);
	t_strtoul(s, 0, 5, 5, 0);
	t_strtoll(s, 0, 5, 5, 0);
	t_strtoull(s, 0, 5, 5, 0);
	t_strtoimax(s, 0, 5, 5, 0);
	t_strtoumax(s, 0, 5, 5, 0);

	s = "0B111";
	t_strtol(s, 0, 7, 5, 0);
	t_strtoul(s, 0, 7, 5, 0);

	s = "-0b10";
	t_strtol(s, 2, -2, 5, 0);
	t_strtoll(s, 2, -2, 5, 0);

	s = "+0b11";
	t_strtol(s, 0, 3, 5, 0);
	t_strtoul(s, 0, 3, 5, 0);

	s = "  0b11xyz";
	t_strtol(s, 0, 3, 6, 0);
	t_strtoul(s, 0, 3, 6, 0);

	s = "0b0";
	t_strtol(s, 0, 0, 3, 0);
	t_strtoul(s, 2, 0, 3, 0);

	/* Prefix without a binary digit: no conversion, endptr at 'b'. */
	s = "0b";
	t_strtol(s, 0, 0, 1, 0);
	t_strtoul(s, 2, 0, 1, 0);
	s = "0b2";
	t_strtol(s, 0, 0, 1, 0);
	t_strtoul(s, 2, 0, 1, 0);

	/* The prefix only applies to base 0 and base 2. */
	s = "0b1";
	t_strtol(s, 16, 177, 3, 0);
	t_strtol(s, 8, 0, 1, 0);
	t_strtol(s, 3, 0, 1, 0);

	/* Ordinary base selection still comes from the classic function. */
	s = "010";
	t_strtol(s, 0, 8, 3, 0);
	s = "10";
	t_strtol(s, 0, 10, 2, 0);
	s = "0x10";
	t_strtol(s, 0, 16, 4, 0);
	s = "00b1";
	t_strtol(s, 0, 0, 2, 0);
}

static void test_invalid_base(void)
{
	const char *s = "0b101";
	const wchar_t *ws = L"0b101";
	int bases[] = { 1, 37, -1 };
	size_t i;

	for (i = 0; i < sizeof bases / sizeof bases[0]; i++) {
		t_strtol(s, bases[i], 0, END_UNTOUCHED, EINVAL);
		t_strtoul(s, bases[i], 0, END_UNTOUCHED, EINVAL);
		t_strtoll(s, bases[i], 0, END_UNTOUCHED, EINVAL);
		t_strtoull(s, bases[i], 0, END_UNTOUCHED, EINVAL);
		t_strtoimax(s, bases[i], 0, END_UNTOUCHED, EINVAL);
		t_strtoumax(s, bases[i], 0, END_UNTOUCHED, EINVAL);
		t_wcstol(ws, bases[i], 0, END_UNTOUCHED, EINVAL);
		t_wcstoul(ws, bases[i], 0, END_UNTOUCHED, EINVAL);
		t_wcstoll(ws, bases[i], 0, END_UNTOUCHED, EINVAL);
		t_wcstoull(ws, bases[i], 0, END_UNTOUCHED, EINVAL);
		t_wcstoimax(ws, bases[i], 0, END_UNTOUCHED, EINVAL);
		t_wcstoumax(ws, bases[i], 0, END_UNTOUCHED, EINVAL);
	}
}

static void test_narrow_overflow(void)
{
	char buf[80];

	/* 2^63: signed overflow, unsigned fits. */
	make_bin(buf, 0, 64, '0');
	t_strtol(buf, 0, LONG_MAX, 66, ERANGE);
	t_strtoul(buf, 0, (unsigned long)LONG_MAX + 1, 66, 0);
	t_strtoll(buf, 0, LLONG_MAX, 66, ERANGE);
	t_strtoull(buf, 0, (unsigned long long)LLONG_MAX + 1, 66, 0);
	t_strtoimax(buf, 0, INTMAX_MAX, 66, ERANGE);
	t_strtoumax(buf, 0, (uintmax_t)INTMAX_MAX + 1, 66, 0);

	/* -2^63: exactly the signed minimum, unsigned wraps. */
	make_bin(buf, 1, 64, '0');
	t_strtol(buf, 2, LONG_MIN, 67, 0);
	t_strtoul(buf, 2, (unsigned long)LONG_MAX + 1, 67, 0);
	t_strtoll(buf, 2, LLONG_MIN, 67, 0);
	t_strtoull(buf, 2, (unsigned long long)LLONG_MAX + 1, 67, 0);
	t_strtoimax(buf, 2, INTMAX_MIN, 67, 0);
	t_strtoumax(buf, 2, (uintmax_t)INTMAX_MAX + 1, 67, 0);

	/* -(2^63 + 1): one past the signed minimum, unsigned still fits. */
	make_bin(buf, 1, 64, '0');
	buf[strlen(buf) - 1] = '1';
	t_strtol(buf, 0, LONG_MIN, 67, ERANGE);
	t_strtoul(buf, 0, (unsigned long)LONG_MAX, 67, 0);
	t_strtoll(buf, 0, LLONG_MIN, 67, ERANGE);
	t_strtoull(buf, 0, (unsigned long long)LLONG_MAX, 67, 0);

	/* 2^64 - 1: largest unsigned value, signed overflows. */
	make_bin(buf, 0, 64, '1');
	t_strtol(buf, 0, LONG_MAX, 66, ERANGE);
	t_strtoul(buf, 0, ULONG_MAX, 66, 0);
	t_strtoll(buf, 0, LLONG_MAX, 66, ERANGE);
	t_strtoull(buf, 0, ULLONG_MAX, 66, 0);

	/* -(2^64 - 1): unsigned magnitude wraps to 1. */
	make_bin(buf, 1, 64, '1');
	t_strtol(buf, 0, LONG_MIN, 67, ERANGE);
	t_strtoul(buf, 0, 1, 67, 0);
	t_strtoll(buf, 0, LLONG_MIN, 67, ERANGE);
	t_strtoull(buf, 0, 1, 67, 0);

	/* 2^64: overflows every unsigned type too. */
	make_bin(buf, 0, 65, '0');
	t_strtol(buf, 0, LONG_MAX, 67, ERANGE);
	t_strtoul(buf, 0, ULONG_MAX, 67, ERANGE);
	t_strtoll(buf, 0, LLONG_MAX, 67, ERANGE);
	t_strtoull(buf, 0, ULLONG_MAX, 67, ERANGE);

	/* -2^64: unsigned overflow must clamp, not wrap to zero. */
	make_bin(buf, 1, 65, '0');
	t_strtol(buf, 0, LONG_MIN, 68, ERANGE);
	t_strtoul(buf, 0, ULONG_MAX, 68, ERANGE);
	t_strtoll(buf, 0, LLONG_MIN, 68, ERANGE);
	t_strtoull(buf, 0, ULLONG_MAX, 68, ERANGE);

	/* -(2^65 - 1): a large negative magnitude. */
	make_bin(buf, 1, 65, '1');
	t_strtol(buf, 0, LONG_MIN, 68, ERANGE);
	t_strtoul(buf, 0, ULONG_MAX, 68, ERANGE);
	t_strtoll(buf, 0, LLONG_MIN, 68, ERANGE);
	t_strtoull(buf, 0, ULLONG_MAX, 68, ERANGE);
}

static void test_wide(void)
{
	wchar_t wbuf[80];
	const wchar_t *s;

	s = L"0b101";
	t_wcstol(s, 0, 5, 5, 0);
	t_wcstoul(s, 0, 5, 5, 0);
	t_wcstoll(s, 0, 5, 5, 0);
	t_wcstoull(s, 0, 5, 5, 0);
	t_wcstoimax(s, 0, 5, 5, 0);
	t_wcstoumax(s, 0, 5, 5, 0);

	s = L"-0b101";
	t_wcstol(s, 0, -5, 6, 0);
	t_wcstoul(s, 0, ULONG_MAX - 4, 6, 0);
	t_wcstoll(s, 0, -5, 6, 0);
	t_wcstoull(s, 0, ULLONG_MAX - 4, 6, 0);
	t_wcstoimax(s, 0, -5, 6, 0);
	t_wcstoumax(s, 0, UINTMAX_MAX - 4, 6, 0);

	s = L"  0B11rest";
	t_wcstol(s, 0, 3, 6, 0);

	s = L"0b";
	t_wcstol(s, 0, 0, 1, 0);
	t_wcstoul(s, 2, 0, 1, 0);
	s = L"0b2";
	t_wcstol(s, 0, 0, 1, 0);
	t_wcstoul(s, 2, 0, 1, 0);

	s = L"0b1";
	t_wcstol(s, 16, 177, 3, 0);
	t_wcstol(s, 8, 0, 1, 0);

	/* Wide overflow mirrors the narrow cases. */
	make_wbin(wbuf, 0, 64, L'0');
	t_wcstol(wbuf, 0, LONG_MAX, 66, ERANGE);
	t_wcstoul(wbuf, 0, (unsigned long)LONG_MAX + 1, 66, 0);
	t_wcstoll(wbuf, 0, LLONG_MAX, 66, ERANGE);
	t_wcstoull(wbuf, 0, (unsigned long long)LLONG_MAX + 1, 66, 0);

	make_wbin(wbuf, 1, 64, L'0');
	t_wcstol(wbuf, 2, LONG_MIN, 67, 0);
	t_wcstoul(wbuf, 2, (unsigned long)LONG_MAX + 1, 67, 0);
	t_wcstoll(wbuf, 2, LLONG_MIN, 67, 0);
	t_wcstoull(wbuf, 2, (unsigned long long)LLONG_MAX + 1, 67, 0);

	make_wbin(wbuf, 1, 64, L'1');
	t_wcstol(wbuf, 0, LONG_MIN, 67, ERANGE);
	t_wcstoul(wbuf, 0, 1, 67, 0);
	t_wcstoll(wbuf, 0, LLONG_MIN, 67, ERANGE);
	t_wcstoull(wbuf, 0, 1, 67, 0);

	make_wbin(wbuf, 0, 64, L'1');
	t_wcstoul(wbuf, 0, ULONG_MAX, 66, 0);
	t_wcstoull(wbuf, 0, ULLONG_MAX, 66, 0);

	make_wbin(wbuf, 1, 65, L'0');
	t_wcstol(wbuf, 0, LONG_MIN, 68, ERANGE);
	t_wcstoul(wbuf, 0, ULONG_MAX, 68, ERANGE);
	t_wcstoll(wbuf, 0, LLONG_MIN, 68, ERANGE);
	t_wcstoull(wbuf, 0, ULLONG_MAX, 68, ERANGE);
}

static void test_l_variants(locale_t loc)
{
	const char *s;
	const wchar_t *ws;

	s = "123";
	t_strtol_l(s, 10, 123, 3, 0, loc);
	t_strtoul_l(s, 10, 123, 3, 0, loc);

	s = "0b101";
	t_strtol_l(s, 0, 5, 5, 0, loc);
	t_strtoul_l(s, 0, 5, 5, 0, loc);

	ws = L"123";
	t_wcstol_l(ws, 10, 123, 3, 0, loc);
	t_wcstoll_l(ws, 10, 123, 3, 0, loc);
	t_wcstoul_l(ws, 10, 123, 3, 0, loc);
	t_wcstoull_l(ws, 10, 123, 3, 0, loc);

	ws = L"0b101";
	t_wcstol_l(ws, 0, 5, 5, 0, loc);
	t_wcstoll_l(ws, 0, 5, 5, 0, loc);
	t_wcstoul_l(ws, 0, 5, 5, 0, loc);
	t_wcstoull_l(ws, 0, 5, 5, 0, loc);

	/* Prefix handling matches the non-_l __isoc23_strtol. */
	ws = L"-0b10";
	t_wcstol_l(ws, 2, -2, 5, 0, loc);
	t_wcstoll_l(ws, 2, -2, 5, 0, loc);
	t_wcstoul_l(ws, 2, (unsigned long)-2, 5, 0, loc);
	t_wcstoull_l(ws, 2, (unsigned long long)-2, 5, 0, loc);

	/* An invalid base is still rejected before any input is examined. */
	t_strtol_l("0b1", 1, 0, END_UNTOUCHED, EINVAL, loc);
	t_wcstol_l(L"0b1", 1, 0, END_UNTOUCHED, EINVAL, loc);
}

#define EXPECT(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

static int call_vfwscanf(FILE *f, const wchar_t *fmt, ...)
{
	va_list ap; int r;
	va_start(ap, fmt); r = __isoc23_vfwscanf(f, fmt, ap); va_end(ap);
	return r;
}

static int call_vwscanf(const wchar_t *fmt, ...)
{
	va_list ap; int r;
	va_start(ap, fmt); r = __isoc23_vwscanf(fmt, ap); va_end(ap);
	return r;
}

static int call_vswscanf(const wchar_t *s, const wchar_t *fmt, ...)
{
	va_list ap; int r;
	va_start(ap, fmt); r = __isoc23_vswscanf(s, fmt, ap); va_end(ap);
	return r;
}

static void test_scanf_variants(void)
{
	FILE *f;
	int n;
	wchar_t ws[32];

	/*
	 * C23 made "%i" accept the 0b prefix; musl's scanf family does not,
	 * and these entry points forward to it rather than faking C23
	 * parsing.  So "%i" on "0b101" reads 0 and leaves "b101" -- the
	 * documented difference from a C23 glibc.  Plain "%d %ls" input is
	 * unaffected and is what the variants are checked on (in the wide
	 * scanf functions %ls stores a wchar_t string).
	 */
	n = -1;
	ws[0] = 0;
	EXPECT(call_vswscanf(L"42 hello", L"%d %ls", &n, ws) == 2);
	EXPECT(n == 42 && wcscmp(ws, L"hello") == 0);

	n = -1;
	EXPECT(call_vswscanf(L"0b101", L"%i", &n) == 1);
	EXPECT(n == 0);

	f = tmpfile();
	EXPECT(f != NULL);
	if (!f)
		return;

	fwprintf(f, L"7 world");
	rewind(f);
	n = -1;
	ws[0] = 0;
	EXPECT(call_vfwscanf(f, L"%d %ls", &n, ws) == 2);
	EXPECT(n == 7 && wcscmp(ws, L"world") == 0);

	rewind(f);
	fwprintf(f, L"9 stdin");
	rewind(f);
	EXPECT(dup2(fileno(f), 0) == 0);
	n = -1;
	ws[0] = 0;
	EXPECT(call_vwscanf(L"%d %ls", &n, ws) == 2);
	EXPECT(n == 9 && wcscmp(ws, L"stdin") == 0);
	fclose(f);
}

int main(void)
{
	locale_t loc;

	test_prefix_and_delegation();
	test_invalid_base();
	test_narrow_overflow();
	test_wide();

	loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
	if (!loc) {
		puts("isoc23: cannot create the C locale");
		return 1;
	}
	test_l_variants(loc);
	freelocale(loc);
	test_scanf_variants();

	if (failures) {
		printf("isoc23: %d failure(s)\n", failures);
		return 1;
	}
	puts("isoc23 OK");
	return 0;
}
