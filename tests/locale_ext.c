/*
 * Locale-parameterised string conversions and _FloatN string helpers.
 *
 * glibc-linked, run through the shim.  The *_l functions ignore the
 * locale handle (musl has a single numeric locale), so the checks pin
 * down the conversion results, endptr and errno rather than locale
 * specific formatting.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <libintl.h>
#include <locale.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

/*
 * These are not declared by the glibc headers (internal entry points),
 * or are hidden behind ISO C23 redirect macros, but the shim exports
 * them.  Bind the public names explicitly so the redirect macros do not
 * rewrite the calls to __isoc23_* symbols.
 */
extern long int g2m_strtol_l(const char *nptr, char **endptr, int base,
			     locale_t loc) __asm__("strtol_l");
extern unsigned long int g2m_strtoul_l(const char *nptr, char **endptr,
				       int base, locale_t loc)
	__asm__("strtoul_l");
extern long int g2m_wcstol_l(const wchar_t *nptr, wchar_t **endptr, int base,
			     locale_t loc) __asm__("wcstol_l");
extern float g2m_wcstof_l(const wchar_t *nptr, wchar_t **endptr, locale_t loc)
	__asm__("wcstof_l");
extern long double g2m_wcstold_l(const wchar_t *nptr, wchar_t **endptr,
				locale_t loc) __asm__("wcstold_l");
extern long long int g2m_wcstoll_l(const wchar_t *nptr, wchar_t **endptr,
				  int base, locale_t loc) __asm__("wcstoll_l");
extern unsigned long long int g2m_wcstoull_l(const wchar_t *nptr,
					    wchar_t **endptr, int base,
					    locale_t loc) __asm__("wcstoull_l");
extern long int __strtol_l(const char *nptr, char **endptr, int base,
			   locale_t loc);
extern long long int __strtoll_l(const char *nptr, char **endptr, int base,
				 locale_t loc);
extern unsigned long int __strtoul_l(const char *nptr, char **endptr, int base,
				     locale_t loc);
extern unsigned long long int __strtoull_l(const char *nptr, char **endptr,
					   int base, locale_t loc);
extern double __wcstod_l(const wchar_t *nptr, wchar_t **endptr, locale_t loc);
extern long int __wcstol_l(const wchar_t *nptr, wchar_t **endptr, int base,
			   locale_t loc);
extern double __wcstod_internal(const wchar_t *nptr, wchar_t **endptr,
				int group);
extern long int __wcstol_internal(const wchar_t *nptr, wchar_t **endptr,
				  int base, int group);
extern double __strtod_internal(const char *nptr, char **endptr, int group);
extern float __strtof_internal(const char *nptr, char **endptr, int group);
extern long double __strtold_internal(const char *nptr, char **endptr,
				      int group);
extern int __wcscasecmp_l(const wchar_t *s1, const wchar_t *s2, locale_t loc);
extern int __wcsncasecmp_l(const wchar_t *s1, const wchar_t *s2, size_t n,
			  locale_t loc);
extern double __strtod_nan(const char *nptr, char **endptr, char c);
extern float __strtof_nan(const char *nptr, char **endptr, char c);
extern long double __strtold_nan(const char *nptr, char **endptr, char c);

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL %s:%d: %s\n",			\
			__FILE__, __LINE__, #cond);			\
		failures++;						\
	}								\
} while (0)

static void test_strtol_l(locale_t loc)
{
	char *end;
	long v;
	unsigned long uv;

	errno = 0;
	end = (char *)"SENTINEL";
	v = g2m_strtol_l("123", &end, 10, loc);
	CHECK(v == 123);
	CHECK(end && *end == '\0');
	CHECK(errno == 0);

	v = g2m_strtol_l("0x1f", &end, 16, loc);
	CHECK(v == 31);
	v = g2m_strtol_l("0x1f", &end, 0, loc);
	CHECK(v == 31);
	v = g2m_strtol_l("077", &end, 0, loc);
	CHECK(v == 63);
	v = g2m_strtol_l("1010", &end, 2, loc);
	CHECK(v == 10);
	v = g2m_strtol_l("-17", &end, 10, loc);
	CHECK(v == -17);

	end = NULL;
	v = g2m_strtol_l("42abc", &end, 10, loc);
	CHECK(v == 42);
	CHECK(end && strcmp(end, "abc") == 0);

	/* Overflow / underflow set ERANGE and clamp. */
	errno = 0;
	v = g2m_strtol_l("99999999999999999999999999", &end, 10, loc);
	CHECK(v == LONG_MAX);
	CHECK(errno == ERANGE);
	errno = 0;
	v = g2m_strtol_l("-99999999999999999999999999", &end, 10, loc);
	CHECK(v == LONG_MIN);
	CHECK(errno == ERANGE);

	errno = 0;
	uv = g2m_strtoul_l("-1", &end, 10, loc);
	CHECK(uv == ULONG_MAX);
	CHECK(errno == 0);

	/* The internal aliases use the same conversion. */
	v = __strtol_l("0x2a", &end, 0, loc);
	CHECK(v == 42);
	v = (long)__strtoll_l("-0x10", &end, 0, loc);
	CHECK(v == -16);
	uv = __strtoul_l("ff", &end, 16, loc);
	CHECK(uv == 255);
	uv = (unsigned long)__strtoull_l("18446744073709551615", &end, 10, loc);
	CHECK(uv == ULONG_MAX);
}

static void test_wcstol_l(locale_t loc)
{
	wchar_t *end;

	end = NULL;
	CHECK(g2m_wcstol_l(L"0x2a", &end, 16, loc) == 42);
	CHECK(end && *end == L'\0');
	CHECK(g2m_wcstol_l(L"-33", &end, 10, loc) == -33);
	CHECK(g2m_wcstol_l(L"734rest", &end, 8, loc) == 476);
	CHECK(end && wcscmp(end, L"rest") == 0);

	CHECK(__wcstod_l(L"2.5", &end, loc) == 2.5);
	CHECK(__wcstol_l(L"0x10", &end, 16, loc) == 16);
	CHECK(__wcstod_internal(L"1.25", &end, 0) == 1.25);
	CHECK(__wcstol_internal(L"11", &end, 2, 0) == 3);
}

static void test_strtod_internal(void)
{
	char *end;

	errno = 0;
	end = NULL;
	CHECK(__strtod_internal("  1.5e2rest", &end, 0) == 150.0);
	CHECK(end && strcmp(end, "rest") == 0);
	CHECK(errno == 0);

	/* group=1 changes nothing in a locale without grouping. */
	CHECK(__strtod_internal("2.5", &end, 1) == 2.5);
	CHECK(end && *end == '\0');

	end = (char *)"SENTINEL";
	CHECK(__strtod_internal("nope", &end, 0) == 0.0);
	CHECK(end && strcmp(end, "nope") == 0);

	/* NULL endptr is allowed. */
	CHECK(__strtod_internal("7.25", NULL, 0) == 7.25);

	CHECK(__strtof_internal("-0.25x", &end, 0) == -0.25f);
	CHECK(end && strcmp(end, "x") == 0);

	CHECK(__strtold_internal("3.5", &end, 0) == 3.5L);
	CHECK(end && *end == '\0');
}

static void test_wcsto_l(locale_t loc)
{
	wchar_t *end;

	errno = 0;
	end = (wchar_t *)L"SENTINEL";
	CHECK(g2m_wcstof_l(L"1.5", &end, loc) == 1.5f);
	CHECK(end && *end == L'\0');
	CHECK(errno == 0);

	CHECK(g2m_wcstof_l(L"-2.5rest", &end, loc) == -2.5f);
	CHECK(end && wcscmp(end, L"rest") == 0);

	errno = 0;
	CHECK(g2m_wcstof_l(L"1e40", &end, loc) == HUGE_VALF);
	CHECK(errno == ERANGE);

	errno = 0;
	CHECK(g2m_wcstold_l(L"2.5", &end, loc) == 2.5L);
	CHECK(end && *end == L'\0');
	CHECK(errno == 0);

	errno = 0;
	CHECK(g2m_wcstold_l(L"1e5000", &end, loc) == HUGE_VALL);
	CHECK(errno == ERANGE);

	errno = 0;
	CHECK(g2m_wcstoll_l(L"-9223372036854775808", &end, 10, loc) == LLONG_MIN);
	CHECK(end && *end == L'\0');
	CHECK(errno == 0);

	errno = 0;
	CHECK(g2m_wcstoll_l(L"99999999999999999999", &end, 10, loc) == LLONG_MAX);
	CHECK(errno == ERANGE);

	errno = 0;
	CHECK(g2m_wcstoull_l(L"18446744073709551615", &end, 10, loc) == ULLONG_MAX);
	CHECK(end && *end == L'\0');
	CHECK(errno == 0);

	errno = 0;
	CHECK(g2m_wcstoull_l(L"99999999999999999999", &end, 10, loc) == ULLONG_MAX);
	CHECK(errno == ERANGE);
}

static void test_wcscasecmp_l(locale_t loc)
{
	CHECK(__wcscasecmp_l(L"HeLLo", L"hello", loc) == 0);
	CHECK(__wcscasecmp_l(L"abc", L"abd", loc) < 0);
	CHECK(__wcscasecmp_l(L"abd", L"abc", loc) > 0);
	CHECK(__wcsncasecmp_l(L"ABCDEF", L"abcdef", 6, loc) == 0);
	CHECK(__wcsncasecmp_l(L"ABCDEF", L"abcXYZ", 3, loc) == 0);
	CHECK(__wcsncasecmp_l(L"ABCDEF", L"abcXYZ", 4, loc) != 0);
}

static void test_strptime_l(locale_t loc)
{
	struct tm tm;
	char *end;

	memset(&tm, 0, sizeof tm);
	end = strptime_l("2024-03-15 13:45:07", "%Y-%m-%d %H:%M:%S", &tm, loc);
	CHECK(end && *end == '\0');
	CHECK(tm.tm_year == 2024 - 1900);
	CHECK(tm.tm_mon == 3 - 1);
	CHECK(tm.tm_mday == 15);
	CHECK(tm.tm_hour == 13);
	CHECK(tm.tm_min == 45);
	CHECK(tm.tm_sec == 7);
}

static void test_gettext(void)
{
	const char *s;

	s = __dcgettext("glibc2musl-test-domain", "message id", LC_MESSAGES);
	CHECK(s && strcmp(s, "message id") == 0);
	s = __dgettext("glibc2musl-test-domain", "another message");
	CHECK(s && strcmp(s, "another message") == 0);
}

static void test_strfrom(void)
{
	char b[64];
	int r;

	memset(b, 'X', sizeof b);
	r = strfromd(b, sizeof b, "%.2f", 3.14159);
	CHECK(r == 4);
	CHECK(strcmp(b, "3.14") == 0);

	memset(b, 'X', sizeof b);
	r = strfromd(b, sizeof b, "%g", 1234.5);
	CHECK(r == 6);
	CHECK(strcmp(b, "1234.5") == 0);

	memset(b, 'X', sizeof b);
	r = strfromd(b, sizeof b, "%a", 1.0);
	CHECK(r == 6);
	CHECK(strcmp(b, "0x1p+0") == 0);

	memset(b, 'X', sizeof b);
	r = strfromf(b, sizeof b, "%.1f", 2.5f);
	CHECK(r == 3);
	CHECK(strcmp(b, "2.5") == 0);

	memset(b, 'X', sizeof b);
	r = strfroml(b, sizeof b, "%.1f", 2.5L);
	CHECK(r == 3);
	CHECK(strcmp(b, "2.5") == 0);

	/* Truncation: return the full length, NUL-terminate, keep n-1. */
	memset(b, 'X', sizeof b);
	r = strfromd(b, 4, "%.2f", 3.14159);
	CHECK(r == 4);
	CHECK(strlen(b) == 3);
	CHECK(strcmp(b, "3.1") == 0);
	CHECK(r > 3);

	memset(b, 'X', sizeof b);
	r = strfromd(b, 1, "%.2f", 3.14159);
	CHECK(r == 4);
	CHECK(b[0] == '\0');

	/* size 0 writes nothing. */
	b[0] = 'X';
	r = strfromd(b, 0, "%.2f", 3.14159);
	CHECK(r == 4);
	CHECK(b[0] == 'X');

	/* Invalid formats are rejected. */
	errno = 0;
	CHECK(strfromd(b, sizeof b, "%d", 1.0) == -1);
	CHECK(errno == EINVAL);
	CHECK(strfromd(b, sizeof b, "abc", 1.0) == -1);
	CHECK(strfromd(b, sizeof b, "%Lf", 1.0) == -1);
	CHECK(strfromd(b, sizeof b, "%fX", 1.0) == -1);

	/* _FloatN aliases: _Float32=float, _Float64/_Float32x=double,
	 * _Float64x=long double on x86 (x86-64 and i386 alike). */
	memset(b, 'X', sizeof b);
	CHECK(strfromf32(b, sizeof b, "%.1f", 1.25f) == 3);
	CHECK(strcmp(b, "1.2") == 0);
	memset(b, 'X', sizeof b);
	CHECK(strfromf64(b, sizeof b, "%.1f", 1.25) == 3);
	CHECK(strcmp(b, "1.2") == 0);
	memset(b, 'X', sizeof b);
	CHECK(strfromf32x(b, sizeof b, "%.1f", 1.25) == 3);
	CHECK(strcmp(b, "1.2") == 0);
	memset(b, 'X', sizeof b);
	CHECK(strfromf64x(b, sizeof b, "%.1f", 1.25L) == 3);
	CHECK(strcmp(b, "1.2") == 0);
}

static void test_float_strto(locale_t loc)
{
	char *end;
	wchar_t *wend;

	end = NULL;
	CHECK(strtof32("1.5", &end) == 1.5f);
	CHECK(end && *end == '\0');
	CHECK(strtof32("-2.25rest", &end) == -2.25f);
	CHECK(end && strcmp(end, "rest") == 0);
	CHECK(strtof64("2.25", &end) == 2.25);
	CHECK(strtof32x("3.5", &end) == 3.5);
	CHECK(strtof64x("4.5", &end) == 4.5L);

	CHECK(strtof32_l("1.5", &end, loc) == 1.5f);
	CHECK(strtof64_l("2.25", &end, loc) == 2.25);
	CHECK(strtof32x_l("3.5", &end, loc) == 3.5);
	CHECK(strtof64x_l("4.5", &end, loc) == 4.5L);

	CHECK(wcstof32(L"1.25", &wend) == 1.25f);
	CHECK(wcstof64(L"3.5", &wend) == 3.5);
	CHECK(wcstof32x(L"2.75", &wend) == 2.75);
	CHECK(wcstof64x(L"4.5", &wend) == 4.5L);
	CHECK(wcstof32_l(L"1.25", &wend, loc) == 1.25f);
	CHECK(wcstof64_l(L"3.5", &wend, loc) == 3.5);
	CHECK(wcstof32x_l(L"2.75", &wend, loc) == 2.75);
	CHECK(wcstof64x_l(L"4.5", &wend, loc) == 4.5L);
}

static void test_nan_payload(void)
{
	char *end;
	double d;
	float f;
	long double ld;
	uint64_t du;
	uint32_t fu;
	union {
		long double ld;
		struct {
			uint64_t sig;
			uint16_t se;
		} w;
	} lu;

	end = (char *)"SENTINEL";
	d = __strtod_nan("0x123)", &end, ')');
	memcpy(&du, &d, sizeof du);
	CHECK(isnan(d));
	CHECK(du == (0x7ff8000000000000ULL | 0x123ULL));
	CHECK(signbit(d) == 0); /* glibc's parser yields a positive NaN */
	CHECK(end && *end == ')');

	end = (char *)"SENTINEL";
	f = __strtof_nan("0x45)", &end, ')');
	memcpy(&fu, &f, sizeof fu);
	CHECK(isnan(f));
	CHECK(fu == (0x7fc00000U | 0x45U));
	CHECK(signbit(f) == 0);
	CHECK(end && *end == ')');

	end = (char *)"SENTINEL";
	ld = __strtold_nan("0x123)", &end, ')');
	memcpy(&lu, &ld, sizeof lu);
	CHECK(isnan(ld));
	CHECK(lu.w.se == 0x7fff);
	CHECK(lu.w.sig == (0xc000000000000000ULL | 0x123ULL));
	CHECK(signbit(ld) == 0);
	CHECK(end && *end == ')');

	/* No closing character: no payload, endptr after the sequence. */
	end = (char *)"SENTINEL";
	d = __strtod_nan("123", &end, ')');
	CHECK(isnan(d));
	CHECK(end && *end == '\0');

	/* The sign of a parsed value is applied by the caller. */
	CHECK(signbit(-d) != 0);
}

int main(void)
{
	locale_t loc;

	loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
	CHECK(loc != (locale_t)0);

	test_strtol_l(loc);
	test_wcstol_l(loc);
	test_strtod_internal();
	test_wcsto_l(loc);
	test_wcscasecmp_l(loc);
	test_strptime_l(loc);
	test_gettext();
	test_strfrom();
	test_float_strto(loc);
	test_nan_payload();

	if (loc != (locale_t)0)
		freelocale(loc);

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("locale_ext: all checks passed\n");
	return 0;
}
