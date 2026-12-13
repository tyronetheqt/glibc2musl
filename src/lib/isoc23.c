/*
 * C23 (__isoc23_*) entry points introduced by glibc 2.38.
 *
 * The visible difference is the optional 0b binary prefix for integer
 * conversions.  The integer wrappers below recognize that prefix for base 0
 * and base 2, then delegate everything else to the classic functions.
 * Parsing the prefix ourselves keeps glibc's endptr, sign, overflow and
 * errno behavior instead of inheriting musl's.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <wctype.h>

/* strto* and wcsto* accept 0 (auto-detect) or 2..36; anything else is
 * rejected with EINVAL before any input is examined. */
static int g2m_base_ok(int base)
{
	return base == 0 || (base >= 2 && base <= 36);
}

/* The strto* ABI takes char **endptr even though the input string is const;
 * the returned pointer stays inside the caller-owned string. */
static void g2m_set_end(char **end, const char *p)
{
	if (end)
		*end = (char *)(uintptr_t)p;
}

static void g2m_set_wend(wchar_t **end, const wchar_t *p)
{
	if (end)
		*end = (wchar_t *)(uintptr_t)p;
}

/* Fold one binary digit into V, saturating once the magnitude would exceed
 * LIMIT.  Returns nonzero when the magnitude no longer fits. */
static int g2m_bin_digit(unsigned long long *v, unsigned long long limit,
			unsigned d)
{
	if (*v > (limit - d) / 2)
		return 1;
	*v = *v * 2 + d;
	return 0;
}

/* If S starts with optional whitespace, an optional sign and 0b/0B followed
 * by at least one binary digit, parse the digits and return the end pointer.
 * BASE must be 0 or 2.  On success *NEG, *MAG and *OVF describe the number.
 *
 * Returns NULL when the classic function should handle S instead.  That
 * covers both "no binary prefix" and "prefix without a binary digit": in the
 * latter case glibc converts nothing and points endptr at the 'b', which is
 * exactly where the classic base-0/base-2 parser stops after the '0'. */
static const char *g2m_scan_bin(const char *s, int base, int *neg,
			       unsigned long long limit,
			       unsigned long long *mag, int *ovf)
{
	const char *p = s;
	unsigned long long v = 0;

	while (isspace((unsigned char)*p))
		p++;
	*neg = 0;
	if (*p == '+' || *p == '-') {
		*neg = *p == '-';
		p++;
	}
	if ((base != 0 && base != 2) || p[0] != '0' ||
	    (p[1] != 'b' && p[1] != 'B') ||
	    (p[2] != '0' && p[2] != '1'))
		return NULL;
	p += 2;
	*ovf = 0;
	while (*p == '0' || *p == '1') {
		*ovf |= g2m_bin_digit(&v, limit, (unsigned)(*p - '0'));
		p++;
	}
	*mag = v;
	return p;
}

/* Wide counterpart of g2m_scan_bin. */
static const wchar_t *g2m_wscan_bin(const wchar_t *s, int base, int *neg,
				   unsigned long long limit,
				   unsigned long long *mag, int *ovf)
{
	const wchar_t *p = s;
	unsigned long long v = 0;

	while (*p && iswspace(*p))
		p++;
	*neg = 0;
	if (*p == L'+' || *p == L'-') {
		*neg = *p == L'-';
		p++;
	}
	if ((base != 0 && base != 2) || p[0] != L'0' ||
	    (p[1] != L'b' && p[1] != L'B') ||
	    (p[2] != L'0' && p[2] != L'1'))
		return NULL;
	p += 2;
	*ovf = 0;
	while (*p == L'0' || *p == L'1') {
		*ovf |= g2m_bin_digit(&v, limit, (unsigned)(*p - L'0'));
		p++;
	}
	*mag = v;
	return p;
}

/* Apply sign and range checks to a parsed magnitude for a signed result
 * whose largest value is MAX.  Sets ERANGE only on real overflow. */
static long long g2m_signed_value(unsigned long long mag, int neg, int ovf,
				  long long max)
{
	unsigned long long min_mag = (unsigned long long)max + 1;
	long long min = -max - 1;

	if (neg) {
		if (ovf || mag > min_mag) {
			errno = ERANGE;
			return min;
		}
		if (mag == min_mag)
			return min;
		return -(long long)mag;
	}
	if (ovf || mag > (unsigned long long)max) {
		errno = ERANGE;
		return max;
	}
	return (long long)mag;
}

/* Apply sign and range checks for an unsigned result.  A negative number
 * wraps modulo 2^N unless its magnitude overflows, in which case glibc
 * returns the maximum value with ERANGE regardless of the sign. */
static unsigned long long g2m_unsigned_value(unsigned long long mag, int neg,
					    int ovf, unsigned long long max)
{
	if (ovf) {
		errno = ERANGE;
		return max;
	}
	return neg ? 0ULL - mag : mag;
}

static long g2m_strtol_c23(const char *s, char **end, int base)
{
	const char *e;
	unsigned long long mag;
	int neg, ovf;

	if (!g2m_base_ok(base)) {
		errno = EINVAL;
		return 0;
	}
	e = g2m_scan_bin(s, base, &neg, (unsigned long long)LONG_MAX + 1,
			 &mag, &ovf);
	if (!e)
		return strtol(s, end, base);
	g2m_set_end(end, e);
	return (long)g2m_signed_value(mag, neg, ovf, LONG_MAX);
}

static unsigned long g2m_strtoul_c23(const char *s, char **end, int base)
{
	const char *e;
	unsigned long long mag;
	int neg, ovf;

	if (!g2m_base_ok(base)) {
		errno = EINVAL;
		return 0;
	}
	e = g2m_scan_bin(s, base, &neg, (unsigned long long)ULONG_MAX,
			 &mag, &ovf);
	if (!e)
		return strtoul(s, end, base);
	g2m_set_end(end, e);
	return (unsigned long)g2m_unsigned_value(mag, neg, ovf, ULONG_MAX);
}

static long long g2m_strtoll_c23(const char *s, char **end, int base)
{
	const char *e;
	unsigned long long mag;
	int neg, ovf;

	if (!g2m_base_ok(base)) {
		errno = EINVAL;
		return 0;
	}
	e = g2m_scan_bin(s, base, &neg,
			 (unsigned long long)LLONG_MAX + 1, &mag, &ovf);
	if (!e)
		return strtoll(s, end, base);
	g2m_set_end(end, e);
	return g2m_signed_value(mag, neg, ovf, LLONG_MAX);
}

static unsigned long long g2m_strtoull_c23(const char *s, char **end, int base)
{
	const char *e;
	unsigned long long mag;
	int neg, ovf;

	if (!g2m_base_ok(base)) {
		errno = EINVAL;
		return 0;
	}
	e = g2m_scan_bin(s, base, &neg, ULLONG_MAX, &mag, &ovf);
	if (!e)
		return strtoull(s, end, base);
	g2m_set_end(end, e);
	return g2m_unsigned_value(mag, neg, ovf, ULLONG_MAX);
}

static long g2m_wcstol_c23(const wchar_t *s, wchar_t **end, int base)
{
	const wchar_t *e;
	unsigned long long mag;
	int neg, ovf;

	if (!g2m_base_ok(base)) {
		errno = EINVAL;
		return 0;
	}
	e = g2m_wscan_bin(s, base, &neg, (unsigned long long)LONG_MAX + 1,
			  &mag, &ovf);
	if (!e)
		return wcstol(s, end, base);
	g2m_set_wend(end, e);
	return (long)g2m_signed_value(mag, neg, ovf, LONG_MAX);
}

static unsigned long g2m_wcstoul_c23(const wchar_t *s, wchar_t **end, int base)
{
	const wchar_t *e;
	unsigned long long mag;
	int neg, ovf;

	if (!g2m_base_ok(base)) {
		errno = EINVAL;
		return 0;
	}
	e = g2m_wscan_bin(s, base, &neg, (unsigned long long)ULONG_MAX,
			  &mag, &ovf);
	if (!e)
		return wcstoul(s, end, base);
	g2m_set_wend(end, e);
	return (unsigned long)g2m_unsigned_value(mag, neg, ovf, ULONG_MAX);
}

static long long g2m_wcstoll_c23(const wchar_t *s, wchar_t **end, int base)
{
	const wchar_t *e;
	unsigned long long mag;
	int neg, ovf;

	if (!g2m_base_ok(base)) {
		errno = EINVAL;
		return 0;
	}
	e = g2m_wscan_bin(s, base, &neg,
			  (unsigned long long)LLONG_MAX + 1, &mag, &ovf);
	if (!e)
		return wcstoll(s, end, base);
	g2m_set_wend(end, e);
	return g2m_signed_value(mag, neg, ovf, LLONG_MAX);
}

static unsigned long long g2m_wcstoull_c23(const wchar_t *s, wchar_t **end,
					   int base)
{
	const wchar_t *e;
	unsigned long long mag;
	int neg, ovf;

	if (!g2m_base_ok(base)) {
		errno = EINVAL;
		return 0;
	}
	e = g2m_wscan_bin(s, base, &neg, ULLONG_MAX, &mag, &ovf);
	if (!e)
		return wcstoull(s, end, base);
	g2m_set_wend(end, e);
	return g2m_unsigned_value(mag, neg, ovf, ULLONG_MAX);
}

G2M_EXPORT long int __isoc23_strtol(const char *s, char **e, int b) { return g2m_strtol_c23(s, e, b); }
G2M_EXPORT unsigned long int __isoc23_strtoul(const char *s, char **e, int b) { return g2m_strtoul_c23(s, e, b); }
G2M_EXPORT long long int __isoc23_strtoll(const char *s, char **e, int b) { return g2m_strtoll_c23(s, e, b); }
G2M_EXPORT unsigned long long int __isoc23_strtoull(const char *s, char **e, int b) { return g2m_strtoull_c23(s, e, b); }
#if INTMAX_MAX == LONG_MAX
G2M_EXPORT intmax_t __isoc23_strtoimax(const char *s, char **e, int b) { return (intmax_t)g2m_strtol_c23(s, e, b); }
G2M_EXPORT uintmax_t __isoc23_strtoumax(const char *s, char **e, int b) { return (uintmax_t)g2m_strtoul_c23(s, e, b); }
#else
G2M_EXPORT intmax_t __isoc23_strtoimax(const char *s, char **e, int b) { return (intmax_t)g2m_strtoll_c23(s, e, b); }
G2M_EXPORT uintmax_t __isoc23_strtoumax(const char *s, char **e, int b) { return (uintmax_t)g2m_strtoull_c23(s, e, b); }
#endif

G2M_EXPORT float __isoc23_strtof(const char *s, char **e) { return strtof(s, e); }
G2M_EXPORT double __isoc23_strtod(const char *s, char **e) { return strtod(s, e); }
G2M_EXPORT long double __isoc23_strtold(const char *s, char **e) { return strtold(s, e); }

/* The *_l forms take a locale that musl's single numeric locale makes
 * irrelevant, but they must keep the C23 0b parsing of the plain forms. */
G2M_EXPORT long int __isoc23_strtol_l(const char *s, char **e, int b, locale_t loc) { (void)loc; return g2m_strtol_c23(s, e, b); }
G2M_EXPORT unsigned long int __isoc23_strtoul_l(const char *s, char **e, int b, locale_t loc) { (void)loc; return g2m_strtoul_c23(s, e, b); }

G2M_EXPORT long int __isoc23_wcstol(const wchar_t *s, wchar_t **e, int b) { return g2m_wcstol_c23(s, e, b); }
G2M_EXPORT unsigned long int __isoc23_wcstoul(const wchar_t *s, wchar_t **e, int b) { return g2m_wcstoul_c23(s, e, b); }
G2M_EXPORT long long int __isoc23_wcstoll(const wchar_t *s, wchar_t **e, int b) { return g2m_wcstoll_c23(s, e, b); }
G2M_EXPORT unsigned long long int __isoc23_wcstoull(const wchar_t *s, wchar_t **e, int b) { return g2m_wcstoull_c23(s, e, b); }
#if INTMAX_MAX == LONG_MAX
G2M_EXPORT intmax_t __isoc23_wcstoimax(const wchar_t *s, wchar_t **e, int b) { return (intmax_t)g2m_wcstol_c23(s, e, b); }
G2M_EXPORT uintmax_t __isoc23_wcstoumax(const wchar_t *s, wchar_t **e, int b) { return (uintmax_t)g2m_wcstoul_c23(s, e, b); }
#else
G2M_EXPORT intmax_t __isoc23_wcstoimax(const wchar_t *s, wchar_t **e, int b) { return (intmax_t)g2m_wcstoll_c23(s, e, b); }
G2M_EXPORT uintmax_t __isoc23_wcstoumax(const wchar_t *s, wchar_t **e, int b) { return (uintmax_t)g2m_wcstoull_c23(s, e, b); }
#endif

G2M_EXPORT long int __isoc23_wcstol_l(const wchar_t *s, wchar_t **e, int b, locale_t loc) { (void)loc; return g2m_wcstol_c23(s, e, b); }
G2M_EXPORT long long int __isoc23_wcstoll_l(const wchar_t *s, wchar_t **e, int b, locale_t loc) { (void)loc; return g2m_wcstoll_c23(s, e, b); }
G2M_EXPORT unsigned long int __isoc23_wcstoul_l(const wchar_t *s, wchar_t **e, int b, locale_t loc) { (void)loc; return g2m_wcstoul_c23(s, e, b); }
G2M_EXPORT unsigned long long int __isoc23_wcstoull_l(const wchar_t *s, wchar_t **e, int b, locale_t loc) { (void)loc; return g2m_wcstoull_c23(s, e, b); }

G2M_EXPORT int __isoc23_sscanf(const char *s, const char *fmt, ...)
{
	va_list ap; int r;
	va_start(ap, fmt); r = vsscanf(s, fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __isoc23_fscanf(FILE *f, const char *fmt, ...)
{
	va_list ap; int r;
	va_start(ap, fmt); r = vfscanf(f, fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __isoc23_scanf(const char *fmt, ...)
{
	va_list ap; int r;
	va_start(ap, fmt); r = vfscanf(stdin, fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __isoc23_vsscanf(const char *s, const char *fmt, va_list ap) { return vsscanf(s, fmt, ap); }
G2M_EXPORT int __isoc23_vfscanf(FILE *f, const char *fmt, va_list ap) { return vfscanf(f, fmt, ap); }
G2M_EXPORT int __isoc23_vscanf(const char *fmt, va_list ap) { return vfscanf(stdin, fmt, ap); }

G2M_EXPORT int __isoc23_swscanf(const wchar_t *s, const wchar_t *fmt, ...)
{
	va_list ap; int r;
	va_start(ap, fmt); r = vswscanf(s, fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __isoc23_fwscanf(FILE *f, const wchar_t *fmt, ...)
{
	va_list ap; int r;
	va_start(ap, fmt); r = vfwscanf(f, fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __isoc23_wscanf(const wchar_t *fmt, ...)
{
	va_list ap; int r;
	va_start(ap, fmt); r = vfwscanf(stdin, fmt, ap); va_end(ap);
	return r;
}

/*
 * C23 also changed %i in the scanf family to accept the 0b prefix.  musl's
 * vfwscanf/vwscanf/vswscanf do not, so these forward to it: "%i" on
 * "0b101" reads 0 and leaves "b101" at the stream.  The difference is
 * documented rather than emulated; faking C23 scanning would mean
 * reimplementing the whole conversion machinery.
 */
G2M_EXPORT int __isoc23_vfwscanf(FILE *f, const wchar_t *fmt, va_list ap) { return vfwscanf(f, fmt, ap); }
G2M_EXPORT int __isoc23_vwscanf(const wchar_t *fmt, va_list ap) { return vwscanf(fmt, ap); }
G2M_EXPORT int __isoc23_vswscanf(const wchar_t *s, const wchar_t *fmt, va_list ap) { return vswscanf(s, fmt, ap); }

