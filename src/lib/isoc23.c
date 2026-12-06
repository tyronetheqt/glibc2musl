/*
 * C23 (__isoc23_*) entry points introduced by glibc 2.38.
 *
 * The visible difference is the optional 0b binary prefix for integer
 * conversions.  Everything else delegates to the classic functions.
 */
#include "g2m.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static const char *g2m_skip_ws(const char *s)
{
	while (*s && isspace((unsigned char)*s)) s++;
	return s;
}

/* If s starts with an optional sign followed by 0b/0B, return the digits
 * after the prefix (and set *neg), else NULL. */
static const char *g2m_binary_prefix(const char *s, int *neg)
{
	const char *p = s;
	*neg = 0;
	if (*p == '+' || *p == '-') {
		*neg = (*p == '-');
		p++;
	}
	if (p[0] == '0' && (p[1] == 'b' || p[1] == 'B') &&
	    (p[2] == '0' || p[2] == '1'))
		return p + 2;
	return NULL;
}

static long g2m_strtol_c23(const char *s, char **end, int base)
{
	int neg;
	const char *digits;
	if (base == 0 || base == 2) {
		const char *ws = g2m_skip_ws(s);
		digits = g2m_binary_prefix(ws, &neg);
		if (digits) {
			char *e;
			unsigned long v = strtoul(digits, &e, 2);
			if (end) *end = e;
			return neg ? -(long)v : (long)v;
		}
	}
	return strtol(s, end, base);
}

static unsigned long g2m_strtoul_c23(const char *s, char **end, int base)
{
	int neg;
	const char *digits;
	if (base == 0 || base == 2) {
		const char *ws = g2m_skip_ws(s);
		digits = g2m_binary_prefix(ws, &neg);
		if (digits) {
			char *e;
			unsigned long v = strtoul(digits, &e, 2);
			if (end) *end = e;
			return neg ? (unsigned long)-(long)v : v;
		}
	}
	return strtoul(s, end, base);
}

static long long g2m_strtoll_c23(const char *s, char **end, int base)
{
	int neg;
	const char *digits;
	if (base == 0 || base == 2) {
		const char *ws = g2m_skip_ws(s);
		digits = g2m_binary_prefix(ws, &neg);
		if (digits) {
			char *e;
			unsigned long long v = strtoull(digits, &e, 2);
			if (end) *end = e;
			return neg ? -(long long)v : (long long)v;
		}
	}
	return strtoll(s, end, base);
}

static unsigned long long g2m_strtoull_c23(const char *s, char **end, int base)
{
	int neg;
	const char *digits;
	if (base == 0 || base == 2) {
		const char *ws = g2m_skip_ws(s);
		digits = g2m_binary_prefix(ws, &neg);
		if (digits) {
			char *e;
			unsigned long long v = strtoull(digits, &e, 2);
			if (end) *end = e;
			return neg ? (unsigned long long)-(long long)v : v;
		}
	}
	return strtoull(s, end, base);
}

G2M_EXPORT long int __isoc23_strtol(const char *s, char **e, int b) { return g2m_strtol_c23(s, e, b); }
G2M_EXPORT unsigned long int __isoc23_strtoul(const char *s, char **e, int b) { return g2m_strtoul_c23(s, e, b); }
G2M_EXPORT long long int __isoc23_strtoll(const char *s, char **e, int b) { return g2m_strtoll_c23(s, e, b); }
G2M_EXPORT unsigned long long int __isoc23_strtoull(const char *s, char **e, int b) { return g2m_strtoull_c23(s, e, b); }
G2M_EXPORT intmax_t __isoc23_strtoimax(const char *s, char **e, int b) { return (intmax_t)g2m_strtoll_c23(s, e, b); }
G2M_EXPORT uintmax_t __isoc23_strtoumax(const char *s, char **e, int b) { return (uintmax_t)g2m_strtoull_c23(s, e, b); }

G2M_EXPORT float __isoc23_strtof(const char *s, char **e) { return strtof(s, e); }
G2M_EXPORT double __isoc23_strtod(const char *s, char **e) { return strtod(s, e); }
G2M_EXPORT long double __isoc23_strtold(const char *s, char **e) { return strtold(s, e); }

G2M_EXPORT long int __isoc23_wcstol(const wchar_t *s, wchar_t **e, int b) { return wcstol(s, e, b); }
G2M_EXPORT unsigned long int __isoc23_wcstoul(const wchar_t *s, wchar_t **e, int b) { return wcstoul(s, e, b); }
G2M_EXPORT long long int __isoc23_wcstoll(const wchar_t *s, wchar_t **e, int b) { return wcstoll(s, e, b); }
G2M_EXPORT unsigned long long int __isoc23_wcstoull(const wchar_t *s, wchar_t **e, int b) { return wcstoull(s, e, b); }
G2M_EXPORT intmax_t __isoc23_wcstoimax(const wchar_t *s, wchar_t **e, int b) { return wcstoimax(s, e, b); }
G2M_EXPORT uintmax_t __isoc23_wcstoumax(const wchar_t *s, wchar_t **e, int b) { return wcstoumax(s, e, b); }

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
