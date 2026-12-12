/*
 * Locale-parameterised string conversions and the _FloatN string API.
 *
 * musl has exactly one numeric locale: ASCII digits, the C-locale
 * whitespace set, and '.' as the radix character.  The glibc *_l entry
 * points use their locale argument only for whitespace and the radix
 * character (and, for strfmon, for currency formatting), so every
 * wrapper here ignores the locale handle and forwards to the plain musl
 * function.  For the locales musl can actually represent this is
 * indistinguishable from glibc; a caller that installs a locale with a
 * different radix character through the locale bridge still gets C
 * behaviour from these functions.
 *
 * The __wcsto*_internal entry points are the same conversions with
 * glibc's "group" flag instead of a locale; grouping is not implemented
 * by musl's converters, so the flag is ignored too.
 *
 * The _FloatN wrappers follow the x86 glibc ABI.  On both x86-64 and
 * i386 _Float32 is float, _Float64 and _Float32x are double, and
 * _Float64x is long double (glibc <bits/floatn.h>); in glibc itself
 * strfromf32x is a weak alias of strfromd and strfromf64 is one of
 * strfromd as well.
 * The wrappers therefore use float/double/double/long double, not the
 * "one long double for everything" shortcut.
 *
 * strfrom* accept a printf conversion of the form
 *   %[flags][width][.precision](a|A|e|E|f|F|g|G)
 * with exactly one conversion and no length modifier.  They format with
 * snprintf, so the return value is the length the full output would
 * have, the buffer is NUL-terminated when the size is nonzero, and a
 * truncated result still reports the untruncated length.  An invalid
 * format is rejected with -1/EINVAL (glibc aborts on it in an assert
 * build; returning an error is the documented contract).
 *
 * __strtod_nan/__strtof_nan/__strtold_nan implement glibc's payload
 * parser: given a pointer at the n-char-sequence of "nan(...)", an
 * endptr and the closing character, they return a quiet NaN carrying as
 * much of the payload as the type has mantissa bits, and set *endptr to
 * the closing character (or to the end of the sequence when it is not
 * there).  The payload is read with strtoul(base 0), so "0x" prefixes
 * work, and errno is left unchanged, as in glibc.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <monetary.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

/*
 * GNU gettext entry points.  They are provided by musl's libc, but the
 * libintl.h header is not available in every development environment
 * (for example Alpine's build-base), so declare the two used here.
 */
extern char *dcgettext(const char *, const char *, int);
extern char *dgettext(const char *, const char *);

/* ------------------------------------------------------------------ */
/* Narrow integer conversions with a locale                            */
/* ------------------------------------------------------------------ */

/*
 * strtoll_l/strtoull_l already live in gnu_misc2.c; only the "long"
 * pair and the internal aliases are added here.
 */
G2M_EXPORT long int strtol_l(const char *nptr, char **endptr, int base,
			     locale_t loc)
{
	(void)loc;
	return strtol(nptr, endptr, base);
}

G2M_EXPORT unsigned long int strtoul_l(const char *nptr, char **endptr,
				       int base, locale_t loc)
{
	(void)loc;
	return strtoul(nptr, endptr, base);
}

G2M_EXPORT long int __strtol_l(const char *nptr, char **endptr, int base,
			       locale_t loc)
{
	(void)loc;
	return strtol(nptr, endptr, base);
}

G2M_EXPORT long long int __strtoll_l(const char *nptr, char **endptr, int base,
				     locale_t loc)
{
	(void)loc;
	return strtoll(nptr, endptr, base);
}

G2M_EXPORT unsigned long int __strtoul_l(const char *nptr, char **endptr,
					 int base, locale_t loc)
{
	(void)loc;
	return strtoul(nptr, endptr, base);
}

G2M_EXPORT unsigned long long int __strtoull_l(const char *nptr, char **endptr,
					       int base, locale_t loc)
{
	(void)loc;
	return strtoull(nptr, endptr, base);
}

/* ------------------------------------------------------------------ */
/* Wide conversions with a locale                                      */
/* ------------------------------------------------------------------ */

G2M_EXPORT double __wcstod_l(const wchar_t *nptr, wchar_t **endptr,
			     locale_t loc)
{
	(void)loc;
	return wcstod(nptr, endptr);
}

G2M_EXPORT float __wcstof_l(const wchar_t *nptr, wchar_t **endptr,
			    locale_t loc)
{
	(void)loc;
	return wcstof(nptr, endptr);
}

G2M_EXPORT long double __wcstold_l(const wchar_t *nptr, wchar_t **endptr,
				   locale_t loc)
{
	(void)loc;
	return wcstold(nptr, endptr);
}

G2M_EXPORT long int __wcstol_l(const wchar_t *nptr, wchar_t **endptr,
			       int base, locale_t loc)
{
	(void)loc;
	return wcstol(nptr, endptr, base);
}

/* glibc also exports the public spelling of the same conversion. */
G2M_EXPORT long int wcstol_l(const wchar_t *nptr, wchar_t **endptr, int base,
			     locale_t loc)
{
	(void)loc;
	return wcstol(nptr, endptr, base);
}

G2M_EXPORT long long int __wcstoll_l(const wchar_t *nptr, wchar_t **endptr,
				     int base, locale_t loc)
{
	(void)loc;
	return wcstoll(nptr, endptr, base);
}

G2M_EXPORT unsigned long int __wcstoul_l(const wchar_t *nptr,
					 wchar_t **endptr, int base,
					 locale_t loc)
{
	(void)loc;
	return wcstoul(nptr, endptr, base);
}

G2M_EXPORT unsigned long long int __wcstoull_l(const wchar_t *nptr,
					       wchar_t **endptr, int base,
					       locale_t loc)
{
	(void)loc;
	return wcstoull(nptr, endptr, base);
}

/* glibc also exports the public spelling of the same conversions. */
G2M_EXPORT float wcstof_l(const wchar_t *nptr, wchar_t **endptr, locale_t loc)
{
	(void)loc;
	return wcstof(nptr, endptr);
}

G2M_EXPORT long double wcstold_l(const wchar_t *nptr, wchar_t **endptr,
				 locale_t loc)
{
	(void)loc;
	return wcstold(nptr, endptr);
}

G2M_EXPORT long long int wcstoll_l(const wchar_t *nptr, wchar_t **endptr,
				   int base, locale_t loc)
{
	(void)loc;
	return wcstoll(nptr, endptr, base);
}

G2M_EXPORT unsigned long long int wcstoull_l(const wchar_t *nptr,
					     wchar_t **endptr, int base,
					     locale_t loc)
{
	(void)loc;
	return wcstoull(nptr, endptr, base);
}

/* glibc's internal converters take a grouping flag instead of a
 * locale; musl never groups, so the flag is dropped. */
G2M_EXPORT double __strtod_internal(const char *nptr, char **endptr,
				   int group)
{
	(void)group;
	return strtod(nptr, endptr);
}

G2M_EXPORT float __strtof_internal(const char *nptr, char **endptr,
				  int group)
{
	(void)group;
	return strtof(nptr, endptr);
}

G2M_EXPORT long double __strtold_internal(const char *nptr, char **endptr,
					 int group)
{
	(void)group;
	return strtold(nptr, endptr);
}

G2M_EXPORT double __wcstod_internal(const wchar_t *nptr, wchar_t **endptr,
				   int group)
{
	(void)group;
	return wcstod(nptr, endptr);
}

G2M_EXPORT float __wcstof_internal(const wchar_t *nptr, wchar_t **endptr,
				  int group)
{
	(void)group;
	return wcstof(nptr, endptr);
}

G2M_EXPORT long double __wcstold_internal(const wchar_t *nptr,
					  wchar_t **endptr, int group)
{
	(void)group;
	return wcstold(nptr, endptr);
}

G2M_EXPORT long int __wcstol_internal(const wchar_t *nptr, wchar_t **endptr,
				      int base, int group)
{
	(void)group;
	return wcstol(nptr, endptr, base);
}

G2M_EXPORT long long int __wcstoll_internal(const wchar_t *nptr,
					    wchar_t **endptr, int base,
					    int group)
{
	(void)group;
	return wcstoll(nptr, endptr, base);
}

G2M_EXPORT unsigned long int __wcstoul_internal(const wchar_t *nptr,
						wchar_t **endptr, int base,
						int group)
{
	(void)group;
	return wcstoul(nptr, endptr, base);
}

G2M_EXPORT unsigned long long int __wcstoull_internal(const wchar_t *nptr,
						      wchar_t **endptr,
						      int base, int group)
{
	(void)group;
	return wcstoull(nptr, endptr, base);
}

G2M_EXPORT int __wcscasecmp_l(const wchar_t *s1, const wchar_t *s2,
			     locale_t loc)
{
	(void)loc;
	return wcscasecmp(s1, s2);
}

G2M_EXPORT int __wcsncasecmp_l(const wchar_t *s1, const wchar_t *s2, size_t n,
			      locale_t loc)
{
	(void)loc;
	return wcsncasecmp(s1, s2, n);
}

/* ------------------------------------------------------------------ */
/* Time and monetary formatting with a locale                          */
/* ------------------------------------------------------------------ */

G2M_EXPORT char *strptime_l(const char *s, const char *format, struct tm *tm,
			   locale_t loc)
{
	(void)loc;
	return strptime(s, format, tm);
}

/*
 * musl has strfmon but no vstrfmon, so the variadic arguments cannot be
 * forwarded wholesale.  This wrapper counts the conversions in the
 * format and handles the common zero- or one-conversion case exactly
 * (choosing double or long double from the L modifier); anything more
 * complex is refused with ENOSYS rather than formatted incorrectly.
 */
static int g2m_strfmon_conversions(const char *format, int *has_L)
{
	const char *p = format;
	int n = 0;

	while (*p) {
		if (*p++ != '%')
			continue;
		if (*p == '%') {
			p++;
			continue;
		}
		/* flags; '=' is followed by a fill character */
		while (*p && strchr("=^+(!-", *p))
			if (*p++ == '=' && *p)
				p++;
		while (*p >= '0' && *p <= '9') /* width */
			p++;
		if (*p == '#') { /* left precision */
			p++;
			while (*p >= '0' && *p <= '9')
				p++;
		}
		if (*p == '.') { /* right precision */
			p++;
			while (*p >= '0' && *p <= '9')
				p++;
		}
		if (*p == 'L') {
			*has_L = 1;
			p++;
		}
		if (!*p)
			break;
		n++;
		p++;
	}
	return n;
}

G2M_EXPORT ssize_t __strfmon_l(char *s, size_t maxsize, locale_t loc,
			      const char *format, ...)
{
	va_list ap;
	int has_L = 0;
	int n;

	(void)loc;
	if (!format) {
		errno = EINVAL;
		return -1;
	}
	n = g2m_strfmon_conversions(format, &has_L);
	va_start(ap, format);
	if (n == 0) {
		size_t i = 0;
		const char *p = format;

		va_end(ap);
		/* With no conversions the only strfmon processing left
		 * is "%%" -> "%", so do it here instead of passing a
		 * non-literal format with no arguments.  */
		while (i < maxsize && *p) {
			if (p[0] == '%' && p[1] == '%')
				p++;
			s[i++] = *p++;
		}
		return (ssize_t)i;
	}
	if (n == 1) {
		if (has_L) {
			long double v = va_arg(ap, long double);

			va_end(ap);
			/* Exactly one conversion, consumed as long double
			 * because of the L modifier counted above.  */
			return strfmon(s, maxsize, format, v);
		} else {
			double v = va_arg(ap, double);

			va_end(ap);
			/* Exactly one conversion, consumed as double.  */
			return strfmon(s, maxsize, format, v);
		}
	}
	va_end(ap);
	errno = ENOSYS;
	return -1;
}

/* ------------------------------------------------------------------ */
/* Message catalogs                                                    */
/* ------------------------------------------------------------------ */

/*
 * glibc's dcgettext ignores its category argument (the only valid value
 * is LC_MESSAGES), so pass LC_MESSAGES to musl's implementation.
 */
G2M_EXPORT char *__dcgettext(const char *domainname, const char *msgid,
			     int category)
{
	(void)category;
	return dcgettext(domainname, msgid, LC_MESSAGES);
}

G2M_EXPORT char *__dgettext(const char *domainname, const char *msgid)
{
	return dgettext(domainname, msgid);
}

G2M_EXPORT const char _nl_default_dirname[] = "/usr/share/locale";
G2M_EXPORT void *_nl_domain_bindings = NULL;

/* ------------------------------------------------------------------ */
/* strfrom*: floating point to string with a printf conversion        */
/* ------------------------------------------------------------------ */

/*
 * Validate the format and copy it to out, inserting the long double
 * length modifier when wanted.  Returns 0 on success, -1 on an invalid
 * format.  out must have room for strlen(format) + 2 bytes.
 */
static int g2m_strfrom_format(const char *format, char *out, int want_ld)
{
	size_t j = 0;
	size_t i;

	if (!format || format[0] != '%')
		return -1;
	out[j++] = '%';
	i = 1;
	while (format[i] && strchr("-+ #0'", format[i]))
		out[j++] = format[i++];

	while (format[i] >= '0' && format[i] <= '9')
		out[j++] = format[i++];
	if (format[i] == '.') {
		out[j++] = format[i++];
		while (format[i] >= '0' && format[i] <= '9')
			out[j++] = format[i++];
	}
	switch (format[i]) {
	case 'a': case 'A': case 'e': case 'E':
	case 'f': case 'F': case 'g': case 'G':
		break;
	default:
		return -1;
	}
	if (want_ld)
		out[j++] = 'L';
	out[j++] = format[i];
	if (format[i + 1] != '\0')
		return -1;
	out[j] = '\0';
	return 0;
}

/* The format handed to snprintf below is not the caller's string: it is
 * g2m_strfrom_format's output, which contains exactly one float conversion
 * and no length modifier, so the double/long double argument always matches. */
G2M_EXPORT int strfromd(char *s, size_t n, const char *format, double fp)
{
	char *fmt;

	if (!format) {
		errno = EINVAL;
		return -1;
	}
	fmt = __builtin_alloca(strlen(format) + 2);
	if (g2m_strfrom_format(format, fmt, 0) < 0) {
		errno = EINVAL;
		return -1;
	}
	return snprintf(s, n, fmt, fp);
}

G2M_EXPORT int strfromf(char *s, size_t n, const char *format, float fp)
{
	char *fmt;

	if (!format) {
		errno = EINVAL;
		return -1;
	}
	fmt = __builtin_alloca(strlen(format) + 2);
	if (g2m_strfrom_format(format, fmt, 0) < 0) {
		errno = EINVAL;
		return -1;
	}
	return snprintf(s, n, fmt, (double)fp);
}

G2M_EXPORT int strfroml(char *s, size_t n, const char *format, long double fp)
{
	char *fmt;

	if (!format) {
		errno = EINVAL;
		return -1;
	}
	fmt = __builtin_alloca(strlen(format) + 2);
	if (g2m_strfrom_format(format, fmt, 1) < 0) {
		errno = EINVAL;
		return -1;
	}
	return snprintf(s, n, fmt, fp);
}

/* _Float32 is float, _Float64 and _Float32x are double, _Float64x is
 * long double on x86 (both x86-64 and i386). */
G2M_EXPORT int strfromf32(char *s, size_t n, const char *format, float fp)
{
	return strfromf(s, n, format, fp);
}

G2M_EXPORT int strfromf64(char *s, size_t n, const char *format, double fp)
{
	return strfromd(s, n, format, fp);
}

G2M_EXPORT int strfromf32x(char *s, size_t n, const char *format, double fp)
{
	return strfromd(s, n, format, fp);
}

G2M_EXPORT int strfromf64x(char *s, size_t n, const char *format,
			   long double fp)
{
	return strfroml(s, n, format, fp);
}

/* ------------------------------------------------------------------ */
/* strtof* / wcstof*: _FloatN parsing                                   */
/* ------------------------------------------------------------------ */

/* strtof64 and wcstof64 already exist in largefile.c. */
G2M_EXPORT float strtof32(const char *nptr, char **endptr)
{
	return strtof(nptr, endptr);
}

G2M_EXPORT double strtof32x(const char *nptr, char **endptr)
{
	return strtod(nptr, endptr);
}

G2M_EXPORT long double strtof64x(const char *nptr, char **endptr)
{
	return strtold(nptr, endptr);
}

G2M_EXPORT float strtof32_l(const char *nptr, char **endptr, locale_t loc)
{
	(void)loc;
	return strtof(nptr, endptr);
}

G2M_EXPORT double strtof64_l(const char *nptr, char **endptr, locale_t loc)
{
	(void)loc;
	return strtod(nptr, endptr);
}

G2M_EXPORT double strtof32x_l(const char *nptr, char **endptr, locale_t loc)
{
	(void)loc;
	return strtod(nptr, endptr);
}

G2M_EXPORT long double strtof64x_l(const char *nptr, char **endptr,
				  locale_t loc)
{
	(void)loc;
	return strtold(nptr, endptr);
}

G2M_EXPORT float wcstof32(const wchar_t *nptr, wchar_t **endptr)
{
	return wcstof(nptr, endptr);
}

G2M_EXPORT double wcstof32x(const wchar_t *nptr, wchar_t **endptr)
{
	return wcstod(nptr, endptr);
}

G2M_EXPORT long double wcstof64x(const wchar_t *nptr, wchar_t **endptr)
{
	return wcstold(nptr, endptr);
}

G2M_EXPORT float wcstof32_l(const wchar_t *nptr, wchar_t **endptr,
			   locale_t loc)
{
	(void)loc;
	return wcstof(nptr, endptr);
}

G2M_EXPORT double wcstof64_l(const wchar_t *nptr, wchar_t **endptr,
			    locale_t loc)
{
	(void)loc;
	return wcstod(nptr, endptr);
}

G2M_EXPORT double wcstof32x_l(const wchar_t *nptr, wchar_t **endptr,
			     locale_t loc)
{
	(void)loc;
	return wcstod(nptr, endptr);
}

G2M_EXPORT long double wcstof64x_l(const wchar_t *nptr, wchar_t **endptr,
				  locale_t loc)
{
	(void)loc;
	return wcstold(nptr, endptr);
}

/* ------------------------------------------------------------------ */
/* NaN payload parsing                                                 */
/* ------------------------------------------------------------------ */

static const char *g2m_nan_scan(const char *p)
{
	while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'z') ||
	       (*p >= 'A' && *p <= 'Z') || *p == '_')
		p++;
	return p;
}

/* The strto* ABI takes char **endptr even though the input string is const;
 * the returned pointer stays inside the caller-owned string. */
static void g2m_set_endptr(char **endptr, const char *p)
{
	if (endptr)
		*endptr = (char *)p;
}

/* Parse the payload if the sequence is terminated by c.  Returns the
 * end position, and stores 1 in ok when a payload was parsed. */
static const char *g2m_nan_payload(const char *nptr, char c,
				  unsigned long *payload, int *ok)
{
	const char *p = g2m_nan_scan(nptr);
	char *q;
	int saved = errno;

	*ok = 0;
	if (*p == (unsigned char)c) {
		*payload = strtoul(nptr, &q, 0);
		if (q == p)
			*ok = 1;
	}
	errno = saved;
	return p;
}

G2M_EXPORT double __strtod_nan(const char *nptr, char **endptr, char c)
{
	unsigned long payload = 0;
	int ok;
	const char *p = g2m_nan_payload(nptr, c, &payload, &ok);

	g2m_set_endptr(endptr, p);
	if (!ok)
		return NAN;
	{
		union {
			double d;
			uint64_t u;
		} u;

		u.u = 0x7ff8000000000000ULL |
		      (payload & 0x0007ffffffffffffULL);
		return u.d;
	}
}

G2M_EXPORT float __strtof_nan(const char *nptr, char **endptr, char c)
{
	unsigned long payload = 0;
	int ok;
	const char *p = g2m_nan_payload(nptr, c, &payload, &ok);

	g2m_set_endptr(endptr, p);
	if (!ok)
		return NAN;
	{
		union {
			float f;
			uint32_t u;
		} u;

		u.u = 0x7fc00000U | (uint32_t)(payload & 0x3fffffU);
		return u.f;
	}
}

G2M_EXPORT long double __strtold_nan(const char *nptr, char **endptr, char c)
{
	unsigned long payload = 0;
	int ok;
	const char *p = g2m_nan_payload(nptr, c, &payload, &ok);
	union {
		long double ld;
		struct {
			uint64_t sig;
			uint16_t se;
			/* x87 long double is 10 bytes of value plus
			 * padding: 6 bytes on x86-64, 2 on i386.  Size the
			 * padding from the type so the struct matches
			 * sizeof(long double) on both targets. */
			uint16_t pad[sizeof(long double) / 2 - 5];
		} w;
	} u;

	g2m_set_endptr(endptr, p);
	if (!ok)
		return NAN;
	u.w.sig = 0xc000000000000000ULL |
		  (payload & 0x3fffffffffffffffULL);
	u.w.se = 0x7fff;
	memset(u.w.pad, 0, sizeof u.w.pad);
	return u.ld;
}
