/*
 * Legacy reentrant random-number helpers, floating-point-to-string helpers
 * and the printf_size conversion handler.
 *
 * The drand48_r family and the ecvt/fcvt family are adapted from the GNU C
 * Library 2.41:
 *   stdlib/drand48-iter.c, stdlib/drand48_r.c, stdlib/erand48_r.c,
 *   stdlib/nrand48_r.c, stdlib/lrand48_r.c, stdlib/jrand48_r.c,
 *   stdlib/mrand48_r.c, stdlib/srand48_r.c, stdlib/seed48_r.c,
 *   stdlib/lcong48_r.c, misc/efgcvt_r-template.c, misc/efgcvt-template.c,
 *   misc/efgcvt-dbl-macros.h, misc/efgcvt-ldbl-macros.h, misc/qefgcvt.c,
 *   misc/qefgcvt_r.c, stdio-common/printf_size.c
 *
 * Copyright (C) 1995-2025 Free Software Foundation, Inc.
 *
 * The GNU C Library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * The GNU C Library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with the GNU C Library; if not, see
 * <https://www.gnu.org/licenses/>.
 *
 * Modified 2026 by glibc2musl contributors: folded the template files into a
 * single musl-hosted source, dropped the glibc-internal __* entry points in
 * favour of the public names, and reimplemented printf_size's output on top
 * of snprintf instead of the private __printf_fp/_IO_* interfaces.  The
 * non-reentrant ecvt/fcvt are left to musl, which already provides them.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "g2m.h"

#include <ctype.h>
#include <errno.h>
#include <float.h>
#include <limits.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <wchar.h>

#define G2M_MIN(a, b) ((a) < (b) ? (a) : (b))
#define G2M_MAX(a, b) ((a) > (b) ? (a) : (b))

/*
 * glibc's <stdlib.h> declares struct drand48_data; musl's does not, because
 * musl implements only the non-reentrant functions.  This definition mirrors
 * glibc's public layout exactly, since callers allocate the struct from
 * glibc headers and pass it across the ABI.
 */
struct drand48_data
{
	unsigned short int __x[3];	/* Current state.  */
	unsigned short int __old_x[3];	/* Old state.  */
	unsigned short int __c;		/* Additive const. in congruential
					   formula.  */
	unsigned short int __init;	/* Flag for initializing.  */
	unsigned long long int __a;	/* Factor in congruential formula.  */
};

/*
 * Advance XSUBI by one step of the 48-bit linear congruential generator.
 * The product is computed in uint64_t; only the low 48 bits are kept, and
 * the modulo 2^64 wraparound cannot disturb them because 2^48 divides 2^64.
 */
static int g2m_drand48_iterate (unsigned short int xsubi[3],
			       struct drand48_data *buffer)
{
	uint64_t X;
	uint64_t result;

	if (!buffer->__init) {
		buffer->__a = 0x5deece66dull;
		buffer->__c = 0xb;
		buffer->__init = 1;
	}

	X = (uint64_t) xsubi[2] << 32 | (uint32_t) xsubi[1] << 16 | xsubi[0];
	result = X * buffer->__a + buffer->__c;

	xsubi[0] = result & 0xffff;
	xsubi[1] = (result >> 16) & 0xffff;
	xsubi[2] = (result >> 32) & 0xffff;

	return 0;
}

G2M_EXPORT int erand48_r (unsigned short int xsubi[3],
			 struct drand48_data *buffer, double *result)
{
	uint64_t v;

	if (g2m_drand48_iterate (xsubi, buffer) < 0)
		return -1;

	v = (uint64_t) xsubi[2] << 32 | (uint64_t) xsubi[1] << 16 | xsubi[0];
	/* 48 random bits in the fraction: [0.0, 1.0).  */
	*result = (double) v / 281474976710656.0;

	return 0;
}

G2M_EXPORT int drand48_r (struct drand48_data *buffer, double *result)
{
	return erand48_r (buffer->__x, buffer, result);
}

G2M_EXPORT int nrand48_r (unsigned short int xsubi[3],
			 struct drand48_data *buffer, long int *result)
{
	if (g2m_drand48_iterate (xsubi, buffer) < 0)
		return -1;

	if (sizeof (unsigned short int) == 2)
		*result = xsubi[2] << 15 | xsubi[1] >> 1;
	else
		*result = xsubi[2] >> 1;

	return 0;
}

G2M_EXPORT int lrand48_r (struct drand48_data *buffer, long int *result)
{
	if (buffer == NULL)
		return -1;

	return nrand48_r (buffer->__x, buffer, result);
}

G2M_EXPORT int jrand48_r (unsigned short int xsubi[3],
			 struct drand48_data *buffer, long int *result)
{
	if (g2m_drand48_iterate (xsubi, buffer) < 0)
		return -1;

	*result = (int32_t) (((uint32_t) xsubi[2] << 16) | xsubi[1]);

	return 0;
}

G2M_EXPORT int mrand48_r (struct drand48_data *buffer, long int *result)
{
	if (buffer == NULL)
		return -1;

	return jrand48_r (buffer->__x, buffer, result);
}

G2M_EXPORT int srand48_r (long int seedval, struct drand48_data *buffer)
{
	if (sizeof (long int) > 4)
		seedval &= 0xffffffffl;

	buffer->__x[2] = seedval >> 16;
	buffer->__x[1] = seedval & 0xffffl;
	buffer->__x[0] = 0x330e;

	buffer->__a = 0x5deece66dull;
	buffer->__c = 0xb;
	buffer->__init = 1;

	return 0;
}

/*
 * glibc's seed48_r has no return value for the old seed: it saves the
 * previous state in buffer->__old_x (the non-reentrant seed48 returns a
 * pointer to a static copy instead).
 */
G2M_EXPORT int seed48_r (unsigned short int seed16v[3],
			 struct drand48_data *buffer)
{
	memcpy (buffer->__old_x, buffer->__x, sizeof (buffer->__x));

	buffer->__x[2] = seed16v[2];
	buffer->__x[1] = seed16v[1];
	buffer->__x[0] = seed16v[0];
	buffer->__a = 0x5deece66dull;
	buffer->__c = 0xb;
	buffer->__init = 1;

	return 0;
}

G2M_EXPORT int lcong48_r (unsigned short int param[7],
			 struct drand48_data *buffer)
{
	memcpy (buffer->__x, &param[0], sizeof (buffer->__x));
	buffer->__a = ((uint64_t) param[5] << 32 | (uint32_t) param[4] << 16
		       | param[3]);
	buffer->__c = param[6];
	buffer->__init = 1;

	return 0;
}

/* ---- ecvt/fcvt family ------------------------------------------------ */

/*
 * Instantiate the reentrant *cvt helpers for one floating-point type.  The
 * body follows glibc's misc/efgcvt_r-template.c; FMT_FLAG is the printf length
 * modifier ("L" for long double) and MIN_10_NORM/MIN_10_EXP describe the
 * smallest normal power of ten for the type.
 */
#define G2M_CVT_R_IMPL(FLOAT_TYPE, FMT_FLAG, NDIGIT_MAX, MIN_10_NORM, \
		       MIN_10_EXP, FCVT_NAME, ECVT_NAME) \
static int FCVT_NAME (FLOAT_TYPE value, int ndigit, int *decpt, int *sign, \
		      char *buf, size_t len) \
{ \
	ssize_t n; \
	ssize_t i; \
	int left; \
\
	if (buf == NULL) { \
		errno = EINVAL; \
		return -1; \
	} \
\
	left = 0; \
	if (isfinite (value)) { \
		*sign = signbit (value) != 0; \
		if (*sign) \
			value = -value; \
		if (ndigit < 0) { \
			while (ndigit < 0) { \
				FLOAT_TYPE new_value = value * 0.1; \
				if (new_value < 1.0) { \
					ndigit = 0; \
					break; \
				} \
				value = new_value; \
				++left; \
				++ndigit; \
			} \
		} \
	} else \
		*sign = 0; \
\
	n = snprintf (buf, len, "%.*" FMT_FLAG "f", \
		      G2M_MIN (ndigit, NDIGIT_MAX), value); \
	if (n < 0 || n >= (ssize_t) len) \
		return -1; \
\
	i = 0; \
	while (i < n && isdigit ((unsigned char) buf[i])) \
		++i; \
	*decpt = (int) i; \
\
	if (i == 0) \
		return 0; \
\
	if (i < n) { \
		do \
			++i; \
		while (i < n && !isdigit ((unsigned char) buf[i])); \
\
		if (*decpt == 1 && buf[0] == '0' && value != 0.0) { \
			--*decpt; \
			while (i < n && buf[i] == '0') { \
				--*decpt; \
				++i; \
			} \
		} \
\
		memmove (&buf[G2M_MAX (*decpt, 0)], &buf[i], \
			 (size_t) (n - i)); \
		buf[n - (i - G2M_MAX (*decpt, 0))] = '\0'; \
	} \
\
	if (left) { \
		*decpt += left; \
		if ((ssize_t) --len > n) { \
			while (left-- > 0 && n < (ssize_t) len) \
				buf[n++] = '0'; \
			buf[n] = '\0'; \
		} \
	} \
\
	return 0; \
} \
\
static int ECVT_NAME (FLOAT_TYPE value, int ndigit, int *decpt, int *sign, \
		      char *buf, size_t len) \
{ \
	int exponent = 0; \
\
	if (isfinite (value) && value != 0.0) { \
		FLOAT_TYPE d; \
		FLOAT_TYPE f = 1.0; \
\
		if (value < 0.0) \
			d = -value; \
		else \
			d = value; \
		/* Subnormals: scale into the normal range first.  */ \
		if (d < MIN_10_NORM) { \
			value /= MIN_10_NORM; \
			if (value < 0.0) \
				d = -value; \
			else \
				d = value; \
			exponent += MIN_10_EXP; \
		} \
		if (d < 1.0) { \
			do { \
				f *= 10.0; \
				--exponent; \
			} while (d * f < 1.0); \
			value *= f; \
		} else if (d >= 10.0) { \
			do { \
				f *= 10; \
				++exponent; \
			} while (d >= f * 10.0); \
			value /= f; \
		} \
	} else if (value == 0.0) \
		exponent = 0; \
\
	if (ndigit <= 0 && len > 0) { \
		buf[0] = '\0'; \
		*decpt = 1; \
		*sign = isfinite (value) ? signbit (value) != 0 : 0; \
	} else if (FCVT_NAME (value, G2M_MIN (ndigit, NDIGIT_MAX) - 1, \
			      decpt, sign, buf, len)) \
		return -1; \
\
	*decpt += exponent; \
	return 0; \
}

G2M_CVT_R_IMPL (double, "", 17, 1.0e-307, DBL_MIN_10_EXP,
		g2m_fcvt_r_double, g2m_ecvt_r_double)
G2M_CVT_R_IMPL (long double, "L", 21, 1.0e-4931L, LDBL_MIN_10_EXP,
		g2m_qfcvt_r, g2m_qecvt_r)

G2M_EXPORT int fcvt_r (double value, int ndigit, int *decpt, int *sign,
		       char *buf, size_t len)
{
	return g2m_fcvt_r_double (value, ndigit, decpt, sign, buf, len);
}

G2M_EXPORT int ecvt_r (double value, int ndigit, int *decpt, int *sign,
		       char *buf, size_t len)
{
	return g2m_ecvt_r_double (value, ndigit, decpt, sign, buf, len);
}

G2M_EXPORT int qfcvt_r (long double value, int ndigit, int *decpt, int *sign,
			char *buf, size_t len)
{
	return g2m_qfcvt_r (value, ndigit, decpt, sign, buf, len);
}

G2M_EXPORT int qecvt_r (long double value, int ndigit, int *decpt, int *sign,
			char *buf, size_t len)
{
	return g2m_qecvt_r (value, ndigit, decpt, sign, buf, len);
}

/* Long-double non-reentrant variants: glibc keeps static result buffers.  */
#define G2M_QNDIGIT_MAX 21
#define G2M_QMAXDIG (G2M_QNDIGIT_MAX + 12)
#define G2M_QFCVT_MAXDIG (LDBL_MAX_10_EXP + G2M_QMAXDIG)

static char g2m_qfcvt_buffer[G2M_QMAXDIG];
static char g2m_qecvt_buffer[G2M_QMAXDIG];
static char *g2m_qfcvt_bufptr;

G2M_EXPORT char *qfcvt (long double value, int ndigit, int *decpt, int *sign)
{
	if (g2m_qfcvt_bufptr == NULL) {
		if (g2m_qfcvt_r (value, ndigit, decpt, sign,
				 g2m_qfcvt_buffer, G2M_QMAXDIG) != -1)
			return g2m_qfcvt_buffer;

		g2m_qfcvt_bufptr = malloc (G2M_QFCVT_MAXDIG);
		if (g2m_qfcvt_bufptr == NULL)
			return g2m_qfcvt_buffer;
	}

	(void) g2m_qfcvt_r (value, ndigit, decpt, sign,
			    g2m_qfcvt_bufptr, G2M_QFCVT_MAXDIG);

	return g2m_qfcvt_bufptr;
}

G2M_EXPORT char *qecvt (long double value, int ndigit, int *decpt, int *sign)
{
	(void) g2m_qecvt_r (value, ndigit, decpt, sign,
			    g2m_qecvt_buffer, G2M_QMAXDIG);

	return g2m_qecvt_buffer;
}

G2M_EXPORT char *qgcvt (long double value, int ndigit, char *buf)
{
	sprintf (buf, "%.*Lg", G2M_MIN (ndigit, G2M_QNDIGIT_MAX), value);
	return buf;
}

/* ---- printf_size ----------------------------------------------------- */

/*
 * musl has no <printf.h>, so mirror glibc's public struct printf_info layout
 * (printf/printf.h) and the argument-type constants used by the callbacks.
 */
struct g2m_printf_info
{
	int prec;			/* Precision.  */
	int width;			/* Width.  */
	wchar_t spec;			/* Format letter.  */
	unsigned int is_long_double:1;	/* L flag.  */
	unsigned int is_short:1;		/* h flag.  */
	unsigned int is_long:1;		/* l flag.  */
	unsigned int alt:1;		/* # flag.  */
	unsigned int space:1;		/* Space flag.  */
	unsigned int left:1;		/* - flag.  */
	unsigned int showsign:1;	/* + flag.  */
	unsigned int group:1;		/* ' flag.  */
	unsigned int extra:1;		/* For special use.  */
	unsigned int is_char:1;		/* hh flag.  */
	unsigned int wide:1;		/* Nonzero for wide character
					   streams.  */
	unsigned int i18n:1;		/* I flag.  */
	unsigned int is_binary128:1;	/* Floating-point argument is
					   ABI-compatible with binary128.  */
	unsigned int __pad:3;		/* Unused so far.  */
	unsigned short int user;	/* Bits for user-installed
					   modifiers.  */
	wchar_t pad;			/* Padding character.  */
};

#define G2M_PA_DOUBLE 7
#define G2M_PA_FLAG_LONG_DOUBLE (1 << 8)

static int g2m_size_putc (FILE *fp, int wide, int ch)
{
	if (wide ? (putwc ((wchar_t) ch, fp) == WEOF) : (putc (ch, fp) == EOF))
		return -1;
	return 1;
}

static int g2m_size_puts (FILE *fp, int wide, const char *s, size_t len)
{
	size_t i;

	if (!wide && len > 20) {
		if (fwrite (s, 1, len, fp) != len)
			return -1;
		return (int) len;
	}
	for (i = 0; i < len; i++)
		if (g2m_size_putc (fp, wide, (unsigned char) s[i]) < 0)
			return -1;
	return (int) len;
}

static int g2m_size_pad (FILE *fp, int wide, int ch, int len)
{
	int i;

	for (i = 0; i < len; i++)
		if (g2m_size_putc (fp, wide, ch) < 0)
			return -1;
	return len;
}

G2M_EXPORT int printf_size_info (const struct g2m_printf_info *info,
				 size_t n, int *argtypes)
{
	if (n >= 1)
		argtypes[0] = G2M_PA_DOUBLE
			| (info->is_long_double ? G2M_PA_FLAG_LONG_DOUBLE : 0);

	return 1;
}

G2M_EXPORT int printf_size (FILE *fp, const struct g2m_printf_info *info,
			    const void *const *args)
{
	static const char units[2][sizeof (" kmgtpezy")] = {
		" kmgtpezy",	/* Binary format.  */
		" KMGTPEZY"	/* Decimal format.  */
	};
	const char *tag = units[isupper ((int) info->spec) != 0];
	int divisor = isupper ((int) info->spec) ? 1000 : 1024;
	double dbl = 0.0;
	long double ldbl = 0.0;
	int use_ldbl = 0;
	const char *special = NULL;
	int is_neg = 0;
	int wide = info->wide;
	int done = 0;

	if (info->is_long_double && sizeof (long double) > sizeof (double)) {
		use_ldbl = 1;
		ldbl = *(const long double *) args[0];
		if (isnan (ldbl))
			special = "nan";
		else if (isinf (ldbl)) {
			is_neg = signbit (ldbl);
			special = "inf";
		} else
			while (ldbl >= divisor && tag[1] != '\0') {
				ldbl /= divisor;
				++tag;
			}
	} else {
		dbl = *(const double *) args[0];
		if (isnan (dbl))
			special = "nan";
		else if (isinf (dbl)) {
			is_neg = signbit (dbl);
			special = "inf";
		} else
			while (dbl >= divisor && tag[1] != '\0') {
				dbl /= divisor;
				++tag;
			}
	}

	if (special) {
		/* glibc uses the raw precision here, not the defaulted one.  */
		int width = info->prec > info->width ? info->prec : info->width;

		/*
		 * Do the arithmetic without signed overflow.  glibc's int
		 * arithmetic wraps for INT_MIN, turning a negative width
		 * into a huge positive pad count; treating any width that
		 * is not positive as "no padding" matches printf's
		 * handling of negative field widths and keeps every
		 * representable width byte-identical.
		 */
		if (width > 0) {
			if (is_neg || info->showsign || info->space)
				--width;
			width = width > 3 ? width - 3 : 0;
		} else
			width = 0;

		if (!info->left && width > 0) {
			int r = g2m_size_pad (fp, wide, ' ', width);
			if (r < 0)
				return -1;
			done += r;
		}

		if (is_neg) {
			if (g2m_size_putc (fp, wide, '-') < 0)
				return -1;
			++done;
		} else if (info->showsign) {
			if (g2m_size_putc (fp, wide, '+') < 0)
				return -1;
			++done;
		} else if (info->space) {
			if (g2m_size_putc (fp, wide, ' ') < 0)
				return -1;
			++done;
		}

		if (g2m_size_puts (fp, wide, special, 3) < 0)
			return -1;
		done += 3;

		if (info->left && width > 0) {
			int r = g2m_size_pad (fp, wide, ' ', width);
			if (r < 0)
				return -1;
			done += r;
		}

		return done;
	}

	{
		char fmt[16];
		char *p = fmt;
		char *out;
		int width;
		int pad_after = 0;
		int prec = info->prec < 0 ? 3 : info->prec;
		int need;
		int r;

		/* fmt is built from the fixed template
		 * "%[flags]*.*[L]f", never from user input; the
		 * arguments passed below match it (width, precision,
		 * then the double or long double value).  */
		*p++ = '%';
		if (info->left)
			*p++ = '-';
		if (info->showsign)
			*p++ = '+';
		if (info->space)
			*p++ = ' ';
		if (info->alt)
			*p++ = '#';
		if (info->group)
			*p++ = '\'';
		if (info->pad == L'0')
			*p++ = '0';
		*p++ = '*';
		*p++ = '.';
		*p++ = '*';
		if (use_ldbl)
			*p++ = 'L';
		*p++ = 'f';
		*p = '\0';

		if (info->left && info->pad == L' ') {
			/*
			 * The unit character goes before the padding spaces,
			 * so format the number unpadded and pad afterwards.
			 */
			width = 0;
			pad_after = info->width;
		} else {
			/* Same INT_MIN concern as above: INT_MIN - 1 would
			   overflow.  A non-positive width means no printf
			   field width.  */
			width = info->width > 0 ? info->width - 1 : 0;
		}

		/* FMT is built above to match the arguments; -Wformat
		 * cannot check a non-literal format.  */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
		need = use_ldbl
			? snprintf (NULL, 0, fmt, width, prec, ldbl)
			: snprintf (NULL, 0, fmt, width, prec, dbl);
		if (need < 0)
			return -1;

		out = malloc ((size_t) need + 1);
		if (out == NULL)
			return -1;

		if (use_ldbl)
			snprintf (out, (size_t) need + 1, fmt, width, prec, ldbl);
		else
			snprintf (out, (size_t) need + 1, fmt, width, prec, dbl);
#pragma GCC diagnostic pop

		r = g2m_size_puts (fp, wide, out, (size_t) need);
		free (out);
		if (r < 0)
			return -1;
		done = r;

		if (g2m_size_putc (fp, wide, (unsigned char) *tag) < 0)
			return -1;
		++done;

		if (pad_after > done) {
			r = g2m_size_pad (fp, wide, ' ', pad_after - done);
			if (r < 0)
				return -1;
			done += r;
		}
	}

	return done;
}
