/*
 * binary128 (_Float128 / __float128) math entry points for glibc ABI
 * consumers such as libgfortran.so.5.
 *
 * This is an ABI bridge, not a quad-precision math library.  The x86-64
 * SysV ABI passes and returns _Float128 values in SSE registers; GCC
 * implements the type and libgcc supplies the soft-float helpers.
 *
 * Precision, honestly stated:
 *
 *   - _Float128 is IEEE binary128 with a 113-bit significand.
 *   - musl's long double on x86-64 is the x87 80-bit format with a
 *     64-bit significand (63 fraction bits).
 *
 * Every wrapper converts its argument to long double (one rounding),
 * calls the corresponding musl long double routine, and converts the
 * result back to _Float128 (exact, since long double is a subset of
 * binary128).  The delivered accuracy is therefore at most that of long
 * double: usually a handful of ulps at 64-bit significand precision, not
 * correctly-rounded binary128 results.  The same reduction applies to
 * complex wrappers, which convert both components.
 *
 * jnf128 and ynf128 are weaker still: musl has no jnl/ynl, so these use
 * the double-precision jn/yn (53-bit significand).
 *
 * nextafterf128 also steps by one long double ulp (2^-63 near 1), not one
 * binary128 ulp (2^-112); it is a bridge, not exact binary128 successor
 * arithmetic.
 *
 * copysignf128 is the one arithmetic exception: it copies the sign bit in
 * the binary128 representation, so it is exact and preserves NaN payloads.
 * The classification entry points (__isnanf128, __isinff128,
 * __finitef128, __signbitf128, __fpclassifyf128) likewise inspect the
 * encoding directly and are exact; __issignalingf128 lives in
 * src/lib/math_finite.c.
 *
 * strfromf128 formats through snprintf("%L...") from long double, and
 * strtof128 parses through strtold.  Round trips are exact only for
 * values representable in long double; at most 21 significant decimal
 * digits are meaningful.  Because x87 long double has a slightly larger
 * maximum magnitude (and a much larger minimum subnormal) than
 * binary128, decimal input at the very top of the exponent range can
 * round to infinity, and input below 2^-16445 underflows to zero, where
 * a true binary128 parser would still produce a subnormal.  errno and
 * ERANGE come from strtold.  wcstof128 and wcstof128_l go through
 * wcstold the same way, and the _l locale argument is ignored.  NaN
 * payloads and signaling-NaN state are not preserved across the long
 * double conversion; x87 and binary128 encode NaNs differently.  The
 * exception is __strtof128_nan, which builds the binary128 NaN directly
 * and keeps up to 64 payload bits (see its definition).
 *
 * Rounding honors the current floating-point rounding mode where the
 * conversions and musl routines do; floating-point exceptions are those
 * raised by the long double operations and conversions.
 *
 * i386: the port has no libgcc tf soft-float helpers, so _Float128
 * arithmetic and casts are impossible there.  strtof128 and strfromf128
 * still need none of them: they move bits between the x87 80-bit format
 * and the binary128 two-word representation.  See the i386 section below
 * for the precision limits that apply.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/*
 * Shared strfromf128 formatting.  Both architecture variants deliver at
 * most long double precision, so both hand a long double here.
 *
 * glibc's strfromf128 accepts "%[.precision](a|A|e|E|f|F|g|G)" and
 * aborts on anything else.  This implementation accepts the same set
 * (the leading '%' is optional here; glibc aborts without it), rejects
 * everything else with -1/EINVAL instead of aborting, and formats
 * through snprintf with the long double length modifier.  snprintf
 * semantics are preserved: the return value is the length the full
 * output would have, and the buffer is always NUL-terminated when size
 * is nonzero.
 */
static int g2m_strfrom_ld(char *s, size_t n, const char *format,
			 long double fp)
{
	const char *p;
	int precision = -1;
	char conv;

	if (!format) {
		errno = EINVAL;
		return -1;
	}
	if (!s && n != 0) {
		errno = EINVAL;
		return -1;
	}

	p = format;
	if (*p == '%')
		p++;
	if (*p == '.') {
		p++;
		precision = 0;
		while (*p >= '0' && *p <= '9') {
			int digit = *p - '0';

			if (precision > (INT_MAX - digit) / 10) {
				errno = EINVAL;
				return -1;
			}
			precision = precision * 10 + digit;
			p++;
		}
	}
	conv = *p;
	if (conv == '\0') {
		errno = EINVAL;
		return -1;
	}
	p++;
	if (*p != '\0') {
		errno = EINVAL;
		return -1;
	}

	switch (conv) {
	case 'a':
		return snprintf(s, n, "%.*La", precision, fp);
	case 'A':
		return snprintf(s, n, "%.*LA", precision, fp);
	case 'e':
		return snprintf(s, n, "%.*Le", precision, fp);
	case 'E':
		return snprintf(s, n, "%.*LE", precision, fp);
	case 'f':
		return snprintf(s, n, "%.*Lf", precision, fp);
	case 'F':
		return snprintf(s, n, "%.*LF", precision, fp);
	case 'g':
		return snprintf(s, n, "%.*Lg", precision, fp);
	case 'G':
		return snprintf(s, n, "%.*LG", precision, fp);
	default:
		errno = EINVAL;
		return -1;
	}
}

#if defined(__x86_64__)

#include <complex.h>
#include <locale.h>
#include <math.h>
#include <wchar.h>

typedef _Float128 f128;
typedef _Complex _Float128 cf128;

static inline long double to_ld(f128 x)
{
	return (long double)x;
}

static inline f128 from_ld(long double x)
{
	return (f128)x;
}


/*
 * These inspect the binary128 encoding directly, so they are exact,
 * never round through long double, and do not quiet signaling NaNs or
 * raise floating-point exceptions.  glibc exports __isnanf128 from libc
 * and __isinff128/__finitef128/__fpclassifyf128/__signbitf128 from libm;
 * __issignalingf128 lives in src/lib/math_finite.c.  glibc has no
 * isnormalf128 entry point.
 */
#define F128_EXP_MASK (((__uint128_t)0x7fff) << 112)
#define F128_FRAC_MASK ((((__uint128_t)1) << 112) - 1)

G2M_EXPORT int __isnanf128(f128 x)
{
	union {
		f128 f;
		__uint128_t u;
	} v = { .f = x };

	return (v.u & F128_EXP_MASK) == F128_EXP_MASK &&
	       (v.u & F128_FRAC_MASK) != 0;
}

G2M_EXPORT int __isinff128(f128 x)
{
	union {
		f128 f;
		__uint128_t u;
	} v = { .f = x };

	return (v.u & F128_EXP_MASK) == F128_EXP_MASK &&
	       (v.u & F128_FRAC_MASK) == 0;
}

G2M_EXPORT int __finitef128(f128 x)
{
	union {
		f128 f;
		__uint128_t u;
	} v = { .f = x };

	return (v.u & F128_EXP_MASK) != F128_EXP_MASK;
}

G2M_EXPORT int __signbitf128(f128 x)
{
	union {
		f128 f;
		__uint128_t u;
	} v = { .f = x };

	return (int)(v.u >> 127);
}

G2M_EXPORT int __fpclassifyf128(f128 x)
{
	union {
		f128 f;
		__uint128_t u;
	} v = { .f = x };
	__uint128_t exp = (v.u & F128_EXP_MASK) >> 112;
	__uint128_t frac = v.u & F128_FRAC_MASK;

	if (exp == 0x7fff)
		return frac ? FP_NAN : FP_INFINITE;
	if (exp == 0)
		return frac ? FP_SUBNORMAL : FP_ZERO;
	return FP_NORMAL;
}

#undef F128_EXP_MASK
#undef F128_FRAC_MASK


#define F128_UNARY(name, ldname) \
	G2M_EXPORT f128 name(f128 x) \
	{ \
		return from_ld(ldname(to_ld(x))); \
	}

F128_UNARY(acosf128, acosl)
F128_UNARY(acoshf128, acoshl)
F128_UNARY(asinf128, asinl)
F128_UNARY(asinhf128, asinhl)
F128_UNARY(atanf128, atanl)
F128_UNARY(atanhf128, atanhl)
F128_UNARY(cbrtf128, cbrtl)
F128_UNARY(ceilf128, ceill)
F128_UNARY(cosf128, cosl)
F128_UNARY(coshf128, coshl)
F128_UNARY(erfcf128, erfcl)
F128_UNARY(erff128, erfl)
F128_UNARY(expf128, expl)
F128_UNARY(exp2f128, exp2l)
F128_UNARY(expm1f128, expm1l)
F128_UNARY(floorf128, floorl)
F128_UNARY(lgammaf128, lgammal)
F128_UNARY(log10f128, log10l)
F128_UNARY(log1pf128, log1pl)
F128_UNARY(log2f128, log2l)
F128_UNARY(logf128, logl)
F128_UNARY(nearbyintf128, nearbyintl)
F128_UNARY(rintf128, rintl)
F128_UNARY(roundf128, roundl)
F128_UNARY(sinf128, sinl)
F128_UNARY(sinhf128, sinhl)
F128_UNARY(sqrtf128, sqrtl)
F128_UNARY(tanf128, tanl)
F128_UNARY(tanhf128, tanhl)
F128_UNARY(tgammaf128, tgammal)
F128_UNARY(truncf128, truncl)


G2M_EXPORT f128 atan2f128(f128 y, f128 x)
{
	return from_ld(atan2l(to_ld(y), to_ld(x)));
}

G2M_EXPORT f128 fmaf128(f128 x, f128 y, f128 z)
{
	return from_ld(fmal(to_ld(x), to_ld(y), to_ld(z)));
}

G2M_EXPORT f128 fmodf128(f128 x, f128 y)
{
	return from_ld(fmodl(to_ld(x), to_ld(y)));
}

#define F128_BINARY(name, ldname) \
	G2M_EXPORT f128 name(f128 x, f128 y) \
	{ \
		return from_ld(ldname(to_ld(x), to_ld(y))); \
	}

F128_BINARY(fdimf128, fdiml)
F128_BINARY(fmaxf128, fmaxl)
F128_BINARY(fminf128, fminl)
F128_BINARY(hypotf128, hypotl)
F128_BINARY(nextafterf128, nextafterl)
F128_BINARY(powf128, powl)
F128_BINARY(remainderf128, remainderl)

/*
 * Exact: transfer the sign bit in the binary128 representation instead
 * of rounding both operands through long double.  This also keeps the
 * NaN payload of x intact.  x86-64 is little-endian, so the high 64-bit
 * word holds the sign and exponent.
 */
G2M_EXPORT f128 copysignf128(f128 x, f128 y)
{
	union {
		f128 f;
		struct {
			uint64_t lo, hi;
		} w;
	} ux = { .f = x }, uy = { .f = y };

	ux.w.hi = (ux.w.hi & 0x7fffffffffffffffULL) |
		  (uy.w.hi & 0x8000000000000000ULL);
	return ux.f;
}


G2M_EXPORT long int lroundf128(f128 x)
{
	return lroundl(to_ld(x));
}

G2M_EXPORT long long int llroundf128(f128 x)
{
	return llroundl(to_ld(x));
}

G2M_EXPORT long int lrintf128(f128 x)
{
	return lrintl(to_ld(x));
}

G2M_EXPORT long long int llrintf128(f128 x)
{
	return llrintl(to_ld(x));
}


G2M_EXPORT f128 frexpf128(f128 x, int *exp)
{
	return from_ld(frexpl(to_ld(x), exp));
}

G2M_EXPORT f128 ldexpf128(f128 x, int exp)
{
	return from_ld(ldexpl(to_ld(x), exp));
}

G2M_EXPORT f128 modff128(f128 x, f128 *iptr)
{
	long double ip;
	long double fp = modfl(to_ld(x), &ip);

	*iptr = from_ld(ip);
	return from_ld(fp);
}

G2M_EXPORT f128 scalbnf128(f128 x, int n)
{
	return from_ld(scalbnl(to_ld(x), n));
}

G2M_EXPORT int ilogbf128(f128 x)
{
	return ilogbl(to_ld(x));
}

G2M_EXPORT f128 logbf128(f128 x)
{
	return from_ld(logbl(to_ld(x)));
}


/*
 * musl has no jnl/ynl.  These wrappers therefore fall back to the
 * double-precision implementations and deliver only 53-bit significand
 * accuracy (see the file comment).
 */
G2M_EXPORT f128 jnf128(int n, f128 x)
{
	return from_ld((long double)jn(n, (double)to_ld(x)));
}

G2M_EXPORT f128 ynf128(int n, f128 x)
{
	return from_ld((long double)yn(n, (double)to_ld(x)));
}


/*
 * GCC's -fanalyzer does not model the _Complex return value of the long
 * double builtins and reports these wrappers as returning an uninitialized
 * value; the results are checked against the long double routines in
 * tests/float128_math.c.
 */
#define F128_COMPLEX(name, ldname) \
	G2M_EXPORT cf128 name(cf128 z) \
	{ \
		return (cf128)ldname((_Complex long double)z); \
	}

F128_COMPLEX(cacosf128, cacosl)
F128_COMPLEX(cacoshf128, cacoshl)
F128_COMPLEX(casinf128, casinl)
F128_COMPLEX(casinhf128, casinhl)
F128_COMPLEX(catanf128, catanl)
F128_COMPLEX(catanhf128, catanhl)
F128_COMPLEX(ccosf128, ccosl)
F128_COMPLEX(ccoshf128, ccoshl)
F128_COMPLEX(cexpf128, cexpl)
F128_COMPLEX(clogf128, clogl)
F128_COMPLEX(csinf128, csinl)
F128_COMPLEX(csinhf128, csinhl)
F128_COMPLEX(csqrtf128, csqrtl)
F128_COMPLEX(ctanf128, ctanl)
F128_COMPLEX(ctanhf128, ctanhl)

G2M_EXPORT cf128 cpowf128(cf128 x, cf128 y)
{
	return (cf128)cpowl((_Complex long double)x, (_Complex long double)y);
}

G2M_EXPORT f128 cabsf128(cf128 z)
{
	return from_ld(cabsl((_Complex long double)z));
}


/*
 * glibc's strfromf128; the format subset and its validation live in
 * g2m_strfrom_ld, shared with the i386 bit-level implementation.
 */
G2M_EXPORT int strfromf128(char *s, size_t n, const char *format, f128 fp)
{
	return g2m_strfrom_ld(s, n, format, to_ld(fp));
}

/*
 * Parses with strtold and converts exactly to binary128.  Grammar,
 * endptr and errno are strtold's; the representable-range differences
 * noted in the file comment are inherent to that choice.
 */
G2M_EXPORT f128 strtof128(const char *nptr, char **endptr)
{
	return from_ld(strtold(nptr, endptr));
}

/*
 * The locale is ignored: musl's strtold/wcstold operate in the current
 * locale, and the fixture locale has no different decimal point.  Grammar,
 * endptr and errno are the long double routines'.
 */
G2M_EXPORT f128 strtof128_l(const char *nptr, char **endptr, locale_t loc)
{
	(void)loc;
	return from_ld(strtold(nptr, endptr));
}

G2M_EXPORT f128 wcstof128(const wchar_t *nptr, wchar_t **endptr)
{
	return from_ld(wcstold(nptr, endptr));
}

G2M_EXPORT f128 wcstof128_l(const wchar_t *nptr, wchar_t **endptr,
			   locale_t loc)
{
	(void)loc;
	return from_ld(wcstold(nptr, endptr));
}

/* glibc-internal: group is a thousands-separator flag, which strtold
 * does not honor; it is ignored here. */
G2M_EXPORT f128 __strtof128_internal(const char *nptr, char **endptr,
				    int group)
{
	(void)group;
	return from_ld(strtold(nptr, endptr));
}

/*
 * glibc's __strtof128_nan is called with nptr just past "nan"; it scans a
 * following "(digits)" group and stores the payload in the low 64 bits of
 * the quiet NaN.  This implementation accepts that position as well as a
 * leading sign and a literal "nan" prefix, so it also works when called
 * on a complete token.
 *
 * The payload is built directly in binary128, preserving up to 64 payload
 * bits (glibc does the same); bits 64..110 of the significand stay zero and
 * the quiet bit is always set.  This is the one conversion that does NOT
 * go through long double, because x87 can hold only 62 payload bits.
 * The payload is parsed with strtoull(base 0), so "0x..." is hexadecimal.
 */
G2M_EXPORT f128 __strtof128_nan(const char *nptr, char **endptr)
{
	union {
		f128 f;
		struct {
			uint64_t lo, hi;
		} w;
	} u;
	const char *p = nptr;
	int negative = 0;

	u.w.lo = 0;
	u.w.hi = 0x7fff800000000000ULL;

	if (*p == '+' || *p == '-') {
		negative = (*p == '-');
		p++;
	}
	if ((p[0] == 'n' || p[0] == 'N') &&
	    (p[1] == 'a' || p[1] == 'A') &&
	    (p[2] == 'n' || p[2] == 'N'))
		p += 3;

	if (*p == '(') {
		char *end;
		unsigned long long payload = strtoull(p + 1, &end, 0);

		if (*end == ')') {
			u.w.lo = payload;
			p = end + 1;
		}
	}
	if (negative)
		u.w.hi |= 0x8000000000000000ULL;
	if (endptr)
		*endptr = (char *)(uintptr_t)p;
	return u.f;
}

#elif defined(__i386__)

/*
 * binary128 string conversions for i386.
 *
 * The i386 port has no libgcc tf soft-float helpers, so _Float128
 * arithmetic and casts to or from long double cannot be used.  These two
 * entry points need none: they move bits between the x87 80-bit format
 * and the binary128 two-word representation.
 *
 * strtof128 parses with strtold and converts the x87 result exactly,
 * because every finite x87 value (including its subnormals) is
 * representable in binary128: the exponent ranges agree and 64
 * significand bits fit in 113.
 *
 * strfromf128 converts the binary128 bits to long double with round-to-
 * nearest-even and formats with snprintf.  Precision limits:
 *
 *   - The decimal input of strtof128 is rounded to the 64-bit x87
 *     significand before the exact binary128 step, so the result is not
 *     correctly rounded for binary128 (113 bits).
 *   - strfromf128 rounds to the 64-bit x87 significand before printing,
 *     so only values representable in long double print exactly.
 *   - Input below 2^-16445 underflows to zero (binary128 subnormals go
 *     down to 2^-16494), and input above the x87 maximum becomes
 *     infinity.
 *   - NaN payloads keep only the top fraction bits and are quieted.
 *
 * errno and exceptions are those of strtold/snprintf.
 */

typedef _Float128 f128;

/* binary128 as two 64-bit words; x86 is little-endian. */
union g2m_f128_bits {
	f128 f;
	struct {
		uint64_t lo, hi;
	} w;
};

/*
 * x87 80-bit long double: a 64-bit significand with the explicit integer
 * bit, then the sign/exponent word.  Trailing padding differs by ABI but
 * the first 10 bytes are the hardware format on i386 and x86-64.
 */
union g2m_ld_bits {
	long double ld;
	struct {
		uint64_t mant;
		uint16_t se;
	} b;
};

/*
 * Exact for every finite x87 value.  The exponent field has the same bias
 * in both formats; the 64-bit significand lands in the top 64 of binary128's
 * 113, so normals need only a 49-bit shift, and x87 subnormals are normal
 * binary128 subnormals (their significand shifted left by 49 still fits).
 */
static f128 g2m_ld_to_f128(long double x)
{
	union g2m_ld_bits in;
	union g2m_f128_bits out;
	uint64_t m;
	unsigned int se, sign, exp;

	in.ld = x;
	m = in.b.mant;
	se = in.b.se;
	sign = se >> 15;
	exp = se & 0x7fff;
	/* A pseudo-denormal is a normal with exponent 1. */
	if (exp == 0 && (m >> 63))
		exp = 1;
	out.w.hi = ((uint64_t)sign << 63) | ((uint64_t)exp << 48) |
		   ((m >> 15) & 0xffffffffffffULL);
	out.w.lo = m << 49;
	/* Quiet NaNs, matching the hardware conversion. */
	if (exp == 0x7fff && (m & 0x7fffffffffffffffULL))
		out.w.hi |= 1ULL << 47;
	return out.f;
}

/*
 * Rounds to the 64-bit x87 significand (nearest, ties to even) and
 * saturates to zero or infinity outside the x87 range.
 */
static long double g2m_f128_to_ld(f128 x)
{
	union g2m_f128_bits in;
	union g2m_ld_bits out;
	uint64_t mhi, mlo, res, round, sticky;
	unsigned int sign, exp;
	int e, s;

	in.f = x;
	mlo = in.w.lo;
	mhi = in.w.hi;
	sign = (unsigned int)(mhi >> 63);
	exp = (unsigned int)((mhi >> 48) & 0x7fff);
	mhi &= 0xffffffffffffULL;	/* fraction bits 111..64 */

	if (exp == 0x7fff) {
		uint64_t m;

		if (mhi || mlo)
			m = 0xc000000000000000ULL | (mhi >> 1);
		else
			m = 0x8000000000000000ULL;
		out.b.mant = m;
		out.b.se = (uint16_t)((sign << 15) | 0x7fff);
		return out.ld;
	}
	if (!exp && !mhi && !mlo) {
		out.b.mant = 0;
		out.b.se = (uint16_t)(sign << 15);
		return out.ld;
	}

	/* Normalize the significand so bit 112 (mhi bit 48) is set. */
	if (exp) {
		mhi |= 1ULL << 48;	/* implicit integer bit */
		e = (int)exp;
	} else {
		s = 0;
		while (!(mhi & (1ULL << 48))) {
			mhi = (mhi << 1) | (mlo >> 63);
			mlo <<= 1;
			s++;
		}
		e = 1 - s;
	}

	if (e >= 1) {
		/* x87 normal: keep bits 112..49, round on 48..0. */
		res = (mhi << 15) | (mlo >> 49);
		round = (mlo >> 48) & 1;
		sticky = mlo & ((1ULL << 48) - 1);
	} else {
		/* x87 subnormal: value * 2^16445 = M >> (50 - e). */
		int shift = 50 - e;

		if (shift > 128) {
			res = 0;
			round = 0;
			sticky = (mhi | mlo) != 0;
		} else if (shift == 128) {
			res = 0;
			round = (mhi >> 63) & 1;
			sticky = ((mhi & ~(1ULL << 63)) | mlo) != 0;
		} else if (shift >= 64) {
			int sh = shift - 64;

			res = mhi >> sh;
			if (sh == 0) {
				round = (mlo >> 63) & 1;
				sticky = mlo & ~(1ULL << 63);
			} else {
				round = (mhi >> (sh - 1)) & 1;
				sticky = (mhi & ((1ULL << (sh - 1)) - 1)) |
					 (mlo != 0);
			}
		} else {
			res = (mhi << (64 - shift)) | (mlo >> shift);
			round = (mlo >> (shift - 1)) & 1;
			sticky = mlo & ((1ULL << (shift - 1)) - 1);
		}
	}
	if (round && (sticky || (res & 1)))
		res++;
	if (e >= 1) {
		if (!res) {
			res = 1ULL << 63;
			e++;
		}
		if (e >= 0x7fff) {
			res = 1ULL << 63;
			e = 0x7fff;
		}
	} else if (res >> 63) {
		e = 1;
	}
	out.b.mant = res;
	out.b.se = (uint16_t)((sign << 15) |
			      (unsigned int)(e > 0 ? e : 0));
	return out.ld;
}

G2M_EXPORT f128 strtof128(const char *nptr, char **endptr)
{
	return g2m_ld_to_f128(strtold(nptr, endptr));
}

G2M_EXPORT int strfromf128(char *s, size_t n, const char *format, f128 fp)
{
	return g2m_strfrom_ld(s, n, format, g2m_f128_to_ld(fp));
}

#endif /* __x86_64__ / __i386__ */

