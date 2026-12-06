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
 * copysignf128 is the one exception: it copies the sign bit in the
 * binary128 representation, so it is exact and preserves NaN payloads.
 *
 * strfromf128 formats through snprintf("%L...") from long double, and
 * strtof128 parses through strtold.  Round trips are exact only for
 * values representable in long double; at most 21 significant decimal
 * digits are meaningful.  Because x87 long double has a slightly larger
 * maximum magnitude (and a much larger minimum subnormal) than
 * binary128, decimal input at the very top of the exponent range can
 * round to infinity, and input below 2^-16445 underflows to zero, where
 * a true binary128 parser would still produce a subnormal.  errno and
 * ERANGE come from strtold.  NaN payloads and signaling-NaN state are
 * not preserved across the long double conversion; x87 and binary128
 * encode NaNs differently.
 *
 * Rounding honors the current floating-point rounding mode where the
 * conversions and musl routines do; floating-point exceptions are those
 * raised by the long double operations and conversions.
 */
#include "g2m.h"

#include <complex.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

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

/* ---- real unary functions ------------------------------------------- */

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
F128_UNARY(cosf128, cosl)
F128_UNARY(coshf128, coshl)
F128_UNARY(erfcf128, erfcl)
F128_UNARY(expf128, expl)
F128_UNARY(log10f128, log10l)
F128_UNARY(logf128, logl)
F128_UNARY(roundf128, roundl)
F128_UNARY(sinf128, sinl)
F128_UNARY(sinhf128, sinhl)
F128_UNARY(sqrtf128, sqrtl)
F128_UNARY(tanf128, tanl)
F128_UNARY(tanhf128, tanhl)
F128_UNARY(truncf128, truncl)

/* ---- real binary/ternary functions ---------------------------------- */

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

/* ---- rounding to integer -------------------------------------------- */

G2M_EXPORT long int lroundf128(f128 x)
{
	return lroundl(to_ld(x));
}

/* ---- Bessel functions ----------------------------------------------- */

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

/* ---- complex functions ---------------------------------------------- */

#define F128_COMPLEX(name, ldname) \
	G2M_EXPORT cf128 name(cf128 z) \
	{ \
		return (cf128)ldname((_Complex long double)z); \
	}

F128_COMPLEX(ccosf128, ccosl)
F128_COMPLEX(cexpf128, cexpl)
F128_COMPLEX(clogf128, clogl)
F128_COMPLEX(csinf128, csinl)
F128_COMPLEX(csqrtf128, csqrtl)

G2M_EXPORT f128 cabsf128(cf128 z)
{
	return from_ld(cabsl((_Complex long double)z));
}

/* ---- string conversion ---------------------------------------------- */

/*
 * glibc's strfromf128 accepts "%[.precision](a|A|e|E|f|F|g|G)" and
 * aborts on anything else.  This implementation accepts the same set
 * (the leading '%' is optional here; glibc aborts without it), rejects
 * everything else with -1/EINVAL instead of aborting, and formats
 * through snprintf with the long double length modifier.  snprintf
 * semantics are preserved: the return value is the length the full
 * output would have, and the buffer is always NUL-terminated when size
 * is nonzero.
 */
G2M_EXPORT int strfromf128(char *s, size_t n, const char *format, f128 fp)
{
	char fmt[32];
	const char *p;
	int precision = -1;
	char conv;
	int len;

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
	conv = *p++;
	if (*p != '\0') {
		errno = EINVAL;
		return -1;
	}
	switch (conv) {
	case 'a': case 'A': case 'e': case 'E':
	case 'f': case 'F': case 'g': case 'G':
		break;
	default:
		errno = EINVAL;
		return -1;
	}

	if (precision >= 0)
		len = snprintf(fmt, sizeof fmt, "%%.%dL%c", precision, conv);
	else
		len = snprintf(fmt, sizeof fmt, "%%L%c", conv);
	if (len < 0 || (size_t)len >= sizeof fmt) {
		errno = EINVAL;
		return -1;
	}

	return snprintf(s, n, fmt, to_ld(fp));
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
