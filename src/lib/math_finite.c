/*
 * glibc's internal "__*_finite" math entry points.
 *
 * glibc's libm has historically exported a finite-argument internal
 * variant for many math functions (__atan2_finite, __exp_finite, ...).
 * They are not public ISO C API, but glibc-built shared objects reference
 * them directly: libvidstab.so.1.1, for example, imports __atan2_finite
 * and __exp_finite.  The shim therefore has to define them.
 *
 * Every variant is documented as assuming finite floating-point
 * arguments.  This file implements each one by calling musl's ordinary
 * function.  For finite arguments that returns exactly the value of the
 * normal function.  For NaN, infinity or an out-of-domain argument the
 * result, errno and floating-point exceptions are whatever musl's
 * function produces: glibc's internal variants make no promise there and
 * this shim does not add one.
 *
 * Where musl has no ordinary function to delegate to:
 *
 *   - musl provides only double j0/j1/jn/y0/y1/yn.  The long double
 *     wrappers keep the long double calling convention but compute in
 *     double precision.
 *   - musl has no scalbl.  __scalbl_finite reimplements glibc's
 *     __ieee754_scalbl on top of scalbnl, including its non-integral and
 *     out-of-range exponent handling.
 *   - musl has no gamma_r/gammaf_r/gammal_r.  gamma_r is the historical
 *     name for lgamma_r, so these delegate to musl's lgamma*_r.
 *   - musl has no finitel.  __finitel uses isfinite.
 *   - binary128 (_Float128) variants convert through x86 80-bit long
 *     double, matching src/lib/float128_math.c: at most long double
 *     accuracy (64-bit significand), not correctly rounded binary128.
 *     The binary128 Bessel functions use the double routines.  These
 *     variants are x86-64 only: on i386 the libgcc tf soft-float
 *     helpers are not available to the port.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <math.h>
#include <stdint.h>

/*
 * binary128 support is x86-64 only in this shim: i386 glibc does export
 * the _Float128 entry points, but the i386 libgcc available for the port
 * has no tf soft-float helpers, so the conversion bridges cannot link
 * there (see src/lib/float128_math.c).
 */
#if defined(__x86_64__)
typedef _Float128 f128;
#endif

/* ---- __finite family (exported from glibc's libc.so.6) ---------------- */

G2M_EXPORT int __finite(double x)
{
	return __builtin_isfinite(x);
}

G2M_EXPORT int __finitef(float x)
{
	return __builtin_isfinite(x);
}

G2M_EXPORT int __finitel(long double x)
{
	/*
	 * x86 long double is the 80-bit x87 format on both targets: the
	 * sign/exponent word sits after the 64-bit significand, and only an
	 * all-ones exponent means infinity or NaN.
	 */
	union {
		long double ld;
		struct {
			uint64_t significand;
			uint16_t sign_exponent;
		} w;
	} v = { .ld = x };

	return (v.w.sign_exponent & 0x7fff) != 0x7fff;
}

/* ---- __isinf / __isnan / __signbit family ---------------------------- */

/*
 * glibc exports the pre-C99 classification helpers as real functions:
 * __isinf returns +1/-1 for signed infinity and 0 otherwise, __isnan
 * returns nonzero for NaN, __signbit returns nonzero for a negative
 * sign bit.  The float and long double variants have the same contract
 * with their own argument type.  The compiler builtins implement exactly
 * those semantics without raising an exception or quieting a NaN.
 */
G2M_EXPORT int __isinf(double x)
{
	return __builtin_isinf_sign(x);
}

G2M_EXPORT int __isinff(float x)
{
	return __builtin_isinf_sign(x);
}

G2M_EXPORT int __isinfl(long double x)
{
	return __builtin_isinf_sign(x);
}

G2M_EXPORT int __isnan(double x)
{
	return __builtin_isnan(x);
}

G2M_EXPORT int __isnanf(float x)
{
	return __builtin_isnan(x);
}

G2M_EXPORT int __isnanl(long double x)
{
	return __builtin_isnan(x);
}

G2M_EXPORT int __signbit(double x)
{
	return __builtin_signbit(x);
}

G2M_EXPORT int __signbitf(float x)
{
	return __builtin_signbit(x);
}

G2M_EXPORT int __signbitl(long double x)
{
	return __builtin_signbit(x);
}

/* ---- signaling NaN classifiers --------------------------------------- */

/*
 * glibc exports __issignaling/__issignalingf/__issignalingl (GLIBC_2.18)
 * and __issignalingf128 (GLIBC_2.26) from libm; musl has no issignaling
 * entry point at all.  Each returns nonzero exactly for a signaling NaN,
 * zero for ordinary numbers, infinities and quiet NaNs.  They inspect the
 * IEEE encoding with integer operations, so they neither quiet the NaN
 * nor raise an exception.
 *
 * long double is the x87 80-bit format, stored in 16 bytes on x86-64
 * and 12 bytes on i386 (little-endian 64-bit significand, then
 * sign/exponent, then padding).  The significand and sign/exponent
 * fields are at offsets 0 and 8 on both, so the overlay below works
 * unchanged; only the trailing padding differs.
 * A pseudo-NaN (exponent all ones, integer bit clear, fraction nonzero)
 * is classified as signaling because x87 treats it that way.  Unlike
 * glibc's x87 code, pseudo-denormals - which are not NaNs - are not
 * classified as signaling: the contract here is signaling-NaN
 * classification.
 *
 * _Float128 is binary128.  The usual bridge used elsewhere in this shim
 * converts through long double, but that conversion quiets signaling
 * NaNs (a binary128 sNaN becomes 0xc000... in x87), so it cannot
 * implement issignaling.  This classifier reads the binary128 sign,
 * exponent and fraction directly from its two 64-bit words; x86 is
 * little-endian, so the high word holds the sign and exponent.  It is
 * bit-exact and needs no __int128, unlike the long-double-limited
 * arithmetic bridges.
 */

G2M_EXPORT int __issignaling(double x)
{
	union {
		double d;
		uint64_t u;
	} v = { .d = x };
	uint64_t frac = v.u & UINT64_C(0x000fffffffffffff);

	return (v.u & UINT64_C(0x7ff0000000000000)) ==
		       UINT64_C(0x7ff0000000000000) &&
	       frac != 0 &&
	       (frac & UINT64_C(0x0008000000000000)) == 0;
}

G2M_EXPORT int __issignalingf(float x)
{
	union {
		float f;
		uint32_t u;
	} v = { .f = x };
	uint32_t frac = v.u & UINT32_C(0x007fffff);

	return (v.u & UINT32_C(0x7f800000)) == UINT32_C(0x7f800000) &&
	       frac != 0 &&
	       (frac & UINT32_C(0x00400000)) == 0;
}

G2M_EXPORT int __issignalingl(long double x)
{
	union {
		long double ld;
		struct {
			uint64_t significand;
			uint16_t sign_exponent;
		} w;
	} v = { .ld = x };
	uint64_t sig = v.w.significand;

	if ((v.w.sign_exponent & 0x7fff) != 0x7fff)
		return 0;
	if ((sig & UINT64_C(0x7fffffffffffffff)) == 0)
		return 0;	/* infinity */
	if ((sig & UINT64_C(0x8000000000000000)) == 0)
		return 1;	/* pseudo-NaN: x87 treats it as signaling */
	return (sig & UINT64_C(0x4000000000000000)) == 0;
}

#if defined(__x86_64__)
G2M_EXPORT int __issignalingf128(f128 x)
{
	/* binary128: low 64 fraction bits, then sign/exponent/fraction. */
	union {
		f128 f;
		struct {
			uint64_t lo, hi;
		} w;
	} v = { .f = x };
	uint64_t exp = v.w.hi & UINT64_C(0x7fff000000000000);
	uint64_t frac = (v.w.hi & UINT64_C(0x0000ffffffffffff)) | v.w.lo;
	uint64_t quiet = v.w.hi & UINT64_C(0x0000800000000000);

	return exp == UINT64_C(0x7fff000000000000) &&
	       frac != 0 &&
	       quiet == 0;
}
#endif


/* ---- double variants ------------------------------------------------- */

#define FINITE1(type, name, base) \
	G2M_EXPORT type name(type x) \
	{ \
		return base(x); \
	}

#define FINITE2(type, name, base) \
	G2M_EXPORT type name(type x, type y) \
	{ \
		return base(x, y); \
	}

#define FINITE_JN(type, name, base) \
	G2M_EXPORT type name(int n, type x) \
	{ \
		return base(n, x); \
	}

#define FINITE_GAMMA(type, name, base) \
	G2M_EXPORT type name(type x, int *signgamp) \
	{ \
		return base(x, signgamp); \
	}

FINITE1(double, __acos_finite, acos)
FINITE1(double, __acosh_finite, acosh)
FINITE1(double, __asin_finite, asin)
FINITE2(double, __atan2_finite, atan2)
FINITE1(double, __atanh_finite, atanh)
FINITE1(double, __cosh_finite, cosh)
FINITE1(double, __exp_finite, exp)
FINITE1(double, __exp10_finite, exp10)
FINITE1(double, __exp2_finite, exp2)
FINITE2(double, __fmod_finite, fmod)
FINITE_GAMMA(double, __gamma_r_finite, lgamma_r)
FINITE2(double, __hypot_finite, hypot)
FINITE1(double, __j0_finite, j0)
FINITE1(double, __j1_finite, j1)
FINITE_JN(double, __jn_finite, jn)
FINITE_GAMMA(double, __lgamma_r_finite, lgamma_r)
FINITE1(double, __log_finite, log)
FINITE1(double, __log10_finite, log10)
FINITE1(double, __log2_finite, log2)
FINITE2(double, __pow_finite, pow)
FINITE2(double, __remainder_finite, remainder)
FINITE2(double, __scalb_finite, scalb)
FINITE1(double, __sinh_finite, sinh)
FINITE1(double, __sqrt_finite, sqrt)
FINITE1(double, __y0_finite, y0)
FINITE1(double, __y1_finite, y1)
FINITE_JN(double, __yn_finite, yn)

/* ---- float variants -------------------------------------------------- */

FINITE1(float, __acosf_finite, acosf)
FINITE1(float, __acoshf_finite, acoshf)
FINITE1(float, __asinf_finite, asinf)
FINITE2(float, __atan2f_finite, atan2f)
FINITE1(float, __atanhf_finite, atanhf)
FINITE1(float, __coshf_finite, coshf)
FINITE1(float, __expf_finite, expf)
FINITE1(float, __exp10f_finite, exp10f)
FINITE1(float, __exp2f_finite, exp2f)
FINITE2(float, __fmodf_finite, fmodf)
FINITE_GAMMA(float, __gammaf_r_finite, lgammaf_r)
FINITE2(float, __hypotf_finite, hypotf)
FINITE1(float, __j0f_finite, j0f)
FINITE1(float, __j1f_finite, j1f)
FINITE_JN(float, __jnf_finite, jnf)
FINITE_GAMMA(float, __lgammaf_r_finite, lgammaf_r)
FINITE1(float, __logf_finite, logf)
FINITE1(float, __log10f_finite, log10f)
FINITE1(float, __log2f_finite, log2f)
FINITE2(float, __powf_finite, powf)
FINITE2(float, __remainderf_finite, remainderf)
FINITE2(float, __scalbf_finite, scalbf)
FINITE1(float, __sinhf_finite, sinhf)
FINITE1(float, __sqrtf_finite, sqrtf)
FINITE1(float, __y0f_finite, y0f)
FINITE1(float, __y1f_finite, y1f)
FINITE_JN(float, __ynf_finite, ynf)

/* ---- long double variants -------------------------------------------- */

FINITE1(long double, __acosl_finite, acosl)
FINITE1(long double, __acoshl_finite, acoshl)
FINITE1(long double, __asinl_finite, asinl)
FINITE2(long double, __atan2l_finite, atan2l)
FINITE1(long double, __atanhl_finite, atanhl)
FINITE1(long double, __coshl_finite, coshl)
FINITE1(long double, __expl_finite, expl)
FINITE1(long double, __exp10l_finite, exp10l)
FINITE1(long double, __exp2l_finite, exp2l)
FINITE2(long double, __fmodl_finite, fmodl)
FINITE_GAMMA(long double, __gammal_r_finite, lgammal_r)
FINITE2(long double, __hypotl_finite, hypotl)
FINITE_GAMMA(long double, __lgammal_r_finite, lgammal_r)
FINITE1(long double, __logl_finite, logl)
FINITE1(long double, __log10l_finite, log10l)
FINITE1(long double, __log2l_finite, log2l)
FINITE2(long double, __powl_finite, powl)
FINITE2(long double, __remainderl_finite, remainderl)
FINITE1(long double, __sinhl_finite, sinhl)
FINITE1(long double, __sqrtl_finite, sqrtl)

/*
 * musl has no long double Bessel functions.  Compute in double and widen;
 * the result has at most 53-bit significand accuracy.
 */
G2M_EXPORT long double __j0l_finite(long double x)
{
	return (long double)j0((double)x);
}

G2M_EXPORT long double __j1l_finite(long double x)
{
	return (long double)j1((double)x);
}

G2M_EXPORT long double __jnl_finite(int n, long double x)
{
	return (long double)jn(n, (double)x);
}

G2M_EXPORT long double __y0l_finite(long double x)
{
	return (long double)y0((double)x);
}

G2M_EXPORT long double __y1l_finite(long double x)
{
	return (long double)y1((double)x);
}

G2M_EXPORT long double __ynl_finite(int n, long double x)
{
	return (long double)yn(n, (double)x);
}

/*
 * musl has no scalbl.  This is glibc's __ieee754_scalbl (the body behind
 * __scalbl_finite) expressed with scalbnl: scale by an integral binary
 * exponent, with the historical handling of non-integral and huge
 * exponents.
 */
G2M_EXPORT long double __scalbl_finite(long double x, long double fn)
{
	if (isnan(x))
		return x * fn;
	if (!isfinite(fn)) {
		if (isnan(fn) || fn > 0.0L)
			return x * fn;
		if (x == 0.0L)
			return x;
		return x / -fn;
	}
	if (fabsl(fn) >= 0x1p31L || (long double)(int)fn != fn) {
		if (rintl(fn) != fn)
			return (fn - fn) / (fn - fn);
		if (fn > 65000.0L)
			return scalbnl(x, 65000);
		return scalbnl(x, -65000);
	}
	return scalbnl(x, (int)fn);
}

/* ---- binary128 (_Float128) variants ---------------------------------- */

#if defined(__x86_64__)

#define FINITE1_F128(name, base) \
	G2M_EXPORT f128 name(f128 x) \
	{ \
		return (f128)base((long double)x); \
	}

#define FINITE2_F128(name, base) \
	G2M_EXPORT f128 name(f128 x, f128 y) \
	{ \
		return (f128)base((long double)x, (long double)y); \
	}

FINITE1_F128(__acosf128_finite, acosl)
FINITE1_F128(__acoshf128_finite, acoshl)
FINITE1_F128(__asinf128_finite, asinl)
FINITE2_F128(__atan2f128_finite, atan2l)
FINITE1_F128(__atanhf128_finite, atanhl)
FINITE1_F128(__coshf128_finite, coshl)
FINITE1_F128(__expf128_finite, expl)
FINITE1_F128(__exp10f128_finite, exp10l)
FINITE1_F128(__exp2f128_finite, exp2l)
FINITE2_F128(__fmodf128_finite, fmodl)
FINITE2_F128(__hypotf128_finite, hypotl)
FINITE1_F128(__logf128_finite, logl)
FINITE1_F128(__log10f128_finite, log10l)
FINITE1_F128(__log2f128_finite, log2l)
FINITE2_F128(__powf128_finite, powl)
FINITE2_F128(__remainderf128_finite, remainderl)
FINITE1_F128(__sinhf128_finite, sinhl)
FINITE1_F128(__sqrtf128_finite, sqrtl)

G2M_EXPORT f128 __gammaf128_r_finite(f128 x, int *signgamp)
{
	return (f128)lgammal_r((long double)x, signgamp);
}

G2M_EXPORT f128 __lgammaf128_r_finite(f128 x, int *signgamp)
{
	return (f128)lgammal_r((long double)x, signgamp);
}

/* musl has no binary128 Bessel functions; use the double ones. */
G2M_EXPORT f128 __j0f128_finite(f128 x)
{
	return (f128)j0((double)x);
}

G2M_EXPORT f128 __j1f128_finite(f128 x)
{
	return (f128)j1((double)x);
}

G2M_EXPORT f128 __jnf128_finite(int n, f128 x)
{
	return (f128)jn(n, (double)x);
}

G2M_EXPORT f128 __y0f128_finite(f128 x)
{
	return (f128)y0((double)x);
}

G2M_EXPORT f128 __y1f128_finite(f128 x)
{
	return (f128)y1((double)x);
}

G2M_EXPORT f128 __ynf128_finite(int n, f128 x)
{
	return (f128)yn(n, (double)x);
}

#endif /* __x86_64__ */
