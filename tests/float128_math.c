/*
 * Tests for the binary128 ABI wrappers in src/lib/float128_math.c.
 *
 * Fixture note: the checked-in fixture corpus does not contain a real
 * libgfortran.so.5, so the Fortran runtime import cannot be exercised
 * directly.  This consumer resolves the same entry points by name from
 * the preloaded shim instead.  The import list covered is:
 *
 *   acosf128 acoshf128 asinf128 asinhf128 atan2f128 atanf128 atanhf128
 *   cabsf128 ccosf128 cexpf128 clogf128 copysignf128 cosf128 coshf128
 *   csinf128 csqrtf128 erfcf128 expf128 fmaf128 fmodf128 jnf128
 *   log10f128 logf128 lroundf128 roundf128 sinf128 sinhf128 sqrtf128
 *   strfromf128 strtof128 tanf128 tanhf128 truncf128 ynf128
 *
 * tests/run.sh builds this as a glibc-linked binary.  glibc keeps the
 * binary128 math entry points in libm, which the common test link line
 * does not include, so every symbol is resolved with dlsym(RTLD_DEFAULT).
 * That still exercises the real SysV ABI through function pointers, and
 * the long double reference functions are resolved the same way from
 * musl's libc.
 *
 * The shim computes in x86 80-bit long double (64-bit significand), so
 * comparisons use a relative tolerance of 2^-60 instead of binary128's
 * 2^-112.  jnf128/ynf128 are backed by double and use 2^-50.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#if defined(__i386__)
/*
 * i386: the shim provides only strtof128 and strfromf128, the binary128
 * string conversions that need no libgcc tf soft-float helpers.  The
 * rest of the f128 entry points are x86-64 only (see
 * src/lib/float128_math.c).  This checks the two conversions through the
 * two-word binary128 representation, without any _Float128 arithmetic,
 * so it links against the i386 shim sources directly:
 *
 *   i386-musl-gcc -Iinclude tests/float128_math.c src/lib/float128_math.c
 *
 * The expected encodings are exact binary128 bit patterns.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef _Float128 f128;

/* musl's headers do not declare the binary128 string conversions. */
extern f128 strtof128(const char *, char **);
extern int strfromf128(char *, size_t, const char *, f128);

union f128_bits {
	f128 f;
	struct {
		uint64_t lo, hi;
	} w;
};

static int checks;
static int failures;

#define CHECK(cond)							\
	do {								\
		checks++;						\
		if (!(cond)) {						\
			failures++;					\
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__,	\
			       #cond);					\
		}							\
	} while (0)

static void parse(const char *s, uint64_t *hi, uint64_t *lo)
{
	union f128_bits u;

	u.f = strtof128(s, NULL);
	*hi = u.w.hi;
	*lo = u.w.lo;
}

static void check_bits(const char *what, const char *s,
		       uint64_t hi, uint64_t lo)
{
	uint64_t ghi, glo;

	parse(s, &ghi, &glo);
	checks++;
	if (ghi != hi || glo != lo) {
		failures++;
		printf("FAIL %s: %s -> %016llx%016llx want %016llx%016llx\n",
		       what, s, (unsigned long long)ghi,
		       (unsigned long long)glo, (unsigned long long)hi,
		       (unsigned long long)lo);
	}
}

int main(void)
{
	char buf[128], small[8], *end;
	uint64_t hi, lo, rhi, rlo;
	int n;

	/* Exact encodings of values representable in long double. */
	check_bits("one", "1", 0x3fff000000000000ULL, 0);
	check_bits("1.5", "1.5", 0x3fff800000000000ULL, 0);
	check_bits("-2.25", "-2.25", 0xc000200000000000ULL, 0);
	check_bits("hex", "0x1.8p+2", 0x4001800000000000ULL, 0);
	check_bits("0.1", "0.1", 0x3ffb999999999999ULL,
		   0x999a000000000000ULL);
	check_bits("+inf", "inf", 0x7fff000000000000ULL, 0);
	check_bits("-inf", "-inf", 0xffff000000000000ULL, 0);

	/* nan: all-ones exponent, nonzero fraction. */
	parse("nan", &hi, &lo);
	CHECK((hi & 0x7fff000000000000ULL) == 0x7fff000000000000ULL);
	CHECK((hi & 0xffffffffffffULL) != 0 || lo != 0);

	/* endptr is strtold's. */
	end = NULL;
	(void)strtof128("  2.5xyz", &end);
	CHECK(end && strcmp(end, "xyz") == 0);

	/* Range limits are strtold's: x87 under/overflow. */
	errno = 0;
	parse("1e5000", &hi, &lo);
	CHECK(hi == 0x7fff000000000000ULL && lo == 0 && errno == ERANGE);
	errno = 0;
	parse("1e-5000", &hi, &lo);
	CHECK(hi == 0 && lo == 0 && errno == ERANGE);

	/* Round trip through strfromf128: exact for long double values. */
	parse("0.1", &hi, &lo);
	n = strfromf128(buf, sizeof buf, "%a", strtof128("0.1", NULL));
	CHECK(n > 0);
	parse(buf, &rhi, &rlo);
	CHECK(rhi == hi && rlo == lo);

	n = strfromf128(buf, sizeof buf, "%.25e",
			strtof128("2.25", NULL));
	CHECK(n > 0 && (size_t)n < sizeof buf);
	parse(buf, &rhi, &rlo);
	parse("2.25", &hi, &lo);
	CHECK(rhi == hi && rlo == lo);

	/* snprintf semantics: would-be length, NUL termination. */
	memset(small, 'X', sizeof small);
	n = strfromf128(small, sizeof small, "%.10f",
			strtof128("1.5", NULL));
	CHECK(n == 12);
	CHECK(small[sizeof small - 1] == '\0');
	CHECK(strncmp(small, "1.50000", 7) == 0);
	CHECK(strfromf128(NULL, 0, "%.10f", strtof128("1.5", NULL)) == 12);

	/* Unsupported formats are rejected. */
	errno = 0;
	CHECK(strfromf128(buf, sizeof buf, "%d",
			  strtof128("1", NULL)) < 0 && errno == EINVAL);
	errno = 0;
	CHECK(strfromf128(buf, sizeof buf, "%f trailing",
			  strtof128("1", NULL)) < 0 && errno == EINVAL);

	printf("float128_math (i386 string conversions): %d checks, "
	       "%d failures\n", checks, failures);
	return failures != 0;
}
#elif defined(__x86_64__)
#define _GNU_SOURCE
#include <complex.h>
#include <dlfcn.h>
#include <errno.h>
#include <locale.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef _Float128 f128;
typedef _Complex _Float128 cf128;

#define TOL_QUAD ((f128)0x1p-60L)
#define TOL_DOUBLE ((f128)0x1p-50L)

static int checks;
static int failures;

#define CHECK(cond, what) \
	do { \
		checks++; \
		if (!(cond)) { \
			failures++; \
			printf("FAIL %s (%s:%d)\n", what, __FILE__, __LINE__); \
		} \
	} while (0)

static void *need(const char *name)
{
	void *p = dlsym(RTLD_DEFAULT, name);

	checks++;
	if (!p) {
		failures++;
		printf("FAIL resolve %s: %s\n", name, dlerror());
	}
	return p;
}

static f128 make_inf(int negative);
static f128 make_nan(int negative);
static f128 make_subnormal(void);

static f128 qabs(f128 x)
{
	return x < 0 ? -x : x;
}

static int near_rel(f128 got, f128 want, f128 tol)
{
	f128 mag;

	if (__builtin_isnan(want))
		return __builtin_isnan(got);
	if (__builtin_isinf(want))
		return got == want;
	mag = qabs(want);
	if (mag < 1)
		mag = 1;
	return qabs(got - want) <= tol * mag;
}


struct unary_case {
	const char *name;
	const char *ref;
	f128 x;
};

static const struct unary_case unary_cases[] = {
	{ "acosf128", "acosl", (f128)0.5L },
	{ "acoshf128", "acoshl", (f128)1.5L },
	{ "asinf128", "asinl", (f128)0.5L },
	{ "asinhf128", "asinhl", (f128)0.5L },
	{ "atanf128", "atanl", (f128)1.5L },
	{ "atanhf128", "atanhl", (f128)0.5L },
	{ "cbrtf128", "cbrtl", (f128)8.0L },
	{ "ceilf128", "ceill", (f128)2.3L },
	{ "cosf128", "cosl", (f128)0.5L },
	{ "coshf128", "coshl", (f128)0.5L },
	{ "erfcf128", "erfcl", (f128)0.5L },
	{ "erff128", "erfl", (f128)0.5L },
	{ "expf128", "expl", (f128)0.75L },
	{ "exp2f128", "exp2l", (f128)0.75L },
	{ "expm1f128", "expm1l", (f128)0.5L },
	{ "floorf128", "floorl", (f128)2.7L },
	{ "lgammaf128", "lgammal", (f128)3.5L },
	{ "log10f128", "log10l", (f128)2.5L },
	{ "log1pf128", "log1pl", (f128)0.5L },
	{ "log2f128", "log2l", (f128)2.5L },
	{ "logf128", "logl", (f128)0.5L },
	{ "nearbyintf128", "nearbyintl", (f128)2.5L },
	{ "rintf128", "rintl", (f128)2.5L },
	{ "roundf128", "roundl", (f128)2.5L },
	{ "roundf128", "roundl", (f128)-2.5L },
	{ "sinf128", "sinl", (f128)0.5L },
	{ "sinhf128", "sinhl", (f128)0.5L },
	{ "sqrtf128", "sqrtl", (f128)2.0L },
	{ "tanf128", "tanl", (f128)0.5L },
	{ "tanhf128", "tanhl", (f128)0.5L },
	{ "tgammaf128", "tgammal", (f128)3.5L },
	{ "truncf128", "truncl", (f128)-2.5L },
};

static void test_unary(void)
{
	size_t i;

	for (i = 0; i < sizeof unary_cases / sizeof unary_cases[0]; i++) {
		const struct unary_case *c = &unary_cases[i];
		f128 (*fn)(f128) = (f128 (*)(f128))need(c->name);
		long double (*ref)(long double) =
			(long double (*)(long double))need(c->ref);

		if (!fn || !ref)
			continue;
		CHECK(near_rel(fn(c->x), (f128)ref((long double)c->x),
			       TOL_QUAD),
		      c->name);
	}
}


static void test_binary(void)
{
	f128 (*atan2f128)(f128, f128) =
		(f128 (*)(f128, f128))need("atan2f128");
	f128 (*fmodf128)(f128, f128) =
		(f128 (*)(f128, f128))need("fmodf128");
	f128 (*fmaf128)(f128, f128, f128) =
		(f128 (*)(f128, f128, f128))need("fmaf128");
	long double (*atan2l)(long double, long double) =
		(long double (*)(long double, long double))need("atan2l");
	long double (*fmodl)(long double, long double) =
		(long double (*)(long double, long double))need("fmodl");
	long double (*fmal)(long double, long double, long double) =
		(long double (*)(long double, long double,
				 long double))need("fmal");

	if (atan2f128 && atan2l)
		CHECK(near_rel(atan2f128((f128)1.5L, (f128)0.5L),
			       (f128)atan2l(1.5L, 0.5L), TOL_QUAD),
		      "atan2f128");
	if (fmodf128 && fmodl)
		CHECK(near_rel(fmodf128((f128)5.5L, (f128)2.0L),
			       (f128)fmodl(5.5L, 2.0L), TOL_QUAD),
		      "fmodf128");
	if (fmaf128 && fmal)
		CHECK(near_rel(fmaf128((f128)1.5L, (f128)2.5L, (f128)0.25L),
			       (f128)fmal(1.5L, 2.5L, 0.25L), TOL_QUAD),
		      "fmaf128");
}

struct binary_case {
	const char *name;
	const char *ref;
	long double x, y;
};

static const struct binary_case binary_cases[] = {
	{ "fdimf128", "fdiml", 5.0L, 2.0L },
	{ "fmaxf128", "fmaxl", -1.0L, 2.0L },
	{ "fminf128", "fminl", -1.0L, 2.0L },
	{ "hypotf128", "hypotl", 3.0L, 4.0L },
	{ "nextafterf128", "nextafterl", 1.0L, 2.0L },
	{ "powf128", "powl", 1.5L, 2.25L },
	{ "remainderf128", "remainderl", 7.5L, 2.0L },
};

static void test_binary_more(void)
{
	size_t i;

	for (i = 0; i < sizeof binary_cases / sizeof binary_cases[0]; i++) {
		const struct binary_case *c = &binary_cases[i];
		f128 (*fn)(f128, f128) =
			(f128 (*)(f128, f128))need(c->name);
		long double (*ref)(long double, long double) =
			(long double (*)(long double, long double))need(c->ref);

		if (!fn || !ref)
			continue;
		CHECK(near_rel(fn((f128)c->x, (f128)c->y),
			       (f128)ref(c->x, c->y), TOL_QUAD),
		      c->name);
	}
}


static void test_relative_error(void)
{
	const f128 tol = (f128)1e-18L;
	f128 (*expf128)(f128) = (f128 (*)(f128))need("expf128");
	f128 (*logf128)(f128) = (f128 (*)(f128))need("logf128");
	f128 (*powf128)(f128, f128) =
		(f128 (*)(f128, f128))need("powf128");
	f128 (*sqrtf128)(f128) = (f128 (*)(f128))need("sqrtf128");
	f128 (*sinf128)(f128) = (f128 (*)(f128))need("sinf128");
	f128 (*atan2f128)(f128, f128) =
		(f128 (*)(f128, f128))need("atan2f128");

	if (expf128)
		CHECK(near_rel(expf128((f128)0.75L), (f128)expl(0.75L), tol),
		      "expf128 1e-18");
	if (logf128)
		CHECK(near_rel(logf128((f128)2.5L), (f128)logl(2.5L), tol),
		      "logf128 1e-18");
	if (powf128)
		CHECK(near_rel(powf128((f128)1.5L, (f128)2.25L),
			       (f128)powl(1.5L, 2.25L), tol),
		      "powf128 1e-18");
	if (sqrtf128)
		CHECK(near_rel(sqrtf128((f128)2.0L), (f128)sqrtl(2.0L), tol),
		      "sqrtf128 1e-18");
	if (sinf128)
		CHECK(near_rel(sinf128((f128)0.5L), (f128)sinl(0.5L), tol),
		      "sinf128 1e-18");
	if (atan2f128)
		CHECK(near_rel(atan2f128((f128)1.5L, (f128)0.5L),
			       (f128)atan2l(1.5L, 0.5L), tol),
		      "atan2f128 1e-18");
}


struct complex_case {
	const char *name;
	const char *ref;
	long double re;
	long double im;
};

static const struct complex_case complex_cases[] = {
	{ "cacosf128", "cacosl", 0.5L, 0.25L },
	{ "cacoshf128", "cacoshl", 1.5L, 0.5L },
	{ "casinf128", "casinl", 0.5L, 0.25L },
	{ "casinhf128", "casinhl", 0.5L, 0.25L },
	{ "catanf128", "catanl", 0.5L, 0.25L },
	{ "catanhf128", "catanhl", 0.5L, 0.25L },
	{ "ccosf128", "ccosl", 0.5L, 0.25L },
	{ "ccoshf128", "ccoshl", 0.5L, 0.25L },
	{ "cexpf128", "cexpl", 0.5L, 0.25L },
	{ "clogf128", "clogl", 1.5L, 0.5L },
	{ "csinf128", "csinl", 0.5L, 0.25L },
	{ "csinhf128", "csinhl", 0.5L, 0.25L },
	{ "csqrtf128", "csqrtl", 1.5L, 0.5L },
	{ "ctanf128", "ctanl", 0.5L, 0.25L },
	{ "ctanhf128", "ctanhl", 0.5L, 0.25L },
};

static void test_complex(void)
{
	size_t i;

	for (i = 0; i < sizeof complex_cases / sizeof complex_cases[0]; i++) {
		const struct complex_case *c = &complex_cases[i];
		cf128 (*fn)(cf128) = (cf128 (*)(cf128))need(c->name);
		_Complex long double (*ref)(_Complex long double) =
			(_Complex long double (*)(_Complex long double))
			need(c->ref);
		f128 (*cabsf128)(cf128) =
			(f128 (*)(cf128))need("cabsf128");
		long double (*cabsl)(_Complex long double) =
			(long double (*)(_Complex long double))need("cabsl");
		cf128 z, got;
		_Complex long double rz, want;

		if (!fn || !ref)
			continue;
		z = __builtin_complex((f128)c->re, (f128)c->im);
		rz = __builtin_complex(c->re, c->im);
		got = fn(z);
		want = ref(rz);
		CHECK(near_rel(__real__ got, (f128)__real__ want, TOL_QUAD),
		      c->name);
		CHECK(near_rel(__imag__ got, (f128)__imag__ want, TOL_QUAD),
		      c->name);
		if (cabsf128 && cabsl)
			CHECK(near_rel(cabsf128(got), (f128)cabsl(want),
				       TOL_QUAD),
			      c->name);
	}
}

static void test_cpow(void)
{
	cf128 (*cpowf128)(cf128, cf128) =
		(cf128 (*)(cf128, cf128))need("cpowf128");
	_Complex long double (*cpowl)(_Complex long double,
				      _Complex long double) =
		(_Complex long double (*)(_Complex long double,
					  _Complex long double))
		need("cpowl");
	f128 (*cabsf128)(cf128) = (f128 (*)(cf128))need("cabsf128");
	long double (*cabsl)(_Complex long double) =
		(long double (*)(_Complex long double))need("cabsl");
	cf128 a, b, got;
	_Complex long double ra, rb, want;

	if (!cpowf128 || !cpowl || !cabsf128 || !cabsl)
		return;
	a = __builtin_complex((f128)1.5L, (f128)0.5L);
	b = __builtin_complex((f128)2.0L, (f128)0.25L);
	ra = __builtin_complex(1.5L, 0.5L);
	rb = __builtin_complex(2.0L, 0.25L);
	got = cpowf128(a, b);
	want = cpowl(ra, rb);
	CHECK(near_rel(cabsf128(got), (f128)cabsl(want), TOL_QUAD),
	      "cpowf128 magnitude");
}

static void test_cabs(void)
{
	f128 (*cabsf128)(cf128) = (f128 (*)(cf128))need("cabsf128");
	long double (*cabsl)(_Complex long double) =
		(long double (*)(_Complex long double))need("cabsl");
	cf128 z;
	_Complex long double rz;

	if (!cabsf128 || !cabsl)
		return;
	z = __builtin_complex((f128)1.5L, (f128)0.5L);
	rz = __builtin_complex(1.5L, 0.5L);
	CHECK(near_rel(cabsf128(z), (f128)cabsl(rz), TOL_QUAD), "cabsf128");
}


static void test_lround(void)
{
	long (*lroundf128)(f128) = (long (*)(f128))need("lroundf128");

	if (!lroundf128)
		return;
	CHECK(lroundf128((f128)2.5L) == 3, "lroundf128(2.5)");
	CHECK(lroundf128((f128)-2.5L) == -3, "lroundf128(-2.5)");
	CHECK(lroundf128((f128)0.4L) == 0, "lroundf128(0.4)");
}


static void test_bessel(void)
{
	f128 (*jnf128)(int, f128) = (f128 (*)(int, f128))need("jnf128");
	f128 (*ynf128)(int, f128) = (f128 (*)(int, f128))need("ynf128");
	double (*jn)(int, double) = (double (*)(int, double))need("jn");
	double (*yn)(int, double) = (double (*)(int, double))need("yn");

	if (jnf128 && jn)
		CHECK(near_rel(jnf128(2, (f128)1.5L),
			       (f128)jn(2, 1.5), TOL_DOUBLE),
		      "jnf128");
	if (ynf128 && yn)
		CHECK(near_rel(ynf128(2, (f128)1.5L),
			       (f128)yn(2, 1.5), TOL_DOUBLE),
		      "ynf128");
}


static f128 make_inf(int negative)
{
	union {
		f128 f;
		struct {
			uint64_t lo, hi;
		} w;
	} u = { .w = { 0, negative ? 0xffff000000000000ULL
				  : 0x7fff000000000000ULL } };

	return u.f;
}

static f128 make_nan(int negative)
{
	union {
		f128 f;
		struct {
			uint64_t lo, hi;
		} w;
	} u = { .w = { 0, negative ? 0xffff800000000000ULL
				  : 0x7fff800000000000ULL } };

	return u.f;
}

static f128 make_subnormal(void)
{
	union {
		f128 f;
		struct {
			uint64_t lo, hi;
		} w;
	} u = { .w = { 1, 0 } };

	return u.f;
}

static void test_special(void)
{
	f128 (*expf128)(f128) = (f128 (*)(f128))need("expf128");
	f128 (*sqrtf128)(f128) = (f128 (*)(f128))need("sqrtf128");
	f128 (*sinf128)(f128) = (f128 (*)(f128))need("sinf128");
	f128 (*logf128)(f128) = (f128 (*)(f128))need("logf128");
	f128 (*fmodf128)(f128, f128) =
		(f128 (*)(f128, f128))need("fmodf128");
	f128 (*copysignf128)(f128, f128) =
		(f128 (*)(f128, f128))need("copysignf128");
	f128 inf = make_inf(0);
	f128 ninf = make_inf(1);
	f128 nan = make_nan(0);
	f128 r;

	if (expf128) {
		CHECK(expf128(inf) == inf, "expf128(+inf)");
		CHECK(expf128(ninf) == 0, "expf128(-inf)");
		CHECK(__builtin_isnan(expf128(nan)), "expf128(NaN)");
	}
	if (sqrtf128) {
		CHECK(sqrtf128(inf) == inf, "sqrtf128(+inf)");
		CHECK(__builtin_isnan(sqrtf128((f128)-1.0L)),
		      "sqrtf128(-1)");
	}
	if (sinf128)
		CHECK(__builtin_isnan(sinf128(inf)), "sinf128(+inf)");
	if (logf128) {
		CHECK(logf128(0) == ninf, "logf128(0)");
		CHECK(logf128(inf) == inf, "logf128(+inf)");
	}
	if (fmodf128)
		CHECK(fmodf128((f128)1.0L, inf) == (f128)1.0L,
		      "fmodf128(1, inf)");
	if (copysignf128) {
		CHECK(copysignf128((f128)3.5L, (f128)-0.0L) ==
		      (f128)-3.5L, "copysignf128(3.5, -0)");
		CHECK(copysignf128((f128)-3.5L, (f128)0.0L) ==
		      (f128)3.5L, "copysignf128(-3.5, +0)");
		r = copysignf128(nan, (f128)-1.0L);
		CHECK(__builtin_isnan(r) && __builtin_signbit(r),
		      "copysignf128(NaN, -1) sign");
		r = copysignf128(make_nan(1), (f128)1.0L);
		CHECK(__builtin_isnan(r) && !__builtin_signbit(r),
		      "copysignf128(-NaN, 1) sign");
	}
}


static void test_precision_limit(void)
{
	f128 (*sqrtf128)(f128) = (f128 (*)(f128))need("sqrtf128");
	f128 one = (f128)1.0L;
	f128 tiny = (f128)0x1p-100L;
	f128 x = one + tiny;

	CHECK(x != one, "binary128 holds 1+2^-100");
	if (!sqrtf128)
		return;
	/* 1+2^-100 rounds to 1.0L, so the long-double sqrt is exactly 1. */
	CHECK(sqrtf128(x) == one,
	      "sqrtf128 rounds 1+2^-100 to 1 (64-bit significand)");
}


static void test_decompose(void)
{
	f128 (*frexpf128)(f128, int *) =
		(f128 (*)(f128, int *))need("frexpf128");
	f128 (*ldexpf128)(f128, int) =
		(f128 (*)(f128, int))need("ldexpf128");
	f128 (*modff128)(f128, f128 *) =
		(f128 (*)(f128, f128 *))need("modff128");
	f128 (*scalbnf128)(f128, int) =
		(f128 (*)(f128, int))need("scalbnf128");
	int (*ilogbf128)(f128) = (int (*)(f128))need("ilogbf128");
	f128 (*logbf128)(f128) = (f128 (*)(f128))need("logbf128");
	int e;
	f128 m, ip, fp;

	if (frexpf128 && ldexpf128) {
		m = frexpf128((f128)6.5L, &e);
		CHECK(m >= (f128)0.5L && m < (f128)1.0L, "frexpf128 range");
		CHECK(ldexpf128(m, e) == (f128)6.5L,
		      "frexpf128/ldexpf128 round trip");
	}
	if (scalbnf128)
		CHECK(scalbnf128((f128)1.5L, 4) == (f128)24.0L, "scalbnf128");
	if (ilogbf128) {
		CHECK(ilogbf128((f128)8.0L) == 3, "ilogbf128(8)");
		CHECK(ilogbf128((f128)0.0L) == FP_ILOGB0, "ilogbf128(0)");
	}
	if (logbf128) {
		CHECK(logbf128((f128)8.0L) == (f128)3.0L, "logbf128(8)");
		CHECK(logbf128((f128)0.0L) == make_inf(1), "logbf128(0)");
	}
	if (modff128) {
		fp = modff128((f128)5.75L, &ip);
		CHECK(ip == (f128)5.0L && fp == (f128)0.75L, "modff128(5.75)");
		fp = modff128((f128)-5.75L, &ip);
		CHECK(ip == (f128)-5.0L && fp == (f128)-0.75L,
		      "modff128(-5.75)");
	}
}


static void test_classify(void)
{
	int (*isnanf128)(f128) = (int (*)(f128))need("__isnanf128");
	int (*isinff128)(f128) = (int (*)(f128))need("__isinff128");
	int (*finitef128)(f128) = (int (*)(f128))need("__finitef128");
	int (*signbitf128)(f128) = (int (*)(f128))need("__signbitf128");
	int (*fpclassifyf128)(f128) = (int (*)(f128))need("__fpclassifyf128");
	f128 inf = make_inf(0);
	f128 ninf = make_inf(1);
	f128 nan = make_nan(0);
	f128 sub;

	sub = make_subnormal();

	if (isnanf128) {
		CHECK(isnanf128(nan) != 0, "__isnanf128(NaN)");
		CHECK(isnanf128(inf) == 0, "__isnanf128(inf)");
		CHECK(isnanf128((f128)1.0L) == 0, "__isnanf128(1)");
	}
	if (isinff128) {
		CHECK(isinff128(inf) != 0, "__isinff128(+inf)");
		CHECK(isinff128(ninf) != 0, "__isinff128(-inf)");
		CHECK(isinff128(nan) == 0, "__isinff128(NaN)");
	}
	if (finitef128) {
		CHECK(finitef128((f128)1.0L) != 0, "__finitef128(1)");
		CHECK(finitef128(inf) == 0, "__finitef128(inf)");
		CHECK(finitef128(nan) == 0, "__finitef128(NaN)");
	}
	if (signbitf128) {
		CHECK(signbitf128((f128)-1.0L) != 0, "__signbitf128(-1)");
		CHECK(signbitf128((f128)1.0L) == 0, "__signbitf128(1)");
	}
	if (fpclassifyf128) {
		CHECK(fpclassifyf128(nan) == FP_NAN, "fpclassify NaN");
		CHECK(fpclassifyf128(inf) == FP_INFINITE, "fpclassify inf");
		CHECK(fpclassifyf128((f128)0.0L) == FP_ZERO, "fpclassify zero");
		CHECK(fpclassifyf128((f128)1.0L) == FP_NORMAL,
		      "fpclassify normal");
		CHECK(fpclassifyf128(sub) == FP_SUBNORMAL,
		      "fpclassify subnormal");
	}
}


static void test_strto(void)
{
	f128 (*strtof128)(const char *, char **) =
		(f128 (*)(const char *, char **))need("strtof128");
	f128 (*strtof128_l)(const char *, char **, locale_t) =
		(f128 (*)(const char *, char **, locale_t))need("strtof128_l");
	f128 (*wcstof128)(const wchar_t *, wchar_t **) =
		(f128 (*)(const wchar_t *, wchar_t **))need("wcstof128");
	f128 (*strtof128_nan)(const char *, char **) =
		(f128 (*)(const char *, char **))need("__strtof128_nan");
	char sentinel[] = "unset";
	wchar_t wsentinel[] = L"unset";
	char *end;
	wchar_t *wend;
	f128 v;

	if (!strtof128)
		return;

	end = sentinel;
	errno = 0;
	v = strtof128("1.5", &end);
	CHECK(v == (f128)1.5L && end && *end == '\0' && errno == 0,
	      "strtof128 decimal");

	errno = 0;
	v = strtof128("  0x1.8p+2xyz", &end);
	CHECK(v == (f128)6.0L && end && strcmp(end, "xyz") == 0 &&
	      errno == 0, "strtof128 hex/endptr");

	v = strtof128("inf", NULL);
	CHECK(__builtin_isinf(v) && v > 0, "strtof128 inf");
	v = strtof128("-inf", NULL);
	CHECK(__builtin_isinf(v) && v < 0, "strtof128 -inf");
	v = strtof128("nan", NULL);
	CHECK(__builtin_isnan(v), "strtof128 nan");

	/* 1 + 1e-34 is far below the long double ulp at 1. */
	errno = 0;
	v = strtof128("1.0000000000000000000000000000000001", NULL);
	CHECK(v == (f128)1.0L,
	      "strtof128 rounds to 64-bit long double precision");

	errno = 0;
	v = strtof128("1e5000", &end);
	CHECK(__builtin_isinf(v) && v > 0 && errno == ERANGE,
	      "strtof128 overflow ERANGE");

	errno = 0;
	v = strtof128("1e-5000", &end);
	CHECK(v == 0 && errno == ERANGE, "strtof128 underflow ERANGE");

	end = sentinel;
	v = strtof128("", &end);
	CHECK(v == 0 && end && *end == '\0', "strtof128 empty");

	if (strtof128_l) {
		end = sentinel;
		errno = 0;
		v = strtof128_l("2.25xyz", &end, (locale_t)0);
		CHECK(v == (f128)2.25L && end && strcmp(end, "xyz") == 0 &&
		      errno == 0, "strtof128_l decimal/endptr");
	}

	if (wcstof128) {
		wend = wsentinel;
		errno = 0;
		v = wcstof128(L"3.5tail", &wend);
		CHECK(v == (f128)3.5L && wend && wcscmp(wend, L"tail") == 0 &&
		      errno == 0, "wcstof128 decimal/endptr");
	}

	if (strtof128_nan) {
		end = sentinel;
		v = strtof128_nan("(123)", &end);
		CHECK(__builtin_isnan(v) && end && *end == '\0',
		      "__strtof128_nan payload");
		end = sentinel;
		v = strtof128_nan("nan(0x10)rest", &end);
		CHECK(__builtin_isnan(v) && end && strcmp(end, "rest") == 0,
		      "__strtof128_nan full token/endptr");
	}
}


static void test_strfrom(void)
{
	int (*strfromf128)(char *, size_t, const char *, f128) =
		(int (*)(char *, size_t, const char *, f128))
		need("strfromf128");
	f128 (*strtof128)(const char *, char **) =
		(f128 (*)(const char *, char **))need("strtof128");
	char buf[128], small[8];
	int n;

	if (!strfromf128)
		return;

	n = strfromf128(buf, sizeof buf, "%.25e", (f128)0.1L);
	CHECK(n > 0 && (size_t)n < sizeof buf, "strfromf128 length");
	CHECK(strtof128 && strtof128(buf, NULL) == (f128)0.1L,
	      "strfrom/strto decimal round-trip");

	n = strfromf128(buf, sizeof buf, "%a",
			(f128)0x1.921fb54442d18p+1L);
	CHECK(n > 0, "strfromf128 hex length");
	CHECK(strtof128 &&
	      strtof128(buf, NULL) == (f128)0x1.921fb54442d18p+1L,
	      "strfrom/strto hex round-trip");

	memset(small, 'X', sizeof small);
	n = strfromf128(small, sizeof small, "%.10f", (f128)1.5L);
	CHECK(n == 12, "strfromf128 would-be length");
	CHECK(small[sizeof small - 1] == '\0' &&
	      strlen(small) == sizeof small - 1,
	      "strfromf128 NUL termination");
	CHECK(strncmp(small, "1.50000", 7) == 0,
	      "strfromf128 truncated prefix");

	n = strfromf128(NULL, 0, "%.10f", (f128)1.5L);
	CHECK(n == 12, "strfromf128 size 0");

	errno = 0;
	n = strfromf128(buf, sizeof buf, "%d", (f128)1.0L);
	CHECK(n < 0 && errno == EINVAL, "strfromf128 rejects %d");
	errno = 0;
	n = strfromf128(buf, sizeof buf, "%f trailing", (f128)1.0L);
	CHECK(n < 0 && errno == EINVAL, "strfromf128 rejects trailing junk");
	errno = 0;
	n = strfromf128(buf, sizeof buf, "%.999999999999999999999f",
			(f128)1.0L);
	CHECK(n < 0 && errno == EINVAL,
	      "strfromf128 rejects precision overflow");
}

int main(void)
{
	test_unary();
	test_binary();
	test_binary_more();
	test_relative_error();
	test_complex();
	test_cpow();
	test_cabs();
	test_lround();
	test_decompose();
	test_classify();
	test_bessel();
	test_special();
	test_precision_limit();
	test_strto();
	test_strfrom();

	printf("float128_math: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
#endif /* __i386__ / __x86_64__ */
