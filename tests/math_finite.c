/*
 * glibc-linked checks for src/lib/math_finite.c.
 *
 * The common test link line links glibc's libc but not libm, so neither
 * the __*_finite imports nor the base functions they are compared with
 * are available at static link time.  A plain weak reference would be
 * folded to NULL by the linker (see tests/gnu_misc2.c), so each import is
 * forced into the dynamic symbol table by a weak data reference and then
 * read back from the GOT.  That keeps a real dynamic import of the
 * __*_finite name; at run time the preloaded shim provides it and musl's
 * libc provides the base function.  Calls go through volatile function
 * pointers so the compiler cannot substitute a builtin.
 *
 * The variants assume finite arguments.  The inputs below are ordinary
 * finite values, and the checks only require that the _finite entry
 * point returns exactly what the base function returns.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <math.h>
#include <stdint.h>
#include <stdio.h>

typedef double (*d1)(double);
typedef double (*d2)(double, double);
typedef double (*djn)(int, double);
typedef double (*dgamma)(double, int *);

typedef float (*f1)(float);
typedef float (*f2)(float, float);

typedef long double (*l1)(long double);
typedef long double (*l2)(long double, long double);
typedef long double (*lgamma_fn)(long double, int *);

static int checks;
static int failures;

static void check_d(const char *what, double got, double want)
{
	checks++;
	if (!(got == want || (isnan(got) && isnan(want)))) {
		printf("FAIL %s: got %a, want %a\n", what, got, want);
		failures++;
	}
}

static void check_f(const char *what, float got, float want)
{
	checks++;
	if (!(got == want || (isnan(got) && isnan(want)))) {
		printf("FAIL %s: got %a, want %a\n", what, (double)got,
		       (double)want);
		failures++;
	}
}

static void check_ld(const char *what, long double got, long double want)
{
	checks++;
	if (!(got == want || (isnan(got) && isnan(want)))) {
		printf("FAIL %s: got %La, want %La\n", what, got, want);
		failures++;
	}
}

static void check_int(const char *what, int got, int want)
{
	checks++;
	if (got != want) {
		printf("FAIL %s: got %d, want %d\n", what, got, want);
		failures++;
	}
}

static void check_d1(const char *what, d1 fin, d1 ref, double x)
{
	checks++;
	if (!fin || !ref) {
		printf("FAIL %s: unresolved\n", what);
		failures++;
		return;
	}
	check_d(what, fin(x), ref(x));
}

static void check_d2(const char *what, d2 fin, d2 ref, double x, double y)
{
	checks++;
	if (!fin || !ref) {
		printf("FAIL %s: unresolved\n", what);
		failures++;
		return;
	}
	check_d(what, fin(x, y), ref(x, y));
}

static void check_djn(const char *what, djn fin, djn ref, int n, double x)
{
	checks++;
	if (!fin || !ref) {
		printf("FAIL %s: unresolved\n", what);
		failures++;
		return;
	}
	check_d(what, fin(n, x), ref(n, x));
}

static void check_dgamma(const char *what, dgamma fin, dgamma ref, double x)
{
	int fin_sign = 0, ref_sign = 0;
	char sign_what[96];

	checks++;
	if (!fin || !ref) {
		printf("FAIL %s: unresolved\n", what);
		failures++;
		return;
	}
	snprintf(sign_what, sizeof sign_what, "%s signgam", what);
	check_d(what, fin(x, &fin_sign), ref(x, &ref_sign));
	check_int(sign_what, fin_sign, ref_sign);
}

static void check_f2(const char *what, f2 fin, f2 ref, float x, float y)
{
	checks++;
	if (!fin || !ref) {
		printf("FAIL %s: unresolved\n", what);
		failures++;
		return;
	}
	check_f(what, fin(x, y), ref(x, y));
}

static void check_l2(const char *what, l2 fin, l2 ref, long double x,
		     long double y)
{
	checks++;
	if (!fin || !ref) {
		printf("FAIL %s: unresolved\n", what);
		failures++;
		return;
	}
	check_ld(what, fin(x, y), ref(x, y));
}

static void check_lgamma(const char *what, lgamma_fn fin, lgamma_fn ref,
			 long double x)
{
	int fin_sign = 0, ref_sign = 0;
	char sign_what[96];

	checks++;
	if (!fin || !ref) {
		printf("FAIL %s: unresolved\n", what);
		failures++;
		return;
	}
	snprintf(sign_what, sizeof sign_what, "%s signgam", what);
	check_ld(what, fin(x, &fin_sign), ref(x, &ref_sign));
	check_int(sign_what, fin_sign, ref_sign);
}

/*
 * Declare an import under a local alias.  The asm label is the real
 * symbol name.  The anchor is a weak data reference: it is zero at run
 * time for symbols not linked at build time, but it makes the linker
 * allocate the GOT entry that IMPORT reads.
 */
#define DECL_IMPORT(alias, symbol, ret, params) \
	extern ret alias params __asm__(symbol) __attribute__((weak)); \
	static void *volatile G2M_CAT(g2m_anchor_, alias) = (void *)&alias

#define IMPORT(alias, symbol) \
	(G2M_CAT(g2m_anchor_, alias), \
	 (void *)({ void *g2m_p_; \
		__asm__("movq " symbol "@GOTPCREL(%%rip), %0" : "=r"(g2m_p_)); \
		g2m_p_; }))

#define G2M_CAT_(a, b) a##b
#define G2M_CAT(a, b) G2M_CAT_(a, b)
#define G2M_UNIQ(prefix) G2M_CAT(prefix, __LINE__)

#define D1(fin, base, x) \
	do { \
		DECL_IMPORT(G2M_UNIQ(g2m_fin_), fin, double, (double)); \
		DECL_IMPORT(G2M_UNIQ(g2m_ref_), base, double, (double)); \
		check_d1(fin, (d1)IMPORT(G2M_UNIQ(g2m_fin_), fin), \
			 (d1)IMPORT(G2M_UNIQ(g2m_ref_), base), (x)); \
	} while (0)

#define D2(fin, base, x, y) \
	do { \
		DECL_IMPORT(G2M_UNIQ(g2m_fin_), fin, double, (double, double)); \
		DECL_IMPORT(G2M_UNIQ(g2m_ref_), base, double, (double, double)); \
		check_d2(fin, (d2)IMPORT(G2M_UNIQ(g2m_fin_), fin), \
			 (d2)IMPORT(G2M_UNIQ(g2m_ref_), base), (x), (y)); \
	} while (0)

#define DJN(fin, base, n, x) \
	do { \
		DECL_IMPORT(G2M_UNIQ(g2m_fin_), fin, double, (int, double)); \
		DECL_IMPORT(G2M_UNIQ(g2m_ref_), base, double, (int, double)); \
		check_djn(fin, (djn)IMPORT(G2M_UNIQ(g2m_fin_), fin), \
			  (djn)IMPORT(G2M_UNIQ(g2m_ref_), base), (n), (x)); \
	} while (0)

#define DGAMMA(fin, base, x) \
	do { \
		DECL_IMPORT(G2M_UNIQ(g2m_fin_), fin, double, (double, int *)); \
		DECL_IMPORT(G2M_UNIQ(g2m_ref_), base, double, (double, int *)); \
		check_dgamma(fin, (dgamma)IMPORT(G2M_UNIQ(g2m_fin_), fin), \
			     (dgamma)IMPORT(G2M_UNIQ(g2m_ref_), base), (x)); \
	} while (0)

#define F2(fin, base, x, y) \
	do { \
		DECL_IMPORT(G2M_UNIQ(g2m_fin_), fin, float, (float, float)); \
		DECL_IMPORT(G2M_UNIQ(g2m_ref_), base, float, (float, float)); \
		check_f2(fin, (f2)IMPORT(G2M_UNIQ(g2m_fin_), fin), \
			 (f2)IMPORT(G2M_UNIQ(g2m_ref_), base), (x), (y)); \
	} while (0)

#define L2(fin, base, x, y) \
	do { \
		DECL_IMPORT(G2M_UNIQ(g2m_fin_), fin, long double, \
			    (long double, long double)); \
		DECL_IMPORT(G2M_UNIQ(g2m_ref_), base, long double, \
			    (long double, long double)); \
		check_l2(fin, (l2)IMPORT(G2M_UNIQ(g2m_fin_), fin), \
			 (l2)IMPORT(G2M_UNIQ(g2m_ref_), base), (x), (y)); \
	} while (0)

static void test_double(void)
{
	D1("__acos_finite", "acos", 0.5);
	D1("__acos_finite", "acos", -0.25);
	D1("__acosh_finite", "acosh", 2.0);
	D1("__asin_finite", "asin", 0.5);
	D2("__atan2_finite", "atan2", 1.0, 2.0);
	D2("__atan2_finite", "atan2", -3.5, 0.25);
	D1("__atanh_finite", "atanh", 0.5);
	D1("__cosh_finite", "cosh", 1.0);
	D1("__exp_finite", "exp", 1.0);
	D1("__exp_finite", "exp", -2.5);
	D1("__exp10_finite", "exp10", 0.5);
	D1("__exp2_finite", "exp2", 3.5);
	D2("__fmod_finite", "fmod", 7.5, 2.0);
	DGAMMA("__gamma_r_finite", "lgamma_r", 3.5);
	D2("__hypot_finite", "hypot", 3.0, 4.0);
	D1("__j0_finite", "j0", 2.5);
	D1("__j1_finite", "j1", 2.5);
	DJN("__jn_finite", "jn", 3, 2.5);
	DGAMMA("__lgamma_r_finite", "lgamma_r", 3.5);
	D1("__log_finite", "log", 2.0);
	D1("__log10_finite", "log10", 2.0);
	D1("__log2_finite", "log2", 2.0);
	D2("__pow_finite", "pow", 1.5, 2.25);
	D2("__remainder_finite", "remainder", 7.5, 2.0);
	D2("__scalb_finite", "scalb", 3.5, 4.0);
	D2("__scalb_finite", "scalb", 0.5, -3.0);
	D1("__sinh_finite", "sinh", 1.25);
	D1("__sqrt_finite", "sqrt", 2.0);
	D1("__y0_finite", "y0", 2.5);
	D1("__y1_finite", "y1", 2.5);
	DJN("__yn_finite", "yn", 3, 2.5);
}

static void test_float(void)
{
	F2("__atan2f_finite", "atan2f", 1.0f, 2.0f);
	F2("__powf_finite", "powf", 1.5f, 2.25f);
	F2("__fmodf_finite", "fmodf", 7.5f, 2.0f);
	F2("__hypotf_finite", "hypotf", 3.0f, 4.0f);
	F2("__remainderf_finite", "remainderf", 7.5f, 2.0f);
	F2("__scalbf_finite", "scalbf", 3.5f, 4.0f);
}

static void test_long_double(void)
{
	L2("__atan2l_finite", "atan2l", 1.0L, 2.0L);
	L2("__powl_finite", "powl", 1.5L, 2.25L);
	L2("__fmodl_finite", "fmodl", 7.5L, 2.0L);
	L2("__hypotl_finite", "hypotl", 3.0L, 4.0L);
	L2("__remainderl_finite", "remainderl", 7.5L, 2.0L);

	/* scalbl(x, n) scales by an integral exponent; musl has scalbnl. */
	{
		typedef long double (*scalbl_fn)(long double, long double);
		typedef long double (*scalbnl_fn)(long double, int);
		DECL_IMPORT(g2m_scalbl_fin_, "__scalbl_finite",
			    long double, (long double, long double));
		DECL_IMPORT(g2m_scalbl_ref_, "scalbnl", long double, (long double, int));
		scalbl_fn fin = (scalbl_fn)IMPORT(g2m_scalbl_fin_, "__scalbl_finite");
		scalbnl_fn ref = (scalbnl_fn)IMPORT(g2m_scalbl_ref_, "scalbnl");

		checks++;
		if (!fin || !ref) {
			puts("FAIL __scalbl_finite: unresolved");
			failures++;
		} else {
			check_ld("__scalbl_finite(3.5,4)", fin(3.5L, 4.0L),
				 ref(3.5L, 4));
			check_ld("__scalbl_finite(0.5,-3)", fin(0.5L, -3.0L),
				 ref(0.5L, -3));
		}
	}

	{
		DECL_IMPORT(g2m_lgammal_fin_, "__lgammal_r_finite",
			    long double, (long double, int *));
		DECL_IMPORT(g2m_lgammal_ref_, "lgammal_r",
			    long double, (long double, int *));
		check_lgamma("__lgammal_r_finite",
			     (lgamma_fn)IMPORT(g2m_lgammal_fin_, "__lgammal_r_finite"),
			     (lgamma_fn)IMPORT(g2m_lgammal_ref_, "lgammal_r"), 3.5L);
	}
	{
		DECL_IMPORT(g2m_gammal_fin_, "__gammal_r_finite",
			    long double, (long double, int *));
		DECL_IMPORT(g2m_gammal_ref_, "lgammal_r",
			    long double, (long double, int *));
		check_lgamma("__gammal_r_finite",
			     (lgamma_fn)IMPORT(g2m_gammal_fin_, "__gammal_r_finite"),
			     (lgamma_fn)IMPORT(g2m_gammal_ref_, "lgammal_r"), 3.5L);
	}

	/*
	 * musl has no long double Bessel functions, so the shim computes
	 * them in double precision.  Compare with the double function.
	 */
	{
		DECL_IMPORT(g2m_j0l_fin_, "__j0l_finite", long double, (long double));
		DECL_IMPORT(g2m_j0l_ref_, "j0", double, (double));
		l1 fin = (l1)IMPORT(g2m_j0l_fin_, "__j0l_finite");
		d1 ref = (d1)IMPORT(g2m_j0l_ref_, "j0");

		checks++;
		if (!fin || !ref) {
			puts("FAIL __j0l_finite: unresolved");
			failures++;
		} else {
			check_ld("__j0l_finite", fin(2.5L),
				 (long double)ref(2.5));
		}
	}
	{
		typedef long double (*ynl_fn)(int, long double);
		DECL_IMPORT(g2m_ynl_fin_, "__ynl_finite",
			    long double, (int, long double));
		DECL_IMPORT(g2m_ynl_ref_, "yn", double, (int, double));
		ynl_fn fin = (ynl_fn)IMPORT(g2m_ynl_fin_, "__ynl_finite");
		djn ref = (djn)IMPORT(g2m_ynl_ref_, "yn");

		checks++;
		if (!fin || !ref) {
			puts("FAIL __ynl_finite: unresolved");
			failures++;
		} else {
			check_ld("__ynl_finite", fin(3, 2.5L),
				 (long double)ref(3, 2.5));
		}
	}
}

/*
 * The shim provides the binary128 entry points on x86-64 only.  GCC
 * defines __SIZEOF_FLOAT128__ on i386 as well (the type exists there),
 * but the i386 libgcc has no tf soft-float helpers, so the f128 tests
 * must be skipped there.
 */
#if defined(__SIZEOF_FLOAT128__) && defined(__x86_64__)
typedef _Float128 f128;
typedef f128 (*q1)(f128);
typedef f128 (*q2)(f128, f128);
typedef f128 (*qjn)(int, f128);

static void check_q(const char *what, f128 got, f128 want)
{
	checks++;
	if (!(got == want || (__builtin_isnan(got) && __builtin_isnan(want)))) {
		printf("FAIL %s: got %La, want %La\n", what, (long double)got,
		       (long double)want);
		failures++;
	}
}

static void test_float128(void)
{
	{
		DECL_IMPORT(g2m_qatan2_fin_, "__atan2f128_finite",
			    f128, (f128, f128));
		DECL_IMPORT(g2m_qatan2_ref_, "atan2f128", f128, (f128, f128));
		q2 fin = (q2)IMPORT(g2m_qatan2_fin_, "__atan2f128_finite");
		q2 ref = (q2)IMPORT(g2m_qatan2_ref_, "atan2f128");

		checks++;
		if (!fin || !ref) {
			puts("SKIP __atan2f128_finite (base unavailable)");
		} else {
			check_q("__atan2f128_finite",
				fin((f128)1.0, (f128)2.0),
				ref((f128)1.0, (f128)2.0));
		}
	}
	{
		DECL_IMPORT(g2m_qexp_fin_, "__expf128_finite", f128, (f128));
		DECL_IMPORT(g2m_qexp_ref_, "expf128", f128, (f128));
		q1 fin = (q1)IMPORT(g2m_qexp_fin_, "__expf128_finite");
		q1 ref = (q1)IMPORT(g2m_qexp_ref_, "expf128");

		checks++;
		if (!fin || !ref) {
			puts("SKIP __expf128_finite (base unavailable)");
		} else {
			check_q("__expf128_finite", fin((f128)1.0),
				ref((f128)1.0));
		}
	}
	{
		DECL_IMPORT(g2m_qsqrt_fin_, "__sqrtf128_finite", f128, (f128));
		DECL_IMPORT(g2m_qsqrt_ref_, "sqrtf128", f128, (f128));
		q1 fin = (q1)IMPORT(g2m_qsqrt_fin_, "__sqrtf128_finite");
		q1 ref = (q1)IMPORT(g2m_qsqrt_ref_, "sqrtf128");

		checks++;
		if (!fin || !ref) {
			puts("SKIP __sqrtf128_finite (base unavailable)");
		} else {
			check_q("__sqrtf128_finite", fin((f128)2.0),
				ref((f128)2.0));
		}
	}
	{
		DECL_IMPORT(g2m_qjn_fin_, "__jnf128_finite", f128, (int, f128));
		DECL_IMPORT(g2m_qjn_ref_, "jnf128", f128, (int, f128));
		qjn fin = (qjn)IMPORT(g2m_qjn_fin_, "__jnf128_finite");
		qjn ref = (qjn)IMPORT(g2m_qjn_ref_, "jnf128");

		checks++;
		if (!fin || !ref) {
			puts("SKIP __jnf128_finite (base unavailable)");
		} else {
			check_q("__jnf128_finite", fin(3, (f128)2.5),
				ref(3, (f128)2.5));
		}
	}
}
#endif

/*
 * __finite/__finitef/__finitel come from glibc's libc.so.6, so they are
 * linked normally; at run time the preloaded shim provides them (musl
 * has no __-prefixed aliases).  These are classifiers, not the
 * finite-argument math variants, so infinity and NaN are tested too.
 */
static void test_classifiers(void)
{
	double dinf = __builtin_inf();
	double dnan = __builtin_nan("");
	float finf = __builtin_inff();
	float fnan = __builtin_nanf("");
	long double linf = __builtin_infl();
	long double lnan = __builtin_nanl("");
	int (*volatile p_d)(double) = __finite;
	int (*volatile p_f)(float) = __finitef;
	int (*volatile p_l)(long double) = __finitel;

	checks++;
	if (!p_d || !p_f || !p_l) {
		puts("FAIL __finite family: unresolved");
		failures++;
		return;
	}
	check_int("__finite(1)", p_d(1.0), 1);
	check_int("__finite(inf)", p_d(dinf), 0);
	check_int("__finite(nan)", p_d(dnan), 0);
	check_int("__finitef(1)", p_f(1.0f), 1);
	check_int("__finitef(inf)", p_f(finf), 0);
	check_int("__finitef(nan)", p_f(fnan), 0);
	check_int("__finitel(1)", p_l(1.0L), 1);
	check_int("__finitel(inf)", p_l(linf), 0);
	check_int("__finitel(nan)", p_l(lnan), 0);
}

/*
 * __issignaling{,f,l,f128} from libm.  They are imported with the same
 * weak-anchor/GOT mechanism as the _finite variants.  NaN encodings are
 * only stored and passed by value - no arithmetic is performed on them -
 * so the test does not raise an invalid-operation trap even though the
 * default environment would mask it anyway.
 */
static void test_issignaling(void)
{
	{
		DECL_IMPORT(g2m_sigd_, "__issignaling", int, (double));
		int (*volatile f)(double) =
			(int (*)(double))IMPORT(g2m_sigd_, "__issignaling");
		union {
			double d;
			uint64_t u;
		} v;

		checks++;
		if (!f) {
			puts("FAIL __issignaling: unresolved");
			failures++;
		} else {
			check_int("__issignaling(1)", !!f(1.0), 0);
			check_int("__issignaling(-2.5)", !!f(-2.5), 0);
			v.u = UINT64_C(0x7ff0000000000000);
			check_int("__issignaling(inf)", !!f(v.d), 0);
			v.u = UINT64_C(0x7ff8000000000000);
			check_int("__issignaling(qnan)", !!f(v.d), 0);
			v.u = UINT64_C(0x7ff8000000000001);
			check_int("__issignaling(qnan payload)", !!f(v.d), 0);
			v.u = UINT64_C(0x7ff0000000000001);
			check_int("__issignaling(snan)", !!f(v.d), 1);
			v.u = UINT64_C(0xfff0000000000001);
			check_int("__issignaling(-snan)", !!f(v.d), 1);
		}
	}

	{
		DECL_IMPORT(g2m_sigf_, "__issignalingf", int, (float));
		int (*volatile f)(float) =
			(int (*)(float))IMPORT(g2m_sigf_, "__issignalingf");
		union {
			float f;
			uint32_t u;
		} v;

		checks++;
		if (!f) {
			puts("FAIL __issignalingf: unresolved");
			failures++;
		} else {
			check_int("__issignalingf(1)", !!f(1.0f), 0);
			v.u = UINT32_C(0x7f800000);
			check_int("__issignalingf(inf)", !!f(v.f), 0);
			v.u = UINT32_C(0x7fc00000);
			check_int("__issignalingf(qnan)", !!f(v.f), 0);
			v.u = UINT32_C(0x7fc00001);
			check_int("__issignalingf(qnan payload)", !!f(v.f), 0);
			v.u = UINT32_C(0x7f800001);
			check_int("__issignalingf(snan)", !!f(v.f), 1);
			v.u = UINT32_C(0xff800001);
			check_int("__issignalingf(-snan)", !!f(v.f), 1);
		}
	}

	{
		DECL_IMPORT(g2m_sigl_, "__issignalingl", int, (long double));
		int (*volatile f)(long double) =
			(int (*)(long double))IMPORT(g2m_sigl_,
						     "__issignalingl");
		union {
			long double ld;
			struct {
				uint64_t significand;
				uint16_t sign_exponent;
			} w;
		} v = { 0 };

		checks++;
		if (!f) {
			puts("FAIL __issignalingl: unresolved");
			failures++;
		} else {
			v.w.significand = UINT64_C(0x8000000000000000);
			v.w.sign_exponent = 0x3fff;
			check_int("__issignalingl(1)", !!f(v.ld), 0);
			v.w.significand = UINT64_C(0x8000000000000000);
			v.w.sign_exponent = 0x7fff;
			check_int("__issignalingl(inf)", !!f(v.ld), 0);
			v.w.significand = UINT64_C(0xc000000000000000);
			v.w.sign_exponent = 0x7fff;
			check_int("__issignalingl(qnan)", !!f(v.ld), 0);
			v.w.significand = UINT64_C(0xc000000000000001);
			v.w.sign_exponent = 0x7fff;
			check_int("__issignalingl(qnan payload)", !!f(v.ld), 0);
			v.w.significand = UINT64_C(0x8000000000000001);
			v.w.sign_exponent = 0x7fff;
			check_int("__issignalingl(snan)", !!f(v.ld), 1);
			v.w.significand = UINT64_C(0x8000000000000001);
			v.w.sign_exponent = 0xffff;
			check_int("__issignalingl(-snan)", !!f(v.ld), 1);
		}
	}

#if defined(__SIZEOF_FLOAT128__) && defined(__x86_64__)
	{
		DECL_IMPORT(g2m_sigq_, "__issignalingf128", int, (f128));
		int (*volatile f)(f128) =
			(int (*)(f128))IMPORT(g2m_sigq_, "__issignalingf128");
		union {
			f128 f;
			__uint128_t u;
		} v;

		checks++;
		if (!f) {
			puts("FAIL __issignalingf128: unresolved");
			failures++;
		} else {
			v.u = (__uint128_t)0x3fff << 112;
			check_int("__issignalingf128(1)", !!f(v.f), 0);
			v.u = (__uint128_t)0x7fff << 112;
			check_int("__issignalingf128(inf)", !!f(v.f), 0);
			v.u = ((__uint128_t)0x7fff << 112) |
			      ((__uint128_t)1 << 111);
			check_int("__issignalingf128(qnan)", !!f(v.f), 0);
			v.u = ((__uint128_t)0x7fff << 112) |
			      ((__uint128_t)1 << 111) | 1;
			check_int("__issignalingf128(qnan payload)",
				  !!f(v.f), 0);
			v.u = ((__uint128_t)0x7fff << 112) | 1;
			check_int("__issignalingf128(snan)", !!f(v.f), 1);
			v.u = ((__uint128_t)0xffff << 112) | 1;
			check_int("__issignalingf128(-snan)", !!f(v.f), 1);
		}
	}
#endif
}

/*
 * Classic classification entry points.  glibc's contract:
 * __isinf returns +1/-1 for signed infinity and 0 otherwise, __isnan is
 * nonzero exactly for NaN, __signbit is nonzero for a negative sign bit
 * (including -0.0).  The test's own base operations are compiler
 * builtins, so the expected values are written literally.
 */
static void test_classify(void)
{
	{
		DECL_IMPORT(g2m_isinf_d, "__isinf", int, (double));
		int (*fn)(double) = (int (*)(double))IMPORT(g2m_isinf_d,
							   "__isinf");

		checks++;
		if (!fn) {
			puts("FAIL __isinf: unresolved");
			failures++;
		} else {
			check_int("__isinf(+inf)", fn(INFINITY), 1);
			check_int("__isinf(-inf)", fn(-INFINITY), -1);
			check_int("__isinf(1)", fn(1.0), 0);
			check_int("__isinf(nan)", fn(NAN), 0);
			check_int("__isinf(-0)", fn(-0.0), 0);
		}
	}
	{
		DECL_IMPORT(g2m_isinff_, "__isinff", int, (float));
		int (*fn)(float) = (int (*)(float))IMPORT(g2m_isinff_,
							 "__isinff");

		checks++;
		if (!fn) {
			puts("FAIL __isinff: unresolved");
			failures++;
		} else {
			check_int("__isinff(+inf)", fn(INFINITY), 1);
			check_int("__isinff(-inf)", fn(-INFINITY), -1);
			check_int("__isinff(1)", fn(1.0f), 0);
			check_int("__isinff(nan)", fn(NAN), 0);
		}
	}
	{
		DECL_IMPORT(g2m_isinfl_, "__isinfl", int, (long double));
		int (*fn)(long double) =
			(int (*)(long double))IMPORT(g2m_isinfl_,
						      "__isinfl");

		checks++;
		if (!fn) {
			puts("FAIL __isinfl: unresolved");
			failures++;
		} else {
			check_int("__isinfl(+inf)", fn(INFINITY), 1);
			check_int("__isinfl(-inf)", fn(-INFINITY), -1);
			check_int("__isinfl(1)", fn(1.0L), 0);
			check_int("__isinfl(nan)", fn(NAN), 0);
		}
	}
	{
		DECL_IMPORT(g2m_isnan_d, "__isnan", int, (double));
		int (*fn)(double) = (int (*)(double))IMPORT(g2m_isnan_d,
							   "__isnan");

		checks++;
		if (!fn) {
			puts("FAIL __isnan: unresolved");
			failures++;
		} else {
			check_int("__isnan(nan)", !!fn(NAN), 1);
			check_int("__isnan(inf)", !!fn(INFINITY), 0);
			check_int("__isnan(1)", !!fn(1.0), 0);
			check_int("__isnan(-0)", !!fn(-0.0), 0);
		}
	}
	{
		DECL_IMPORT(g2m_isnanf_, "__isnanf", int, (float));
		int (*fn)(float) = (int (*)(float))IMPORT(g2m_isnanf_,
							 "__isnanf");

		checks++;
		if (!fn) {
			puts("FAIL __isnanf: unresolved");
			failures++;
		} else {
			check_int("__isnanf(nan)", !!fn(NAN), 1);
			check_int("__isnanf(inf)", !!fn(INFINITY), 0);
			check_int("__isnanf(1)", !!fn(1.0f), 0);
		}
	}
	{
		DECL_IMPORT(g2m_isnanl_, "__isnanl", int, (long double));
		int (*fn)(long double) =
			(int (*)(long double))IMPORT(g2m_isnanl_,
						      "__isnanl");

		checks++;
		if (!fn) {
			puts("FAIL __isnanl: unresolved");
			failures++;
		} else {
			check_int("__isnanl(nan)", !!fn(NAN), 1);
			check_int("__isnanl(inf)", !!fn(INFINITY), 0);
			check_int("__isnanl(1)", !!fn(1.0L), 0);
		}
	}
	{
		DECL_IMPORT(g2m_signbit_d, "__signbit", int, (double));
		int (*fn)(double) = (int (*)(double))IMPORT(g2m_signbit_d,
							   "__signbit");

		checks++;
		if (!fn) {
			puts("FAIL __signbit: unresolved");
			failures++;
		} else {
			check_int("__signbit(-1)", !!fn(-1.0), 1);
			check_int("__signbit(-0)", !!fn(-0.0), 1);
			check_int("__signbit(0)", !!fn(0.0), 0);
			check_int("__signbit(1)", !!fn(1.0), 0);
		}
	}
	{
		DECL_IMPORT(g2m_signbit_f, "__signbitf", int, (float));
		int (*fn)(float) = (int (*)(float))IMPORT(g2m_signbit_f,
							 "__signbitf");

		checks++;
		if (!fn) {
			puts("FAIL __signbitf: unresolved");
			failures++;
		} else {
			check_int("__signbitf(-1)", !!fn(-1.0f), 1);
			check_int("__signbitf(-0)", !!fn(-0.0f), 1);
			check_int("__signbitf(0)", !!fn(0.0f), 0);
		}
	}
	{
		DECL_IMPORT(g2m_signbit_l, "__signbitl", int, (long double));
		int (*fn)(long double) =
			(int (*)(long double))IMPORT(g2m_signbit_l,
						      "__signbitl");

		checks++;
		if (!fn) {
			puts("FAIL __signbitl: unresolved");
			failures++;
		} else {
			check_int("__signbitl(-1)", !!fn(-1.0L), 1);
			check_int("__signbitl(-0)", !!fn(-0.0L), 1);
			check_int("__signbitl(0)", !!fn(0.0L), 0);
		}
	}
}

int main(void)
{
	test_double();
	test_float();
	test_long_double();
#if defined(__SIZEOF_FLOAT128__) && defined(__x86_64__)
	test_float128();
#endif
	test_classifiers();
	test_classify();
	test_issignaling();

	printf("math_finite: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
