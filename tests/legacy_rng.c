/*
 * glibc-linked checks for src/lib/legacy_rng.c.
 *
 * The expected random sequences come from the 48-bit LCG glibc documents
 * (X' = (a*X + c) mod 2^48, a = 0x5deece66d, c = 0xb) and are also compared
 * against musl's independent non-reentrant drand48 implementation at run
 * time.  The *cvt expectations are the ones in glibc's own
 * misc/tst-efgcvt-template.c.
 *
 * printf_size is exercised by calling the handler directly: this shim does
 * not interpose printf, and its register_printf_function deliberately
 * refuses registration with ENOSYS (see printf_ext.c), so a registered
 * specifier could never reach musl's snprintf.  The registration attempt is
 * still made below so the test starts working if dispatch is ever added.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <math.h>
#include <printf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int failures;

static void check_int(const char *what, long long got, long long want)
{
	if (got != want) {
		printf("FAIL %s: got %lld, want %lld\n", what, got, want);
		failures++;
	}
}

static void check_str(const char *what, const char *got, const char *want)
{
	if ((!got || !want) ? got != want : strcmp(got, want) != 0) {
		printf("FAIL %s: got \"%s\", want \"%s\"\n", what,
		       got ? got : "(null)", want ? want : "(null)");
		failures++;
	}
}

static void check_double(const char *what, double got, double want)
{
	if (got != want) {
		printf("FAIL %s: got %.17g, want %.17g\n", what, got, want);
		failures++;
	}
}


static const long lrand_seq[] = {
	1591021091, 460710097, 726270023, 693929866, 2144692181
};
static const long mrand_seq[] = {
	-1112925114, 921420195, 1452540047, 1387859732, -5582933
};
static const double drand_seq[] = {
	0.7408769294424964, 0.21453485716799037, 0.33819583411435516,
	0.32313627479283724, 0.9987001222444469
};

static void test_drand48(void)
{
	struct drand48_data st;
	long l;
	double d;
	size_t i;

	memset(&st, 0, sizeof st);
	check_int("srand48_r", srand48_r(1234, &st), 0);
	for (i = 0; i < sizeof lrand_seq / sizeof lrand_seq[0]; i++) {
		check_int("lrand48_r", lrand48_r(&st, &l), 0);
		check_int("lrand48_r value", l, lrand_seq[i]);
	}

	/* The same sequence from musl's non-reentrant generator.  */
	srand48(1234);
	for (i = 0; i < sizeof lrand_seq / sizeof lrand_seq[0]; i++)
		check_int("musl lrand48 cross-check", lrand48(), lrand_seq[i]);

	memset(&st, 0, sizeof st);
	srand48_r(1234, &st);
	for (i = 0; i < sizeof mrand_seq / sizeof mrand_seq[0]; i++) {
		check_int("mrand48_r", mrand48_r(&st, &l), 0);
		check_int("mrand48_r value", l, mrand_seq[i]);
	}
	srand48(1234);
	for (i = 0; i < sizeof mrand_seq / sizeof mrand_seq[0]; i++)
		check_int("musl mrand48 cross-check", mrand48(), mrand_seq[i]);

	memset(&st, 0, sizeof st);
	srand48_r(1234, &st);
	for (i = 0; i < sizeof drand_seq / sizeof drand_seq[0]; i++) {
		check_int("drand48_r", drand48_r(&st, &d), 0);
		check_double("drand48_r value", d, drand_seq[i]);
	}
	srand48(1234);
	for (i = 0; i < sizeof drand_seq / sizeof drand_seq[0]; i++)
		check_double("musl drand48 cross-check", drand48(),
			     drand_seq[i]);

	/* seed48_r saves the old state and installs the new one.  */
	memset(&st, 0, sizeof st);
	srand48_r(1234, &st);
	lrand48_r(&st, &l);
	{
		unsigned short old[3] = { st.__x[0], st.__x[1], st.__x[2] };
		unsigned short seed[3] = { 0x1111, 0x2222, 0x3333 };
		static const long after_seed[] = {
			175951553, 649765272, 184279439
		};

		check_int("seed48_r", seed48_r(seed, &st), 0);
		for (i = 0; i < 3; i++) {
			check_int("seed48_r old_x", st.__old_x[i], old[i]);
			check_int("seed48_r new_x", st.__x[i], seed[i]);
		}
		for (i = 0; i < 3; i++) {
			check_int("lrand48_r after seed48_r",
				  lrand48_r(&st, &l), 0);
			check_int("lrand48_r after seed48_r value",
				  l, after_seed[i]);
		}
	}

	/* lcong48_r installs the full parameter set.  */
	memset(&st, 0, sizeof st);
	{
		unsigned short param[7] = {
			0x1234, 0x5678, 0x9abc, 0xdef0, 0x1111, 0x2222,
			0x3333
		};
		static const long after_lcong[] = { 919727335, 1137258923 };

		check_int("lcong48_r", lcong48_r(param, &st), 0);
		check_int("lcong48_r x0", st.__x[0], param[0]);
		check_int("lcong48_r x1", st.__x[1], param[1]);
		check_int("lcong48_r x2", st.__x[2], param[2]);
		check_int("lcong48_r a", (long long) st.__a, 0x22221111def0ll);
		check_int("lcong48_r c", st.__c, 0x3333);
		for (i = 0; i < 2; i++) {
			check_int("lrand48_r after lcong48_r",
				  lrand48_r(&st, &l), 0);
			check_int("lrand48_r after lcong48_r value",
				  l, after_lcong[i]);
		}
	}

	/* erand48_r / nrand48_r / jrand48_r take the seed array directly.  */
	memset(&st, 0, sizeof st);
	{
		unsigned short xs[3] = { 1, 2, 3 };

		check_int("nrand48_r", nrand48_r(xs, &st, &l), 0);
		check_int("nrand48_r value", l, 949179875);
	}
	memset(&st, 0, sizeof st);
	{
		unsigned short xs[3] = { 1, 2, 3 };

		check_int("jrand48_r", jrand48_r(xs, &st, &l), 0);
		check_int("jrand48_r value", l, 1898359750);
	}
	memset(&st, 0, sizeof st);
	{
		unsigned short xs[3] = { 1, 2, 3 };

		check_int("erand48_r", erand48_r(xs, &st, &d), 0);
		check_double("erand48_r value", d, 0.44199632268870914);
	}
}


struct cvt_case {
	double value;
	int ndigit;
	int decpt;
	const char *digits;
};

/* glibc misc/tst-efgcvt-template.c */
static const struct cvt_case ecvt_cases[] = {
	{ 0.0, 0, 1, "" },
	{ 10.0, 0, 2, "" },
	{ 10.0, 1, 2, "1" },
	{ 10.0, 5, 2, "10000" },
	{ -12.0, 5, 2, "12000" },
	{ 0.2, 4, 0, "2000" },
	{ 0.02, 4, -1, "2000" },
	{ 5.5, 1, 1, "6" },
	{ 1.0, -1, 1, "" },
	{ 0.01, 2, -1, "10" },
	{ 100.0, -4, 3, "" },
	{ 0.0, 4, 1, "0000" },
	{ 123.456, 5, 3, "12346" },
};

static const struct cvt_case fcvt_cases[] = {
	{ 0.0, 0, 1, "0" },
	{ 10.0, 0, 2, "10" },
	{ 10.0, 1, 2, "100" },
	{ 10.0, 4, 2, "100000" },
	{ -12.0, 5, 2, "1200000" },
	{ 0.2, 4, 0, "2000" },
	{ 0.02, 4, -1, "200" },
	{ 5.5, 1, 1, "55" },
	{ 5.5, 0, 1, "6" },
	{ 0.01, 2, -1, "1" },
	{ 100.0, -4, 3, "100" },
	{ 322.5, 16, 3, "3225000000000000000" },
};

static void test_ecvt_fcvt(void)
{
	char buf[1024];
	int decpt, sign, r;
	size_t i;

	for (i = 0; i < sizeof ecvt_cases / sizeof ecvt_cases[0]; i++) {
		const struct cvt_case *t = &ecvt_cases[i];

		memset(buf, 0, sizeof buf);
		r = ecvt_r(t->value, t->ndigit, &decpt, &sign, buf, sizeof buf);
		check_int("ecvt_r", r, 0);
		check_int("ecvt_r decpt", decpt, t->decpt);
		check_int("ecvt_r sign", sign, t->value < 0);
		check_str("ecvt_r digits", buf, t->digits);

		memset(buf, 0, sizeof buf);
		r = qecvt_r((long double) t->value, t->ndigit, &decpt, &sign,
			    buf, sizeof buf);
		check_int("qecvt_r", r, 0);
		check_int("qecvt_r decpt", decpt, t->decpt);
		check_int("qecvt_r sign", sign, t->value < 0);
		check_str("qecvt_r digits", buf, t->digits);
	}

	for (i = 0; i < sizeof fcvt_cases / sizeof fcvt_cases[0]; i++) {
		const struct cvt_case *t = &fcvt_cases[i];

		memset(buf, 0, sizeof buf);
		r = fcvt_r(t->value, t->ndigit, &decpt, &sign, buf, sizeof buf);
		check_int("fcvt_r", r, 0);
		check_int("fcvt_r decpt", decpt, t->decpt);
		check_int("fcvt_r sign", sign, t->value < 0);
		check_str("fcvt_r digits", buf, t->digits);

		memset(buf, 0, sizeof buf);
		r = qfcvt_r((long double) t->value, t->ndigit, &decpt, &sign,
			    buf, sizeof buf);
		check_int("qfcvt_r", r, 0);
		check_int("qfcvt_r decpt", decpt, t->decpt);
		check_int("qfcvt_r sign", sign, t->value < 0);
		check_str("qfcvt_r digits", buf, t->digits);
	}

	/* Non-reentrant long double variants.  */
	check_str("qecvt", qecvt(10.0L, 5, &decpt, &sign), "10000");
	check_int("qecvt decpt", decpt, 2);
	check_str("qfcvt", qfcvt(5.5L, 0, &decpt, &sign), "6");
	check_int("qfcvt decpt", decpt, 1);
	{
		char qbuf[64];

		check_str("qgcvt", qgcvt(1234.5678L, 8, qbuf), "1234.5678");
		check_str("qgcvt small", qgcvt(0.000123456L, 3, qbuf),
			  "0.000123");
	}

	/* A too-small buffer must fail.  */
	check_int("ecvt_r small buffer",
		  ecvt_r(123.456, 10, &decpt, &sign, buf, 1) == 0, 0);
	check_int("fcvt_r small buffer",
		  fcvt_r(123.456, 10, &decpt, &sign, buf, 1) == 0, 0);

	/* Inf and NaN.  */
	check_str("ecvt_r inf", ecvt_r(INFINITY, 10, &decpt, &sign, buf,
				       sizeof buf) == 0 ? buf : "(err)",
		  "inf");
	check_int("ecvt_r inf sign", sign, 0);
	check_str("ecvt_r nan", ecvt_r(NAN, 10, &decpt, &sign, buf,
				       sizeof buf) == 0 ? buf : "(err)",
		  "nan");
	check_int("ecvt_r nan sign", sign, 0);
}


static void check_size(const char *what, wchar_t spec, int is_ld,
		       long double value, int width, int prec, int left,
		       int showsign, int space, int alt, wchar_t pad,
		       const char *want)
{
	struct printf_info info;
	const void *args[1];
	char *buf = NULL;
	size_t size = 0;
	FILE *fp;
	double dvalue = (double) value;
	int got;

	memset(&info, 0, sizeof info);
	info.spec = spec;
	info.width = width;
	info.prec = prec;
	info.left = left;
	info.showsign = showsign;
	info.space = space;
	info.alt = alt;
	info.pad = pad;
	if (is_ld) {
		info.is_long_double = 1;
		args[0] = &value;
	} else
		args[0] = &dvalue;

	fp = open_memstream(&buf, &size);
	if (fp == NULL) {
		printf("FAIL %s: open_memstream failed\n", what);
		failures++;
		return;
	}
	got = printf_size(fp, &info, args);
	if (fclose(fp) != 0) {
		printf("FAIL %s: fclose failed\n", what);
		failures++;
		free(buf);
		return;
	}
	check_int(what, got, (long long) strlen(want));
	check_str(what, buf, want);
	free(buf);
}

static void test_printf_size(void)
{
	struct printf_info info;
	int argtypes[2] = { -1, -1 };

	memset(&info, 0, sizeof info);
	check_int("printf_size_info", printf_size_info(&info, 1, argtypes), 1);
	check_int("printf_size_info argtype", argtypes[0], PA_DOUBLE);
	info.is_long_double = 1;
	check_int("printf_size_info ld", printf_size_info(&info, 1, argtypes),
		  1);
	check_int("printf_size_info ld argtype", argtypes[0],
		  PA_DOUBLE | PA_FLAG_LONG_DOUBLE);

	/*
	 * Registration only works if the shim ever gains printf dispatch;
	 * otherwise ENOSYS is the documented answer (printf_ext.c).
	 */
	errno = 0;
	if (register_printf_function('b', printf_size, printf_size_info) == 0) {
		char buf[64];

		snprintf(buf, sizeof buf, "%b", 1234.0);
		check_str("registered %b", buf, "1.205k");
		snprintf(buf, sizeof buf, "%B", 1234.0);
		check_str("registered %B", buf, "1.234K");
	} else
		check_int("register_printf_function errno", errno, ENOSYS);

	/* Binary units.  */
	check_size("%b 1234", L'b', 0, 1234.0L, 0, -1, 0, 0, 0, 0, L' ',
		   "1.205k");
	check_size("%b 999", L'b', 0, 999.0L, 0, -1, 0, 0, 0, 0, L' ',
		   "999.000 ");
	check_size("%b 1Mi", L'b', 0, 1048576.0L, 0, -1, 0, 0, 0, 0, L' ',
		   "1.000m");
	check_size("%b long double", L'b', 1, 1536.0L, 0, -1, 0, 0, 0, 0,
		   L' ', "1.500k");

	/* Decimal units.  */
	check_size("%B 1234", L'B', 0, 1234.0L, 0, -1, 0, 0, 0, 0, L' ',
		   "1.234K");
	check_size("%B 1500000", L'B', 0, 1500000.0L, 0, -1, 0, 0, 0, 0,
		   L' ', "1.500M");

	/* Precision, width, flags.  */
	check_size("%.0b 1234", L'b', 0, 1234.0L, 0, 0, 0, 0, 0, 0, L' ',
		   "1k");
	check_size("%10b 1234", L'b', 0, 1234.0L, 10, -1, 0, 0, 0, 0, L' ',
		   "    1.205k");
	check_size("%-10b 1234", L'b', 0, 1234.0L, 10, -1, 1, 0, 0, 0, L' ',
		   "1.205k    ");
	check_size("%010b 1234", L'b', 0, 1234.0L, 10, -1, 0, 0, 0, 0, L'0',
		   "00001.205k");
	check_size("%+b 1234", L'b', 0, 1234.0L, 0, -1, 0, 1, 0, 0, L' ',
		   "+1.205k");

	/* Special values.  */
	check_size("%8b inf", L'b', 0, INFINITY, 8, -1, 0, 0, 0, 0, L' ',
		   "     inf");
	check_size("%8b -inf", L'b', 0, -INFINITY, 8, -1, 0, 0, 0, 0, L' ',
		   "    -inf");
	check_size("%.6b nan", L'b', 0, NAN, 0, 6, 0, 0, 0, 0, L' ',
		   "   nan");

	/*
	 * INT_MIN width/precision must not overflow the pad arithmetic.
	 * A non-positive width means no padding, matching printf's
	 * treatment of negative field widths (glibc's int arithmetic
	 * would wrap INT_MIN into a huge positive pad count).
	 */
	check_size("%b INT_MIN width", L'b', 0, NAN, INT32_MIN, -1,
		   0, 0, 0, 0, L' ', "nan");
	check_size("%+b INT_MIN width", L'b', 0, NAN, INT32_MIN, -1,
		   0, 1, 0, 0, L' ', "+nan");
	check_size("% b INT_MIN width", L'b', 0, NAN, INT32_MIN, -1,
		   0, 0, 1, 0, L' ', " nan");
	check_size("%-b INT_MIN width", L'b', 0, NAN, INT32_MIN, -1,
		   1, 0, 0, 0, L' ', "nan");
	check_size("%b INT_MIN width+prec", L'b', 0, NAN, INT32_MIN,
		   INT32_MIN, 0, 0, 0, 0, L' ', "nan");
	check_size("%b INT_MIN width finite", L'b', 0, 1234.0L, INT32_MIN,
		   -1, 0, 0, 0, 0, L' ', "1.205k");
}

int main(void)
{
	test_drand48();
	test_ecvt_fcvt();
	test_printf_size();

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("all legacy_rng checks passed\n");
	return 0;
}
