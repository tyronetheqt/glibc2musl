/*
 * Glibc-linked consumer of libmvec.so.1.
 *
 * This program is built against the glibc development sysroot and links its
 * libmvec, so the binary carries real versioned imports such as
 * _ZGVbN4v_expf@GLIBC_2.22.  It is then executed through the musl loader
 * with build/lib first in the library path, which means the musl-linked
 * libmvec.so.1 from this tree must satisfy those imports.
 *
 * The checks cover:
 *   - the loaded libmvec is the one from G2M_LIBDIR, not a glibc runtime;
 *   - no glibc runtime is mapped into the process;
 *   - the SSE vector ABI passes/returns lanes in the expected order;
 *   - every baseline symbol returns exactly what musl's scalar function
 *     returns for the same lane, plus a few exact known values.
 *
 * Copyright (c) 2026 glibc2musl contributors
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef float v4sf __attribute__((vector_size(16)));
typedef double v2df __attribute__((vector_size(16)));

/* Provided by libmvec.so.1 (glibc at link time, ours at run time). */
extern v4sf _ZGVbN4v_expf(v4sf);
extern v4sf _ZGVbN4v_logf(v4sf);
extern v4sf _ZGVbN4v_sinf(v4sf);
extern v4sf _ZGVbN4v_cosf(v4sf);
extern v4sf _ZGVbN4vv_powf(v4sf, v4sf);
extern v2df _ZGVbN2v_exp(v2df);
extern v2df _ZGVbN2v_log(v2df);
extern v2df _ZGVbN2v_sin(v2df);
extern v2df _ZGVbN2v_cos(v2df);
extern v2df _ZGVbN2vv_pow(v2df, v2df);

typedef float (*scalar_f)(float);
typedef double (*scalar_d)(double);
typedef float (*scalar_ff)(float, float);
typedef double (*scalar_dd)(double, double);

static scalar_f musl_expf, musl_logf, musl_sinf, musl_cosf;
static scalar_ff musl_powf;
static scalar_d musl_exp, musl_log, musl_sin, musl_cos;
static scalar_dd musl_pow;

static int failures;

static void load_scalars(void)
{
	musl_expf = (scalar_f)dlsym(RTLD_DEFAULT, "expf");
	musl_logf = (scalar_f)dlsym(RTLD_DEFAULT, "logf");
	musl_sinf = (scalar_f)dlsym(RTLD_DEFAULT, "sinf");
	musl_cosf = (scalar_f)dlsym(RTLD_DEFAULT, "cosf");
	musl_powf = (scalar_ff)dlsym(RTLD_DEFAULT, "powf");
	musl_exp = (scalar_d)dlsym(RTLD_DEFAULT, "exp");
	musl_log = (scalar_d)dlsym(RTLD_DEFAULT, "log");
	musl_sin = (scalar_d)dlsym(RTLD_DEFAULT, "sin");
	musl_cos = (scalar_d)dlsym(RTLD_DEFAULT, "cos");
	musl_pow = (scalar_dd)dlsym(RTLD_DEFAULT, "pow");

	if (!musl_expf || !musl_logf || !musl_sinf || !musl_cosf || !musl_powf ||
	    !musl_exp || !musl_log || !musl_sin || !musl_cos || !musl_pow) {
		printf("FAIL: cannot resolve musl scalar math functions\n");
		exit(1);
	}
}

static v4sf ref4f(v4sf x, scalar_f fn)
{
	return (v4sf){ fn(x[0]), fn(x[1]), fn(x[2]), fn(x[3]) };
}

static v4sf ref4ff(v4sf x, v4sf y, scalar_ff fn)
{
	return (v4sf){ fn(x[0], y[0]), fn(x[1], y[1]),
		       fn(x[2], y[2]), fn(x[3], y[3]) };
}

static v2df ref2d(v2df x, scalar_d fn)
{
	return (v2df){ fn(x[0]), fn(x[1]) };
}

static v2df ref2dd(v2df x, v2df y, scalar_dd fn)
{
	return (v2df){ fn(x[0], y[0]), fn(x[1], y[1]) };
}

static void check_f4(const char *name, v4sf got, v4sf want)
{
	unsigned i;

	for (i = 0; i < 4; i++) {
		uint32_t a, b;

		memcpy(&a, &got[i], sizeof a);
		memcpy(&b, &want[i], sizeof b);
		if (a != b) {
			printf("FAIL %s lane %u: got %.9g want %.9g\n",
			       name, i, (double)got[i], (double)want[i]);
			failures++;
		}
	}
}

static void check_d2(const char *name, v2df got, v2df want)
{
	unsigned i;

	for (i = 0; i < 2; i++) {
		uint64_t a, b;

		memcpy(&a, &got[i], sizeof a);
		memcpy(&b, &want[i], sizeof b);
		if (a != b) {
			printf("FAIL %s lane %u: got %.17g want %.17g\n",
			       name, i, got[i], want[i]);
			failures++;
		}
	}
}

static void check_known(void)
{
	const v4sf zero4 = { 0, 0, 0, 0 };
	const v4sf one4 = { 1, 1, 1, 1 };
	const v4sf two4 = { 2, 2, 2, 2 };
	const v4sf ten4 = { 10, 10, 10, 10 };
	const v4sf kilo4 = { 1024, 1024, 1024, 1024 };
	const v2df zero2 = { 0, 0 };
	const v2df one2 = { 1, 1 };
	const v2df two2 = { 2, 2 };
	const v2df four2 = { 4, 4 };
	const v2df sixteen2 = { 16, 16 };

	check_f4("expf(0)", _ZGVbN4v_expf(zero4), one4);
	check_f4("logf(1)", _ZGVbN4v_logf(one4), zero4);
	check_f4("sinf(0)", _ZGVbN4v_sinf(zero4), zero4);
	check_f4("cosf(0)", _ZGVbN4v_cosf(zero4), one4);
	check_f4("powf(2,10)", _ZGVbN4vv_powf(two4, ten4), kilo4);
	check_d2("exp(0)", _ZGVbN2v_exp(zero2), one2);
	check_d2("log(1)", _ZGVbN2v_log(one2), zero2);
	check_d2("sin(0)", _ZGVbN2v_sin(zero2), zero2);
	check_d2("cos(0)", _ZGVbN2v_cos(zero2), one2);
	check_d2("pow(2,4)", _ZGVbN2vv_pow(two2, four2), sixteen2);
}

static void check_parity_f(void)
{
	static const float input[] = {
		-8.5f, -2.5f, -1.0f, 0.0f, 0.5f, 1.0f, 3.25f, 87.0f
	};
	static const float base[] = { 2.0f, 0.5f, 10.0f, 1.5f, 3.0f, 0.25f };
	static const float expo[] = { 10.0f, 3.0f, -2.0f, 2.5f, 0.5f, 0.0f };
	size_t i;

	for (i = 0; i + 4 <= sizeof input / sizeof input[0]; i += 4) {
		v4sf x = { input[i], input[i + 1], input[i + 2], input[i + 3] };

		check_f4("expf", _ZGVbN4v_expf(x), ref4f(x, musl_expf));
		check_f4("logf", _ZGVbN4v_logf(x), ref4f(x, musl_logf));
		check_f4("sinf", _ZGVbN4v_sinf(x), ref4f(x, musl_sinf));
		check_f4("cosf", _ZGVbN4v_cosf(x), ref4f(x, musl_cosf));
	}
	for (i = 0; i + 4 <= sizeof base / sizeof base[0]; i += 4) {
		v4sf x = { base[i], base[i + 1], base[i + 2], base[i + 3] };
		v4sf y = { expo[i], expo[i + 1], expo[i + 2], expo[i + 3] };

		check_f4("powf", _ZGVbN4vv_powf(x, y), ref4ff(x, y, musl_powf));
	}
}

static void check_parity_d(void)
{
	static const double input[] = {
		-8.5, -2.5, -1.0, 0.0, 0.5, 1.0, 3.25, 87.0
	};
	static const double base[] = { 2.0, 0.5, 10.0, 1.5, 3.0, 0.25 };
	static const double expo[] = { 10.0, 3.0, -2.0, 2.5, 0.5, 0.0 };
	size_t i;

	for (i = 0; i + 2 <= sizeof input / sizeof input[0]; i += 2) {
		v2df x = { input[i], input[i + 1] };

		check_d2("exp", _ZGVbN2v_exp(x), ref2d(x, musl_exp));
		check_d2("log", _ZGVbN2v_log(x), ref2d(x, musl_log));
		check_d2("sin", _ZGVbN2v_sin(x), ref2d(x, musl_sin));
		check_d2("cos", _ZGVbN2v_cos(x), ref2d(x, musl_cos));
	}
	for (i = 0; i + 2 <= sizeof base / sizeof base[0]; i += 2) {
		v2df x = { base[i], base[i + 1] };
		v2df y = { expo[i], expo[i + 1] };

		check_d2("pow", _ZGVbN2vv_pow(x, y), ref2dd(x, y, musl_pow));
	}
}

static void check_loaded_dso(void)
{
	const char *libdir = getenv("G2M_LIBDIR");
	const char *sysroot = getenv("G2M_GLIBC_SYSROOT");
	char want[4096];
	FILE *maps;
	int seen = 0, other = 0;

	if (!libdir || !*libdir) {
		printf("FAIL: G2M_LIBDIR is not set\n");
		failures++;
		return;
	}
	snprintf(want, sizeof want, "%s/libmvec.so.1", libdir);

	maps = fopen("/proc/self/maps", "r");
	if (!maps) {
		printf("FAIL: cannot open /proc/self/maps\n");
		failures++;
		return;
	}
	for (;;) {
		char line[4096];

		if (!fgets(line, sizeof line, maps))
			break;
		if (sysroot && *sysroot && strstr(line, sysroot)) {
			printf("FAIL: glibc runtime mapped: %s", line);
			failures++;
		}
		if (strstr(line, "libmvec.so.1")) {
			if (strstr(line, want))
				seen = 1;
			else
				other = 1;
		}
	}
	fclose(maps);

	if (!seen) {
		printf("FAIL: %s is not mapped\n", want);
		failures++;
	}
	if (other) {
		printf("FAIL: a different libmvec.so.1 is mapped\n");
		failures++;
	}
}

int main(void)
{
	load_scalars();
	check_loaded_dso();
	check_known();
	check_parity_f();
	check_parity_d();

	if (failures) {
		printf("%d libmvec check(s) failed\n", failures);
		return 1;
	}
	printf("libmvec OK: SSE baseline ABI, lane parity with musl scalar math\n");
	return 0;
}
