/*
 * Differential strtod/strtof/strtold and strtol/strtoul/strtoll/strtoull
 * ABI check.
 *
 * Each case records the converted value, errno and the endptr offset.  The
 * expected transcript was recorded from glibc 2.41 on x86-64 in the C
 * locale and is compared line by line under the shim; waived lines are
 * exact known differences.
 *
 * Run with --record to print the transcript.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_record;
static int g_shim;
static unsigned g_case;
static unsigned g_fail;
static unsigned g_xfail;

struct waiver {
	const char *glibc_prefix;
	const char *shim;
	const char *verdict;
};

static const char *const g_expected[] = {
/* BEGIN EXPECTED */
	"strtod simple: ret=1.5 errno=0 end=3",
	"strtod leading ws: ret=1.5 errno=0 end=7",
	"strtod plus: ret=1.5 errno=0 end=4",
	"strtod minus: ret=-1.5 errno=0 end=4",
	"strtod dot five: ret=0.5 errno=0 end=2",
	"strtod five dot: ret=5 errno=0 end=2",
	"strtod exp: ret=1000 errno=0 end=3",
	"strtod exp plus: ret=1000 errno=0 end=4",
	"strtod exp minus: ret=0.001 errno=0 end=4",
	"strtod exp bare: ret=1 errno=0 end=1",
	"strtod exp sign only: ret=1 errno=0 end=1",
	"strtod dot only: ret=0 errno=0 end=0",
	"strtod empty: ret=0 errno=0 end=0",
	"strtod space only: ret=0 errno=0 end=0",
	"strtod abc: ret=0 errno=0 end=0",
	"strtod hex float: ret=3 errno=0 end=7",
	"strtod hex float int: ret=16 errno=0 end=4",
	"strtod hex no digits: ret=0 errno=0 end=1",
	"strtod hex no p: ret=1.5 errno=0 end=5",
	"strtod hex p exp: ret=8 errno=0 end=5",
	"strtod inf: ret=inf errno=0 end=3",
	"strtod INFINITY: ret=inf errno=0 end=8",
	"strtod infinity mixed: ret=inf errno=0 end=8",
	"strtod inf trailing: ret=inf errno=0 end=3",
	"strtod nan: ret=nan errno=0 end=3",
	"strtod nan payload: ret=nan errno=0 end=8",
	"strtod NAN upper: ret=nan errno=0 end=3",
	"strtod nan bad payload: ret=nan errno=0 end=5",
	"strtod trailing: ret=1.5 errno=0 end=3",
	"strtod comma decimal: ret=1 errno=0 end=1",
	"strtod double dot: ret=1.5 errno=0 end=3",
	"strtod overflow: ret=inf errno=34 end=5",
	"strtod underflow: ret=0 errno=34 end=6",
	"strtod denormal: ret=9.9998886718268301e-321 errno=34 end=6",
	"strtod max: ret=1.7976931348623157e+308 errno=0 end=22",
	"strtod just over max: ret=inf errno=34 end=22",
	"strtod hex denormal: ret=4.9406564584124654e-324 errno=0 end=9",
	"strtod hex below denormal: ret=0 errno=34 end=9",
	"strtod hex huge: ret=inf errno=34 end=8",
	"strtod hex tiny: ret=0 errno=34 end=9",
	"strtod round half even 1: ret=1 errno=0 end=55",
	"strtod round half even 2: ret=1.0000000000000004 errno=0 end=55",
	"strtod-null null endptr: ret=2.5 errno=0",
	"strtof f simple: ret=1.5 errno=0 end=3",
	"strtof f overflow: ret=inf errno=34 end=4",
	"strtof f underflow: ret=0 errno=34 end=5",
	"strtof f hex: ret=3 errno=0 end=7",
	"strtold ld simple: ret=1.5 errno=0 end=3",
	"strtold ld huge: ret=9.99999999999999999997e+3999 errno=0 end=6",
	"strtold ld tiny: ret=9.99999999999999999987e-4001 errno=0 end=7",
	"strtold ld hex: ret=3 errno=0 end=7",
	"strtol dec base=10: ret=123 errno=0 end=3",
	"strtol dec neg base=10: ret=-123 errno=0 end=4",
	"strtol ws base=10: ret=42 errno=0 end=5",
	"strtol plus base=10: ret=42 errno=0 end=3",
	"strtol trailing base=10: ret=42 errno=0 end=2",
	"strtol bare plus base=10: ret=0 errno=0 end=0",
	"strtol bare minus base=10: ret=0 errno=0 end=0",
	"strtol empty base=10: ret=0 errno=0 end=0",
	"strtol base 0 dec base=0: ret=123 errno=0 end=3",
	"strtol base 0 oct base=0: ret=83 errno=0 end=4",
	"strtol base 0 hex base=0: ret=291 errno=0 end=5",
	"strtol base 0 hex no digit base=0: ret=0 errno=0 end=1",
	"strtol base 0 binary base=0: ret=5 errno=0 end=5",
	"strtol base 0 binary upper base=0: ret=5 errno=0 end=5",
	"strtol base 0 zero base=0: ret=0 errno=0 end=1",
	"strtol base 8 base=8: ret=511 errno=0 end=3",
	"strtol base 8 stops 9 base=8: ret=63 errno=0 end=3",
	"strtol base 16 base=16: ret=255 errno=0 end=2",
	"strtol base 16 0x base=16: ret=255 errno=0 end=4",
	"strtol base 16 neg base=16: ret=-255 errno=0 end=3",
	"strtol base 36 base=36: ret=35 errno=0 end=1",
	"strtol base 36 big base=36: ret=1679615 errno=0 end=4",
	"strtol base 2 base=2: ret=5 errno=0 end=3",
	"strtol base 1 base=1: ret=0 errno=22 end=unchanged",
	"strtol base 37 base=37: ret=0 errno=22 end=unchanged",
	"strtol base -1 base=-1: ret=0 errno=22 end=unchanged",
	"strtol overflow base=10: ret=9223372036854775807 errno=34 end=19",
	"strtol underflow base=10: ret=-9223372036854775808 errno=34 end=20",
	"strtol huge base=10: ret=9223372036854775807 errno=34 end=26",
	"strtol LONG_MAX base=10: ret=9223372036854775807 errno=0 end=19",
	"strtol LONG_MIN base=10: ret=-9223372036854775808 errno=0 end=20",
	"strtoul u dec base=10: ret=123 errno=0 end=3",
	"strtoul u neg base=10: ret=18446744073709551615 errno=0 end=2",
	"strtoul u overflow base=10: ret=18446744073709551615 errno=34 end=20",
	"strtoul u max base=10: ret=18446744073709551615 errno=0 end=20",
	"strtoul u hex base=16: ret=18446744073709551615 errno=0 end=16",
	"strtoul u base 0 neg hex base=0: ret=18446744073709551600 errno=0 end=5",
	"strtoll ll dec base=10: ret=123 errno=0 end=3",
	"strtoll ll overflow base=10: ret=9223372036854775807 errno=34 end=19",
	"strtoll ll underflow base=10: ret=-9223372036854775808 errno=34 end=20",
	"strtoull ull dec base=10: ret=123 errno=0 end=3",
	"strtoull ull neg base=10: ret=18446744073709551615 errno=0 end=2",
	"strtoull ull overflow base=10: ret=18446744073709551615 errno=34 end=20",
	"strtoull ull max base=10: ret=18446744073709551615 errno=0 end=20",
/* END EXPECTED */
};

static const struct waiver g_waivers[] = {
/* BEGIN WAIVERS */
	{ "strtod dot only: ret=0 errno=0 end=0", "strtod dot only: ret=0 errno=22 end=0", "strtod/strtol difference: musl implementation, no shim override" },
	{ "strtod empty: ret=0 errno=0 end=0", "strtod empty: ret=0 errno=22 end=0", "strtod/strtol difference: musl implementation, no shim override" },
	{ "strtod space only: ret=0 errno=0 end=0", "strtod space only: ret=0 errno=22 end=0", "strtod/strtol difference: musl implementation, no shim override" },
	{ "strtod abc: ret=0 errno=0 end=0", "strtod abc: ret=0 errno=22 end=0", "strtod/strtol difference: musl implementation, no shim override" },
	{ "strtol bare plus base=10: ret=0 errno=0 end=0", "strtol bare plus base=10: ret=0 errno=22 end=0", "strtod/strtol difference: musl implementation, no shim override" },
	{ "strtol bare minus base=10: ret=0 errno=0 end=0", "strtol bare minus base=10: ret=0 errno=22 end=0", "strtod/strtol difference: musl implementation, no shim override" },
	{ "strtol empty base=10: ret=0 errno=0 end=0", "strtol empty base=10: ret=0 errno=22 end=0", "strtod/strtol difference: musl implementation, no shim override" },
/* END WAIVERS */
};

static const char *esc(const char *s)
{
	static char bufs[4][2048];
	static unsigned n;
	char *out = bufs[n++ & 3];
	size_t o = 0;

	for (; *s && o + 8 < sizeof bufs[0]; s++) {
		unsigned char c = (unsigned char)*s;

		if (c == '"' || c == '\\') {
			out[o++] = '\\';
			out[o++] = (char)c;
		} else if (c == '\n') {
			out[o++] = '\\';
			out[o++] = 'n';
		} else if (c == '\t') {
			out[o++] = '\\';
			out[o++] = 't';
		} else if (c >= 32 && c < 127) {
			out[o++] = (char)c;
		} else {
			o += (size_t)snprintf(out + o, sizeof bufs[0] - o,
					     "\\x%02x", c);
		}
	}
	out[o] = '\0';
	return out;
}

static void emit(const char *fmt, ...)
{
	char line[4096];
	va_list ap;
	size_t i;

	va_start(ap, fmt);
	vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);

	if (g_record) {
		puts(line);
		return;
	}
	if (!g_shim)
		return;
	if (g_case >= sizeof g_expected / sizeof g_expected[0]) {
		fprintf(stderr, "FAIL: unexpected case %u: %s\n", g_case, line);
		g_fail++;
	} else if (strcmp(line, g_expected[g_case]) != 0) {
		const struct waiver *w = NULL;

		for (i = 0; i < sizeof g_waivers / sizeof g_waivers[0]; i++) {
			const struct waiver *c = &g_waivers[i];
			size_t len;

			if (!c->glibc_prefix)
				continue;
			len = strlen(c->glibc_prefix);
			if (strncmp(g_expected[g_case], c->glibc_prefix, len))
				continue;
			if (c->shim && strcmp(line, c->shim))
				continue;
			w = c;
			break;
		}
		if (w) {
			g_xfail++;
			fprintf(stderr, "XFAIL (%s): %s\n", w->verdict, line);
		} else {
			g_fail++;
			fprintf(stderr,
				"FAIL: divergence at case %u\n"
				"  glibc: %s\n  shim : %s\n",
				g_case, g_expected[g_case], line);
		}
	}
	g_case++;
}

static const char *endoff(const char *in, const char *end)
{
	static char bufs[4][32];
	static unsigned n;
	char *out = bufs[n++ & 3];

	if (end == (char *)0x1)
		snprintf(out, sizeof bufs[0], "unchanged");
	else if (!end)
		snprintf(out, sizeof bufs[0], "NULL");
	else
		snprintf(out, sizeof bufs[0], "%d", (int)(end - in));
	return out;
}

static void chk_d(const char *label, const char *in)
{
	char *end = (char *)0x1;
	double v;
	int err;

	errno = 0;
	v = strtod(in, &end);
	err = errno;
	emit("strtod %s: ret=%.17g errno=%d end=%s", label, v, err,
	     endoff(in, end));
}

static void chk_f(const char *label, const char *in)
{
	char *end = (char *)0x1;
	float v;
	int err;

	errno = 0;
	v = strtof(in, &end);
	err = errno;
	emit("strtof %s: ret=%.9g errno=%d end=%s", label, (double)v, err,
	     endoff(in, end));
}

static void chk_ld(const char *label, const char *in)
{
	char *end = (char *)0x1;
	long double v;
	int err;

	errno = 0;
	v = strtold(in, &end);
	err = errno;
	emit("strtold %s: ret=%.21Lg errno=%d end=%s", label, v, err,
	     endoff(in, end));
}

static void chk_d_null_end(const char *label, const char *in)
{
	double v;
	int err;

	errno = 0;
	v = strtod(in, NULL);
	err = errno;
	emit("strtod-null %s: ret=%.17g errno=%d", label, v, err);
}

static void chk_l(const char *label, const char *in, int base)
{
	char *end = (char *)0x1;
	long v;
	int err;

	errno = 0;
	v = strtol(in, &end, base);
	err = errno;
	emit("strtol %s base=%d: ret=%ld errno=%d end=%s", label, base, v,
	     err, endoff(in, end));
}

static void chk_ul(const char *label, const char *in, int base)
{
	char *end = (char *)0x1;
	unsigned long v;
	int err;

	errno = 0;
	v = strtoul(in, &end, base);
	err = errno;
	emit("strtoul %s base=%d: ret=%lu errno=%d end=%s", label, base, v,
	     err, endoff(in, end));
}

static void chk_ll(const char *label, const char *in, int base)
{
	char *end = (char *)0x1;
	long long v;
	int err;

	errno = 0;
	v = strtoll(in, &end, base);
	err = errno;
	emit("strtoll %s base=%d: ret=%lld errno=%d end=%s", label, base, v,
	     err, endoff(in, end));
}

static void chk_ull(const char *label, const char *in, int base)
{
	char *end = (char *)0x1;
	unsigned long long v;
	int err;

	errno = 0;
	v = strtoull(in, &end, base);
	err = errno;
	emit("strtoull %s base=%d: ret=%llu errno=%d end=%s", label, base, v,
	     err, endoff(in, end));
}

static void run_strtod(void)
{
	chk_d("simple", "1.5");
	chk_d("leading ws", " \t\n 1.5");
	chk_d("plus", "+1.5");
	chk_d("minus", "-1.5");
	chk_d("dot five", ".5");
	chk_d("five dot", "5.");
	chk_d("exp", "1e3");
	chk_d("exp plus", "1e+3");
	chk_d("exp minus", "1e-3");
	chk_d("exp bare", "1e");
	chk_d("exp sign only", "1e+");
	chk_d("dot only", ".");
	chk_d("empty", "");
	chk_d("space only", "   ");
	chk_d("abc", "abc");
	chk_d("hex float", "0x1.8p1");
	chk_d("hex float int", "0x10");
	chk_d("hex no digits", "0x");
	chk_d("hex no p", "0x1.8");
	chk_d("hex p exp", "0x1p3");
	chk_d("inf", "inf");
	chk_d("INFINITY", "INFINITY");
	chk_d("infinity mixed", "Infinity");
	chk_d("inf trailing", "infx");
	chk_d("nan", "nan");
	chk_d("nan payload", "nan(123)");
	chk_d("NAN upper", "NAN");
	chk_d("nan bad payload", "nan()");
	chk_d("trailing", "1.5xyz");
	chk_d("comma decimal", "1,5");
	chk_d("double dot", "1.5.2");
	chk_d("overflow", "1e999");
	chk_d("underflow", "1e-999");
	chk_d("denormal", "1e-320");
	chk_d("max", "1.7976931348623157e308");
	chk_d("just over max", "1.7976931348623159e308");
	chk_d("hex denormal", "0x1p-1074");
	chk_d("hex below denormal", "0x1p-1080");
	chk_d("hex huge", "0x1p2000");
	chk_d("hex tiny", "0x1p-2000");
	chk_d("round half even 1", "1.00000000000000011102230246251565404236316680908203125");
	chk_d("round half even 2", "1.00000000000000033306690738754696212708950042724609375");
	chk_d_null_end("null endptr", "2.5x");
	chk_f("f simple", "1.5");
	chk_f("f overflow", "1e39");
	chk_f("f underflow", "1e-50");
	chk_f("f hex", "0x1.8p1");
	chk_ld("ld simple", "1.5");
	chk_ld("ld huge", "1e4000");
	chk_ld("ld tiny", "1e-4000");
	chk_ld("ld hex", "0x1.8p1");
}

static void run_strtol(void)
{
	chk_l("dec", "123", 10);
	chk_l("dec neg", "-123", 10);
	chk_l("ws", "   42", 10);
	chk_l("plus", "+42", 10);
	chk_l("trailing", "42xyz", 10);
	chk_l("bare plus", "+", 10);
	chk_l("bare minus", "-", 10);
	chk_l("empty", "", 10);
	chk_l("base 0 dec", "123", 0);
	chk_l("base 0 oct", "0123", 0);
	chk_l("base 0 hex", "0x123", 0);
	chk_l("base 0 hex no digit", "0x", 0);
	chk_l("base 0 binary", "0b101", 0);
	chk_l("base 0 binary upper", "0B101", 0);
	chk_l("base 0 zero", "0", 0);
	chk_l("base 8", "777", 8);
	chk_l("base 8 stops 9", "0779", 8);
	chk_l("base 16", "ff", 16);
	chk_l("base 16 0x", "0xff", 16);
	chk_l("base 16 neg", "-ff", 16);
	chk_l("base 36", "z", 36);
	chk_l("base 36 big", "zzzz", 36);
	chk_l("base 2", "101", 2);
	chk_l("base 1", "101", 1);
	chk_l("base 37", "101", 37);
	chk_l("base -1", "101", -1);
	chk_l("overflow", "9223372036854775808", 10);
	chk_l("underflow", "-9223372036854775809", 10);
	chk_l("huge", "99999999999999999999999999", 10);
	chk_l("LONG_MAX", "9223372036854775807", 10);
	chk_l("LONG_MIN", "-9223372036854775808", 10);
	chk_ul("u dec", "123", 10);
	chk_ul("u neg", "-1", 10);
	chk_ul("u overflow", "18446744073709551616", 10);
	chk_ul("u max", "18446744073709551615", 10);
	chk_ul("u hex", "ffffffffffffffff", 16);
	chk_ul("u base 0 neg hex", "-0x10", 0);
	chk_ll("ll dec", "123", 10);
	chk_ll("ll overflow", "9223372036854775808", 10);
	chk_ll("ll underflow", "-9223372036854775809", 10);
	chk_ull("ull dec", "123", 10);
	chk_ull("ull neg", "-1", 10);
	chk_ull("ull overflow", "18446744073709551616", 10);
	chk_ull("ull max", "18446744073709551615", 10);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	setlocale(LC_ALL, "C");
	g_record = argc > 1 && strcmp(argv[1], "--record") == 0;
	g_shim = dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") != NULL;

	run_strtod();
	run_strtol();

	if (g_record)
		return 0;
	if (!g_shim)
		return 0;
	printf("diff_strtod: %u cases, %u failed, %u waived\n", g_case, g_fail,
	       g_xfail);
	return g_fail ? 1 : 0;
}
