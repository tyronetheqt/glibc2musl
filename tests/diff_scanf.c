/*
 * Differential scanf/sscanf ABI check.
 *
 * Each case converts one input with one format and records the return value,
 * errno and the values written into sentinel-initialised destinations.  The
 * expected transcript was recorded from glibc 2.41 on x86-64 in the C
 * locale (see expected[] below) and is compared line by line under the shim.
 * Waived cases are exact shim outputs for known musl differences.
 *
 * Run with --record to print the transcript (used to regenerate the table).
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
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
	"ii two dec: ret=2 errno=0 a=12 b=34",
	"ii two dec comma: ret=2 errno=0 a=12 b=34",
	"ii second missing: ret=1 errno=0 a=12 b=-222",
	"ii signs: ret=2 errno=0 a=-12 b=34",
	"ii leading ws: ret=2 errno=0 a=12 b=34",
	"ii format ws: ret=2 errno=0 a=12 b=34",
	"ii literal mismatch: ret=2 errno=0 a=12 b=34",
	"ii literal mismatch 2: ret=1 errno=0 a=12 b=-222",
	"i empty: ret=-1 errno=0 a=-111",
	"i only ws: ret=-1 errno=0 a=-111",
	"i no digits: ret=0 errno=0 a=-111",
	"i plus only: ret=0 errno=0 a=-111",
	"i INT_MAX: ret=1 errno=0 a=2147483647",
	"i INT_MIN: ret=1 errno=0 a=-2147483648",
	"i overflow: ret=1 errno=0 a=-2147483648",
	"i negative overflow: ret=1 errno=0 a=2147483647",
	"i huge overflow: ret=1 errno=34 a=-1",
	"i width 3: ret=1 errno=0 a=123",
	"i width 1 sign: ret=1 errno=0 a=-1",
	"i suppress: ret=1 errno=0 a=34",
	"i suppress all: ret=0 errno=0 a=-111",
	"i hex via i: ret=1 errno=0 a=31",
	"i octal via i: ret=1 errno=0 a=63",
	"i binary-ish 08: ret=1 errno=0 a=0",
	"i hex 0x only: ret=1 errno=0 a=0",
	"i leading zero 0x: ret=1 errno=0 a=0",
	"i d stops x: ret=1 errno=0 a=12",
	"i d stops hex: ret=1 errno=0 a=0",
	"u u negative: ret=1 errno=0 a=4294967295",
	"u o: ret=1 errno=0 a=511",
	"u o 8 stops: ret=1 errno=0 a=0",
	"u x: ret=1 errno=0 a=57005",
	"u x 0x: ret=1 errno=0 a=57005",
	"u X: ret=1 errno=0 a=57005",
	"u x sign: ret=1 errno=0 a=4294967295",
	"i percent literal: ret=1 errno=0 a=50",
	"i percent mismatch: ret=1 errno=0 a=50",
	"l ld: ret=1 errno=0 a=9223372036854775807",
	"l ld overflow: ret=1 errno=34 a=9223372036854775807",
	"l ld min: ret=1 errno=0 a=-9223372036854775808",
	"ll lld: ret=1 errno=0 a=9223372036854775807",
	"ll lld overflow: ret=1 errno=34 a=9223372036854775807",
	"u u: ret=1 errno=0 a=4294967295",
	"u u overflow: ret=1 errno=0 a=0",
	"zu zu: ret=1 errno=0 a=18446744073709551615",
	"zu zu overflow: ret=1 errno=34 a=18446744073709551615",
	"ji jd: ret=1 errno=0 a=9223372036854775807",
	"ji jd overflow: ret=1 errno=34 a=9223372036854775807",
	"hh hh: ret=1 errno=0 a=44",
	"h h: ret=1 errno=0 a=4464",
	"ss two words: ret=2 errno=0 a=\"hello\" b=\"world\"",
	"ss width: ret=2 errno=0 a=\"abc\" b=\"def\"",
	"ss stops ws: ret=2 errno=0 a=\"ab\" b=\"cd\"",
	"s empty: ret=-1 errno=0 a=\"A\"",
	"s only ws: ret=-1 errno=0 a=\"A\"",
	"s scanset lower: ret=1 errno=0 a=\"abc\"",
	"s scanset negated: ret=1 errno=0 a=\"abc\"",
	"s scanset close bracket: ret=1 errno=0 a=\"]a\"",
	"s scanset caret: ret=1 errno=0 a=\"a^\"",
	"s scanset no match: ret=0 errno=0 a=\"A\"",
	"s scanset dash last: ret=1 errno=0 a=\"a-\"",
	"s c width: ret=1 errno=0 a=\"abc\"",
	"cc two chars: ret=2 errno=0 a=120 b=121",
	"cc char then space: ret=2 errno=0 a=120 b=121",
	"cc char then literal: ret=2 errno=0 a=120 b=121",
	"cc char matching fail: ret=1 errno=0 a=120 b=66",
	"ss percent n mixed: ret=2 errno=0 a=\"ab\" b=\"12\"",
	"in int n: ret=1 errno=0 a=12345 n=5",
	"in int n after ws: ret=1 errno=0 a=42 n=5",
	"in n only: ret=0 errno=0 a=0 n=-222",
	"in n after failure: ret=0 errno=0 a=-111 n=-222",
	"d f: ret=1 errno=0 a=1.5",
	"d f exp: ret=1 errno=0 a=1500",
	"d f exp neg: ret=1 errno=0 a=-0.0015",
	"d f hex: ret=1 errno=0 a=3",
	"d f inf: ret=1 errno=0 a=inf",
	"d f infinity: ret=1 errno=0 a=inf",
	"d f nan: ret=1 errno=0 a=nan",
	"d f nan payload: ret=1 errno=0 a=nan",
	"d f bad: ret=0 errno=0 a=-1.5",
	"d f dot: ret=0 errno=0 a=-1.5",
	"d f dot digits: ret=1 errno=0 a=0.5",
	"d f trailing: ret=1 errno=0 a=1.5",
	"d f huge: ret=1 errno=34 a=inf",
	"d f tiny: ret=1 errno=34 a=0",
	"d f width: ret=1 errno=0 a=12345",
	"d f g: ret=1 errno=0 a=0.001",
	"d f e: ret=1 errno=0 a=100",
/* END EXPECTED */
};

static const struct waiver g_waivers[] = {
/* BEGIN WAIVERS */
	{ "ii second missing: ret=1 errno=0 a=12 b=-222", "ii second missing: ret=1 errno=22 a=12 b=-222", "scanf difference: musl implementation, no shim override" },
	{ "i no digits: ret=0 errno=0 a=-111", "i no digits: ret=0 errno=22 a=-111", "scanf difference: musl implementation, no shim override" },
	{ "i plus only: ret=0 errno=0 a=-111", "i plus only: ret=0 errno=22 a=-111", "scanf difference: musl implementation, no shim override" },
	{ "i hex 0x only: ret=1 errno=0 a=0", "i hex 0x only: ret=0 errno=0 a=-111", "scanf difference: musl implementation, no shim override" },
	{ "i leading zero 0x: ret=1 errno=0 a=0", "i leading zero 0x: ret=0 errno=0 a=-111", "scanf difference: musl implementation, no shim override" },
	{ "l ld overflow: ret=1 errno=34 a=9223372036854775807", "l ld overflow: ret=1 errno=0 a=-9223372036854775808", "scanf difference: musl implementation, no shim override" },
	{ "ll lld overflow: ret=1 errno=34 a=9223372036854775807", "ll lld overflow: ret=1 errno=34 a=-1", "scanf difference: musl implementation, no shim override" },
	{ "ji jd overflow: ret=1 errno=34 a=9223372036854775807", "ji jd overflow: ret=1 errno=0 a=-9223372036854775808", "scanf difference: musl implementation, no shim override" },
	{ "in n after failure: ret=0 errno=0 a=-111 n=-222", "in n after failure: ret=0 errno=22 a=-111 n=-222", "scanf difference: musl implementation, no shim override" },
	{ "d f bad: ret=0 errno=0 a=-1.5", "d f bad: ret=0 errno=22 a=-1.5", "scanf difference: musl implementation, no shim override" },
	{ "d f dot: ret=0 errno=0 a=-1.5", "d f dot: ret=0 errno=22 a=-1.5", "scanf difference: musl implementation, no shim override" },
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

/* Two int destinations. */
static void chk_ii(const char *label, const char *input, const char *fmt)
{
	int a = -111, b = -222, ret, err;

	errno = 0;
	ret = sscanf(input, fmt, &a, &b);
	err = errno;
	emit("ii %s: ret=%d errno=%d a=%d b=%d", label, ret, err, a, b);
}

/* One int destination. */
static void chk_i(const char *label, const char *input, const char *fmt)
{
	int a = -111, ret, err;

	errno = 0;
	ret = sscanf(input, fmt, &a);
	err = errno;
	emit("i %s: ret=%d errno=%d a=%d", label, ret, err, a);
}

/* One long, long long, unsigned, size_t destination. */
static void chk_l(const char *label, const char *input, const char *fmt)
{
	long a = -111, ret;
	int err;

	errno = 0;
	ret = sscanf(input, fmt, &a);
	err = errno;
	emit("l %s: ret=%ld errno=%d a=%ld", label, ret, err, a);
}

static void chk_ll(const char *label, const char *input, const char *fmt)
{
	long long a = -111, ret;
	int err;

	errno = 0;
	ret = sscanf(input, fmt, &a);
	err = errno;
	emit("ll %s: ret=%lld errno=%d a=%lld", label, ret, err, a);
}

static void chk_u(const char *label, const char *input, const char *fmt)
{
	unsigned a = 0xdeadbeefu, ret;
	int err;

	errno = 0;
	ret = sscanf(input, fmt, &a);
	err = errno;
	emit("u %s: ret=%u errno=%d a=%u", label, ret, err, a);
}

static void chk_zu(const char *label, const char *input, const char *fmt)
{
	size_t a = (size_t)-1, ret;
	int err;

	errno = 0;
	ret = sscanf(input, fmt, &a);
	err = errno;
	emit("zu %s: ret=%zu errno=%d a=%zu", label, ret, err, a);
}

static void chk_hh(const char *label, const char *input, const char *fmt)
{
	signed char a = -11, ret;
	int err;

	errno = 0;
	ret = sscanf(input, fmt, &a);
	err = errno;
	emit("hh %s: ret=%d errno=%d a=%d", label, ret, err, (int)a);
}

static void chk_h(const char *label, const char *input, const char *fmt)
{
	short a = -111, ret;
	int err;

	errno = 0;
	ret = sscanf(input, fmt, &a);
	err = errno;
	emit("h %s: ret=%d errno=%d a=%d", label, ret, err, (int)a);
}

static void chk_ji(const char *label, const char *input, const char *fmt)
{
	intmax_t a = -111, ret;
	int err;

	errno = 0;
	ret = sscanf(input, fmt, &a);
	err = errno;
	emit("ji %s: ret=%jd errno=%d a=%jd", label, ret, err, a);
}

/* Two strings. */
static void chk_ss(const char *label, const char *input, const char *fmt)
{
	char a[32] = "A", b[32] = "B";
	int ret, err;

	errno = 0;
	ret = sscanf(input, fmt, a, b);
	err = errno;
	emit("ss %s: ret=%d errno=%d a=\"%s\" b=\"%s\"", label, ret, err,
	     esc(a), esc(b));
}

/* One string. */
static void chk_s(const char *label, const char *input, const char *fmt)
{
	char a[32] = "A";
	int ret, err;

	errno = 0;
	ret = sscanf(input, fmt, a);
	err = errno;
	emit("s %s: ret=%d errno=%d a=\"%s\"", label, ret, err, esc(a));
}

/* Two chars. */
static void chk_cc(const char *label, const char *input, const char *fmt)
{
	char a = 'A', b = 'B';
	int ret, err;

	errno = 0;
	ret = sscanf(input, fmt, &a, &b);
	err = errno;
	emit("cc %s: ret=%d errno=%d a=%d b=%d", label, ret, err, a, b);
}

/* %n after one int. */
static void chk_in(const char *label, const char *input, const char *fmt)
{
	int a = -111, n = -222, ret, err;

	errno = 0;
	ret = sscanf(input, fmt, &a, &n);
	err = errno;
	emit("in %s: ret=%d errno=%d a=%d n=%d", label, ret, err, a, n);
}

/* One double. */
static void chk_d(const char *label, const char *input, const char *fmt)
{
	double a = -1.5;
	int ret, err;

	errno = 0;
	ret = sscanf(input, fmt, &a);
	err = errno;
	emit("d %s: ret=%d errno=%d a=%.17g", label, ret, err, a);
}

static void run_int_cases(void)
{
	chk_ii("two dec", "12 34", "%d %d");
	chk_ii("two dec comma", "12,34", "%d,%d");
	chk_ii("second missing", "12 x", "%d %d");
	chk_ii("signs", "-12 +34", "%d %d");
	chk_ii("leading ws", "   12\t\n34", "%d %d");
	chk_ii("format ws", "12 34", "%d%d");
	chk_ii("literal mismatch", "12/34", "%d/%d");
	chk_ii("literal mismatch 2", "12;34", "%d/%d");
	chk_i("empty", "", "%d");
	chk_i("only ws", "   ", "%d");
	chk_i("no digits", "abc", "%d");
	chk_i("plus only", "+", "%d");
	chk_i("INT_MAX", "2147483647", "%d");
	chk_i("INT_MIN", "-2147483648", "%d");
	chk_i("overflow", "2147483648", "%d");
	chk_i("negative overflow", "-2147483649", "%d");
	chk_i("huge overflow", "999999999999999999999999", "%d");
	chk_i("width 3", "12345", "%3d");
	chk_i("width 1 sign", "-12345", "%2d");
	chk_i("suppress", "12 34", "%*d %d");
	chk_i("suppress all", "12", "%*d");
	chk_i("hex via i", "0x1f", "%i");
	chk_i("octal via i", "077", "%i");
	chk_i("binary-ish 08", "08", "%i");
	chk_i("hex 0x only", "0x", "%i");
	chk_i("leading zero 0x", "0x", "%i");
	chk_i("d stops x", "12x", "%d");
	chk_i("d stops hex", "0x12", "%d");
	chk_u("u negative", "-1", "%u");
	chk_u("o", "777", "%o");
	chk_u("o 8 stops", "08", "%o");
	chk_u("x", "dead", "%x");
	chk_u("x 0x", "0xdead", "%x");
	chk_u("X", "DEAD", "%X");
	chk_u("x sign", "-1", "%x");
	chk_i("percent literal", "50%", "%d%%");
	chk_i("percent mismatch", "50x", "%d%%");
	chk_l("ld", "9223372036854775807", "%ld");
	chk_l("ld overflow", "9223372036854775808", "%ld");
	chk_l("ld min", "-9223372036854775808", "%ld");
	chk_ll("lld", "9223372036854775807", "%lld");
	chk_ll("lld overflow", "99999999999999999999", "%lld");
	chk_u("u", "4294967295", "%u");
	chk_u("u overflow", "4294967296", "%u");
	chk_zu("zu", "18446744073709551615", "%zu");
	chk_zu("zu overflow", "18446744073709551616", "%zu");
	chk_ji("jd", "9223372036854775807", "%jd");
	chk_ji("jd overflow", "9223372036854775808", "%jd");
	chk_hh("hh", "300", "%hhd");
	chk_h("h", "70000", "%hd");
}

static void run_str_cases(void)
{
	chk_ss("two words", "hello world", "%s %s");
	chk_ss("width", "abcdef", "%3s %3s");
	chk_ss("stops ws", "ab\tcd", "%s %s");
	chk_s("empty", "", "%s");
	chk_s("only ws", " \t\n", "%s");
	chk_s("scanset lower", "abcDEF", "%[a-z]");
	chk_s("scanset negated", "abc,DEF", "%[^,]");
	chk_s("scanset close bracket", "]ab", "%[]a]");
	chk_s("scanset caret", "a^b", "%[a^]");
	chk_s("scanset no match", "123", "%[a-z]");
	chk_s("scanset dash last", "a-b", "%[a-]");
	chk_s("c width", "abcdef", "%3c");
	chk_cc("two chars", "xy", "%c%c");
	chk_cc("char then space", "x y", "%c %c");
	chk_cc("char then literal", "x:y", "%c:%c");
	chk_cc("char matching fail", "x", "%c%c");
	chk_ss("percent n mixed", "ab12", "%2s%2s");
	chk_in("int n", "12345", "%d%n");
	chk_in("int n after ws", "   42", "%d%n");
	chk_in("n only", "abc", "%n");
	chk_in("n after failure", "x", "%d%n");
}

static void run_float_cases(void)
{
	chk_d("f", "1.5", "%lf");
	chk_d("f exp", "1.5e3", "%lf");
	chk_d("f exp neg", "-1.5E-3", "%lf");
	chk_d("f hex", "0x1.8p1", "%la");
	chk_d("f inf", "inf", "%lf");
	chk_d("f infinity", "infinity", "%lf");
	chk_d("f nan", "nan", "%lf");
	chk_d("f nan payload", "nan(123)", "%lf");
	chk_d("f bad", "abc", "%lf");
	chk_d("f dot", ".", "%lf");
	chk_d("f dot digits", ".5", "%lf");
	chk_d("f trailing", "1.5xyz", "%lf");
	chk_d("f huge", "1e400", "%lf");
	chk_d("f tiny", "1e-400", "%lf");
	chk_d("f width", "123456789", "%5lf");
	chk_d("f g", "0.001", "%lg");
	chk_d("f e", "1e2", "%le");
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	g_record = argc > 1 && strcmp(argv[1], "--record") == 0;
	g_shim = dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") != NULL;

	run_int_cases();
	run_str_cases();
	run_float_cases();

	if (g_record)
		return 0;
	if (!g_shim)
		return 0;
	printf("diff_scanf: %u cases, %u failed, %u waived\n", g_case, g_fail,
	       g_xfail);
	return g_fail ? 1 : 0;
}
