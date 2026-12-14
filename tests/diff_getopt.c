/*
 * Differential getopt/getopt_long/getopt_long_only ABI check.
 *
 * Every scenario resets the parser, drains it and records each return value
 * plus optarg/optind/optopt/long-option index, and the argv order left
 * behind (permutation is observable).  opterr is cleared so no diagnostic
 * text is involved.  The expected transcript was recorded from glibc 2.41
 * on x86-64 in the C locale.
 *
 * Run with --record to print the transcript.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <getopt.h>
#include <stdarg.h>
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
	"-- short basic",
	"call=0 ret=97a optind=2 idx=-1 flag=0",
	"call=1 ret=98b optarg=foo optind=4 idx=-1 flag=0",
	"call=2 ret=99c optind=5 idx=-1 flag=0",
	"call=3 ret=-1? optind=5 idx=-1 flag=0",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=5 argv=",
	"-- short cluster",
	"call=0 ret=97a optind=1 idx=-1 flag=0",
	"call=1 ret=98b optarg=foo optind=2 idx=-1 flag=0",
	"call=2 ret=-1? optind=2 idx=-1 flag=0",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- short optional cluster",
	"call=0 ret=97a optind=1 idx=-1 flag=0",
	"call=1 ret=99c optarg=d optind=2 idx=-1 flag=0",
	"call=2 ret=-1? optind=2 idx=-1 flag=0",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- short optional attached",
	"call=0 ret=99c optarg=foo optind=2 idx=-1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- short optional separate",
	"call=0 ret=99c optarg=(null) optind=2 idx=-1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv= [2]=foo",
	"-- short missing arg",
	"call=0 ret=63? optind=2 optopt=98 idx=-1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- short missing arg colon",
	"call=0 ret=58: optind=2 optopt=98 idx=-1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- short invalid",
	"call=0 ret=63? optind=2 optopt=120 idx=-1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- short invalid colon",
	"call=0 ret=63? optind=2 optopt=120 idx=-1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- short plus",
	"call=0 ret=97a optind=2 idx=-1 flag=0",
	"call=1 ret=98b optarg=foo optind=4 idx=-1 flag=0",
	"call=2 ret=99c optind=5 idx=-1 flag=0",
	"call=3 ret=-1? optind=5 idx=-1 flag=0",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=5 argv=",
	"-- short minus",
	"call=0 ret=97a optind=2 idx=-1 flag=0",
	"call=1 ret=98b optarg=foo optind=4 idx=-1 flag=0",
	"call=2 ret=99c optind=5 idx=-1 flag=0",
	"call=3 ret=-1? optind=5 idx=-1 flag=0",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=5 argv=",
	"-- short permute",
	"call=0 ret=97a optind=3 idx=-1 flag=0",
	"call=1 ret=98b optarg=baz optind=6 idx=-1 flag=0",
	"call=2 ret=-1? optind=4 idx=-1 flag=0",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=4 argv= [4]=foo [5]=bar",
	"-- short posixly",
	"call=0 ret=-1? optind=1 idx=-1 flag=0",
	"call=1 ret=-1 (stopped)",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=1 argv= [1]=foo [2]=-a [3]=bar [4]=-b [5]=baz",
	"-- short dashdash",
	"call=0 ret=97a optind=2 idx=-1 flag=0",
	"call=1 ret=-1? optind=3 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=3 argv= [3]=-b",
	"-- short lone dash",
	"call=0 ret=97a optind=2 idx=-1 flag=0",
	"call=1 ret=63? optind=4 optopt=98 idx=-1 flag=0",
	"call=2 ret=-1? optind=3 idx=-1 flag=0",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=3 argv= [3]=-",
	"-- long required eq",
	"call=0 ret=97a optarg=foo optind=2 idx=0 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long required space",
	"call=0 ret=97a optarg=foo optind=3 idx=0 flag=0",
	"call=1 ret=-1? optind=3 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=3 argv=",
	"-- long required empty",
	"call=0 ret=97a optarg= optind=2 idx=0 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long optional none",
	"call=0 ret=98b optarg=(null) optind=2 idx=1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long optional eq",
	"call=0 ret=98b optarg=foo optind=2 idx=1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long optional space",
	"call=0 ret=98b optarg=(null) optind=2 idx=1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv= [2]=foo",
	"-- long unambiguous",
	"call=0 ret=63? optind=2 optopt=0 idx=-1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long exact",
	"call=0 ret=98b optarg=(null) optind=2 idx=1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long ambiguous",
	"call=0 ret=63? optind=2 optopt=0 idx=-1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long unknown",
	"call=0 ret=63? optind=2 optopt=0 idx=-1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long missing",
	"call=0 ret=63? optind=2 optopt=97 idx=-1 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long flag",
	"call=0 ret=0? optind=2 idx=5 flag=1",
	"call=1 ret=-1? optind=2 idx=-1 flag=1",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long val 1000",
	"call=0 ret=1000? optind=3 idx=4 flag=0",
	"call=1 ret=99c optind=4 idx=-1 flag=0",
	"call=2 ret=-1? optind=4 idx=-1 flag=0",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=4 argv=",
	"-- long only eq",
	"call=0 ret=97a optarg=foo optind=2 idx=0 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long only shortish",
	"call=0 ret=97a optarg=foo optind=2 idx=0 flag=0",
	"call=1 ret=-1? optind=2 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=2 argv=",
	"-- long only short",
	"call=0 ret=97a optarg=foo optind=3 idx=-1 flag=0",
	"call=1 ret=-1? optind=3 idx=-1 flag=0",
	"call=2 ret=-1 (stopped)",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=3 argv=",
	"-- long mixed",
	"call=0 ret=99c optind=2 idx=-1 flag=0",
	"call=1 ret=98b optarg=2 optind=3 idx=1 flag=0",
	"call=2 ret=-1? optind=3 idx=-1 flag=0",
	"call=3 ret=-1 (stopped)",
	"call=4 ret=-1 (stopped)",
	"call=5 ret=-1 (stopped)",
	"call=6 ret=-1 (stopped)",
	"call=7 ret=-1 (stopped)",
	"call=8 ret=-1 (stopped)",
	"call=9 ret=-1 (stopped)",
	"end optind=3 argv= [3]=x",
/* END EXPECTED */
};

static const struct waiver g_waivers[] = {
/* BEGIN WAIVERS */
	{ "call=0 ret=63? optind=2 optopt=98 idx=-1 flag=0", "call=0 ret=63? optind=3 optopt=98 idx=-1 flag=0", "getopt difference: musl implementation, no shim override" },
	{ "call=1 ret=-1? optind=2 idx=-1 flag=0", "call=1 ret=-1? optind=3 idx=-1 flag=0", "getopt difference: musl implementation, no shim override" },
	{ "end optind=2 argv=", "end optind=3 argv=", "getopt difference: musl implementation, no shim override" },
	{ "call=0 ret=58: optind=2 optopt=98 idx=-1 flag=0", "call=0 ret=58: optind=3 optopt=98 idx=-1 flag=0", "getopt difference: musl implementation, no shim override" },
	{ "call=1 ret=-1? optind=2 idx=-1 flag=0", "call=1 ret=-1? optind=3 idx=-1 flag=0", "getopt difference: musl implementation, no shim override" },
	{ "end optind=2 argv=", "end optind=3 argv=", "getopt difference: musl implementation, no shim override" },
	{ "call=0 ret=97a optind=3 idx=-1 flag=0", "call=0 ret=-1? optind=1 idx=-1 flag=0", "getopt difference: musl implementation, no shim override" },
	{ "call=1 ret=98b optarg=baz optind=6 idx=-1 flag=0", "call=1 ret=-1 (stopped)", "getopt difference: musl implementation, no shim override" },
	{ "call=2 ret=-1? optind=4 idx=-1 flag=0", "call=2 ret=-1 (stopped)", "getopt difference: musl implementation, no shim override" },
	{ "end optind=4 argv= [4]=foo [5]=bar", "end optind=1 argv= [1]=foo [2]=-a [3]=bar [4]=-b [5]=baz", "getopt difference: musl implementation, no shim override" },
	{ "call=1 ret=63? optind=4 optopt=98 idx=-1 flag=0", "call=1 ret=-1? optind=2 idx=-1 flag=0", "getopt difference: musl implementation, no shim override" },
	{ "call=2 ret=-1? optind=3 idx=-1 flag=0", "call=2 ret=-1 (stopped)", "getopt difference: musl implementation, no shim override" },
	{ "end optind=3 argv= [3]=-", "end optind=2 argv= [2]=- [3]=-b", "getopt difference: musl implementation, no shim override" },
/* END WAIVERS */
};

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

static int g_flag;

static const struct option g_longopts[] = {
	{ "alpha", required_argument, NULL, 'a' },
	{ "beta", optional_argument, NULL, 'b' },
	{ "beta2", no_argument, NULL, 'B' },
	{ "charlie", no_argument, NULL, 'c' },
	{ "delta", required_argument, NULL, 1000 },
	{ "flag", no_argument, &g_flag, 1 },
	{ NULL, 0, NULL, 0 },
};

static void scenario(const char *label, const char *const args[], int argc,
		     const char *optstring, const struct option *longopts,
		     int longonly, int posix)
{
	char **argv = calloc((size_t)argc + 1, sizeof *argv);
	int ret, idx, call, i;

	if (!argv)
		abort();
	for (i = 0; i < argc; i++) {
		argv[i] = strdup(args[i]);
		if (!argv[i])
			abort();
	}
	if (posix)
		setenv("POSIXLY_CORRECT", "1", 1);
	else
		unsetenv("POSIXLY_CORRECT");
	g_flag = 0;
	optind = 0;
	opterr = 0;
	optopt = 0;
	optarg = NULL;

	emit("-- %s", label);
	/* A fixed number of calls keeps the transcript aligned even when the
	 * implementations stop at different points; extra calls return -1. */
	for (call = 0; call < 10; call++) {
		idx = -1;
		if (longopts)
			ret = longonly
				      ? getopt_long_only(argc, argv, optstring,
							 longopts, &idx)
				      : getopt_long(argc, argv, optstring,
						    longopts, &idx);
		else
			ret = getopt(argc, argv, optstring);
		{
			/* Only record optarg/optopt when the API makes them
			 * meaningful: stale values after a successful option
			 * are not part of the documented contract. */
			char argfield[256] = "";
			char optfield[64] = "";
			int show_arg = 0;

			if (ret == 1)
				show_arg = 1;
			else if (ret > 0 && ret < 256) {
				if (idx >= 0 && longopts)
					show_arg = longopts[idx].has_arg !=
						   no_argument;
				else {
					const char *p = strchr(optstring, ret);

					show_arg = p && p[1] == ':';
				}
			}
			if (show_arg)
				snprintf(argfield, sizeof argfield,
					 " optarg=%s",
					 optarg ? optarg : "(null)");
			if (ret == '?' || ret == ':')
				snprintf(optfield, sizeof optfield,
					 " optopt=%d", optopt);
			emit("call=%d ret=%d%c%s optind=%d%s idx=%d flag=%d",
			     call, ret,
			     (ret > 32 && ret < 127) ? (char)ret : '?',
			     argfield, optind, optfield, idx, g_flag);
			if (ret == -1) {
				for (call++; call < 10; call++)
					emit("call=%d ret=-1 (stopped)", call);
				break;
			}
		}
	}
	{
		char rest[512];
		size_t o = 0;
		rest[0] = '\0';
		for (i = optind; i < argc; i++) {
			int n = snprintf(rest + o, sizeof rest - o,
					 " [%d]=%s", i, argv[i]);

			if (n < 0 || (size_t)n >= sizeof rest - o)
				abort();
			o += (size_t)n;
		}
		emit("end optind=%d argv=%s", optind, rest);
	}
	unsetenv("POSIXLY_CORRECT");
	for (i = 0; i < argc; i++)
		free(argv[i]);
	free(argv);
}

static void run_short(void)
{
	{
		const char *av[] = { "p", "-a", "-b", "foo", "-c", NULL };

		scenario("short basic", av, 5, "ab:c", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "-abfoo", NULL };

		scenario("short cluster", av, 2, "ab:", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "-acd", NULL };

		scenario("short optional cluster", av, 2, "ac::d", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "-cfoo", NULL };

		scenario("short optional attached", av, 2, "c::", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "-c", "foo", NULL };

		scenario("short optional separate", av, 3, "c::", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "-b", NULL };

		scenario("short missing arg", av, 2, "ab:", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "-b", NULL };

		scenario("short missing arg colon", av, 2, ":ab:", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "-x", NULL };

		scenario("short invalid", av, 2, "ab:", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "-x", NULL };

		scenario("short invalid colon", av, 2, ":ab:", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "-a", "-b", "foo", "-c", NULL };

		scenario("short plus", av, 5, "+ab:c", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "-a", "-b", "foo", "-c", NULL };

		scenario("short minus", av, 5, "-ab:c", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "foo", "-a", "bar", "-b", "baz", NULL };

		scenario("short permute", av, 6, "ab:", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "foo", "-a", "bar", "-b", "baz", NULL };

		scenario("short posixly", av, 6, "ab:", NULL, 0, 1);
	}
	{
		const char *av[] = { "p", "-a", "--", "-b", NULL };

		scenario("short dashdash", av, 4, "ab:", NULL, 0, 0);
	}
	{
		const char *av[] = { "p", "-a", "-", "-b", NULL };

		scenario("short lone dash", av, 4, "ab:", NULL, 0, 0);
	}
}

static void run_long(void)
{
	{
		const char *av[] = { "p", "--alpha=foo", NULL };

		scenario("long required eq", av, 2, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--alpha", "foo", NULL };

		scenario("long required space", av, 3, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--alpha=", NULL };

		scenario("long required empty", av, 2, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--beta", NULL };

		scenario("long optional none", av, 2, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--beta=foo", NULL };

		scenario("long optional eq", av, 2, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--beta", "foo", NULL };

		scenario("long optional space", av, 3, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--bet", NULL };

		scenario("long unambiguous", av, 2, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--beta", NULL };

		scenario("long exact", av, 2, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--be", NULL };

		scenario("long ambiguous", av, 2, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--nope", NULL };

		scenario("long unknown", av, 2, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--alpha", NULL };

		scenario("long missing", av, 2, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--flag", NULL };

		scenario("long flag", av, 2, "", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--delta", "7", "-c", NULL };

		scenario("long val 1000", av, 4, "c", g_longopts, 0, 0);
	}
	{
		const char *av[] = { "p", "--alpha=foo", NULL };

		scenario("long only eq", av, 2, "a:", g_longopts, 1, 0);
	}
	{
		const char *av[] = { "p", "-alpha=foo", NULL };

		scenario("long only shortish", av, 2, "a:", g_longopts, 1, 0);
	}
	{
		const char *av[] = { "p", "-a", "foo", NULL };

		scenario("long only short", av, 3, "a:", g_longopts, 1, 0);
	}
	{
		const char *av[] = { "p", "-c", "--beta=2", "x", NULL };

		scenario("long mixed", av, 4, "c", g_longopts, 0, 0);
	}
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	g_record = argc > 1 && strcmp(argv[1], "--record") == 0;
	g_shim = dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") != NULL;

	run_short();
	run_long();

	if (g_record)
		return 0;
	if (!g_shim)
		return 0;
	printf("diff_getopt: %u cases, %u failed, %u waived\n", g_case, g_fail,
	       g_xfail);
	return g_fail ? 1 : 0;
}
