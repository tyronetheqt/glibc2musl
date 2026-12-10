/*
 * Differential argp ABI check.
 *
 * The parser records every callback key it receives (INIT, option keys,
 * ARG, NO_ARGS, END, SUCCESS) and the parse result, with ARGP_NO_EXIT and
 * ARGP_NO_ERRS so failures are values instead of process exits.  The
 * expected transcript was recorded from glibc 2.41 on x86-64.
 *
 * Run with --record to print the transcript.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <argp.h>
#include <dlfcn.h>
#include <errno.h>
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
	"key=INIT",
	"key=v arg=(null) verbose=1",
	"key=f arg=x",
	"key=ARG arg=arg1 next=5",
	"key=ARG arg=arg2 next=6",
	"key=END next=6",
	"key=SUCCESS next=6",
	"key=FINI",
	"result basic: ret=0 errno=0 index=6 verbose=1 level=0 file=x argv1=-v",
	"key=INIT",
	"key=v arg=(null) verbose=1",
	"key=f arg=x",
	"key=l arg=(null) level=-1",
	"key=ARG arg=5 next=5",
	"key=END next=5",
	"key=SUCCESS next=5",
	"key=FINI",
	"result long: ret=0 errno=0 index=5 verbose=1 level=-1 file=x argv1=--verbose",
	"key=INIT",
	"key=l arg=(null) level=-1",
	"key=NO_ARGS",
	"key=END next=2",
	"key=SUCCESS next=2",
	"key=FINI",
	"result optional none: ret=0 errno=0 index=2 verbose=0 level=-1 file=(null) argv1=--level",
	"key=INIT",
	"key=l arg=7 level=7",
	"key=NO_ARGS",
	"key=END next=2",
	"key=SUCCESS next=2",
	"key=FINI",
	"result optional eq: ret=0 errno=0 index=2 verbose=0 level=7 file=(null) argv1=--level=7",
	"key=INIT",
	"key=v arg=(null) verbose=1",
	"key=NO_ARGS",
	"key=END next=2",
	"key=SUCCESS next=2",
	"key=FINI",
	"result abbrev: ret=0 errno=0 index=2 verbose=1 level=0 file=(null) argv1=--ver",
	"key=INIT",
	"key=ERROR next=2",
	"key=FINI",
	"result unknown long: ret=22 errno=0 index=-1 verbose=0 level=0 file=(null) argv1=--nope",
	"key=INIT",
	"key=ERROR next=2",
	"key=FINI",
	"result unknown short: ret=22 errno=0 index=-1 verbose=0 level=0 file=(null) argv1=-x",
	"key=INIT",
	"key=ERROR next=2",
	"key=FINI",
	"result missing arg: ret=22 errno=0 index=-1 verbose=0 level=0 file=(null) argv1=-f",
	"key=INIT",
	"key=v arg=(null) verbose=1",
	"key=ARG arg=-f next=4",
	"key=END next=4",
	"key=SUCCESS next=4",
	"key=FINI",
	"result dashdash: ret=0 errno=0 index=4 verbose=1 level=0 file=(null) argv1=-v",
	"key=INIT",
	"key=v arg=(null) verbose=1",
	"key=v arg=(null) verbose=2",
	"key=l arg=5 level=5",
	"key=NO_ARGS",
	"key=END next=2",
	"key=SUCCESS next=2",
	"key=FINI",
	"result cluster: ret=0 errno=0 index=2 verbose=2 level=5 file=(null) argv1=-vvl5",
	"key=INIT",
	"key=v arg=(null) verbose=1",
	"key=ARG arg=a next=3",
	"key=ARG arg=b next=4",
	"key=END next=4",
	"key=SUCCESS next=4",
	"key=FINI",
	"result permute: ret=0 errno=0 index=4 verbose=1 level=0 file=(null) argv1=-v",
	"key=INIT",
	"key=ARG arg=a next=2",
	"key=v arg=(null) verbose=1",
	"key=ARG arg=b next=4",
	"key=END next=4",
	"key=SUCCESS next=4",
	"key=FINI",
	"result in order: ret=0 errno=0 index=4 verbose=1 level=0 file=(null) argv1=a",
	"key=INIT",
	"key=SUCCESS next=1",
	"key=FINI",
	"result no args: ret=0 errno=0 index=1 verbose=0 level=0 file=(null) argv1=a",
	"key=INIT",
	"key=NO_ARGS",
	"key=END next=1",
	"key=SUCCESS next=1",
	"key=FINI",
	"result empty: ret=0 errno=0 index=1 verbose=0 level=0 file=(null) argv1=(null)",
	"key=INIT",
	"key=ARG arg=fail next=2",
	"key=ERROR next=2",
	"key=FINI",
	"result parser error: ret=2 errno=0 index=-1 verbose=0 level=0 file=(null) argv1=fail",
	"key=INIT",
	"key=NO_ARGS",
	"key=END next=2",
	"key=SUCCESS next=2",
	"key=FINI",
	"result question: ret=0 errno=0 index=2 verbose=0 level=0 file=(null) argv1=-?",
	"key=INIT",
	"key=H",
	"key=n",
	"key=NO_ARGS",
	"key=END next=3",
	"key=SUCCESS next=3",
	"key=FINI",
	"result hidden: ret=0 errno=0 index=3 verbose=0 level=0 file=(null) argv1=--hidden",
	"key=INIT",
	"key=ARG arg=p next=2",
	"key=ARG arg=one next=3",
	"key=ARG arg=two next=4",
	"key=ARG arg=three next=5",
	"key=END next=5",
	"key=SUCCESS next=5",
	"key=FINI",
	"result parse argv0: ret=0 errno=0 index=5 verbose=0 level=0 file=(null) argv1=one",
/* END EXPECTED */
};

static const struct waiver g_waivers[] = {
/* BEGIN WAIVERS */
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

static int g_verbose;
static int g_level;
static const char *g_file;
static int g_fail_arg;

static struct argp_option g_options[] = {
	{ "verbose", 'v', 0, 0, "Verbose output", 0 },
	{ "file", 'f', "FILE", 0, "Output file", 0 },
	{ "level", 'l', "N", OPTION_ARG_OPTIONAL, "Level", 0 },
	{ "hidden", 'H', 0, OPTION_HIDDEN, "Hidden", 0 },
	{ "doc", 'D', 0, OPTION_DOC, "Documentation entry", 0 },
	{ "nousage", 'n', 0, OPTION_NO_USAGE, "Not in usage", 0 },
	{ 0 }
};

static error_t parse_opt(int key, char *arg, struct argp_state *state)
{
	switch (key) {
	case 'v':
		g_verbose++;
		emit("key=v arg=%s verbose=%d", arg ? arg : "(null)",
		     g_verbose);
		break;
	case 'f':
		g_file = arg;
		emit("key=f arg=%s", arg ? arg : "(null)");
		break;
	case 'l':
		g_level = arg ? atoi(arg) : -1;
		emit("key=l arg=%s level=%d", arg ? arg : "(null)",
		     g_level);
		break;
	case 'H':
		emit("key=H");
		break;
	case 'n':
		emit("key=n");
		break;
	case ARGP_KEY_ARG:
		emit("key=ARG arg=%s next=%d", arg, state->next);
		if (g_fail_arg && strcmp(arg, "fail") == 0)
			return ENOENT;
		break;
	case ARGP_KEY_ARGS:
		emit("key=ARGS arg=%s next=%d", arg, state->next);
		break;
	case ARGP_KEY_INIT:
		emit("key=INIT");
		break;
	case ARGP_KEY_NO_ARGS:
		emit("key=NO_ARGS");
		break;
	case ARGP_KEY_END:
		emit("key=END next=%d", state->next);
		break;
	case ARGP_KEY_SUCCESS:
		emit("key=SUCCESS next=%d", state->next);
		break;
	case ARGP_KEY_FINI:
		emit("key=FINI");
		break;
	case ARGP_KEY_ERROR:
		emit("key=ERROR next=%d", state->next);
		break;
	default:
		emit("key=UNKNOWN(%d) arg=%s", key, arg ? arg : "(null)");
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static struct argp g_argp = { g_options, parse_opt, "[FILE...]",
			      "Differential argp test." };

static void scenario(const char *label, int argc, char *argv[],
		     unsigned flags)
{
	int index = -1;
	int ret, err;

	g_verbose = g_level = 0;
	g_file = NULL;
	g_fail_arg = 1;
	errno = 0;
	ret = argp_parse(&g_argp, argc, argv, flags | ARGP_NO_EXIT |
				 ARGP_NO_ERRS, &index, NULL);
	err = errno;
	emit("result %s: ret=%d errno=%d index=%d verbose=%d level=%d "
	     "file=%s argv1=%s", label, ret, err, index, g_verbose, g_level,
	     g_file ? g_file : "(null)",
	     argc > 1 && argv[1] ? argv[1] : "(null)");
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	g_record = argc > 1 && strcmp(argv[1], "--record") == 0;
	g_shim = dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") != NULL;

	{
		char *av[] = { "p", "-v", "-f", "x", "arg1", "arg2", NULL };

		scenario("basic", 6, av, 0);
	}
	{
		char *av[] = { "p", "--verbose", "--file=x", "--level", "5",
			       NULL };

		scenario("long", 5, av, 0);
	}
	{
		char *av[] = { "p", "--level", NULL };

		scenario("optional none", 2, av, 0);
	}
	{
		char *av[] = { "p", "--level=7", NULL };

		scenario("optional eq", 2, av, 0);
	}
	{
		char *av[] = { "p", "--ver", NULL };

		scenario("abbrev", 2, av, 0);
	}
	{
		char *av[] = { "p", "--nope", NULL };

		scenario("unknown long", 2, av, 0);
	}
	{
		char *av[] = { "p", "-x", NULL };

		scenario("unknown short", 2, av, 0);
	}
	{
		char *av[] = { "p", "-f", NULL };

		scenario("missing arg", 2, av, 0);
	}
	{
		char *av[] = { "p", "-v", "--", "-f", NULL };

		scenario("dashdash", 4, av, 0);
	}
	{
		char *av[] = { "p", "-vvl5", NULL };

		scenario("cluster", 2, av, 0);
	}
	{
		char *av[] = { "p", "a", "-v", "b", NULL };

		scenario("permute", 4, av, 0);
	}
	{
		char *av[] = { "p", "a", "-v", "b", NULL };

		scenario("in order", 4, av, ARGP_IN_ORDER);
	}
	{
		char *av[] = { "p", "a", "-v", "b", NULL };

		scenario("no args", 4, av, ARGP_NO_ARGS);
	}
	{
		char *av[] = { "p", NULL };

		scenario("empty", 1, av, 0);
	}
	{
		char *av[] = { "p", "fail", NULL };

		scenario("parser error", 2, av, 0);
	}
	{
		char *av[] = { "p", "-?", NULL };

		scenario("question", 2, av, 0);
	}
	{
		char *av[] = { "p", "--hidden", "--nousage", NULL };

		scenario("hidden", 3, av, 0);
	}
	{
		char *av[] = { "p", "one", "two", "three", NULL };

		scenario("parse argv0", 4, av, ARGP_PARSE_ARGV0);
	}

	if (g_record)
		return 0;
	if (!g_shim)
		return 0;
	printf("diff_argp: %u cases, %u failed, %u waived\n", g_case, g_fail,
	       g_xfail);
	return g_fail ? 1 : 0;
}
