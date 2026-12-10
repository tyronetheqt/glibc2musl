/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <argp.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int verbose;
static char *output;

static struct argp_option options[] = {
	{ "verbose", 'v', 0, 0, "Verbose output", 0 },
	{ "output", 'o', "FILE", 0, "Output file", 0 },
	{ 0 }
};

static error_t parse_opt(int key, char *arg, struct argp_state *state)
{
	(void)state;
	switch (key) {
	case 'v':
		verbose++;
		break;
	case 'o':
		output = arg;
		break;
	case ARGP_KEY_ARG:
		break;
	default:
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static struct argp argp = { options, parse_opt, "[FILE...]", "Test argp parser." };

/* Total virtual size in pages; leaked mappings keep it elevated. */
static unsigned long vm_pages(void)
{
	FILE *f = fopen("/proc/self/statm", "r");
	unsigned long pages = 0;

	if (!f)
		return 0;
	if (fscanf(f, "%lu", &pages) != 1)
		pages = 0;
	fclose(f);
	return pages;
}

#define DOC_LIMIT (8u << 20)

/* Return the input unchanged: the caller still owns the temporary copy. */
static char *keep_text(int key, const char *text, void *input)
{
	(void)key;
	(void)input;
	return (char *)text;
}

static int check_help_filter_ownership(void)
{
	struct argp a;
	FILE *sink;
	char *doc;
	unsigned long before, after;
	int i;

	doc = malloc(2 * DOC_LIMIT + 2);
	if (!doc)
		return 20;
	memset(doc, 'x', 2 * DOC_LIMIT + 1);
	doc[DOC_LIMIT] = '\v';
	doc[2 * DOC_LIMIT + 1] = '\0';
	memset(&a, 0, sizeof a);
	a.doc = doc;
	a.help_filter = keep_text;
	sink = fopen("/dev/null", "w");
	if (!sink) {
		free(doc);
		return 21;
	}

	argp_help(&a, sink, ARGP_HELP_PRE_DOC, "prog");
	before = vm_pages();
	for (i = 0; i < 8; i++)
		argp_help(&a, sink, ARGP_HELP_PRE_DOC, "prog");
	after = vm_pages();

	fclose(sink);
	free(doc);
	/* 8 leaked 8 MiB copies are 64 MiB; leaving one cached is fine. */
	if (after > before && after - before > (16u << 20) / 4096)
		return 22;
	return 0;
}

/* A NULL argp is allowed by the shim: help/state_help must not
 * dereference it. Real glibc crashes on NULL, so only assert this
 * when the shim is loaded. */
static int check_null_argp_help(void)
{
	FILE *sink;

	if (dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") == NULL)
		return 0;
	sink = fopen("/dev/null", "w");
	if (!sink)
		return 23;
	argp_help(NULL, sink, ARGP_HELP_PRE_DOC | ARGP_HELP_POST_DOC, "prog");
	argp_state_help(NULL, sink, ARGP_HELP_PRE_DOC);
	argp_state_help(NULL, sink, ARGP_HELP_POST_DOC);
	fclose(sink);
	return 0;
}

/* argc == 0 leaves no argv[0]; scanning must not read argv[1]. */
static int check_argc_zero(void)
{
	struct argp empty = { 0 };
	char *argv[1] = { NULL };

	if (argp_parse(&empty, 0, argv, ARGP_NO_EXIT | ARGP_NO_ERRS,
		       NULL, NULL) != 0)
		return 24;
	return 0;
}

static int argv0_calls, argv0_a, argv0_b;

static error_t argv0_parser(int key, char *arg, struct argp_state *state)
{
	(void)arg;
	(void)state;
	/* Break a re-parse loop instead of hanging the test. */
	if (++argv0_calls > 100)
		return EINVAL;
	switch (key) {
	case 'a':
		argv0_a++;
		return 0;
	case 'b':
		argv0_b++;
		return 0;
	default:
		return ARGP_ERR_UNKNOWN;
	}
}

/* With ARGP_PARSE_ARGV0, argv[0] is the option string; consuming the
 * "-ab" cluster must advance through 'a' then 'b', not restart at 'a'. */
static int check_argv0_cluster(void)
{
	static struct argp_option options[] = {
		{ "alpha", 'a', 0, 0, NULL, 0 },
		{ "beta", 'b', 0, 0, NULL, 0 },
		{ 0 }
	};
	struct argp a = { options, argv0_parser };
	char *argv[] = { "-ab", NULL };

	argv0_calls = argv0_a = argv0_b = 0;
	if (argp_parse(&a, 1, argv,
		       ARGP_NO_EXIT | ARGP_NO_ERRS | ARGP_PARSE_ARGV0,
		       NULL, NULL) != 0)
		return 25;
	if (argv0_a != 1 || argv0_b != 1)
		return 26;
	return 0;
}

int main(void)
{
	char *fake[] = { "prog", "-v", "--verbose", "-o", "out.txt", "file1", NULL };
	char *none[] = { "prog", NULL };
	struct argp empty = { 0 };
	int fakec = 6;
	int parsed_verbose;
	char *parsed_output;
	int rc;

	if (argp_parse(&argp, fakec, fake, 0, 0, 0) != 0) return 1;
	if (verbose != 2) return 2;
	if (!output || strcmp(output, "out.txt") != 0) return 3;
	parsed_verbose = verbose;
	parsed_output = output;

	/* A parser with no options or callback accepts an empty argument list. */
	if (argp_parse(&empty, 1, none, 0, 0, 0) != 0) return 4;

	verbose = 0;
	output = NULL;
	if (argp_parse(&argp, 1, none, 0, 0, 0) != 0) return 5;
	if (verbose != 0 || output != NULL) return 6;

	rc = check_help_filter_ownership();
	if (rc) return rc;
	rc = check_null_argp_help();
	if (rc) return rc;
	rc = check_argc_zero();
	if (rc) return rc;
	rc = check_argv0_cluster();
	if (rc) return rc;

	printf("argp OK verbose=%d output=%s\n", parsed_verbose, parsed_output);
	return 0;
}
