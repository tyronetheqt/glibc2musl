/* SPDX-License-Identifier: LGPL-3.0-or-later */
#define _GNU_SOURCE
#include <argp.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int failures;

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
		failures++; \
	} \
} while (0)

static const struct argp_option options[] = {
	{ "alpha", 'a', 0, 0, 0, 0 },
	{ "beta", 'b', "VALUE", 0, 0, 0 },
	{ "mode-quick", 'm', 0, 0, 0, 0 },
	{ "mode-fast", 0, 0, OPTION_ALIAS, 0, 0 },
	{ "loader", 'l', "VALUE", 0, 0, 0 },
	{ "loaders", 'L', 0, 0, 0, 0 },
	{ "decline", 'd', 0, 0, 0, 0 },
	{ 0 }
};

struct observations {
	int alpha;
	int mode;
	int errors;
	const char *beta;
};

static error_t collect(int key, char *arg, struct argp_state *state)
{
	struct observations *seen = state->input;

	switch (key) {
	case 'a':
		seen->alpha++;
		return 0;
	case 'b':
		seen->beta = arg;
		return 0;
	case 'm':
		seen->mode++;
		return 0;
	case ARGP_KEY_ERROR:
		seen->errors++;
		return 0;
	default:
		return ARGP_ERR_UNKNOWN;
	}
}

static const struct argp parser = { .options = options, .parser = collect };

static void test_fallback(void)
{
	char *cluster[] = { "probe", "-abvalue", NULL };
	char *aliases[] = { "probe", "--mode-f", "--mode", NULL };
	struct observations seen = { 0 };
	int last = -1;

	/* In long-only mode an unrecognized long form can still be a short
	 * option cluster. Test ordinary mode separately for same-key aliases. */
	CHECK(argp_parse(&parser, 2, cluster, ARGP_LONG_ONLY | ARGP_NO_EXIT,
			 &last, &seen) == 0);
	CHECK(last == 2 && seen.alpha == 1 && seen.errors == 0);
	CHECK(seen.beta != NULL && strcmp(seen.beta, "value") == 0);

	CHECK(argp_parse(&parser, 3, aliases, ARGP_NO_EXIT, &last, &seen) == 0);
	CHECK(last == 3 && seen.mode == 2 && seen.errors == 0);
}

static void test_diagnostics(void)
{
	static const struct {
		char *word;
		const char *diagnostic;
		const char *extra;
	} cases[] = {
		{ "--load", "ambiguous", "'--loader' '--loaders'" },
		{ "--alpha=value", "doesn't allow an argument", "--alpha" },
		{ "--beta", "requires an argument", "--beta" },
		{ "-z", "invalid option", "'z'" },
		{ "-b", "requires an argument", "'b'" },
		{ "--decline", "Option should have been recognized", "--decline" },
		{ "-d", "Option should have been recognized", "-d" },
		{ "operand", "Too many arguments", "probe" },
	};
	size_t i;

	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		char *argv[] = { "probe", cases[i].word, NULL };
		char output[512];
		struct observations seen = { 0 };
		FILE *capture = tmpfile();
		int saved, rc;
		size_t n;

		if (capture == NULL) {
			CHECK(capture != NULL);
			return;
		}
		saved = dup(STDERR_FILENO);
		if (saved < 0 || dup2(fileno(capture), STDERR_FILENO) < 0) {
			perror("redirect stderr");
			failures++;
			if (saved >= 0)
				close(saved);
			fclose(capture);
			return;
		}
		rc = argp_parse(&parser, 2, argv, ARGP_NO_EXIT, NULL, &seen);
		fflush(stderr);
		if (dup2(saved, STDERR_FILENO) < 0) {
			close(saved);
			fclose(capture);
			failures++;
			return;
		}
		close(saved);
		rewind(capture);
		n = fread(output, 1, sizeof output - 1, capture);
		fclose(capture);
		output[n] = '\0';
		if (rc != EINVAL || seen.errors != 1 ||
		    strstr(output, cases[i].diagnostic) == NULL ||
		    strstr(output, cases[i].extra) == NULL) {
			fprintf(stderr, "%s: result %d, error callbacks %d, stderr: %s\n",
				cases[i].word, rc, seen.errors, output);
			failures++;
		}
	}
}

int main(void)
{
	alarm(4);
	test_fallback();
	test_diagnostics();
	return failures != 0;
}
