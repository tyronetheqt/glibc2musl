/*
 * glibc-linked checks for the argument-error paths of src/lib/argp.c:
 * ambiguous and unknown options, missing or forbidden option arguments,
 * ARGP_KEY_ARG/ARGS/NO_ARGS/END/ERROR/SUCCESS/FINI sequencing, "--" and
 * bare "-", ARGP_IN_ORDER, ARGP_NO_ARGS, ARGP_LONG_ONLY and POSIXLY_CORRECT
 * ordering, and the exit statuses of argp_usage/argp_error/argp_failure.
 *
 * Error-message cases run in a forked child so the expected exit() is
 * observed instead of ending the test; quiet cases run in-process with
 * ARGP_NO_ERRS | ARGP_NO_EXIT and inspect the return value.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <argp.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n",\
				__FILE__, __LINE__, #cond, errno,	\
				strerror(errno));			\
			failures++;					\
		}							\
	} while (0)

#define CHECK_EQ(what, got, want)					\
	do {								\
		long long g_ = (long long)(got), w_ = (long long)(want);	\
		if (g_ != w_) {						\
			fprintf(stderr,					\
				"FAIL %s:%d: %s: got %lld, want %lld\n",\
				__FILE__, __LINE__, what, g_, w_);	\
			failures++;					\
		}							\
	} while (0)

/* State recorded by the parsers. */
static int nargs_seen;
static const char *args_seen[8];
static int no_args_seen;
static int end_seen;
static int error_seen;
static int success_seen;
static int fini_seen;
static int args_callback_seen;
static char last_key;
static const char *last_arg;
static const char *b_arg;
static const char *g_arg;
/* Arguments are copied: argv is freed after each parse. */
static char arg_store[8][128];
static char b_store[128], g_store[128];

static void reset(void)
{
	nargs_seen = 0;
	no_args_seen = end_seen = error_seen = success_seen = fini_seen = 0;
	args_callback_seen = 0;
	last_key = 0;
	last_arg = b_arg = g_arg = NULL;
	memset(arg_store, 0, sizeof arg_store);
	memset(b_store, 0, sizeof b_store);
	memset(g_store, 0, sizeof g_store);
}

static struct argp_option opts[] = {
	{ "alpha", 'a', NULL, 0, "alpha option", 0 },
	{ "alpine", 'p', NULL, 0, "alpine option", 0 },
	{ "beta", 'b', "ARG", 0, "beta option", 0 },
	{ "gamma", 'g', "ARG", OPTION_ARG_OPTIONAL, "gamma option", 0 },
	{ "delta", 'd', NULL, 0, "delta in group 1", 1 },
	{ "doc", 0, NULL, OPTION_DOC, "documentation entry", 0 },
	{ 0 }
};

static error_t parser(int key, char *arg, struct argp_state *state)
{
	switch (key) {
	case 'a':
	case 'p':
	case 'd':
		last_key = (char)key;
		last_arg = arg;
		break;
	case 'b':
		last_key = (char)key;
		last_arg = b_arg = arg ? strncpy(b_store, arg,
						 sizeof b_store - 1) : NULL;
		break;
	case 'g':
		last_key = (char)key;
		last_arg = g_arg = arg ? strncpy(g_store, arg,
						 sizeof g_store - 1) : NULL;
		break;
	case ARGP_KEY_ARG:
		if (nargs_seen < 8) {
			strncpy(arg_store[nargs_seen], arg,
				sizeof arg_store[0] - 1);
			args_seen[nargs_seen] = arg_store[nargs_seen];
			nargs_seen++;
		}
		return 0;
	case ARGP_KEY_ARGS:
		args_callback_seen++;
		return 0;
	case ARGP_KEY_NO_ARGS:
		no_args_seen++;
		break;
	case ARGP_KEY_END:
		end_seen++;
		break;
	case ARGP_KEY_ERROR:
		error_seen++;
		break;
	case ARGP_KEY_SUCCESS:
		success_seen++;
		break;
	case ARGP_KEY_FINI:
		fini_seen++;
		break;
	case ARGP_KEY_INIT:
		break;
	default:
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static struct argp argp = { opts, parser, "[ARG...]", "argp error test" };

/*
 * Parse a mutable copy of ARGS with FLAGS.  Returns the argp_parse result,
 * the final arg_index and the permuted vector (caller frees *out_argv).
 */
static int parse_args(const struct argp *ap, unsigned flags, int argc,
		      const char *const *args, int *end_index,
		      char ***out_argv)
{
	char **argv = calloc((size_t)argc + 1, sizeof *argv);
	int i, r;

	for (i = 0; i < argc; i++)
		argv[i] = strdup(args[i]);
	argv[argc] = NULL;
	if (end_index)
		*end_index = -1;
	r = argp_parse(ap, argc, argv, flags, end_index, NULL);
	if (out_argv)
		*out_argv = argv;
	else {
		for (i = 0; i < argc; i++)
			free(argv[i]);
		free(argv);
	}
	return r;
}

static void free_argv(char **argv, int argc)
{
	int i;

	for (i = 0; i < argc; i++)
		free(argv[i]);
	free(argv);
}

static int quiet(const struct argp *ap, unsigned flags, int argc,
		 const char *const *args, int *end_index)
{
	return parse_args(ap, flags | ARGP_NO_ERRS | ARGP_NO_EXIT, argc, args,
			  end_index, NULL);
}

/* Run the child body with stderr discarded; return the wait status. */
static int child_exit(void (*fn)(void))
{
	pid_t pid = fork();
	int status = -1;

	if (pid == 0) {
		int nullfd = open("/dev/null", O_WRONLY);

		if (nullfd >= 0) {
			dup2(nullfd, 1);
			dup2(nullfd, 2);
			close(nullfd);
		}
		fn();
		_exit(0);
	}
	CHECK(pid > 0);
	if (pid > 0)
		while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
			;
	return status;
}

static const struct argp *child_argp;
static char *child_argv[16];
static int child_argc;

static void child_parse(void)
{
	reset();
	argp_parse(child_argp, child_argc, child_argv, 0, NULL, NULL);
}

static int expect_exit(const struct argp *ap, const char *label, int want,
		       int argc, const char *const *args)
{
	int i, status, got = -1;

	for (i = 0; i < argc && i < 15; i++)
		child_argv[i] = strdup(args[i]);
	child_argv[argc] = NULL;
	child_argc = argc;
	child_argp = ap;
	status = child_exit(child_parse);
	for (i = 0; i < argc; i++)
		free(child_argv[i]);
	if (WIFEXITED(status))
		got = WEXITSTATUS(status);
	if (got != want) {
		fprintf(stderr, "FAIL %s: child exit %d, want %d\n",
			label, got, want);
		failures++;
	}
	return got;
}

/* Parser that triggers argp_error/argp_failure on demand. */
static error_t trigger_parser(int key, char *arg, struct argp_state *state)
{
	if (key == ARGP_KEY_ARG) {
		argp_error(state, "bad argument %s", arg);
		return 0;
	}
	if (key == 'f') {
		argp_failure(state, 7, 0, "cannot use %s", arg);
		return 0;
	}
	if (key == ARGP_KEY_INIT || key == ARGP_KEY_SUCCESS
	    || key == ARGP_KEY_END)
		return 0;
	return ARGP_ERR_UNKNOWN;
}

static struct argp_option trigger_opts[] = {
	{ "file", 'f', "ARG", 0, "trigger argp_failure", 0 },
	{ 0 }
};

static struct argp trigger_argp = {
	trigger_opts, trigger_parser, NULL, "trigger", NULL, NULL, NULL
};

/* A parser that only accepts ARGP_KEY_ARGS, to exercise that fallback. */
static error_t args_only_parser(int key, char *arg, struct argp_state *state)
{
	switch (key) {
	case ARGP_KEY_ARG:
		return ARGP_ERR_UNKNOWN;
	case ARGP_KEY_ARGS:
		args_callback_seen++;
		last_arg = state->argv[state->next];
		return 0;
	default:
		return ARGP_ERR_UNKNOWN;
	}
}

static struct argp args_only_argp = {
	NULL, args_only_parser, NULL, "args only", NULL, NULL, NULL
};

/* A parser that propagates its own error code. */
static error_t failing_parser(int key, char *arg, struct argp_state *state)
{
	(void)arg;
	switch (key) {
	case ARGP_KEY_ARG:
		return ENOENT;
	case ARGP_KEY_ERROR:
		error_seen++;
		return 0;
	case ARGP_KEY_SUCCESS:
		success_seen++;
		return 0;
	default:
		return ARGP_ERR_UNKNOWN;
	}
}

static struct argp failing_argp = {
	NULL, failing_parser, NULL, "failing", NULL, NULL, NULL
};

static void test_quiet_errors(void)
{
	static const char *const amb[] = { "prog", "--al" };
	static const char *const unknown_long[] = { "prog", "--nope" };
	static const char *const unknown_short[] = { "prog", "-z" };
	static const char *const missing_arg[] = { "prog", "-b" };
	static const char *const forbidden_arg[] = { "prog", "--alpha=x" };
	static const char *const bad_cluster[] = { "prog", "-az" };

	CHECK_EQ("ambiguous", quiet(&argp, 0, 2, amb, NULL), EINVAL);
	CHECK_EQ("unknown long", quiet(&argp, 0, 2, unknown_long, NULL),
		 EINVAL);
	CHECK_EQ("unknown short", quiet(&argp, 0, 2, unknown_short, NULL),
		 EINVAL);
	CHECK_EQ("missing arg", quiet(&argp, 0, 2, missing_arg, NULL), EINVAL);
	CHECK_EQ("forbidden arg", quiet(&argp, 0, 2, forbidden_arg, NULL),
		 EINVAL);
	CHECK_EQ("bad in cluster", quiet(&argp, 0, 2, bad_cluster, NULL),
		 EINVAL);

	/* The error callbacks run: KEY_ERROR and FINI, never KEY_SUCCESS. */
	reset();
	CHECK_EQ("error callbacks",
		 quiet(&argp, 0, 2, (const char *const[])
		       { "prog", "--nope" }, NULL), EINVAL);
	CHECK_EQ("error seen", error_seen, 1);
	CHECK_EQ("success not seen", success_seen, 0);
	CHECK_EQ("fini seen", fini_seen, 1);
}

static void test_exit_statuses(void)
{
	static const char *const usage[] = { "prog", "--usage" };
	static const char *const help[] = { "prog", "--help" };
	static const char *const bad[] = { "prog", "--nope" };
	static const char *const badarg[] = { "prog", "arg" };
	const char *with_file[3];
	int files[2];
	char fdarg[16];

	expect_exit(&argp, "--usage", 0, 2, usage);
	expect_exit(&argp, "--help", 0, 2, help);
	/* Parse errors exit with argp_err_exit_status (EX_USAGE = 64). */
	expect_exit(&argp, "unknown option", 64, 2, bad);
	/* argp_error also exits with EX_USAGE. */
	expect_exit(&trigger_argp, "argp_error", 64, 2, badarg);
	/* argp_failure exits with the requested status. */
	if (pipe(files) == 0) {
		snprintf(fdarg, sizeof fdarg, "%d", files[1]);
		with_file[0] = "prog";
		with_file[1] = "-f";
		with_file[2] = fdarg;
		expect_exit(&trigger_argp, "argp_failure", 7, 3, with_file);
		close(files[0]);
		close(files[1]);
	}
}

static void test_parse_success(void)
{
	static const char *const permute[] = {
		"prog", "one", "-a", "two", "-b", "x"
	};
	static const char *const in_order[] = {
		"prog", "-a", "one", "-b", "x"
	};
	static const char *const dashdash[] = { "prog", "--", "-a", "--beta" };
	static const char *const dash[] = { "prog", "-" };
	static const char *const noargs[] = { "prog", "-a", "extra" };
	static const char *const longform[] = {
		"prog", "--beta=x", "--gamma", "--gamma=y"
	};
	static const char *const shortform[] = { "prog", "-bx", "-gy", "-g" };
	static const char *const cluster[] = { "prog", "-abx" };
	static const char *const longonly[] = { "prog", "-alpha" };
	static const char *const empty[] = { "prog" };
	char **argv;
	int endi, i;

	/* Permutation: options after arguments still parse, and the
	   non-options are rotated behind the options in argv. */
	reset();
	CHECK_EQ("permute", quiet(&argp, 0, 6, permute, &endi), 0);
	CHECK_EQ("permute end", endi, 6);
	CHECK_EQ("permute args", nargs_seen, 2);
	CHECK(strcmp(args_seen[0], "one") == 0);
	CHECK(strcmp(args_seen[1], "two") == 0);
	CHECK(b_arg && strcmp(b_arg, "x") == 0);
	CHECK_EQ("permute success", success_seen, 1);
	CHECK_EQ("permute no noargs", no_args_seen, 0);

	/* Without permutation the vector keeps its order. */
	reset();
	argv = NULL;
	CHECK_EQ("in order", parse_args(&argp, ARGP_IN_ORDER | ARGP_NO_ERRS
					| ARGP_NO_EXIT, 5, in_order, &endi,
					&argv), 0);
	CHECK_EQ("in order end", endi, 5);
	CHECK_EQ("in order args", nargs_seen, 1);
	CHECK(b_arg && strcmp(b_arg, "x") == 0);
	CHECK(argv && strcmp(argv[1], "-a") == 0 && strcmp(argv[2], "one") == 0
	      && strcmp(argv[3], "-b") == 0 && strcmp(argv[4], "x") == 0);
	free_argv(argv, 5);

	/* "--" quotes everything after it; a bare "-" is an argument. */
	reset();
	CHECK_EQ("dashdash", quiet(&argp, 0, 4, dashdash, NULL), 0);
	CHECK_EQ("dashdash args", nargs_seen, 2);
	CHECK(strcmp(args_seen[0], "-a") == 0);
	CHECK(strcmp(args_seen[1], "--beta") == 0);
	reset();
	CHECK_EQ("bare dash", quiet(&argp, 0, 2, dash, NULL), 0);
	CHECK_EQ("bare dash args", nargs_seen, 1);
	CHECK(strcmp(args_seen[0], "-") == 0);

	/* ARGP_NO_ARGS turns a stray argument into a parse error. */
	reset();
	CHECK_EQ("NO_ARGS", quiet(&argp, ARGP_NO_ARGS, 3, noargs, NULL),
		 EINVAL);
	CHECK_EQ("NO_ARGS error", error_seen, 1);

	/* Long forms: "=", optional argument absent and present. */
	reset();
	CHECK_EQ("long forms", quiet(&argp, 0, 4, longform, NULL), 0);
	CHECK(b_arg && strcmp(b_arg, "x") == 0);
	CHECK(g_arg && strcmp(g_arg, "y") == 0);
	/* Short forms: attached argument, optional attached/absent. */
	reset();
	CHECK_EQ("short forms", quiet(&argp, 0, 4, shortform, NULL), 0);
	CHECK(b_arg && strcmp(b_arg, "x") == 0);
	CHECK(g_arg == NULL);
	/* "-abx": a then b with the attached argument x. */
	reset();
	CHECK_EQ("cluster", quiet(&argp, 0, 2, cluster, NULL), 0);
	CHECK_EQ("cluster b", last_key, 'b');
	CHECK(b_arg && strcmp(b_arg, "x") == 0);

	/* ARGP_LONG_ONLY: a single dash introduces a long option. */
	reset();
	CHECK_EQ("long only", quiet(&argp, ARGP_LONG_ONLY, 2, longonly,
				    NULL), 0);
	CHECK_EQ("long only key", last_key, 'a');

	/* Empty argument list: NO_ARGS then END. */
	reset();
	CHECK_EQ("empty", quiet(&argp, 0, 1, empty, NULL), 0);
	CHECK_EQ("empty noargs", no_args_seen, 1);
	CHECK_EQ("empty end", end_seen, 1);

	/* POSIXLY_CORRECT disables permutation but keeps parsing options. */
	CHECK(setenv("POSIXLY_CORRECT", "1", 1) == 0);
	{
		static const char *const posixly[] = {
			"prog", "one", "-a", "two"
		};

		argv = NULL;
		reset();
		CHECK_EQ("posixly", parse_args(&argp, ARGP_NO_ERRS
					       | ARGP_NO_EXIT, 4, posixly,
					       &endi, &argv), 0);
		/* POSIX mode stops option scanning at the first argument:
		   the rest of the vector is handed over verbatim. */
		CHECK_EQ("posixly args", nargs_seen, 3);
		CHECK(strcmp(args_seen[0], "one") == 0);
		CHECK(strcmp(args_seen[1], "-a") == 0);
		CHECK(strcmp(args_seen[2], "two") == 0);
		CHECK_EQ("posixly no opt after arg", last_key, 0);
		CHECK(argv && strcmp(argv[1], "one") == 0
		      && strcmp(argv[2], "-a") == 0);
		free_argv(argv, 4);
	}
	unsetenv("POSIXLY_CORRECT");

	/* ARGP_KEY_ARGS is offered when the ARG handler declines. */
	reset();
	CHECK_EQ("args fallback", quiet(&args_only_argp, 0, 3,
					(const char *const[])
					{ "prog", "a1", "a2" }, NULL), 0);
	CHECK_EQ("args fallback seen", args_callback_seen, 1);

	/* A parser's own error code is propagated and KEY_ERROR runs. */
	reset();
	CHECK_EQ("failing parser", quiet(&failing_argp, 0, 2,
					 (const char *const[])
					 { "prog", "arg" }, NULL), ENOENT);
	CHECK_EQ("failing error", error_seen, 1);
	CHECK_EQ("failing success", success_seen, 0);

	/* argv[0] participates with ARGP_PARSE_ARGV0 | ARGP_NO_ERRS. */
	{
		static const char *const argv0[] = { "first", "-a", "second" };
		char **av = NULL;

		reset();
		CHECK_EQ("parse argv0", parse_args(&argp, ARGP_PARSE_ARGV0
						  | ARGP_NO_ERRS
						  | ARGP_NO_EXIT, 3, argv0,
						  NULL, &av), 0);
		CHECK_EQ("parse argv0 args", nargs_seen, 2);
		CHECK(strcmp(args_seen[0], "first") == 0);
		CHECK(strcmp(args_seen[1], "second") == 0);
		free_argv(av, 3);
	}
	(void)i;
}

int main(void)
{
	test_quiet_errors();
	test_exit_statuses();
	test_parse_success();

	printf("argp_errors: %d failure(s)\n", failures);
	return failures ? 1 : 0;
}
