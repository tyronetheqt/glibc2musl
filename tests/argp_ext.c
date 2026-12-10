/*
 * glibc-linked checks for the argp implementation in src/lib/argp.c.
 *
 * The fixture exercises the parts tests/argp.c does not: a root parser with
 * a child parser (input propagation, ARGP_KEY_ARG fallback and the
 * INIT/NO_ARGS/END/SUCCESS/FINI ordering), long-option abbreviation and
 * attached arguments, ARGP_IN_ORDER, ARGP_NO_ARGS with an end index, help
 * rendering for every ARGP_HELP_* part, the --version option, and the
 * argp_error/argp_failure message paths.  Expected values follow glibc 2.41.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <argp.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

#define CHECK_STR(what, got, want) do {					\
	const char *g_ = (got), *w_ = (want);				\
	if (g_ == NULL || strcmp(g_, w_) != 0) {				\
		printf("FAIL %s: got \"%s\", want \"%s\"\n", what,	\
		       g_ ? g_ : "(null)", w_);				\
		failures++;						\
	}								\
} while (0)

/* ---- parse ordering, subparser dispatch and input propagation ---- */

static char events[512];

static void ev(const char *s)
{
	size_t n = strlen(events);

	if (n + strlen(s) + 2 < sizeof events) {
		strcat(events, s);
		strcat(events, " ");
	}
}

static int root_input = 456;
static int child_input = 123;
static int root_got, child_got;
static int nargs;
static const char *args[8];

static error_t child_parser(int key, char *arg, struct argp_state *state)
{
	(void)arg;
	switch (key) {
	case 'c': ev("C"); break;
	case ARGP_KEY_INIT:
		ev("ci");
		child_got = state->input ? *(int *)state->input : -1;
		break;
	case ARGP_KEY_ARG:
		ev("ca");
		if (nargs >= 2)
			return ARGP_ERR_UNKNOWN;
		args[nargs++] = arg;
		return 0;
	case ARGP_KEY_ARGS: ev("cA"); return ARGP_ERR_UNKNOWN;
	case ARGP_KEY_NO_ARGS: ev("cn"); break;
	case ARGP_KEY_END: ev("ce"); break;
	case ARGP_KEY_SUCCESS: ev("cs"); break;
	case ARGP_KEY_FINI: ev("cf"); break;
	default: return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static error_t root_parser(int key, char *arg, struct argp_state *state)
{
	(void)arg;
	switch (key) {
	case 'v': ev("V"); break;
	case 'o': ev("O"); break;
	case ARGP_KEY_INIT:
		ev("ri");
		root_got = state->input ? *(int *)state->input : -1;
		if (state->child_inputs)
			state->child_inputs[0] = &child_input;
		break;
	case ARGP_KEY_ARG: ev("ra"); return ARGP_ERR_UNKNOWN;
	case ARGP_KEY_ARGS: ev("rA"); return ARGP_ERR_UNKNOWN;
	case ARGP_KEY_NO_ARGS: ev("rn"); break;
	case ARGP_KEY_END: ev("re"); break;
	case ARGP_KEY_SUCCESS: ev("rs"); break;
	case ARGP_KEY_FINI: ev("rf"); break;
	default: return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static struct argp_option child_opts[] = {
	{ "child", 'c', NULL, 0, "Child option", 10 },
	{ NULL, 0, NULL, 0, NULL, 0 }
};
static struct argp child_argp = { child_opts, child_parser, "CHILDARG",
				  "Child documentation.", NULL, NULL, NULL };

static struct argp_option root_opts[] = {
	{ "verbose", 'v', NULL, 0, "Verbose output", 0 },
	{ "output", 'o', "FILE", 0, "Output file", 0 },
	{ "hidden", 'H', NULL, OPTION_HIDDEN, "Hidden option", 0 },
	{ "number", 'n', "NUM", OPTION_ARG_OPTIONAL, "Optional number", 0 },
	{ 0, 0, 0, 0, "Group heading:", 5 },
	{ "grouped", 'g', NULL, 0, "Grouped option", 5 },
	{ NULL, 0, NULL, 0, NULL, 0 }
};
static struct argp_child children[] = {
	{ &child_argp, 0, "Child options:", 0 },
	{ NULL, 0, NULL, 0 }
};
static struct argp root_argp = { root_opts, root_parser, "[ARG...]",
				 "Root documentation.\nSecond line.",
				 children, NULL, NULL };

/* The exact callback sequence glibc 2.41 produces for this command line. */
static void test_parse_order(void)
{
	char *argv[] = { "prog", "-vv", "--child", "-o", "out", "arg1",
			 "arg2", NULL };
	int endi = -1;

	events[0] = 0;
	nargs = 0;
	root_input = 456;
	root_got = child_got = -1;
	CHECK(argp_parse(&root_argp, 7, argv, 0, &endi, &root_input) == 0);
	CHECK_STR("callback order",
		  events,
		  "ri ci V V C O ra rA ca ra rA ca rn ce re cs rs cf rf ");
	CHECK(root_got == 456);
	CHECK(child_got == 123);
	CHECK(nargs == 2);
	CHECK(args[0] != NULL && strcmp(args[0], "arg1") == 0);
	CHECK(args[1] != NULL && strcmp(args[1], "arg2") == 0);
	CHECK(endi == 7);

	/* ARGP_IN_ORDER hands non-options to the parsers as they appear but
	 * keeps scanning later options. */
	{
		char *argv2[] = { "prog", "arg1", "-v", NULL };

		events[0] = 0;
		nargs = 0;
		CHECK(argp_parse(&root_argp, 3, argv2,
				 ARGP_IN_ORDER | ARGP_NO_ERRS | ARGP_NO_EXIT,
				 NULL, &root_input) == 0);
		CHECK_STR("in-order callback order", events,
			  "ri ci ra rA ca V rn ce re cs rs cf rf ");
		CHECK(nargs == 1);
	}
}

/* ---- short/long option forms ------------------------------------- */

static int v_count, g_count, n_seen;
static const char *o_seen, *n_arg;
static int free_args;
static const char *free_argv[8];

static error_t form_parser(int key, char *arg, struct argp_state *state)
{
	(void)state;
	switch (key) {
	case 'v': v_count++; break;
	case 'g': g_count++; break;
	case 'o': o_seen = arg; break;
	case 'n': n_seen++; n_arg = arg; break;
	case ARGP_KEY_ARG:
		if (free_args < 8)
			free_argv[free_args++] = arg;
		break;
	default: return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static struct argp form_argp = { root_opts, form_parser, NULL, NULL, NULL,
				 NULL, NULL };

static void reset_forms(void)
{
	v_count = g_count = n_seen = free_args = 0;
	o_seen = n_arg = NULL;
	memset(free_argv, 0, sizeof free_argv);
}

static void test_option_forms(void)
{
	char *abbrev[] = { "prog", "--verb", "--group", NULL };
	char *equals[] = { "prog", "--output=file.txt", NULL };
	char *separate[] = { "prog", "--output", "file.txt", NULL };
	char *attached[] = { "prog", "-ofile.txt", "-vv", NULL };
	char *cluster[] = { "prog", "-vgv", NULL };
	char *optional[] = { "prog", "--number", NULL };
	char *optional_eq[] = { "prog", "--number=17", NULL };
	char *dashdash[] = { "prog", "-v", "--", "-v", NULL };

	reset_forms();
	CHECK(argp_parse(&form_argp, 3, abbrev, 0, NULL, NULL) == 0);
	/* --verb is an unambiguous prefix of --verbose; --group of --grouped */
	CHECK(v_count == 1 && g_count == 1);

	reset_forms();
	CHECK(argp_parse(&form_argp, 2, equals, 0, NULL, NULL) == 0);
	CHECK_STR("--opt=value", o_seen, "file.txt");

	reset_forms();
	CHECK(argp_parse(&form_argp, 3, separate, 0, NULL, NULL) == 0);
	CHECK_STR("--opt value", o_seen, "file.txt");

	reset_forms();
	CHECK(argp_parse(&form_argp, 3, attached, 0, NULL, NULL) == 0);
	CHECK_STR("-oVALUE", o_seen, "file.txt");
	CHECK(v_count == 2);

	reset_forms();
	CHECK(argp_parse(&form_argp, 2, cluster, 0, NULL, NULL) == 0);
	CHECK(v_count == 2 && g_count == 1);

	reset_forms();
	CHECK(argp_parse(&form_argp, 2, optional, 0, NULL, NULL) == 0);
	CHECK(n_seen == 1 && n_arg == NULL);

	reset_forms();
	CHECK(argp_parse(&form_argp, 2, optional_eq, 0, NULL, NULL) == 0);
	CHECK(n_seen == 1 && n_arg != NULL && strcmp(n_arg, "17") == 0);

	reset_forms();
	CHECK(argp_parse(&form_argp, 4, dashdash, 0, NULL, NULL) == 0);
	CHECK(v_count == 1);
	CHECK(free_args == 1 && strcmp(free_argv[0], "-v") == 0);

	/* ARGP_NO_ARGS leaves non-options unparsed and reports the index. */
	{
		char *mixed[] = { "prog", "stray", "-v", NULL };
		int endi = -1;

		reset_forms();
		CHECK(argp_parse(&form_argp, 3, mixed, ARGP_NO_ARGS, &endi,
				 NULL) == 0);
		CHECK(v_count == 0);
		CHECK(free_args == 0);
		CHECK(endi == 1);
	}
}

/* ---- help rendering ---------------------------------------------- */

static char *capture_help(const struct argp *argp, unsigned flags,
			  const char *name)
{
	FILE *f = tmpfile();
	char *buf;
	long n;
	size_t got;

	if (f == NULL)
		return NULL;
	argp_help(argp, f, flags, (char *)name);
	fflush(f);
	n = ftell(f);
	if (n < 0) {
		fclose(f);
		return NULL;
	}
	buf = malloc((size_t)n + 1);
	if (buf == NULL) {
		fclose(f);
		return NULL;
	}
	rewind(f);
	got = fread(buf, 1, (size_t)n, f);
	buf[got] = '\0';
	fclose(f);
	return buf;
}

static void check_help_contains(const char *what, unsigned flags,
				const char *needle, int want)
{
	char *text = capture_help(&root_argp, flags, "prog");
	int present = text != NULL && strstr(text, needle) != NULL;

	if (present != want) {
		printf("FAIL %s: \"%s\" %s\n", what, needle,
		       want ? "missing" : "unexpected");
		if (text != NULL)
			printf("--- help text ---\n%s---\n", text);
		failures++;
	}
	free(text);
}

static void test_help(void)
{
	argp_program_bug_address = "bugs@example.test";

	check_help_contains("usage has program", ARGP_HELP_USAGE,
			    "Usage: prog", 1);
	check_help_contains("usage has options", ARGP_HELP_USAGE,
			    "-v", 1);
	check_help_contains("short usage placeholder", ARGP_HELP_SHORT_USAGE,
			    "[OPTION...]", 1);
	check_help_contains("long help short+long", ARGP_HELP_LONG,
			    "-v, --verbose", 1);
	check_help_contains("long help takes argument", ARGP_HELP_LONG,
			    "-o, --output=FILE", 1);
	check_help_contains("long help optional argument", ARGP_HELP_LONG,
			    "-n, --number[=NUM]", 1);
	check_help_contains("hidden option omitted", ARGP_HELP_LONG,
			    "--hidden", 0);
	check_help_contains("child options shown", ARGP_HELP_LONG,
			    "Child options:", 1);
	check_help_contains("child option shown", ARGP_HELP_LONG,
			    "-c, --child", 1);
	check_help_contains("group heading", ARGP_HELP_LONG,
			    "Group heading:", 1);
	check_help_contains("grouped option", ARGP_HELP_LONG,
			    "--grouped", 1);
	check_help_contains("long+short note", ARGP_HELP_LONG,
			    "Mandatory or optional arguments to long options", 1);
	check_help_contains("pre doc", ARGP_HELP_PRE_DOC,
			    "Root documentation.", 1);
	check_help_contains("pre doc second line", ARGP_HELP_PRE_DOC,
			    "Second line.", 1);
	check_help_contains("see also", ARGP_HELP_SEE,
			    "Try `prog --help' or `prog --usage'", 1);
	check_help_contains("bug address", ARGP_HELP_BUG_ADDR,
			    "Report bugs to bugs@example.test.", 1);
	check_help_contains("standard help usage", ARGP_HELP_STD_HELP,
			    "Usage: prog", 1);
	check_help_contains("standard help doc", ARGP_HELP_STD_HELP,
			    "Root documentation.", 1);
	argp_program_bug_address = NULL;

	/* NULL argp is accepted by the shim and renders a bare usage line;
	 * real glibc dereferences it, so only assert when the shim is loaded. */
	if (dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") != NULL) {
		char *text = capture_help(NULL, ARGP_HELP_USAGE, "prog");

		CHECK(text != NULL && strncmp(text, "Usage: prog", 11) == 0);
		free(text);
	}
}

/* ---- exact help layout ------------------------------------------- */

/* Wrapping, continuation indent and section spacing must match glibc 2.41:
 * the usage line wraps at column 79 and continues at the 12-column
 * USAGE_INDENT, the duplicate-argument note is wrapped at 79 columns, and
 * the pre-doc follows the usage line without a blank line between them. */
static struct argp_option layout_opts[] = {
	{ "verbose", 'v', NULL, 0, "Be verbose about what happens", 0 },
	{ "output", 'o', "FILE", 0,
	  "Write output to FILE instead of standard output", 0 },
	{ "number", 'n', "NUM", OPTION_ARG_OPTIONAL,
	  "Use NUM as the number", 0 },
	{ "input", 'i', "FILE", 0, "Read from FILE", 0 },
	{ "quiet", 'q', NULL, 0, "Suppress messages", 0 },
	{ NULL, 0, NULL, 0, NULL, 0 }
};

static error_t layout_parser(int key, char *arg, struct argp_state *state)
{
	(void)arg;
	(void)state;
	switch (key) {
	case 'v': case 'o': case 'n': case 'i': case 'q':
		return 0;
	default:
		return ARGP_ERR_UNKNOWN;
	}
}

static struct argp layout_argp = {
	layout_opts, layout_parser, "[FILE...]",
	"Process files.\vPost-documentation text.", NULL, NULL, NULL
};

static void test_help_layout(void)
{
	char *usage, *std;
	const char *saved_bug = argp_program_bug_address;

	/* Real glibc is the reference; exact layout is asserted under the
	 * shim only. */
	if (dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") == NULL)
		return;

	usage = capture_help(&layout_argp, ARGP_HELP_USAGE, "prog");
	CHECK_STR("wrapped usage", usage,
		  "Usage: prog [-qv] [-i FILE] [-n[NUM]] [-o FILE] [--input=FILE] [--number[=NUM]]\n"
		  "            [--output=FILE] [--quiet] [--verbose] [FILE...]\n");
	free(usage);

	argp_program_bug_address = NULL;
	std = capture_help(&layout_argp, ARGP_HELP_STD_HELP, "prog");
	CHECK_STR("standard help", std,
		  "Usage: prog [OPTION...] [FILE...]\n"
		  "Process files.\n"
		  "\n"
		  "  -i, --input=FILE           Read from FILE\n"
		  "  -n, --number[=NUM]         Use NUM as the number\n"
		  "  -o, --output=FILE          Write output to FILE instead of standard output\n"
		  "  -q, --quiet                Suppress messages\n"
		  "  -v, --verbose              Be verbose about what happens\n"
		  "\n"
		  "Mandatory or optional arguments to long options are also mandatory or optional\n"
		  "for any corresponding short options.\n"
		  "\n"
		  "Post-documentation text.\n");
	free(std);
	argp_program_bug_address = saved_bug;
}

/* ---- --version and the exit helpers ------------------------------ */

static void test_version(void)
{
	char *argv[] = { "prog", "--version", NULL };
	FILE *f = tmpfile();
	int saved;

	CHECK(f != NULL);
	if (f == NULL)
		return;
	argp_program_version = "prog 1.2.3";
	saved = dup(1);
	CHECK(saved >= 0);
	CHECK(dup2(fileno(f), 1) >= 0);
	CHECK(argp_parse(&root_argp, 2, argv,
			 ARGP_NO_EXIT | ARGP_NO_ERRS, NULL, NULL) == 0);
	fflush(stdout);
	CHECK(dup2(saved, 1) >= 0);
	close(saved);
	{
		char buf[64];
		size_t n;

		rewind(f);
		n = fread(buf, 1, sizeof buf - 1, f);
		buf[n] = '\0';
		CHECK(strcmp(buf, "prog 1.2.3\n") == 0);
	}
	argp_program_version = NULL;
	fclose(f);
}

/* argp_state_help exits with ARGP_HELP_EXIT_OK/EXIT_ERR unless the state
 * has ARGP_NO_EXIT. */
static void test_help_exit(void)
{
	struct argp_state st;
	pid_t pid;
	int status;

	memset(&st, 0, sizeof st);
	st.root_argp = &root_argp;
	st.name = (char *)"prog";
	st.err_stream = st.out_stream = stderr;
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		argp_state_help(&st, stderr, ARGP_HELP_EXIT_OK);
		_exit(99);
	}
	if (pid > 0) {
		waitpid(pid, &status, 0);
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}

	memset(&st, 0, sizeof st);
	st.root_argp = &root_argp;
	st.name = (char *)"prog";
	st.err_stream = st.out_stream = stderr;
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		argp_state_help(&st, stderr, ARGP_HELP_EXIT_ERR);
		_exit(99);
	}
	if (pid > 0) {
		waitpid(pid, &status, 0);
		CHECK(WIFEXITED(status) &&
		       WEXITSTATUS(status) == argp_err_exit_status);
	}

	/* ARGP_NO_EXIT keeps the same call in the process. */
	memset(&st, 0, sizeof st);
	st.root_argp = &root_argp;
	st.name = (char *)"prog";
	st.flags = ARGP_NO_EXIT;
	st.err_stream = st.out_stream = stderr;
	argp_state_help(&st, stderr, ARGP_HELP_EXIT_OK);
	CHECK(1);
}

/* argp_error/argp_failure write to state->err_stream and honour
 * ARGP_NO_EXIT. */
static void test_error_messages(void)
{
	struct argp_state st;
	char buf[256];
	size_t n;

	memset(&st, 0, sizeof st);
	st.root_argp = &root_argp;
	st.name = (char *)"prog";
	st.flags = ARGP_NO_EXIT;
	st.err_stream = tmpfile();
	CHECK(st.err_stream != NULL);
	if (st.err_stream == NULL)
		return;
	argp_failure(&st, 1, ENOENT, "cannot open %s", "x");
	argp_error(&st, "bad value %d", 7);
	fflush(st.err_stream);
	rewind(st.err_stream);
	n = fread(buf, 1, sizeof buf - 1, st.err_stream);
	buf[n] = '\0';
	CHECK(strstr(buf, "cannot open x: No such file or directory")
	      != NULL);
	CHECK(strstr(buf, "bad value 7") != NULL);
	CHECK(strstr(buf, "Try `prog --help'") != NULL);
	fclose(st.err_stream);

	/* ARGP_NO_ERRS suppresses both messages entirely. */
	memset(&st, 0, sizeof st);
	st.root_argp = &root_argp;
	st.name = (char *)"prog";
	st.flags = ARGP_NO_EXIT | ARGP_NO_ERRS;
	st.err_stream = tmpfile();
	CHECK(st.err_stream != NULL);
	if (st.err_stream != NULL) {
		argp_failure(&st, 1, ENOENT, "quiet %s", "failure");
		argp_error(&st, "quiet %s", "error");
		fflush(st.err_stream);
		rewind(st.err_stream);
		n = fread(buf, 1, sizeof buf - 1, st.err_stream);
		buf[n] = '\0';
		CHECK(n == 0);
		fclose(st.err_stream);
	}

	/* argp_failure with a status exits unless ARGP_NO_EXIT is set. */
	{
		pid_t pid = fork();
		int status;

		CHECK(pid >= 0);
		if (pid == 0) {
			struct argp_state cs;

			memset(&cs, 0, sizeof cs);
			cs.name = (char *)"prog";
			cs.err_stream = stderr;
			argp_failure(&cs, 3, 0, "fatal");
			_exit(99);
		}
		if (pid > 0) {
			waitpid(pid, &status, 0);
			CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 3);
		}
	}
}

int main(void)
{
	test_parse_order();
	test_option_forms();
	test_help();
	test_help_layout();
	test_version();
	test_help_exit();
	test_error_messages();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("argp_ext OK");
	return 0;
}
