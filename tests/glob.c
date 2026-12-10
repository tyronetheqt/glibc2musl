/*
 * glob()/globfree() shim test: glibc's GLOB_BRACE (nested, escaped,
 * comma alternatives), GLOB_NOESCAPE, GLOB_NOCHECK, GLOB_NOMAGIC,
 * GLOB_ONLYDIR, GLOB_MARK, GLOB_MAGCHAR, GLOB_DOOFFS/GLOB_APPEND and the
 * globfree() ownership contract.
 *
 * The binary is built against glibc headers (so glob_t is glibc's layout)
 * and run through the shim, which interposes both glob() and globfree().
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

static void report(const char *what, const char *pattern, const char *detail)
{
	fprintf(stderr, "FAIL: %s pattern=\"%s\"%s%s\n", what, pattern,
		detail ? ": " : "", detail ? detail : "");
	failures++;
}

static void touch(const char *name)
{
	int fd = open(name, O_CREAT | O_WRONLY, 0644);

	if (fd < 0) {
		perror(name);
		exit(2);
	}
	close(fd);
}

static void make_dir(const char *name)
{
	if (mkdir(name, 0755) != 0) {
		perror(name);
		exit(2);
	}
}

/*
 * Run glob(PATTERN, FLAGS) and require exactly WANT.  When GLOB_DOOFFS is
 * used, OFFS reserved slots must be NULL.  Then check that globfree()
 * releases everything and resets the object.
 */
static void check_full(const char *pattern, int flags, size_t offs,
		       const char *const *want, size_t nwant)
{
	glob_t g;
	size_t i, base;
	int rc;

	memset(&g, 0, sizeof(g));
	if (flags & GLOB_DOOFFS)
		g.gl_offs = offs;

	rc = glob(pattern, flags, NULL, &g);
	if (rc != 0) {
		char buf[64];

		snprintf(buf, sizeof buf, "glob returned %d", rc);
		report("return", pattern, buf);
		globfree(&g);
		return;
	}
	base = (flags & GLOB_DOOFFS) ? offs : 0;
	if (g.gl_pathc != nwant)
		report("count", pattern, "wrong gl_pathc");
	if (g.gl_offs != base)
		report("offs", pattern, "wrong gl_offs");
	if (g.gl_pathv == NULL || g.gl_pathv[base + nwant] != NULL)
		report("terminator", pattern, "missing NULL terminator");
	if (flags & GLOB_DOOFFS) {
		for (i = 0; i < offs && g.gl_pathv; i++)
			if (g.gl_pathv[i] != NULL)
				report("reserved", pattern,
				       "non-NULL offset slot");
	}
	for (i = 0; i < nwant && i < g.gl_pathc && g.gl_pathv; i++)
		if (strcmp(g.gl_pathv[base + i], want[i]) != 0)
			report("entry", pattern, want[i]);

	globfree(&g);
	if (g.gl_pathc != 0 || g.gl_pathv != NULL)
		report("globfree", pattern, "did not reset glob_t");
}

static void check(const char *pattern, int flags,
		  const char *const *want, size_t nwant)
{
	check_full(pattern, flags, 0, want, nwant);
}

static void check_error(const char *pattern, int flags, int want)
{
	glob_t g;
	int rc;

	memset(&g, 0, sizeof(g));
	rc = glob(pattern, flags, NULL, &g);
	if (rc != want) {
		char buf[64];

		snprintf(buf, sizeof buf, "expected %d, got %d", want, rc);
		report("error", pattern, buf);
	}
	globfree(&g);
}

static void check_magchar(void)
{
	glob_t g;

	memset(&g, 0, sizeof(g));
	if (glob("a*", 0, NULL, &g) != 0)
		report("magchar", "a*", "glob failed");
	else if (!(g.gl_flags & GLOB_MAGCHAR))
		report("magchar", "a*", "GLOB_MAGCHAR not set");
	globfree(&g);

	memset(&g, 0, sizeof(g));
	if (glob("a1", 0, NULL, &g) != 0)
		report("magchar", "a1", "glob failed");
	else if (g.gl_flags & GLOB_MAGCHAR)
		report("magchar", "a1", "GLOB_MAGCHAR set for literal");
	globfree(&g);
}

/*
 * A brace expansion that would generate over 10 GiB of pattern copies must
 * stop at the byte cap and report GLOB_NOSPACE, not keep allocating.
 */
static void check_brace_limit(void)
{
	size_t groups = 17, tail = 100000;
	size_t i, n = groups * 5 + tail + 1;
	char *pattern = malloc(n);
	glob_t g;
	int rc;

	if (!pattern) {
		report("brace-limit", "17x{a,b}+tail", "out of memory");
		return;
	}
	for (i = 0; i < groups; i++)
		memcpy(pattern + i * 5, "{a,b}", 5);
	memset(pattern + groups * 5, 'q', tail);
	pattern[n - 1] = '\0';

	memset(&g, 0, sizeof(g));
	rc = glob(pattern, GLOB_BRACE, NULL, &g);
	if (rc != GLOB_NOSPACE) {
		char buf[64];

		snprintf(buf, sizeof buf, "expected GLOB_NOSPACE, got %d", rc);
		report("brace-limit", "17x{a,b}+tail", buf);
	}
	globfree(&g);
	free(pattern);
}

static void check_append(void)
{
	static const char *const all[] = { "a1", "a2", "b1", "b2" };
	glob_t g;
	size_t i;

	memset(&g, 0, sizeof(g));
	if (glob("a*", 0, NULL, &g) != 0) {
		report("append", "a*", "first glob failed");
		globfree(&g);
		return;
	}
	if (glob("b*", GLOB_APPEND, NULL, &g) != 0) {
		report("append", "b*", "append glob failed");
		globfree(&g);
		return;
	}
	if (g.gl_pathc != 4)
		report("append", "b*", "wrong count");
	for (i = 0; i < 4 && i < g.gl_pathc; i++)
		if (strcmp(g.gl_pathv[i], all[i]) != 0)
			report("append", "b*", all[i]);
	globfree(&g);

	memset(&g, 0, sizeof(g));
	g.gl_offs = 2;
	if (glob("a*", GLOB_DOOFFS, NULL, &g) != 0) {
		report("append+dooffs", "a*", "first glob failed");
		globfree(&g);
		return;
	}
	if (glob("b*", GLOB_DOOFFS | GLOB_APPEND, NULL, &g) != 0) {
		report("append+dooffs", "b*", "append glob failed");
		globfree(&g);
		return;
	}
	if (g.gl_offs != 2 || g.gl_pathc != 4)
		report("append+dooffs", "b*", "wrong offs/count");
	if (g.gl_pathv == NULL || g.gl_pathv[0] || g.gl_pathv[1])
		report("append+dooffs", "b*", "reserved slots not NULL");
	for (i = 0; i < 4 && g.gl_pathv; i++)
		if (strcmp(g.gl_pathv[2 + i], all[i]) != 0)
			report("append+dooffs", "b*", all[i]);
	globfree(&g);
}

static void dummy_closedir(void *p) { (void)p; }
static struct dirent *dummy_readdir(void *p) { (void)p; return NULL; }
static void *dummy_opendir(const char *p) { (void)p; return NULL; }
static int dummy_lstat(const char *p, struct stat *s)
{
	(void)p;
	(void)s;
	return -1;
}
static int dummy_stat(const char *p, struct stat *s)
{
	(void)p;
	(void)s;
	return -1;
}

static void check_altdirfunc(void)
{
	glob_t g;
	int rc;

	memset(&g, 0, sizeof(g));
	g.gl_closedir = dummy_closedir;
	g.gl_readdir = dummy_readdir;
	g.gl_opendir = dummy_opendir;
	g.gl_lstat = dummy_lstat;
	g.gl_stat = dummy_stat;
	rc = glob("*", GLOB_ALTDIRFUNC, NULL, &g);
	if (rc != GLOB_NOSYS) {
		char buf[64];

		snprintf(buf, sizeof buf, "expected GLOB_NOSYS, got %d", rc);
		report("altdirfunc", "*", buf);
	}
	globfree(&g);
}

int main(void)
{
	static const char *const two1[] = { "a1", "b1" };
	static const char *const nested[] = { "a1", "b1", "c1" };
	static const char *const alternatives[] = {
		"a1", "a2", "b1", "b2", "d1", "d2"
	};
	static const char *const escaped_brace[] = { "{a,b}1" };
	static const char *const escaped_comma[] = { "z,z1" };
	static const char *const nested_escaped[] = {
		"a1", "b1", "c1", "z,z1"
	};
	static const char *const no_check[] = { "no-such*" };
	static const char *const no_check_brace[] = { "{x,y}zzz" };
	static const char *const no_magic[] = { "no-such" };
	static const char *const dirs[] = { "d1", "d2" };
	static const char *const dir1[] = { "d1" };
	static const char *const marked[] = { "d1/" };
	char root[] = "/tmp/g2m-glob.XXXXXX";

	if (!mkdtemp(root)) {
		perror("mkdtemp");
		return 2;
	}
	if (chdir(root) != 0) {
		perror("chdir");
		return 2;
	}

	touch("a1");
	touch("a2");
	touch("b1");
	touch("b2");
	touch("c1");
	touch("{a,b}1");
	touch("z,z1");
	make_dir("d1");
	make_dir("d2");

	/* GLOB_BRACE: simple, nested, several matches per alternative. */
	check("{a,b}1", GLOB_BRACE, two1, 2);
	check("{a,{b,c}}1", GLOB_BRACE, nested, 3);
	check("{[ab],d}*", GLOB_BRACE, alternatives, 6);

	/* Without GLOB_BRACE the braces are literal. */
	check("{a,b}1", 0, escaped_brace, 1);

	/* Escaped braces are literal; escaped comma does not split. */
	check("\\{a,b\\}1", GLOB_BRACE, escaped_brace, 1);
	check("{z\\,z,q}1", GLOB_BRACE, escaped_comma, 1);

	/* Nested alternatives mixed with an escaped comma. */
	check("{a,{b,c},z\\,z}1", GLOB_BRACE, nested_escaped, 4);

	/* Brace expansion is capped by total expanded bytes. */
	check_brace_limit();

	/* With GLOB_NOESCAPE the backslashes no longer quote braces. */
	check_error("\\{a,b\\}1", GLOB_BRACE | GLOB_NOESCAPE, GLOB_NOMATCH);

	/* GLOB_NOCHECK: the pattern itself when nothing matches. */
	check("no-such*", GLOB_NOCHECK, no_check, 1);
	check("{x,y}zzz", GLOB_BRACE | GLOB_NOCHECK, no_check_brace, 1);

	/* GLOB_NOMAGIC: only non-magic patterns fall back to themselves. */
	check("no-such", GLOB_NOMAGIC, no_magic, 1);
	check_error("no-such*", GLOB_NOMAGIC, GLOB_NOMATCH);
	check("{x,y}zzz", GLOB_NOMAGIC, no_check_brace, 1);

	/* GLOB_ONLYDIR filters every result, including literal names. */
	check("*", GLOB_ONLYDIR, dirs, 2);
	check("*1", GLOB_ONLYDIR, dir1, 1);
	check_error("a1", GLOB_ONLYDIR, GLOB_NOMATCH);

	/* GLOB_MARK and the GLOB_MAGCHAR output bit. */
	check("d1", GLOB_MARK, marked, 1);
	check_magchar();

	/* GLOB_DOOFFS reserved slots, then GLOB_APPEND. */
	check_full("{a,b}1", GLOB_BRACE | GLOB_DOOFFS, 3, two1, 2);
	check_append();

	/* GLOB_ALTDIRFUNC cannot be forwarded to musl. */
	check_altdirfunc();

	unlink("a1");
	unlink("a2");
	unlink("b1");
	unlink("b2");
	unlink("c1");
	unlink("{a,b}1");
	unlink("z,z1");
	rmdir("d1");
	rmdir("d2");
	if (chdir("/") != 0 || rmdir(root) != 0)
		perror("cleanup");

	if (failures) {
		fprintf(stderr, "%d glob check(s) failed\n", failures);
		return 1;
	}
	printf("glob: all checks passed\n");
	return 0;
}
