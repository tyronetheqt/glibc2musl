/*
 * fnmatch() shim test: glibc's FNM_EXTMATCH extglob operators.
 *
 * Built against glibc headers (so FNM_EXTMATCH and glibc's flag values are
 * visible) and run through the shim.  Expectations were recorded from
 * glibc 2.41 on x86-64 in the C locale.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <fnmatch.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

static void check_plain_parens(void)
{
	size_t len = 2 * 1024 * 1024;
	char *subject = malloc(len + 1);
	int rc;

	if (!subject) {
		fprintf(stderr, "FAIL: ordinary fnmatch: out of memory\n");
		failures++;
		return;
	}
	subject[0] = '(';
	memset(subject + 1, 'a', len - 1);
	subject[len] = '\0';
	/* A literal '(' must not subject the ordinary wildcard to the
	 * extglob engine's match budget, even with an empty pattern cache. */
	rc = fnmatch("(*", subject, FNM_EXTMATCH);
	free(subject);
	if (rc != 0) {
		fprintf(stderr, "FAIL: ordinary fnmatch with '(' returned %d\n", rc);
		failures++;
	}
}

static void check(const char *pat, const char *str, int flags, int want)
{
	int got = fnmatch(pat, str, flags) == 0;

	if (got != want) {
		fprintf(stderr,
			"FAIL: fnmatch(\"%s\", \"%s\", 0x%x) = %d, want %d\n",
			pat, str, flags, got, want);
		failures++;
	}
}

static void check_hostile(void)
{
	size_t len = 256 * 1024;
	char *subject = malloc(len + 1);
	int rc;

	if (!subject) {
		fprintf(stderr, "FAIL: hostile fnmatch: out of memory\n");
		failures++;
		return;
	}
	memset(subject, 'b', len);
	subject[len] = '\0';
	/*
	 * The nested extglob loops used to run for minutes on this input.
	 * alarm() bounds the check without asserting on wall-clock time:
	 * after the step-budget fix this returns immediately with NOMATCH.
	 */
	alarm(5);
	rc = fnmatch("@()z*@()*", subject, FNM_EXTMATCH);
	alarm(0);
	free(subject);
	if (rc != FNM_NOMATCH) {
		fprintf(stderr,
			"FAIL: hostile fnmatch returned %d, want FNM_NOMATCH\n",
			rc);
		failures++;
	}
}

/*
 * The compiled-pattern cache must be keyed by pattern contents and flags,
 * not by address or by the last pattern seen: the same buffer can be
 * rewritten between calls, the same text can be called with different
 * flags, and more distinct patterns can be used than there are slots.
 */
static void check_cache(void)
{
	char buf[64];
	int i;

	/* Same pattern many times with different subjects. */
	for (i = 0; i < 50; i++) {
		check("@(foo|bar)*", i & 1 ? "barx" : "fooy",
		      FNM_EXTMATCH, 1);
		check("@(foo|bar)*", "baz", FNM_EXTMATCH, 0);
	}

	/* Same address, rewritten contents. */
	strcpy(buf, "@(aaa|bbb)");
	check(buf, "aaa", FNM_EXTMATCH, 1);
	check(buf, "ccc", FNM_EXTMATCH, 0);
	strcpy(buf, "@(ccc|ddd)");
	check(buf, "ccc", FNM_EXTMATCH, 1);
	check(buf, "aaa", FNM_EXTMATCH, 0);

	/* Same pattern text, different flags. */
	strcpy(buf, "@(ABC)");
	check(buf, "abc", FNM_EXTMATCH, 0);
	check(buf, "abc", FNM_EXTMATCH | FNM_CASEFOLD, 1);
	check(buf, "abc", FNM_EXTMATCH, 0);

	/* More distinct patterns than cache slots. */
	for (i = 0; i < 20; i++) {
		char pat[32], sub[32];

		snprintf(pat, sizeof pat, "@(p%02dz|q%02dz)", i, i);
		if (i & 1) {
			snprintf(sub, sizeof sub, "q%02dz", i);
			check(pat, sub, FNM_EXTMATCH, 1);
		} else {
			snprintf(sub, sizeof sub, "r%02dz", i);
			check(pat, sub, FNM_EXTMATCH, 0);
		}
	}

	/* Uncached (very long) pattern still matches correctly. */
	{
		char *longpat = malloc(700 + 8);
		char *subject = malloc(700 + 8);

		if (longpat && subject) {
			strcpy(longpat, "@(");
			memset(longpat + 2, 'a', 600);
			strcpy(longpat + 602, "|b)");
			memset(subject, 'a', 600);
			subject[600] = '\0';
			check(longpat, subject, FNM_EXTMATCH, 1);
			check(longpat, "b", FNM_EXTMATCH, 1);
			check(longpat, "c", FNM_EXTMATCH, 0);
		}
		free(longpat);
		free(subject);
	}
}

int main(void)
{
	check_plain_parens();

	/* flags: FNM_EXTMATCH */
	check("a?(b)c", "ac", FNM_EXTMATCH, 1);
	check("a?(b)c", "abc", FNM_EXTMATCH, 1);
	check("a?(b)c", "abbc", FNM_EXTMATCH, 0);
	check("a?(b|d)c", "adc", FNM_EXTMATCH, 1);
	check("a?(b|d)c", "abc", FNM_EXTMATCH, 1);
	check("?(a)b", "ab", FNM_EXTMATCH, 1);
	check("?(a)b", "b", FNM_EXTMATCH, 1);
	check("?(a)b", "aab", FNM_EXTMATCH, 0);
	check("a*(b)c", "ac", FNM_EXTMATCH, 1);
	check("a*(b)c", "abc", FNM_EXTMATCH, 1);
	check("a*(b)c", "abbbc", FNM_EXTMATCH, 1);
	check("a*(b|d)c", "abdc", FNM_EXTMATCH, 1);
	check("a*(b|d)c", "abd", FNM_EXTMATCH, 0);
	check("*(a)b", "aab", FNM_EXTMATCH, 1);
	check("*(a)b", "b", FNM_EXTMATCH, 1);
	check("*(a)b", "ab", FNM_EXTMATCH, 1);
	check("*(a)b", "c", FNM_EXTMATCH, 0);
	check("x*(a)b", "xaab", FNM_EXTMATCH, 1);
	check("x*(a)b", "xb", FNM_EXTMATCH, 1);
	check("*(ab)c", "ababc", FNM_EXTMATCH, 1);
	check("*(ab)c", "abc", FNM_EXTMATCH, 1);
	check("*(ab)c", "ac", FNM_EXTMATCH, 0);
	check("a+(b)c", "ac", FNM_EXTMATCH, 0);
	check("a+(b)c", "abc", FNM_EXTMATCH, 1);
	check("a+(b)c", "abbbc", FNM_EXTMATCH, 1);
	check("a+(b)c", "abdc", FNM_EXTMATCH, 0);
	check("+(a)b", "aab", FNM_EXTMATCH, 1);
	check("+(a)b", "b", FNM_EXTMATCH, 0);
	check("a@(b|d)c", "abc", FNM_EXTMATCH, 1);
	check("a@(b|d)c", "adc", FNM_EXTMATCH, 1);
	check("a@(b|d)c", "ac", FNM_EXTMATCH, 0);
	check("a@(b|d)c", "abdc", FNM_EXTMATCH, 0);
	check("@(a|b)", "a", FNM_EXTMATCH, 1);
	check("@(a|b)", "ab", FNM_EXTMATCH, 0);
	check("a!(b)c", "ac", FNM_EXTMATCH, 1);
	check("a!(b)c", "axc", FNM_EXTMATCH, 1);
	check("a!(b)c", "abc", FNM_EXTMATCH, 0);
	check("a!(b|d)c", "adc", FNM_EXTMATCH, 0);
	check("a!(b|d)c", "axc", FNM_EXTMATCH, 1);
	check("!(b)", "b", FNM_EXTMATCH, 0);
	check("!(b)", "x", FNM_EXTMATCH, 1);
	check("!(b)", "", FNM_EXTMATCH, 1);
	check("!(b*)", "bxx", FNM_EXTMATCH, 0);
	check("!(b*)", "cxx", FNM_EXTMATCH, 1);
	check("!(a)b", "xb", FNM_EXTMATCH, 1);
	check("!(a)b", "ab", FNM_EXTMATCH, 0);
	check("!(a)b", "b", FNM_EXTMATCH, 1);
	check("!(a|b*)c", "bxc", FNM_EXTMATCH, 0);
	check("!(a|b*)c", "zxc", FNM_EXTMATCH, 1);
	check("a@(|b)c", "ac", FNM_EXTMATCH, 1);
	check("a@(|b)c", "abc", FNM_EXTMATCH, 1);
	check("a@(b|)c", "ac", FNM_EXTMATCH, 1);
	check("@(a|b|c)d", "cd", FNM_EXTMATCH, 1);
	check("@(a|@(b|c))d", "cd", FNM_EXTMATCH, 1);
	check("@(ab|abc)d", "abcd", FNM_EXTMATCH, 1);
	check("@(ab|abc)d", "abd", FNM_EXTMATCH, 1);
	check("a@(b|+(c|d))e", "abce", FNM_EXTMATCH, 0);
	check("a@(b|+(c|d))e", "acde", FNM_EXTMATCH, 1);
	check("a@(b|+(c|d))e", "ae", FNM_EXTMATCH, 0);
	check("@(*([a-c]))", "abc", FNM_EXTMATCH, 1);
	check("@(@(a|b)@(c|d))", "bd", FNM_EXTMATCH, 1);
	check("*(@(a|b)c)", "acbc", FNM_EXTMATCH, 1);
	check("*(@(a|b)c)", "acc", FNM_EXTMATCH, 0);
	check("@()", "", FNM_EXTMATCH, 1);
	check("@(a|)", "", FNM_EXTMATCH, 1);
	check("*()", "", FNM_EXTMATCH, 1);
	check("+()", "", FNM_EXTMATCH, 1);
	check("?()", "", FNM_EXTMATCH, 1);
	check("!()", "", FNM_EXTMATCH, 0);
	check("!()", "x", FNM_EXTMATCH, 1);
	check("*()", "abc", FNM_EXTMATCH, 0);
	check("@(a*c)", "abbbc", FNM_EXTMATCH, 1);
	check("@(a?c)", "abc", FNM_EXTMATCH, 1);
	check("@([a-c])", "b", FNM_EXTMATCH, 1);
	check("@(a[!b]c)", "axc", FNM_EXTMATCH, 1);
	check("@(a[!b]c)", "abc", FNM_EXTMATCH, 0);
	check("@([)])", ")", FNM_EXTMATCH, 1);
	check("@([a-c]|x)y", "by", FNM_EXTMATCH, 1);
	check("@([a-c]|x)y", "xy", FNM_EXTMATCH, 1);
	check("@([a-c]|x)y", "zy", FNM_EXTMATCH, 0);
	check("[?](a)", "?(a)", FNM_EXTMATCH, 1);
	check("[]](a)", "](a)", FNM_EXTMATCH, 1);
	check("a\\@(b)c", "a@(b)c", FNM_EXTMATCH, 1);
	check("a\\@(b)c", "abc", FNM_EXTMATCH, 0);
	check("a@(\\(|b)c", "a(c", FNM_EXTMATCH, 1);
	check("a@(\\(|b)c", "abc", FNM_EXTMATCH, 1);
	check("a\\?(b)c", "a?(b)c", FNM_EXTMATCH, 1);
	check("a\\*(b)c", "a*(b)c", FNM_EXTMATCH, 1);
	check("a\\*(b)c", "abc", FNM_EXTMATCH, 0);

	/* flags: FNM_EXTMATCH|FNM_NOESCAPE */
	check("a\\@(b)c", "a\\bc", FNM_EXTMATCH|FNM_NOESCAPE, 1);
	check("a\\@(b)c", "a@(b)c", FNM_EXTMATCH|FNM_NOESCAPE, 0);
	check("a\\?(b)c", "a?(b)c", FNM_EXTMATCH|FNM_NOESCAPE, 0);

	/* flags: FNM_EXTMATCH */
	check("a?(b", "a(b", FNM_EXTMATCH, 0);
	check("a?(b", "ax(b", FNM_EXTMATCH, 1);
	check("a*(b", "a(b", FNM_EXTMATCH, 1);
	check("a*(b", "ab", FNM_EXTMATCH, 0);
	check("a+(b", "a+b", FNM_EXTMATCH, 0);
	check("a@(b", "a@b", FNM_EXTMATCH, 0);
	check("a@(b", "ab", FNM_EXTMATCH, 0);
	check("a!(b", "a!b", FNM_EXTMATCH, 0);

	/* flags: FNM_EXTMATCH|FNM_PATHNAME */
	check("@(a|b)/c", "a/c", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("@(a|b)/c", "b/c", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("@(a|b)/c", "a/x", FNM_EXTMATCH|FNM_PATHNAME, 0);
	check("@(a/b|c)", "a/b", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("@(a/b|c)", "c", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("*(a/)b", "aa/b", FNM_EXTMATCH|FNM_PATHNAME, 0);
	check("*(a/)b", "b", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("a@(*)/b", "axx/b", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("@(*)/b", "a/b", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("@(a*b)/c", "axxb/c", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("@(a*b)/c", "axx/x/c", FNM_EXTMATCH|FNM_PATHNAME, 0);
	check("!(a/b)", "a/b", FNM_EXTMATCH|FNM_PATHNAME, 0);
	check("!(a/b)", "a/c", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("!(a/b)", "a", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("!(*)", "a/b", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("!(*)", "a", FNM_EXTMATCH|FNM_PATHNAME, 0);

	/* flags: FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD */
	check("@(a)*", ".foo", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 0);
	check("@(a)*", "a.foo", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 1);
	check("@(x)*", ".foo", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 0);
	check("@(x)*", "x.x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 1);
	check("@(x)*", "x/.x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 0);
	check("*(a).b", "aa.b", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 1);

	/* flags: FNM_EXTMATCH|FNM_PATHNAME */
	check("*/b", ".x/b", FNM_EXTMATCH|FNM_PATHNAME, 1);
	check("*/.b", ".x/.b", FNM_EXTMATCH|FNM_PATHNAME, 1);

	/* flags: FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD */
	check("@(*)x", ".ax", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 0);
	check("@(.x)", ".x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 1);
	check("@(*)x", "a.x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 1);
	check("a@(*)x", "a.x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 1);
	check("@(*).x", "a.x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 1);
	check("@(*).x", "a/.x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 0);
	check("a/@(*)", "a/.x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 0);
	check("a/@(*)", "a/x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 1);
	check("@(a|b)*", "a/.x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 0);
	check("@(a|b)*", "a.b", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 1);
	check("@(a|b)*", ".ab", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 0);
	check("?.x", ".x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 0);
	check("?.x", "a.x", FNM_EXTMATCH|FNM_PATHNAME|FNM_PERIOD, 1);

	/* flags: FNM_EXTMATCH|FNM_PERIOD */
	check("@(*)x", ".ax", FNM_EXTMATCH|FNM_PERIOD, 0);
	check("@(.*)", ".foo", FNM_EXTMATCH|FNM_PERIOD, 1);
	check("a@(*)x", "a.x", FNM_EXTMATCH|FNM_PERIOD, 1);
	check("@(a)*", ".foo", FNM_EXTMATCH|FNM_PERIOD, 0);
	check("@(x)*", ".x", FNM_EXTMATCH|FNM_PERIOD, 0);

	/* flags: FNM_EXTMATCH|FNM_CASEFOLD */
	check("@(ABC|def)x", "abcX", FNM_EXTMATCH|FNM_CASEFOLD, 1);
	check("@(ABC|def)x", "DEFx", FNM_EXTMATCH|FNM_CASEFOLD, 1);
	check("@(ABC|def)x", "AbCx", FNM_EXTMATCH|FNM_CASEFOLD, 1);

	/* flags: FNM_EXTMATCH */
	check("@(ABC|def)x", "abcx", FNM_EXTMATCH, 0);

	/* flags: FNM_EXTMATCH|FNM_LEADING_DIR */
	check("@(a)b", "ab/c", FNM_EXTMATCH|FNM_LEADING_DIR, 1);
	check("@(a)b", "ab", FNM_EXTMATCH|FNM_LEADING_DIR, 1);
	check("@(a)b", "ac/c", FNM_EXTMATCH|FNM_LEADING_DIR, 0);

	/* flags: FNM_EXTMATCH|FNM_PATHNAME|FNM_LEADING_DIR */
	check("*/b", "x/b/c", FNM_EXTMATCH|FNM_PATHNAME|FNM_LEADING_DIR, 1);

	/* flags: 0 */
	check("*.c", "foo.c", 0, 1);
	check("*.c", "foo.h", 0, 0);
	check("a[!b]c", "aXc", 0, 1);
	check("a[!b]c", "abc", 0, 0);
	check("a?c", "abc", 0, 1);
	check("a?c", "ac", 0, 0);
	check("a\\*b", "a*b", 0, 1);
	check("a\\*b", "axb", 0, 0);

	/* flags: FNM_PATHNAME */
	check("a/*c", "a/xc", FNM_PATHNAME, 1);
	check("a/*c", "a/x/y", FNM_PATHNAME, 0);

	/* flags: 0 */
	check("*", "", 0, 1);
	check("?", "", 0, 0);
	check("", "", 0, 1);
	check("", "x", 0, 0);

	/* flags: FNM_PERIOD */
	check("*", ".x", FNM_PERIOD, 0);
	check(".*", ".x", FNM_PERIOD, 1);

	/* flags: FNM_CASEFOLD */
	check("aBc", "AbC", FNM_CASEFOLD, 1);

	/* flags: 0 */
	check("@(a|b)", "a", 0, 0);
	check("@(a|b)", "@(a|b)", 0, 1);
	check("a@(b)c", "abc", 0, 0);
	check("?(a)b", "ab", 0, 0);
	check("?(a)b", "b", 0, 0);

	check_cache();
	check_hostile();

	if (failures) {
		fprintf(stderr, "%d fnmatch check(s) failed\n", failures);
		return 1;
	}
	printf("fnmatch: all checks passed\n");
	return 0;
}
