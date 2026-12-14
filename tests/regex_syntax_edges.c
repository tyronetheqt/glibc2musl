/*
 * glibc-linked branch tests for the GNU regex bridge in src/lib/regex_gnu.c.
 *
 * tests/regex_gnu.c and tests/regex_gnu_ext.c cover the main flow and many
 * documented refusals.  This fixture sweeps the syntax-bit space (every
 * single bit toggled on the POSIX-ERE base, plus the standard syntaxes) over
 * a pattern corpus that touches bracket expressions, GNU operators,
 * intervals and back references, and it asserts each documented refusal
 * message.  It also drives the match-entry-point argument validation,
 * register allocation modes and the error-string mapping.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#define _REGEX_RE_COMP 1
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

static struct re_pattern_buffer buf;

static void buf_reset(void)
{
	if (buf.buffer != NULL || buf.allocated != 0)
		regfree((regex_t *)&buf);
	memset(&buf, 0, sizeof buf);
}

/* Compile PAT with the current syntax and check that a successful compile
 * yields a handle whose search/match entry points stay in their documented
 * result ranges. */
static void compile_and_probe(const char *pat)
{
	const char *err;
	regoff_t r;

	buf_reset();
	err = re_compile_pattern(pat, strlen(pat), &buf);
	if (err != NULL) {
		CHECK(err[0] != '\0');
		return;
	}
	r = re_search(&buf, "xxabc", 5, 0, 5, NULL);
	CHECK(r >= -2 && r <= 5);
	r = re_search(&buf, "", 0, 0, 0, NULL);
	CHECK(r >= -2);
	r = re_match(&buf, "abc", 3, 0, NULL);
	CHECK(r >= -2 && r <= 3);
	regfree((regex_t *)&buf);
	memset(&buf, 0, sizeof buf);
}

static void expect_error(unsigned long syntax, const char *pat,
			 const char *want)
{
	const char *err;

	re_set_syntax(syntax);
	buf_reset();
	err = re_compile_pattern(pat, strlen(pat), &buf);
	if (err == NULL) {
		printf("FAIL: \"%s\" with syntax %#lx compiled, want \"%s\"\n",
		       pat, syntax, want);
		failures++;
		regfree((regex_t *)&buf);
		memset(&buf, 0, sizeof buf);
		return;
	}
	if (strcmp(err, want) != 0) {
		printf("FAIL: \"%s\" with syntax %#lx: error \"%s\", want \"%s\"\n",
		       pat, syntax, err, want);
		failures++;
	}
}

static void test_syntax_matrix(void)
{
	static const unsigned long bases[] = {
		RE_SYNTAX_POSIX_BASIC, RE_SYNTAX_POSIX_EXTENDED,
		RE_SYNTAX_EMACS, RE_SYNTAX_AWK, RE_SYNTAX_GREP,
		RE_SYNTAX_EGREP, RE_SYNTAX_POSIX_MINIMAL_BASIC,
		RE_SYNTAX_POSIX_MINIMAL_EXTENDED,
	};
	static const char *const pats[] = {
		"a", "^a$", "a^b", "a$b",
		"a\\{1,2\\}", "a{1,2}",
		"[[:alpha:]]", "[\\n]", "[^a]", "[]a]", "[a]^b", "[abc",
		"\\w\\b\\<x\\>", "\\`a\\'", "\\s", "\\d",
		"a\\+b\\?", "a+b?", "a\\|b", "a|b",
		"\\(a\\)\\1", "(a)\\1",
		".", "a\nb", "", "1a", "a*", "a\\{2\\}",
		"[", "\\", "a\\{", "a\\{1", "*", "\\(", "\\)",
		"a**", "[z-a]", "a\\{2,1\\}",
	};
	size_t b, p;
	unsigned bit;

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	for (b = 0; b < sizeof bases / sizeof bases[0]; b++) {
		re_set_syntax(bases[b]);
		for (p = 0; p < sizeof pats / sizeof pats[0]; p++)
			compile_and_probe(pats[p]);
	}
	/* Toggle each syntax bit individually. */
	for (bit = 0; bit < 32; bit++) {
		re_set_syntax(RE_SYNTAX_POSIX_EXTENDED ^ (1UL << bit));
		for (p = 0; p < sizeof pats / sizeof pats[0]; p++)
			compile_and_probe(pats[p]);
	}
}

static void test_documented_refusals(void)
{
	/* Hybrid BRE/ERE syntax: only some of the three NO_BK_* bits. */
	expect_error(RE_SYNTAX_POSIX_EXTENDED & ~RE_NO_BK_VBAR, "a",
		     "hybrid BRE/ERE syntax is not supported");
	expect_error(RE_SYNTAX_POSIX_EXTENDED & ~RE_NO_BK_PARENS, "a",
		     "hybrid BRE/ERE syntax is not supported");
	expect_error(RE_SYNTAX_POSIX_EXTENDED & ~RE_NO_BK_BRACES, "a",
		     "hybrid BRE/ERE syntax is not supported");

	expect_error(RE_SYNTAX_POSIX_EXTENDED | RE_CARET_ANCHORS_HERE, "a",
		     "RE_CARET_ANCHORS_HERE is not supported");
	expect_error(RE_SYNTAX_POSIX_EXTENDED | RE_NEWLINE_ALT, "a\nb",
		     "RE_NEWLINE_ALT is not supported");
	expect_error(RE_SYNTAX_EMACS & ~RE_CHAR_CLASSES, "[[:alpha:]]",
		     "character classes require RE_CHAR_CLASSES");
	expect_error(RE_SYNTAX_POSIX_BASIC & ~RE_INTERVALS, "a\\{1,2\\}",
		     "interval syntax requires RE_INTERVALS");
	expect_error(RE_SYNTAX_POSIX_EXTENDED | RE_BACKSLASH_ESCAPE_IN_LISTS,
		     "[\\n]",
		     "backslash escapes in bracket expressions are not supported");
	expect_error(RE_SYNTAX_EMACS | RE_NO_GNU_OPS, "\\w",
		     "GNU operators are not supported in this syntax");
	expect_error(RE_SYNTAX_EMACS & ~RE_NO_GNU_OPS, "\\`a\\'",
		     "GNU buffer anchors \\` and \\' are not supported");
	expect_error(RE_SYNTAX_EMACS & ~RE_NO_GNU_OPS, "\\t",
		     "C-style escape macros are not supported");
	expect_error(RE_SYNTAX_POSIX_EXTENDED, "(a)\\1",
		     "back-reference syntax is not supported");
	expect_error(RE_SYNTAX_POSIX_BASIC | RE_NO_BK_REFS, "a\\(b\\)\\1",
		     "back-reference syntax is not supported");
	expect_error(RE_SYNTAX_POSIX_EXTENDED | RE_BK_PLUS_QM, "a+b",
		     "RE_BK_PLUS_QM in ERE is not supported");
	expect_error(RE_SYNTAX_POSIX_BASIC & ~RE_BK_PLUS_QM, "a+",
		     "BRE plus/question syntax is not supported");
	expect_error(RE_SYNTAX_POSIX_EXTENDED | RE_LIMITED_OPS, "a+b",
		     "RE_LIMITED_OPS is not supported for this pattern");
	expect_error(RE_SYNTAX_POSIX_BASIC | RE_LIMITED_OPS, "a\\+b",
		     "RE_LIMITED_OPS is not supported for this pattern");
	expect_error(RE_SYNTAX_EMACS, "a^b",
		     "context-dependent anchors are not supported");
	expect_error(RE_SYNTAX_EMACS, "a$b",
		     "context-dependent anchors are not supported");
}

/* ------------------------------------------------------------------ */
/* Match entry points                                                 */
/* ------------------------------------------------------------------ */

static void test_match_edges(void)
{
	struct re_registers regs;
	char subject[400];
	regoff_t r;

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	buf_reset();
	CHECK(re_compile_pattern("(a)(b)(c)(d)(e)(f)(g)(h)(i)j",
				 strlen("(a)(b)(c)(d)(e)(f)(g)(h)(i)j"),
				 &buf) == NULL);

	/* Invalid arguments. */
	CHECK(re_search(NULL, "a", 1, 0, 1, NULL) == -2);
	CHECK(re_search(&buf, NULL, 1, 0, 1, NULL) == -2);
	CHECK(re_search(&buf, "a", -1, 0, 1, NULL) == -2);
	CHECK(re_search(&buf, "a", 1, -1, 1, NULL) == -1);
	CHECK(re_search(&buf, "a", 1, 2, 1, NULL) == -1);
	CHECK(re_search(&buf, "a", 1, 0, -1, NULL) == -2);
	CHECK(re_search(&buf, "a\0b", 3, 0, 3, NULL) == -2);
	CHECK(re_match(NULL, "a", 1, 0, NULL) == -2);
	CHECK(re_match(&buf, NULL, 1, 0, NULL) == -2);
	CHECK(re_match(&buf, "a", -1, 0, NULL) == -2);
	CHECK(re_match(&buf, "a", 1, -1, NULL) == -1);
	CHECK(re_match(&buf, "a", 1, 2, NULL) == -1);
	CHECK(re_match(&buf, "a\0b", 3, 0, NULL) == -2);

	/* No match: the required first byte fails before the engine. */
	CHECK(re_match(&buf, "zzz", 3, 0, NULL) == -1);
	/* start == len with a required first byte. */
	CHECK(re_search(&buf, "abc", 3, 3, 0, NULL) == -1);

	/* A long subject takes the heap buffer, and 10 groups take the heap
	 * match vector. */
	memset(subject, 'x', sizeof subject - 1);
	memcpy(subject + 300, "abcdefghij", 10);
	subject[sizeof subject - 1] = '\0';
	r = re_search(&buf, subject, sizeof subject - 1, 0,
		      sizeof subject - 1, NULL);
	CHECK(r == 300);

	/* Register allocation modes. */
	memset(&regs, 0, sizeof regs);
	r = re_search(&buf, "xabcdefghij", 11, 0, 11, &regs);
	CHECK(r == 1);
	CHECK(regs.num_regs > 0 && regs.start != NULL && regs.end != NULL);
	/* Mode 1: reuse the arrays when they are big enough. */
	r = re_search(&buf, "yabcdefghij", 11, 0, 11, &regs);
	CHECK(r == 1);
	/* Mode 1 with a smaller caller allocation: realloc grows it. */
	re_set_registers(&buf, &regs, 1, regs.start, regs.end);
	r = re_search(&buf, "zabcdefghij", 11, 0, 11, &regs);
	CHECK(r == 1);
	CHECK(regs.num_regs >= 2);
	/* Mode 2 (REGS_FIXED): caller-owned registers are used as-is. */
	re_set_registers(&buf, &regs, 0, NULL, NULL);
	CHECK(regs.num_regs == 0 && regs.start == NULL && regs.end == NULL);
	buf.regs_allocated = REGS_FIXED;
	r = re_search(&buf, "abcdefghij", 10, 0, 10, &regs);
	CHECK(r == 0);
	CHECK(regs.num_regs == 0);
	regs.start = malloc(16 * sizeof *regs.start);
	regs.end = malloc(16 * sizeof *regs.end);
	regs.num_regs = 16;
	CHECK(regs.start != NULL && regs.end != NULL);
	r = re_search(&buf, "abcdefghij", 10, 0, 10, &regs);
	CHECK(r == 0);
	CHECK(regs.start[0] == 0 && regs.end[0] == 10);
	/* Slots past the match count are cleared. */
	CHECK(regs.start[15] == -1 && regs.end[15] == -1);
	free(regs.start);
	free(regs.end);
	/* NULL registers are always accepted. */
	CHECK(re_search(&buf, "abcdefghij", 10, 0, 10, NULL) == 0);

	/* A caller array that vanished (as after a failed allocation) is
	 * reported as an error, not written through. */
	re_set_registers(&buf, &regs, 100, NULL, NULL);
	CHECK(regs.start != NULL && regs.end != NULL);
	free(regs.start);
	regs.start = NULL;
	CHECK(re_search(&buf, "abcdefghij", 10, 0, 10, &regs) == -2);
	free(regs.end);

	regfree((regex_t *)&buf);
	memset(&buf, 0, sizeof buf);

	/* Two-string forms: NULL pieces of length zero are allowed, negative
	 * lengths and NULL pieces of nonzero length are not. */
	buf_reset();
	CHECK(re_compile_pattern("abc", 3, &buf) == NULL);
	CHECK(re_search_2(&buf, "ab", 2, "c", 1, 0, 3, NULL, 3) == 0);
	CHECK(re_match_2(&buf, "ab", 2, "c", 1, 0, NULL, 3) == 3);
	CHECK(re_search_2(&buf, NULL, 0, "abc", 3, 0, 3, NULL, 3) == 0);
	CHECK(re_search_2(&buf, "abc", -1, "abc", 3, 0, 3, NULL, 3) == -2);
	CHECK(re_search_2(&buf, "abc", 3, "abc", -1, 0, 3, NULL, 3) == -2);
	CHECK(re_search_2(&buf, NULL, 1, "abc", 3, 0, 3, NULL, 3) == -2);
	CHECK(re_search_2(&buf, "abc", 3, NULL, 1, 0, 3, NULL, 3) == -2);
	regfree((regex_t *)&buf);
	memset(&buf, 0, sizeof buf);
}

/* ------------------------------------------------------------------ */
/* Error strings                                                      */
/* ------------------------------------------------------------------ */

static void test_error_strings(void)
{
	static const int codes[] = {
		REG_NOERROR, REG_NOMATCH, REG_BADPAT, REG_ECOLLATE,
		REG_ECTYPE, REG_EESCAPE, REG_ESUBREG, REG_EBRACK,
		REG_EPAREN, REG_EBRACE, REG_BADBR, REG_ERANGE,
		REG_ESPACE, REG_BADRPT, REG_ENOSYS,
	};
	char msg[128];
	size_t i, n;

	for (i = 0; i < sizeof codes / sizeof codes[0]; i++) {
		msg[0] = '\0';
		n = regerror(codes[i], NULL, msg, sizeof msg);
		CHECK(n > 0);
		CHECK(msg[0] != '\0');
	}
	/* Unknown error code. */
	CHECK(regerror(12345, NULL, msg, sizeof msg) > 0);
	/* Tiny output buffer: truncated but NUL terminated, and the return
	 * value is the size the full message needs. */
	memset(msg, 'x', sizeof msg);
	n = regerror(REG_BADPAT, NULL, msg, 4);
	CHECK(msg[3] == '\0');
	CHECK(n > 4);
}

/* ------------------------------------------------------------------ */
/* re_comp / re_exec                                                  */
/* ------------------------------------------------------------------ */

static void test_re_comp(void)
{
	char *err;

	err = re_comp("a+b");
	CHECK(err == NULL);
	CHECK(re_exec("aaab") == 1);
	CHECK(re_exec("b") == 0);
	err = re_comp("[");
	CHECK(err != NULL && err[0] != '\0');
	err = re_comp("xy");
	CHECK(err == NULL);
	CHECK(re_exec("xy") == 1);
}

int main(void)
{
	unsigned long saved = re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);

	test_syntax_matrix();
	test_documented_refusals();
	test_match_edges();
	test_error_strings();
	test_re_comp();
	re_set_syntax(saved);

	if (failures != 0) {
		printf("%d FAILURE(S)\n", failures);
		return 1;
	}
	printf("all regex_syntax_edges checks passed\n");
	return 0;
}
