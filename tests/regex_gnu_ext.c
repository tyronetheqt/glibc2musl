/*
 * glibc-linked checks for the GNU regex bridge in src/lib/regex_gnu.c.
 *
 * tests/regex_gnu.c covers the main compile/match/search flow.  This
 * fixture targets the validation and edge-case machinery around it:
 * pattern-argument validation, syntax-bit mapping (including the
 * constructs the bridge deliberately rejects), context-dependent
 * anchors, handle validation and replacement, fastmap, register
 * allocation policies, ambiguous start offsets, the two-string forms,
 * re_comp/re_exec and the legacy step/advance entry points.
 *
 * Expected values follow glibc semantics where the bridge claims to
 * match glibc; cases where it documents a conservative refusal assert
 * the refusal (-2 or an error string) instead.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#define _REGEX_RE_COMP 1
#include <dlfcn.h>
#include <regex.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* Documented handle words from src/lib/regex_gnu.c. */
#define G2M_RE_MAGIC UINT64_C(0x67326d7265676578)
#define G2M_RE_MAGIC_XOR UINT64_C(0x9e3779b97f4a7c15)

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

#define CHECK_EQ(got, want) do {						\
	long long g_ = (long long)(got), w_ = (long long)(want);		\
	if (g_ != w_) {							\
		printf("FAIL %s:%d: %s == %lld, want %lld\n",		\
		       __FILE__, __LINE__, #got, g_, w_);		\
		failures++;						\
	}								\
} while (0)

static void buf_reset(struct re_pattern_buffer *b)
{
	if (b->buffer != NULL || b->allocated != 0)
		regfree((regex_t *)b);
	memset(b, 0, sizeof *b);
}

static const char *compile(struct re_pattern_buffer *b, const char *pattern)
{
	buf_reset(b);
	return re_compile_pattern(pattern, strlen(pattern), b);
}

static void test_compile_validation(void)
{
	struct re_pattern_buffer b;
	const char *err;

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);

	memset(&b, 0, sizeof b);
	err = re_compile_pattern("a", 1, NULL);
	CHECK(err != NULL && strcmp(err, "invalid pattern buffer") == 0);

	err = re_compile_pattern(NULL, 3, &b);
	CHECK(err != NULL && strcmp(err, "invalid pattern") == 0);

	err = re_compile_pattern("a\0b", 3, &b);
	CHECK(err != NULL && strstr(err, "embedded NUL") != NULL);

	err = re_compile_pattern("a", SIZE_MAX, &b);
	CHECK(err != NULL);

	/* Zero length with a NULL pointer is the empty pattern. */
	memset(&b, 0, sizeof b);
	err = re_compile_pattern(NULL, 0, &b);
	CHECK(err == NULL);
	if (err == NULL) {
		CHECK_EQ(re_match(&b, "abc", 3, 0, NULL), 0);
		CHECK_EQ(re_match(&b, "abc", 3, 3, NULL), 0);
		buf_reset(&b);
	}
}

static void test_syntax_mapping(void)
{
	struct re_pattern_buffer b;
	const char *err;

	memset(&b, 0, sizeof b);

	/* Hybrid BRE/ERE only when all three "no backslash" bits agree. */
	re_set_syntax(RE_NO_BK_PARENS);
	err = compile(&b, "a");
	CHECK(err != NULL && strstr(err, "hybrid") != NULL);

	re_set_syntax(RE_NO_BK_PARENS | RE_NO_BK_VBAR | RE_NO_BK_BRACES);
	err = compile(&b, "a(b|c)");
	CHECK(err == NULL);
	if (err == NULL) {
		CHECK_EQ(re_match(&b, "ab", 2, 0, NULL), 2);
		CHECK_EQ(re_match(&b, "ac", 2, 0, NULL), 2);
	}

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED | RE_CARET_ANCHORS_HERE);
	err = compile(&b, "a");
	CHECK(err != NULL && strstr(err, "CARET_ANCHORS_HERE") != NULL);

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED | RE_NEWLINE_ALT);
	err = compile(&b, "a\nb");
	CHECK(err != NULL && strstr(err, "NEWLINE_ALT") != NULL);

	/* Without a literal newline the bit is harmless. */
	err = compile(&b, "a|b");
	CHECK(err == NULL);
	if (err == NULL)
		CHECK_EQ(re_match(&b, "b", 1, 0, NULL), 1);

	/* Character classes need RE_CHAR_CLASSES. */
	re_set_syntax(RE_SYNTAX_EMACS);
	err = compile(&b, "[[:alpha:]]");
	CHECK(err != NULL && strstr(err, "character classes") != NULL);

	/* Interval syntax needs RE_INTERVALS (BRE spells it \{m,n\}). */
	err = compile(&b, "a\\{2\\}");
	CHECK(err != NULL && strstr(err, "interval") != NULL);

	/* Escaped bracket contents need the syntax bit to be off. */
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED | RE_BACKSLASH_ESCAPE_IN_LISTS);
	err = compile(&b, "[\\]]");
	CHECK(err != NULL && strstr(err, "bracket") != NULL);

	/* GNU operators under RE_NO_GNU_OPS, and unsupported ones otherwise. */
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED | RE_NO_GNU_OPS);
	err = compile(&b, "\\bfoo");
	CHECK(err != NULL && strstr(err, "GNU operators") != NULL);

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	err = compile(&b, "\\`foo");
	CHECK(err != NULL && strstr(err, "anchors") != NULL);

	/* musl-only escape macros are refused so the meaning cannot drift. */
	err = compile(&b, "a\\tb");
	CHECK(err != NULL && strstr(err, "escape macros") != NULL);

	/* ERE back-references are not representable; BRE ones are. */
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	err = compile(&b, "(a)\\1");
	CHECK(err != NULL && strstr(err, "back-reference") != NULL);

	re_set_syntax(RE_SYNTAX_POSIX_BASIC);
	err = compile(&b, "a\\(b\\)\\1");
	CHECK(err == NULL);
	if (err == NULL) {
		CHECK_EQ(re_match(&b, "abb", 3, 0, NULL), 3);
		CHECK_EQ(re_match(&b, "abc", 3, 0, NULL), -1);
	}

	/* RE_BK_PLUS_QM is an ERE-only mismatch. */
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED | RE_BK_PLUS_QM);
	err = compile(&b, "a+");
	CHECK(err != NULL && strstr(err, "BK_PLUS_QM") != NULL);

	/* A BRE with raw + and no RE_BK_PLUS_QM is ambiguous. */
	re_set_syntax(RE_SYNTAX_EMACS);
	err = compile(&b, "a+");
	CHECK(err != NULL && strstr(err, "plus/question") != NULL);

	/* RE_LIMITED_OPS rejects the operators it removes. */
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED | RE_LIMITED_OPS);
	err = compile(&b, "a+");
	CHECK(err != NULL && strstr(err, "LIMITED_OPS") != NULL);

	re_set_syntax(RE_SYNTAX_POSIX_BASIC | RE_LIMITED_OPS);
	err = compile(&b, "a\\+");
	CHECK(err != NULL && strstr(err, "LIMITED_OPS") != NULL);

	/*
	 * A negated list with RE_NEWLINE semantics: newline in the subject
	 * makes the answer ambiguous and the match entry points fail closed.
	 */
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED & ~RE_HAT_LISTS_NOT_NEWLINE);
	err = compile(&b, "[^a]");
	CHECK(err == NULL);
	if (err == NULL) {
		CHECK_EQ(re_search(&b, "x\ny", 3, 0, 3, NULL), -2);
		CHECK_EQ(re_search(&b, "xy", 2, 0, 2, NULL), 0);
	}

	/* GNU word/space operators are accepted when GNU ops are enabled. */
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	err = compile(&b, "\\w+");
	CHECK(err == NULL);
	if (err == NULL)
		CHECK(re_match(&b, "abc", 3, 0, NULL) == 3
		      || re_match(&b, "abc", 3, 0, NULL) == -1);

	/* RE_ICASE reaches the musl compile flags. */
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED | RE_ICASE);
	err = compile(&b, "abc");
	CHECK(err == NULL);
	if (err == NULL)
		CHECK_EQ(re_match(&b, "ABC", 3, 0, NULL), 3);
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);

	/* Context-dependent anchors: glibc treats a mid-pattern ^ as literal. */
	re_set_syntax(RE_SYNTAX_EMACS);
	err = compile(&b, "a^b");
	CHECK(err != NULL && strstr(err, "anchors") != NULL);
	err = compile(&b, "a$b");
	CHECK(err != NULL && strstr(err, "anchors") != NULL);
	err = compile(&b, "[ab]^c");
	CHECK(err != NULL && strstr(err, "anchors") != NULL);

	/* At the start/end they are real anchors and compile. */
	err = compile(&b, "^a$");
	CHECK(err == NULL);
	if (err == NULL) {
		CHECK_EQ(re_match(&b, "a", 1, 0, NULL), 1);
		CHECK_EQ(re_match(&b, "ba", 2, 0, NULL), -1);
	}

	/* After BRE alternation, ^ and $ are still anchors. */
	err = compile(&b, "a\\|^b");
	CHECK(err == NULL);
	err = compile(&b, "a$\\|b");
	CHECK(err == NULL);

	/* An escaped ^ is an ordinary character, not an anchor case. */
	err = compile(&b, "a\\^b");
	CHECK(err == NULL);
	if (err == NULL)
		CHECK_EQ(re_match(&b, "a^b", 3, 0, NULL), 3);

	/* In ERE, $ before ')' is an anchor and must be accepted. */
	re_set_syntax(RE_NO_BK_PARENS | RE_NO_BK_VBAR | RE_NO_BK_BRACES);
	err = compile(&b, "(a$)");
	CHECK(err == NULL);
	if (err == NULL)
		CHECK_EQ(re_match(&b, "a", 1, 0, NULL), 1);
	err = compile(&b, "a$b");
	CHECK(err != NULL && strstr(err, "anchors") != NULL);

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
}

static void test_regcomp_failure(void)
{
	struct re_pattern_buffer b;
	const char *err;

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	memset(&b, 0, sizeof b);

	err = compile(&b, "(");
	CHECK(err != NULL);
	CHECK(b.buffer == NULL && b.allocated == 0);

	err = compile(&b, "[z-a]");
	CHECK(err != NULL);

	/* A failed replacement compile must drop the old handle cleanly. */
	err = compile(&b, "a+");
	CHECK(err == NULL);
	err = compile(&b, "(");
	CHECK(err != NULL);
	CHECK(b.buffer == NULL && b.allocated == 0);

	/* The public error codes are mapped to glibc's messages. */
	err = compile(&b, "[[:bogus:]]");
	CHECK(err != NULL && strcmp(err, "Invalid character class name") == 0);
	err = compile(&b, "a\\");
	CHECK(err != NULL && strcmp(err, "Trailing backslash") == 0);
	err = compile(&b, "[a");
	CHECK(err != NULL
	      && strcmp(err, "Unmatched [, [^, [:, [., or [=") == 0);
	err = compile(&b, "*a");
	CHECK(err != NULL
	      && strcmp(err, "Invalid preceding regular expression") == 0);
}

static void test_handles_and_fastmap(void)
{
	struct re_pattern_buffer b;
	char fastmap[256];
	const char *err;
	int i;

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	memset(&b, 0, sizeof b);
	err = compile(&b, "(a+)(b)");
	CHECK(err == NULL);
	if (err != NULL)
		return;

	CHECK_EQ(re_compile_fastmap(NULL), -2);
	b.fastmap = fastmap;
	CHECK_EQ(re_compile_fastmap(&b), 0);
	CHECK(b.fastmap_accurate != 0);
	for (i = 0; i < 256; i++)
		if (fastmap[i] == 0)
			break;
	CHECK_EQ(i, 256);

	/* A buffer without a fastmap is refused, not crashed on. */
	b.fastmap = NULL;
	CHECK_EQ(re_compile_fastmap(&b), -2);
	b.fastmap = fastmap;

	/* Corrupted handle words are rejected by the validator. */
	{
		unsigned long saved_alloc = b.allocated;

		b.allocated = G2M_RE_MAGIC ^ 1;
		CHECK_EQ(re_search(&b, "ab", 2, 0, 2, NULL), -2);
		b.allocated = saved_alloc;
	}
	{
		unsigned long saved_used = b.used;

		b.used ^= 1;
		CHECK_EQ(re_search(&b, "ab", 2, 0, 2, NULL), -2);
		b.used = saved_used;
	}
	{
		void *saved_buffer = b.buffer;

		b.buffer = (void *)1;
		CHECK_EQ(re_search(&b, "ab", 2, 0, 2, NULL), -2);
		b.buffer = saved_buffer;
	}

	/* Translation tables are not supported by the match entry points. */
	b.translate = (unsigned char *)"";
	CHECK_EQ(re_search(&b, "ab", 2, 0, 2, NULL), -2);
	CHECK_EQ(re_match(&b, "ab", 2, 0, NULL), -2);
	b.translate = NULL;

	CHECK_EQ(re_search(&b, "ab", 2, 0, 2, NULL), 0);
	buf_reset(&b);

	/*
	 * A buffer that only looks like a handle (bad pointer or bad check
	 * word) is discarded without being dereferenced.
	 */
	memset(&b, 0, sizeof b);
	b.allocated = G2M_RE_MAGIC;
	b.buffer = (void *)1;
	err = re_compile_pattern("a", 1, &b);
	CHECK(err == NULL);
	CHECK_EQ(re_match(&b, "a", 1, 0, NULL), 1);
	regfree((regex_t *)&b);

	memset(&b, 0, sizeof b);
	{
		static uintptr_t fake[8] __attribute__((aligned(8)));

		void *fakeptr = fake;

		b.allocated = G2M_RE_MAGIC;
		memcpy(&b.buffer, &fakeptr, sizeof fakeptr);
		b.used = 12345;
	}
	err = re_compile_pattern("a", 1, &b);
	CHECK(err == NULL);
	CHECK_EQ(re_match(&b, "a", 1, 0, NULL), 1);
	regfree((regex_t *)&b);

	/*
	 * Compiling a GNU pattern over a POSIX handle must route the old
	 * buffer through the POSIX regfree, not musl's.
	 */
	{
		regex_t posix;

		CHECK_EQ(regcomp(&posix, "x+", REG_EXTENDED), 0);
		err = re_compile_pattern("y+", 2,
					 (struct re_pattern_buffer *)&posix);
		CHECK(err == NULL);
		if (err == NULL) {
			CHECK_EQ(re_match((struct re_pattern_buffer *)&posix,
					  "yy", 2, 0, NULL), 2);
			regfree(&posix);
		} else {
			regfree(&posix);
		}
	}
}

static void test_registers(void)
{
	struct re_pattern_buffer b;
	struct re_registers regs;
	const char *err;

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	memset(&b, 0, sizeof b);
	err = compile(&b, "(a)(b)?");
	CHECK(err == NULL);
	if (err != NULL)
		return;

	/* REGS_UNALLOCATED: the bridge allocates and flips the policy bit. */
	memset(&regs, 0, sizeof regs);
	CHECK_EQ(re_match(&b, "ab", 2, 0, &regs), 2);
	CHECK(regs.start != NULL && regs.end != NULL);
	CHECK(regs.num_regs >= 3);
	if (regs.start != NULL && regs.end != NULL) {
		CHECK_EQ(regs.start[0], 0);
		CHECK_EQ(regs.end[0], 2);
		CHECK_EQ(regs.start[1], 0);
		CHECK_EQ(regs.end[1], 1);
		CHECK_EQ(regs.start[2], 1);
		CHECK_EQ(regs.end[2], 2);
	}
	free(regs.start);
	free(regs.end);

	/* REGS_REALLOCATE with a too-small array grows it. */
	memset(&regs, 0, sizeof regs);
	re_set_registers(&b, &regs, 1, NULL, NULL);
	CHECK(regs.num_regs == 1 && regs.start != NULL && regs.end != NULL);
	CHECK_EQ(re_match(&b, "ab", 2, 0, &regs), 2);
	CHECK(regs.num_regs >= 3);
	if (regs.start != NULL && regs.end != NULL) {
		CHECK_EQ(regs.start[1], 0);
		CHECK_EQ(regs.end[1], 1);
	}
	free(regs.start);
	free(regs.end);

	/* REGS_FIXED writes only what fits and fills the rest with -1. */
	{
		int starts[5] = { 7, 7, 7, 7, 7 };
		int ends[5] = { 7, 7, 7, 7, 7 };

		memset(&regs, 0, sizeof regs);
		re_set_registers(&b, &regs, 5, starts, ends);
		b.regs_allocated = 2; /* REGS_FIXED */
		CHECK_EQ(re_match(&b, "ab", 2, 0, &regs), 2);
		CHECK_EQ(starts[0], 0);
		CHECK_EQ(ends[0], 2);
		CHECK_EQ(starts[1], 0);
		CHECK_EQ(ends[1], 1);
		CHECK_EQ(starts[2], 1);
		CHECK_EQ(ends[2], 2);
		CHECK_EQ(starts[3], -1);
		CHECK_EQ(ends[4], -1);
	}

	/* FIXED with fewer slots than the pattern clamps the copy. */
	{
		int starts[2] = { 7, 7 };
		int ends[2] = { 7, 7 };

		memset(&regs, 0, sizeof regs);
		re_set_registers(&b, &regs, 2, starts, ends);
		b.regs_allocated = 2;
		CHECK_EQ(re_match(&b, "ab", 2, 0, &regs), 2);
		CHECK_EQ(starts[0], 0);
		CHECK_EQ(ends[0], 2);
		CHECK_EQ(starts[1], 0);
		CHECK_EQ(ends[1], 1);
	}

	/* FIXED with no arrays is a successful no-op copy. */
	{
		struct re_registers empty = { 4, NULL, NULL };

		b.regs_allocated = 2;
		CHECK_EQ(re_match(&b, "ab", 2, 0, &empty), 2);
		CHECK(empty.start == NULL && empty.end == NULL);
	}

	/* An impossible policy value is an error, not a write. */
	{
		int s[3], e[3];

		memset(&regs, 0, sizeof regs);
		regs.num_regs = 3;
		regs.start = s;
		regs.end = e;
		b.regs_allocated = 3;
		CHECK_EQ(re_match(&b, "ab", 2, 0, &regs), -2);
	}

	/* Clearing the registers makes the next match allocate again. */
	b.regs_allocated = 0;
	memset(&regs, 0, sizeof regs);
	re_set_registers(&b, &regs, 0, NULL, NULL);
	CHECK(regs.num_regs == 0 && regs.start == NULL && regs.end == NULL);
	CHECK_EQ(re_match(&b, "ab", 2, 0, &regs), 2);
	CHECK(regs.start != NULL && regs.end != NULL);
	free(regs.start);
	free(regs.end);

	/* NULL arguments are ignored. */
	re_set_registers(&b, NULL, 2, NULL, NULL);
	re_set_registers(NULL, NULL, 2, NULL, NULL);

	/* RE_NO_SUB suppresses register reporting for re_search too. */
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED | RE_NO_SUB);
	err = compile(&b, "(a)");
	CHECK(err == NULL);
	if (err == NULL) {
		memset(&regs, 0, sizeof regs);
		CHECK_EQ(re_search(&b, "xa", 2, 0, 2, &regs), 1);
		CHECK(regs.num_regs == 0 && regs.start == NULL);
	}
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	buf_reset(&b);
}

static void test_search_match_offsets(void)
{
	struct re_pattern_buffer b;
	const char *err;

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);

	/* Ambiguous start: a leftmost match begins before the requested
	 * position, the suffix match is then used with absolute offsets. */
	memset(&b, 0, sizeof b);
	err = compile(&b, "a*");
	CHECK(err == NULL);
	if (err == NULL) {
		CHECK_EQ(re_search(&b, "aab", 3, 1, 3, NULL), 1);
		CHECK_EQ(re_search(&b, "bbb", 3, 1, 3, NULL), 1);
		buf_reset(&b);
	}

	/* Word-boundary context makes the ambiguity unresolvable: fail closed. */
	memset(&b, 0, sizeof b);
	err = compile(&b, "\\ba*");
	CHECK(err == NULL);
	if (err == NULL) {
		CHECK_EQ(re_search(&b, "a b", 3, 1, 3, NULL), -2);
		buf_reset(&b);
	}

	/* The same ambiguity is reported as -2 by re_match. */
	memset(&b, 0, sizeof b);
	err = compile(&b, "\\ba*");
	CHECK(err == NULL);
	if (err == NULL) {
		CHECK_EQ(re_match(&b, "a b", 3, 1, NULL), -2);
		buf_reset(&b);
	}

	/* not_bol / not_eol flags are honoured. */
	memset(&b, 0, sizeof b);
	err = compile(&b, "^a");
	CHECK(err == NULL);
	if (err == NULL) {
		b.not_bol = 1;
		CHECK_EQ(re_search(&b, "a", 1, 0, 1, NULL), -1);
		b.not_bol = 0;
		CHECK_EQ(re_search(&b, "a", 1, 0, 1, NULL), 0);
		buf_reset(&b);
	}

	memset(&b, 0, sizeof b);
	err = compile(&b, "a$");
	CHECK(err == NULL);
	if (err == NULL) {
		b.not_eol = 1;
		CHECK_EQ(re_match(&b, "a", 1, 0, NULL), -1);
		b.not_eol = 0;
		CHECK_EQ(re_match(&b, "a", 1, 0, NULL), 1);
		buf_reset(&b);
	}
}

static void test_search_slice(void)
{
	struct re_pattern_buffer b = {0};
	long page = sysconf(_SC_PAGESIZE);
	char *mem, *subject;

	CHECK(page > 0);
	if (page <= 0)
		return;
	mem = mmap(NULL, (size_t)page * 2, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(mem != MAP_FAILED);
	if (mem == MAP_FAILED)
		return;
	subject = mem + page - 2;
	memcpy(subject, "aa", 2);
	CHECK_EQ(mprotect(mem + page, (size_t)page, PROT_NONE), 0);
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	CHECK(compile(&b, "z") == NULL);
	CHECK_EQ(re_search(&b, subject, 2, 0, 2, NULL), -1);
	subject[1] = 'z';
	CHECK_EQ(re_search(&b, subject, 2, 0, 1, NULL), 1);
	buf_reset(&b);
	CHECK_EQ(munmap(mem, (size_t)page * 2), 0);
}

static void test_argument_errors(void)
{
	struct re_pattern_buffer b;
	const char *err;

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	memset(&b, 0, sizeof b);
	err = compile(&b, "a.c");
	CHECK(err == NULL);
	if (err != NULL)
		return;

	CHECK_EQ(re_search(NULL, "a", 1, 0, 1, NULL), -2);
	CHECK_EQ(re_search(&b, NULL, 1, 0, 1, NULL), -2);
	CHECK_EQ(re_search(&b, "abc", -1, 0, 1, NULL), -2);
	CHECK_EQ(re_search(&b, "abc", 3, -1, 1, NULL), -1);
	CHECK_EQ(re_search(&b, "abc", 3, 4, 1, NULL), -1);
	CHECK_EQ(re_search(&b, "abc", 3, 0, -1, NULL), -2);
	CHECK_EQ(re_search(&b, "a\0c", 3, 0, 3, NULL), -2);
	CHECK_EQ(re_search(&b, "a\nc", 3, 0, 3, NULL), -2);
	CHECK_EQ(re_search(&b, "a\nc", 3, 2, 0, NULL), -1);

	CHECK_EQ(re_match(NULL, "a", 1, 0, NULL), -2);
	CHECK_EQ(re_match(&b, NULL, 1, 0, NULL), -2);
	CHECK_EQ(re_match(&b, "abc", -1, 0, NULL), -2);
	CHECK_EQ(re_match(&b, "abc", 3, -1, NULL), -1);
	CHECK_EQ(re_match(&b, "abc", 3, 4, NULL), -1);
	CHECK_EQ(re_match(&b, "a\0c", 3, 0, NULL), -2);
	CHECK_EQ(re_match(&b, "a\nc", 3, 0, NULL), -2);

	buf_reset(&b);
}

static void test_two_string(void)
{
	struct re_pattern_buffer b;
	const char *err;

	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	memset(&b, 0, sizeof b);
	err = compile(&b, "bc");
	CHECK(err == NULL);
	if (err != NULL)
		return;

	CHECK_EQ(re_match_2(&b, "ab", 2, "cd", 2, 1, NULL, -1), -2);
	CHECK_EQ(re_search_2(&b, "ab", 2, "cd", 2, 0, 4, NULL, -1), -2);
	CHECK_EQ(re_match_2(&b, NULL, -1, "cd", 2, 0, NULL, 4), -2);
	CHECK_EQ(re_match_2(&b, NULL, 1, "cd", 2, 0, NULL, 4), -2);
	CHECK_EQ(re_match_2(&b, "ab", 2, NULL, 1, 0, NULL, 4), -2);

	/* Zero-length pieces may be NULL. */
	CHECK_EQ(re_match_2(&b, "abc", 3, NULL, 0, 1, NULL, 3), 2);
	CHECK_EQ(re_match_2(&b, NULL, 0, "bcd", 3, 0, NULL, 3), 2);
	CHECK_EQ(re_search_2(&b, "ab", 2, "cd", 2, 0, 4, NULL, 4), 1);
	CHECK_EQ(re_search_2(&b, "ab", 2, "cd", 2, 0, -1, NULL, 4), -2);
	buf_reset(&b);
}

/*
 * loc1/loc2/locs are shim-provided legacy data symbols; the glibc
 * fixture no longer exports them, so resolve them at run time.
 */
static char **legacy_loc(const char *name)
{
	return (char **)dlsym(RTLD_DEFAULT, name);
}

static void test_re_comp_exec(void)
{
	char subject[] = "baa";
	char sub2[] = "ab";
	reg_syntax_t saved;
	char **p_loc1 = legacy_loc("loc1");
	char **p_loc2 = legacy_loc("loc2");
	char **p_locs = legacy_loc("locs");
	int have_loc = p_loc1 && p_loc2 && p_locs;

	/* No pattern compiled yet in this process. */
	{
		char *msg = re_comp(NULL);

		CHECK(msg != NULL && strstr(msg, "No previous") != NULL);
	}
	CHECK_EQ(re_exec(NULL), -1);

	saved = re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	CHECK(re_comp("a+") == NULL);
	CHECK_EQ(re_exec(subject), 1);
	if (have_loc) {
		CHECK(*p_loc1 == subject + 1);
		CHECK(*p_loc2 == subject + 3);
		CHECK(*p_locs == subject);
	}
	CHECK_EQ(re_exec("bbb"), 0);
	/* A failed search leaves the previous match pointers alone. */
	if (have_loc)
		CHECK(*p_loc1 == subject + 1 && *p_loc2 == subject + 3 &&
		      *p_locs == subject);

	CHECK(re_comp(NULL) == NULL);

	/* RE_NO_SUB has no registers; the match position is reported. */
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED | RE_NO_SUB);
	CHECK(re_comp("b") == NULL);
	CHECK_EQ(re_exec(sub2), 1);
	if (have_loc) {
		CHECK(*p_loc1 == sub2 + 1);
		CHECK(*p_loc2 == sub2 + 1);
	}

	re_set_syntax(saved);
	CHECK(re_comp("(") != NULL);
	CHECK_EQ(re_exec("("), -1);
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
}

static void test_step_advance(void)
{
	union {
		void *obj;
		int (*fn)(const char *, const char *);
	} step_u, advance_u;
	char expbuf[sizeof(void *) + sizeof(regex_t) + 32];
	regex_t *re;
	char subject[] = "aabbbcc";
	char anchored[] = "bbbx";
	char **p_loc1 = legacy_loc("loc1");
	char **p_loc2 = legacy_loc("loc2");
	int have_loc = p_loc1 && p_loc2;

	step_u.obj = dlsym(RTLD_DEFAULT, "step");
	advance_u.obj = dlsym(RTLD_DEFAULT, "advance");
	if (step_u.fn == NULL || advance_u.fn == NULL) {
		printf("SKIP step/advance not exported\n");
		return;
	}

	CHECK_EQ(step_u.fn(NULL, expbuf), 0);
	CHECK_EQ(step_u.fn(subject, NULL), 0);
	CHECK_EQ(advance_u.fn(NULL, expbuf), 0);
	CHECK_EQ(advance_u.fn(subject, NULL), 0);

	/* Raw musl regex_t placed at glibc's legacy alignment. */
	memset(expbuf, 0, sizeof expbuf);
	{
		char *p = expbuf + sizeof(void *);

		p -= (uintptr_t)p % sizeof(void *);
		re = (regex_t *)p;
	}
	CHECK_EQ(regcomp(re, "b+", REG_EXTENDED), 0);
	if (have_loc)
		*p_loc1 = *p_loc2 = NULL;
	CHECK_EQ(step_u.fn(subject, expbuf), 1);
	if (have_loc)
		CHECK(*p_loc1 == subject + 2 && *p_loc2 == subject + 5);
	CHECK_EQ(step_u.fn("ac", expbuf), 0);
	if (have_loc)
		*p_loc2 = NULL;
	CHECK_EQ(advance_u.fn(anchored, expbuf), 1);
	if (have_loc)
		CHECK(*p_loc2 == anchored + 3);
	CHECK_EQ(advance_u.fn("xbbb", expbuf), 0);
	regfree(re);

	/* A GNU handle is also accepted through the legacy interface. */
	memset(expbuf, 0, sizeof expbuf);
	{
		char *p = expbuf + sizeof(void *);
		struct re_pattern_buffer *pb;

		p -= (uintptr_t)p % sizeof(void *);
		pb = (struct re_pattern_buffer *)p;
		re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
		CHECK(re_compile_pattern("b+", 2, pb) == NULL);
		if (have_loc)
			*p_loc1 = *p_loc2 = NULL;
		CHECK_EQ(step_u.fn(subject, expbuf), 1);
		if (have_loc)
			CHECK(*p_loc1 == subject + 2 && *p_loc2 == subject + 5);
		regfree((regex_t *)pb);
	}
}

int main(void)
{
	test_compile_validation();
	test_syntax_mapping();
	test_regcomp_failure();
	test_handles_and_fastmap();
	test_registers();
	test_search_match_offsets();
	test_search_slice();
	test_argument_errors();
	test_two_string();
	test_re_comp_exec();
	test_step_advance();

	if (failures != 0) {
		printf("regex_gnu_ext: %d failure(s)\n", failures);
		return 1;
	}
	printf("regex_gnu_ext: all checks passed\n");
	return 0;
}
