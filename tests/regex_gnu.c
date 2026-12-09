/* GNU regex API through the public re_* interface: compile, match, search,
   registers and fastmap.  Expected values follow glibc semantics.  */

#define _GNU_SOURCE
#define _REGEX_RE_COMP 1
#include <dlfcn.h>
#include <regex.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Not declared by the installed <regex.h>; glibc exports it as data.  */
extern int re_max_failures;

/*
 * The legacy <regexp.h> symbols are provided by the shim but are no longer
 * exported by the glibc fixture this test links against, so they are looked
 * up at run time instead of at link time.
 */
typedef int (*step_fn)(const char *string, const char *expbuf);
typedef int (*advance_fn)(const char *string, const char *expbuf);
typedef void (*tr_break_fn)(void);

static int failures;

static void check_int(const char *what, int got, int want)
{
	if (got == want)
		return;
	printf("FAIL %s: got %d, want %d\n", what, got, want);
	failures++;
}

static void check_true(const char *what, int condition)
{
	if (condition)
		return;
	printf("FAIL %s\n", what);
	failures++;
}

static void check_match(const char *what, regoff_t got_so, regoff_t got_eo,
			regoff_t want_so, regoff_t want_eo)
{
	if (got_so == want_so && got_eo == want_eo)
		return;
	printf("FAIL %s: got [%d,%d), want [%d,%d)\n", what,
	       (int)got_so, (int)got_eo, (int)want_so, (int)want_eo);
	failures++;
}

/*
 * The legacy interface expects EXPBUF to point into a buffer whose regex_t
 * begins at the next pointer-aligned address after EXPBUF + sizeof(void *),
 * exactly the alignment glibc's misc/regexp.c applies before calling regexec.
 */
static regex_t *legacy_expbuf(char *expbuf)
{
	char *p = expbuf + sizeof(void *);

	p -= (uintptr_t)p % sizeof(void *);
	return (regex_t *)p;
}

int main(void)
{
	struct re_pattern_buffer buf;
	struct re_registers regs;
	char fastmap[256];
	const char *err;
	regoff_t pos;
	int i;

	/* re_syntax_options must be the same object the caller writes: it is
	   subject to a copy relocation in typical non-PIE executables.  */
	re_set_syntax(RE_SYNTAX_EMACS);
	check_int("re_set_syntax round trip",
		  (int)re_set_syntax(RE_SYNTAX_POSIX_EXTENDED),
		  (int)RE_SYNTAX_EMACS);

	/* Anchored matching and subexpressions.  */
	memset(&buf, 0, sizeof buf);
	memset(&regs, 0, sizeof regs);
	buf.fastmap = fastmap;
	err = re_compile_pattern("^(foo)(bar)?$", strlen("^(foo)(bar)?$"),
				 &buf);
	check_true("compile anchored", err == NULL);
	if (err == NULL) {
		check_int("anchored re_nsub", (int)buf.re_nsub, 2);
		check_int("compile fastmap", re_compile_fastmap(&buf), 0);
		for (i = 0; i < 256; i++)
			if (fastmap[i] == 0)
				break;
		check_int("fastmap conservative", i, 256);

		pos = re_match(&buf, "foobar", 6, 0, NULL);
		check_int("re_match full", (int)pos, 6);
		pos = re_match(&buf, "xfoobar", 7, 1, NULL);
		check_int("re_match caret at offset", (int)pos, -1);

		memset(&regs, 0, sizeof regs);
		pos = re_match(&buf, "foobar", 6, 0, &regs);
		check_int("re_match with regs", (int)pos, 6);
		check_true("regs allocated", regs.start != NULL && regs.end != NULL);
		if (regs.start && regs.end) {
			check_match("regs[0]", regs.start[0], regs.end[0], 0, 6);
			check_match("regs[1]", regs.start[1], regs.end[1], 0, 3);
			check_match("regs[2]", regs.start[2], regs.end[2], 3, 6);
		}
		free(regs.start);
		free(regs.end);
		regfree((regex_t *)&buf);
	}

	/* Forward searching, range limits and register allocation.  */
	memset(&buf, 0, sizeof buf);
	memset(&regs, 0, sizeof regs);
	err = re_compile_pattern("(foo)(bar)?", strlen("(foo)(bar)?"), &buf);
	check_true("compile search", err == NULL);
	if (err == NULL) {
		check_int("search from zero",
			  (int)re_search(&buf, "xxfoobar", 8, 0, 8, NULL), 2);
		check_int("search range too short",
			  (int)re_search(&buf, "xxfoobar", 8, 0, 1, NULL), -1);
		check_int("search at match",
			  (int)re_search(&buf, "xxfoobar", 8, 2, 0, NULL), 2);
		check_int("search no match",
			  (int)re_search(&buf, "zzzz", 4, 0, 4, NULL), -1);

		memset(&regs, 0, sizeof regs);
		pos = re_search(&buf, "xxfoobar", 8, 0, 8, &regs);
		check_int("search with regs", (int)pos, 2);
		if (regs.start && regs.end) {
			check_match("search regs[0]", regs.start[0], regs.end[0],
				    2, 8);
			check_match("search regs[1]", regs.start[1], regs.end[1],
				    2, 5);
			check_match("search regs[2]", regs.start[2], regs.end[2],
				    5, 8);
		}
		free(regs.start);
		free(regs.end);

		/* Caller-provided fixed register arrays.  */
		{
			int starts[4] = { 0 }, ends[4] = { 0 };

			memset(&regs, 0, sizeof regs);
			re_set_registers(&buf, &regs, 4, starts, ends);
			pos = re_search(&buf, "xxfoobar", 8, 0, 8, &regs);
			check_int("fixed regs search", (int)pos, 2);
			check_match("fixed regs[0]", starts[0], ends[0], 2, 8);
			check_match("fixed regs[1]", starts[1], ends[1], 2, 5);
			check_match("fixed regs[2]", starts[2], ends[2], 5, 8);
			check_int("fixed regs sentinel", starts[3], -1);
		}
		regfree((regex_t *)&buf);
	}

	/* Word-boundary context at a non-zero match position.  */
	memset(&buf, 0, sizeof buf);
	err = re_compile_pattern("\\bfoo", strlen("\\bfoo"), &buf);
	check_true("compile word boundary", err == NULL);
	if (err == NULL) {
		check_int("word boundary at offset",
			  (int)re_match(&buf, "x foo", 5, 2, NULL), 3);
		regfree((regex_t *)&buf);
	}

	/* A leftmost match before the requested position must not hide a
	   match at it.  */
	memset(&buf, 0, sizeof buf);
	err = re_compile_pattern("a*", strlen("a*"), &buf);
	check_true("compile empty-capable", err == NULL);
	if (err == NULL) {
		check_int("empty match at end",
			  (int)re_match(&buf, "bbb", 3, 3, NULL), 0);
		check_int("empty search at end",
			  (int)re_search(&buf, "bbb", 3, 3, 0, NULL), 3);
		regfree((regex_t *)&buf);
	}
	memset(&buf, 0, sizeof buf);
	err = re_compile_pattern("()", strlen("()"), &buf);
	check_true("compile empty group", err == NULL);
	if (err == NULL) {
		check_int("empty group search",
			  (int)re_search(&buf, "abc", 3, 1, 2, NULL), 1);
		regfree((regex_t *)&buf);
	}

	/* BRE syntax.  */
	memset(&buf, 0, sizeof buf);
	re_set_syntax(RE_SYNTAX_POSIX_BASIC);
	err = re_compile_pattern("a\\(b\\)c", strlen("a\\(b\\)c"), &buf);
	check_true("compile BRE", err == NULL);
	if (err == NULL) {
		check_int("BRE re_nsub", (int)buf.re_nsub, 1);
		check_int("BRE match", (int)re_match(&buf, "abc", 3, 0, NULL), 3);
		regfree((regex_t *)&buf);
	}

	/*
	 * RE_NO_POSIX_BACKTRACKING is accepted and ignored, like glibc's engine
	 * which never reads it: the match stays leftmost-longest.
	 */
	{
		reg_syntax_t saved;

		memset(&buf, 0, sizeof buf);
		memset(&regs, 0, sizeof regs);
		saved = re_set_syntax(RE_SYNTAX_POSIX_EXTENDED |
				      RE_NO_POSIX_BACKTRACKING);
		err = re_compile_pattern("(a|ab)", strlen("(a|ab)"), &buf);
		check_true("compile no_posix_backtracking", err == NULL);
		if (err == NULL) {
			pos = re_match(&buf, "ab", 2, 0, &regs);
			check_int("no_posix_backtracking longest match",
				  (int)pos, 2);
			check_true("no_posix_backtracking regs allocated",
				   regs.start != NULL && regs.end != NULL);
			if (regs.start && regs.end) {
				check_match("no_posix_backtracking regs[0]",
					    regs.start[0], regs.end[0], 0, 2);
				check_match("no_posix_backtracking regs[1]",
					    regs.start[1], regs.end[1], 0, 2);
			}
			free(regs.start);
			free(regs.end);
			regfree((regex_t *)&buf);
		}
		re_set_syntax(saved);
	}

	/* RE_NO_SUB suppresses register reporting but not matching.  */
	memset(&buf, 0, sizeof buf);
	memset(&regs, 0, sizeof regs);
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED | RE_NO_SUB);
	err = re_compile_pattern("(a)", strlen("(a)"), &buf);
	check_true("compile no_sub", err == NULL);
	if (err == NULL) {
		check_int("no_sub match", (int)re_match(&buf, "a", 1, 0, &regs), 1);
		check_int("no_sub registers untouched", (int)regs.num_regs, 0);
		check_true("no_sub registers null",
			   regs.start == NULL && regs.end == NULL);
		regfree((regex_t *)&buf);
	}
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);

	/* Constructs the bridge cannot represent must fail closed.  */
	memset(&buf, 0, sizeof buf);
	{
		unsigned char translate[256];

		memset(translate, 0, sizeof translate);
		buf.translate = translate;
		err = re_compile_pattern("abc", 3, &buf);
		check_true("translate rejected", err != NULL);
		buf.translate = NULL;
	}

	memset(&buf, 0, sizeof buf);
	err = re_compile_pattern("a\\db", 4, &buf);
	check_true("musl-only macro rejected", err != NULL);

	memset(&buf, 0, sizeof buf);
	err = re_compile_pattern("a.c", 3, &buf);
	check_true("dot pattern compiles", err == NULL);
	if (err == NULL) {
		check_int("dot without newline",
			  (int)re_search(&buf, "abc", 3, 0, 3, NULL), 0);
		check_int("dot with newline fails closed",
			  (int)re_search(&buf, "a\nc", 3, 0, 3, NULL), -2);
		check_int("backward search fails closed",
			  (int)re_search(&buf, "abc", 3, 2, -1, NULL), -2);
		check_int("embedded NUL fails closed",
			  (int)re_search(&buf, "a\0b", 3, 0, 3, NULL), -2);
		regfree((regex_t *)&buf);
	}

	/* re_syntax_options is the global object re_set_syntax updates.  */
	{
		reg_syntax_t old;

		re_set_syntax(RE_SYNTAX_EMACS);
		check_int("re_syntax_options set",
			  (int)re_syntax_options, (int)RE_SYNTAX_EMACS);
		old = re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
		check_int("re_set_syntax returns previous",
			  (int)old, (int)RE_SYNTAX_EMACS);
		check_int("re_syntax_options changed",
			  (int)re_syntax_options,
			  (int)RE_SYNTAX_POSIX_EXTENDED);
	}

	/* 4.2 BSD re_comp/re_exec compatibility entry points.  */
	check_true("re_comp simple", re_comp("a+b") == NULL);
	check_int("re_exec match", re_exec("xxaaab"), 1);
	check_int("re_exec no match", re_exec("xxaac"), 0);
	check_true("re_comp NULL keeps pattern", re_comp(NULL) == NULL);
	check_int("re_exec after re_comp NULL", re_exec("aaab"), 1);

	/* Legacy <regexp.h> symbols live in the shim, not the glibc fixture.  */
	{
		union { void *obj; step_fn fn; } step_u;
		union { void *obj; advance_fn fn; } advance_u;
		union { void *obj; tr_break_fn fn; } tr_break_u;
		char **p_loc1 = (char **)dlsym(RTLD_DEFAULT, "loc1");
		char **p_loc2 = (char **)dlsym(RTLD_DEFAULT, "loc2");
		char **p_locs = (char **)dlsym(RTLD_DEFAULT, "locs");

		step_u.obj = dlsym(RTLD_DEFAULT, "step");
		advance_u.obj = dlsym(RTLD_DEFAULT, "advance");
		tr_break_u.obj = dlsym(RTLD_DEFAULT, "tr_break");
		check_true("loc1 available",
			   p_loc1 != NULL && p_loc2 != NULL && p_locs != NULL);
		check_true("step available",
			   step_u.obj != NULL && advance_u.obj != NULL &&
			   tr_break_u.obj != NULL);

		/* loc1/loc2 bracket the last match; locs is the searched string. */
		if (p_loc1 && p_loc2 && p_locs) {
			char subject[] = "aabbbcc";

			check_true("re_comp b+", re_comp("b+") == NULL);
			*p_loc1 = *p_loc2 = *p_locs = NULL;
			check_int("re_exec b+ match", re_exec(subject), 1);
			check_true("loc1 at match start",
				   *p_loc1 == subject + 2);
			check_true("loc2 at match end", *p_loc2 == subject + 5);
			check_true("locs at subject start", *p_locs == subject);

			/* A failed search leaves the previous result alone.  */
			check_int("re_exec b+ no match", re_exec("aacc"), 0);
			check_true("loc1 unchanged on failure",
				   *p_loc1 == subject + 2);
			check_true("loc2 unchanged on failure",
				   *p_loc2 == subject + 5);
			check_true("locs unchanged on failure",
				   *p_locs == subject);
		}

		/* Ancient step/advance entry points over a compiled buffer.  */
		if (p_loc1 && p_loc2 && step_u.fn && advance_u.fn &&
		    tr_break_u.fn) {
			union {
				max_align_t align;
				char bytes[sizeof(regex_t) + 2 * sizeof(void *)];
			} storage;
			char *expbuf = storage.bytes;
			regex_t *re = legacy_expbuf(expbuf);
			char subject[] = "aabbbcc";
			char anchored[] = "bbbx";

			memset(&storage, 0, sizeof storage);
			check_int("regcomp for step",
				  regcomp(re, "b+", REG_EXTENDED), 0);
			*p_loc1 = *p_loc2 = NULL;
			check_int("step finds match",
				  step_u.fn(subject, expbuf), 1);
			check_true("step loc1", *p_loc1 == subject + 2);
			check_true("step loc2", *p_loc2 == subject + 5);
			check_int("step no match",
				  step_u.fn("ac", expbuf), 0);

			*p_loc2 = NULL;
			check_int("advance anchored match",
				  advance_u.fn(anchored, expbuf), 1);
			check_true("advance loc2", *p_loc2 == anchored + 3);
			check_int("advance rejects non-anchored match",
				  advance_u.fn("xbbb", expbuf), 0);

			tr_break_u.fn();	/* documented no-op */
			check_true("tr_break returns", 1);
			regfree(re);
		}
	}

	check_true("re_comp invalid", re_comp("(") != NULL);
	check_int("re_exec after invalid compile", re_exec("("), -1);

	/* Two-string matching across a split subject.  */
	re_set_syntax(RE_SYNTAX_POSIX_EXTENDED);
	memset(&buf, 0, sizeof buf);
	err = re_compile_pattern("cd", strlen("cd"), &buf);
	check_true("compile match_2", err == NULL);
	if (err == NULL) {
		check_int("re_match_2 across split",
			  (int)re_match_2(&buf, "abc", 3, "def", 3, 2, NULL, 6),
			  2);
		check_int("re_match_2 wrong position",
			  (int)re_match_2(&buf, "abc", 3, "def", 3, 0, NULL, 6),
			  -1);
		check_int("re_match_2 stop before match",
			  (int)re_match_2(&buf, "abc", 3, "def", 3, 2, NULL, 3),
			  -1);
		regfree((regex_t *)&buf);
	}

	/* Two-string searching, range/stop limits and registers.  */
	memset(&buf, 0, sizeof buf);
	memset(&regs, 0, sizeof regs);
	err = re_compile_pattern("(bc)(de)", strlen("(bc)(de)"), &buf);
	check_true("compile search_2", err == NULL);
	if (err == NULL) {
		check_int("re_search_2 across boundary",
			  (int)re_search_2(&buf, "abc", 3, "def", 3, 0, 6,
					   NULL, 6),
			  1);
		check_int("re_search_2 range too short",
			  (int)re_search_2(&buf, "abc", 3, "def", 3, 0, 0,
					   NULL, 6),
			  -1);
		check_int("re_search_2 range reaches match",
			  (int)re_search_2(&buf, "abc", 3, "def", 3, 0, 1,
					   NULL, 6),
			  1);
		check_int("re_search_2 stop too small",
			  (int)re_search_2(&buf, "abc", 3, "def", 3, 0, 6,
					   NULL, 3),
			  -1);

		pos = re_search_2(&buf, "abc", 3, "def", 3, 0, 6, &regs, 6);
		check_int("re_search_2 regs position", (int)pos, 1);
		if (regs.start && regs.end) {
			check_match("search_2 regs[1]", regs.start[1],
				    regs.end[1], 1, 3);
			check_match("search_2 regs[2]", regs.start[2],
				    regs.end[2], 3, 5);
		}
		free(regs.start);
		free(regs.end);

		/* re_set_registers with NULL arrays allocates them.  */
		memset(&regs, 0, sizeof regs);
		re_set_registers(&buf, &regs, 4, NULL, NULL);
		check_true("re_set_registers allocates",
			   regs.num_regs == 4 && regs.start != NULL &&
			   regs.end != NULL);
		pos = re_search_2(&buf, "abc", 3, "def", 3, 0, 6, &regs, 6);
		check_int("allocated regs search", (int)pos, 1);
		if (regs.start && regs.end) {
			check_match("allocated regs[0]", regs.start[0],
				    regs.end[0], 1, 5);
			check_match("allocated regs[1]", regs.start[1],
				    regs.end[1], 1, 3);
			check_match("allocated regs[2]", regs.start[2],
				    regs.end[2], 3, 5);
		}
		free(regs.start);
		free(regs.end);
		regfree((regex_t *)&buf);
	}

	/* Legacy int object remains writable.  */
	{
		int saved = re_max_failures;

		check_true("re_max_failures default", re_max_failures > 0);
		re_max_failures = 12345;
		check_int("re_max_failures writable", re_max_failures, 12345);
		re_max_failures = saved;
	}

	/* regfree on an untouched buffer must not reach musl with garbage.  */
	memset(&buf, 0, sizeof buf);
	regfree((regex_t *)&buf);

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	return 0;
}
