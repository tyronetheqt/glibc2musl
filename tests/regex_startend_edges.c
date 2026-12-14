/* SPDX-License-Identifier: LGPL-3.0-or-later */
#define _GNU_SOURCE
#include <regex.h>
#include <stdio.h>
#include <unistd.h>

static int failures;

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
		failures++; \
	} \
} while (0)

static void check_match(const regmatch_t *m, regoff_t start, regoff_t end)
{
	CHECK(m->rm_so == start && m->rm_eo == end);
}

static void test_repeated_matches(void)
{
	static const char text[] = "ab xx ab yy ab";
	regmatch_t matches[12];
	regex_t re;
	int rc;
	size_t i;

	rc = regcomp(&re, "(a)(x)?(b)", REG_EXTENDED);
	CHECK(rc == 0);
	if (rc != 0)
		return;

	/* The leftmost match is before rm_so. A prior byte of context
	 * suffices to find the next match; the large match vector uses heap
	 * storage and must return full-string offsets for every capture. */
	matches[0] = (regmatch_t){ 3, 10 };
	rc = regexec(&re, text, sizeof matches / sizeof matches[0], matches,
		     REG_STARTEND);
	CHECK(rc == 0);
	if (rc == 0) {
		check_match(&matches[0], 6, 8);
		check_match(&matches[1], 6, 7);
		check_match(&matches[2], -1, -1);
		check_match(&matches[3], 7, 8);
		for (i = 4; i < sizeof matches / sizeof matches[0]; i++)
			check_match(&matches[i], -1, -1);
	}

	/* One byte of context does not create a match inside this window. */
	matches[0] = (regmatch_t){ 3, 7 };
	CHECK(regexec(&re, text, 1, matches, REG_STARTEND) == REG_NOMATCH);

	/* nmatch == 0 still uses pmatch[0] as input, but must not write it. */
	matches[0] = (regmatch_t){ 3, 10 };
	CHECK(regexec(&re, text, 0, matches, REG_STARTEND) == 0);
	check_match(&matches[0], 3, 10);
	regfree(&re);
}

static void test_slice_fallback(void)
{
	/* The context byte matches too, so both search attempts encounter
	 * an earlier match before the final search on the slice itself. */
	regmatch_t match = { 1, 3 };
	regex_t re;
	int rc = regcomp(&re, "a", REG_EXTENDED);

	CHECK(rc == 0);
	if (rc != 0)
		return;
	CHECK(regexec(&re, "aaa", 1, &match, REG_STARTEND) == 0);
	check_match(&match, 1, 2);
	regfree(&re);

	rc = regcomp(&re, "$", REG_EXTENDED);
	CHECK(rc == 0);
	if (rc != 0)
		return;
	match = (regmatch_t){ 2, 2 };
	CHECK(regexec(&re, "abc", 1, &match, REG_STARTEND) == 0);
	check_match(&match, 2, 2);
	match = (regmatch_t){ 2, 2 };
	CHECK(regexec(&re, "abc", 1, &match, REG_STARTEND | REG_NOTEOL)
	      == REG_NOMATCH);
	regfree(&re);

	/* A zero-length window is a valid subject slice: the empty window
	 * at [2,2) must still be searched, not collapsed to no match. */
	rc = regcomp(&re, "^|$", REG_EXTENDED);
	CHECK(rc == 0);
	if (rc != 0)
		return;
	match = (regmatch_t){ 2, 2 };
	CHECK(regexec(&re, "abc", 1, &match, REG_STARTEND) == 0);
	check_match(&match, 2, 2);
	regfree(&re);
}

int main(void)
{
	alarm(4);
	test_repeated_matches();
	test_slice_fallback();
	return failures != 0;
}
