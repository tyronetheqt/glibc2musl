/* SPDX-License-Identifier: LGPL-3.0-or-later */

/* POSIX regular expressions through the public regcomp/regexec/regerror/
   regfree interface.  GNU re_* entry points are deliberately not used.
   Expected values were taken from glibc 2.41 (the test fixture).  */

#include <regex.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check_status(const char *what, int got, int want)
{
	if (got == want)
		return;
	printf("FAIL %s: got %d, want %d\n", what, got, want);
	failures++;
}

static void check_size(const char *what, size_t got, size_t want)
{
	if (got == want)
		return;
	printf("FAIL %s: got %zu, want %zu\n", what, got, want);
	failures++;
}

static void check_true(const char *what, int condition)
{
	if (condition)
		return;
	printf("FAIL %s\n", what);
	failures++;
}

static void check_match(const char *what, const regmatch_t *m,
			regoff_t so, regoff_t eo)
{
	if (m->rm_so == so && m->rm_eo == eo)
		return;
	printf("FAIL %s: got [%ld,%ld), want [%ld,%ld)\n", what,
	       (long) m->rm_so, (long) m->rm_eo, (long) so, (long) eo);
	failures++;
}

int main(void)
{
	regex_t re, nosub;
	regmatch_t pm[4];
	char msg[128], small[4];
	size_t need, truncated;
	int status;

	/* Three captures, the middle one optional.  */
	status = regcomp(&re, "^(foo)(bar)?(baz)$", REG_EXTENDED);
	check_status("regcomp", status, 0);
	if (status != 0)
		return 1;
	check_size("re_nsub", re.re_nsub, 3);

	status = regexec(&re, "foobarbaz", 4, pm, 0);
	check_status("regexec all groups", status, 0);
	if (status == 0) {
		check_match("all[0]", &pm[0], 0, 9);
		check_match("all[1]", &pm[1], 0, 3);
		check_match("all[2]", &pm[2], 3, 6);
		check_match("all[3]", &pm[3], 6, 9);
	}

	/* An optional group that does not participate reports -1/-1.  */
	status = regexec(&re, "foobaz", 4, pm, 0);
	check_status("regexec unmatched group", status, 0);
	if (status == 0) {
		check_match("unmatched[0]", &pm[0], 0, 6);
		check_match("unmatched[1]", &pm[1], 0, 3);
		check_match("unmatched[2]", &pm[2], -1, -1);
		check_match("unmatched[3]", &pm[3], 3, 6);
	}

	status = regexec(&re, "nope", 4, pm, 0);
	check_status("regexec no match", status, REG_NOMATCH);

	/* regerror returns the size including the terminating NUL; a short
	   buffer is truncated but still NUL-terminated.  The message text
	   itself is implementation-defined.  */
	need = regerror(REG_NOMATCH, &re, msg, sizeof msg);
	check_size("regerror size", need, strlen(msg) + 1);
	check_true("regerror nonempty", need > 1);
	truncated = regerror(REG_NOMATCH, &re, small, sizeof small);
	check_size("regerror truncated size", truncated, need);
	check_true("regerror truncated NUL", small[sizeof small - 1] == '\0');
	if (need > sizeof small)
		check_true("regerror truncated prefix",
			   strncmp(msg, small, sizeof small - 1) == 0);
	else
		check_true("regerror truncated text", strcmp(msg, small) == 0);

	/* REG_NOSUB: no match vector is needed.  */
	status = regcomp(&nosub, "^(foo)(bar)?(baz)$", REG_EXTENDED | REG_NOSUB);
	check_status("regcomp REG_NOSUB", status, 0);
	if (status == 0) {
		check_size("REG_NOSUB re_nsub", nosub.re_nsub, 3);
		check_status("REG_NOSUB match",
			     regexec(&nosub, "foobaz", 0, NULL, 0), 0);
		check_status("REG_NOSUB no match",
			     regexec(&nosub, "nope", 0, NULL, 0), REG_NOMATCH);
		regfree(&nosub);
	}

	/* REG_STARTEND: match only inside [7,13) of a larger NUL-terminated
	   buffer.  Offsets are reported relative to the full string.  */
	{
		static const char text[] = "prefix foobaz suffix";
		regex_t slice;

		status = regcomp(&slice, "(foo)(bar)?(baz)", REG_EXTENDED);
		check_status("regcomp REG_STARTEND", status, 0);
		if (status == 0) {
			pm[0].rm_so = 7;
			pm[0].rm_eo = 13;
			status = regexec(&slice, text, 4, pm, REG_STARTEND);
			check_status("REG_STARTEND match", status, 0);
			if (status == 0) {
				check_match("startend[0]", &pm[0], 7, 13);
				check_match("startend[1]", &pm[1], 7, 10);
				check_match("startend[2]", &pm[2], -1, -1);
				check_match("startend[3]", &pm[3], 10, 13);
			}
			pm[0].rm_so = 8;
			pm[0].rm_eo = 13;
			check_status("REG_STARTEND no match",
				     regexec(&slice, text, 4, pm,
					     REG_STARTEND), REG_NOMATCH);
			regfree(&slice);
		}
	}

	/* A malformed pattern reports REG_EPAREN, and regerror describes it.
	   The successfully compiled "re" is passed because the failed
	   regcomp leaves "bad" unspecified.  */
	{
		regex_t bad;
		int err;

		err = regcomp(&bad, "(", REG_EXTENDED);
		check_status("regcomp bad pattern", err, REG_EPAREN);
		if (err != 0) {
			need = regerror(err, &re, msg, sizeof msg);
			check_size("regerror bad pattern size", need,
				   strlen(msg) + 1);
			check_true("regerror bad pattern nonempty", need > 1);
		}
	}

	regfree(&re);

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	return 0;
}
