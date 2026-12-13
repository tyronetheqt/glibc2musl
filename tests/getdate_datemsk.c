/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * getdate_r() return codes and DATEMSK parsing edges (src/lib/gnu_misc3.c).
 * The file-based template engine is the risky part: every branch here maps
 * to a documented return code (0 success, 1 unset, 2 open, 3 stat, 4 not a
 * regular file, 7 no match, 8 invalid date).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

static char dir[] = "/tmp/g2m-datemsk.XXXXXX";

static const char *write_template(const char *name, const char *text)
{
	static char path[256];
	FILE *fp;

	snprintf(path, sizeof path, "%s/%s", dir, name);
	fp = fopen(path, "w");
	if (fp == NULL) {
		printf("FAIL: fopen(%s): %s\n", path, strerror(errno));
		failures++;
		return NULL;
	}
	fputs(text, fp);
	fclose(fp);
	return path;
}

static void expect(const char *what, const char *input, int want)
{
	struct tm tm;
	int got;

	memset(&tm, 0x5a, sizeof tm);
	got = getdate_r(input, &tm);
	if (got != want) {
		printf("FAIL: %s: getdate_r(%s) = %d, want %d\n",
		       what, input, got, want);
		failures++;
	}
}

int main(void)
{
	struct tm tm;
	const char *path;
	char sub[300];

	setenv("TZ", "UTC", 1);
	tzset();
	if (mkdtemp(dir) == NULL) {
		printf("FAIL: mkdtemp: %s\n", strerror(errno));
		return 1;
	}

	/* 1: DATEMSK unset or empty. */
	unsetenv("DATEMSK");
	expect("unset", "2024-01-01", 1);
	setenv("DATEMSK", "", 1);
	expect("empty", "2024-01-01", 1);

	/* 3: the template file cannot be stat'ed. */
	snprintf(sub, sizeof sub, "%s/does-not-exist", dir);
	setenv("DATEMSK", sub, 1);
	expect("missing file", "2024-01-01", 3);

	/* 4: exists but is not a regular file. */
	setenv("DATEMSK", dir, 1);
	expect("directory", "2024-01-01", 4);

	/* 2: a regular file that cannot be opened. */
	path = write_template("unreadable", "%Y\n");
	if (path) {
		chmod(path, 0);
		setenv("DATEMSK", path, 1);
		if (geteuid() != 0)
			expect("unreadable", "2024", 2);
		chmod(path, 0600);
	}

	/* Success and the exact fields. */
	path = write_template("iso", "%Y-%m-%d %H:%M:%S\n");
	setenv("DATEMSK", path, 1);
	memset(&tm, 0, sizeof tm);
	CHECK(getdate_r("2024-02-29 13:14:15", &tm) == 0);
	CHECK(tm.tm_year == 124);
	CHECK(tm.tm_mon == 1);
	CHECK(tm.tm_mday == 29);
	CHECK(tm.tm_hour == 13);
	CHECK(tm.tm_min == 14);
	CHECK(tm.tm_sec == 15);
	CHECK(tm.tm_isdst == 0);

	/* 8: the template matched but the date does not exist. */
	expect("invalid leap day", "2023-02-29 13:14:15", 8);
	/* 60 seconds is allowed by strptime but normalized by mktime. */
	expect("leap second", "2024-01-01 00:00:60", 8);
	/* 7: an out-of-range month is skipped, not reported as 8. */
	expect("month 13", "2024-13-01 00:00:00", 7);
	expect("no match", "yesterday", 7);
	expect("trailing junk", "2024-02-29 13:14:15 x", 7);

	/* Multiple templates: blank lines are ignored and the first matching
	   template wins; an invalid date falls through to the next one. */
	path = write_template("multi",
			      "\n"
			      "%d %b %Y\n"
			      "   \n"
			      "%Y-%m-%d\n");
	setenv("DATEMSK", path, 1);
	memset(&tm, 0, sizeof tm);
	CHECK(getdate_r("29 Feb 2024", &tm) == 0);
	CHECK(tm.tm_year == 124 && tm.tm_mon == 1 && tm.tm_mday == 29);
	CHECK(getdate_r("2024-03-01", &tm) == 0);
	CHECK(tm.tm_mday == 1 && tm.tm_mon == 2);

	/* A matching but invalid date on an earlier line does not stop a
	   later line from matching. */
	path = write_template("fallthrough", "%Y-%m-%d\n%d/%m/%Y\n");
	setenv("DATEMSK", path, 1);
	memset(&tm, 0, sizeof tm);
	CHECK(getdate_r("31/01/2024", &tm) == 0);
	CHECK(tm.tm_year == 124 && tm.tm_mon == 0 && tm.tm_mday == 31);

	/* Time-only template: the date part comes from today. */
	path = write_template("time", "%H:%M\n");
	setenv("DATEMSK", path, 1);
	memset(&tm, 0, sizeof tm);
	CHECK(getdate_r("07:42", &tm) == 0);
	CHECK(tm.tm_hour == 7 && tm.tm_min == 42);

	/* A template without a trailing newline still matches. */
	path = write_template("nonl", "%Y");
	setenv("DATEMSK", path, 1);
	memset(&tm, 0, sizeof tm);
	CHECK(getdate_r("1999", &tm) == 0);
	CHECK(tm.tm_year == 99);

	unsetenv("DATEMSK");
	{
		char cmd[400];

		snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
		if (system(cmd) != 0)
			puts("note: could not remove the temporary directory");
	}
	if (failures) {
		printf("getdate_datemsk: %d failure(s)\n", failures);
		return 1;
	}
	puts("getdate_datemsk OK");
	return 0;
}
