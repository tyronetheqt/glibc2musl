/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Local stream tests for the allocating reader and writer error paths. */
#define _GNU_SOURCE
#include <errno.h>
#include <gshadow.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int failures;

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
		failures++; \
	} \
} while (0)

static void test_reader(void)
{
	char member[2301];
	FILE *fp = tmpfile();
	struct sgrp *entry;

	if (fp == NULL) {
		CHECK(fp != NULL);
		return;
	}
	memset(member, 'm', sizeof member - 1);
	member[sizeof member - 1] = '\0';
	CHECK(fputs("# skip this line before the large entry\n", fp) >= 0);
	CHECK(fprintf(fp, "long:!:root:%s,tail\nnext:!::\n", member) > 0);
	rewind(fp);
	entry = fgetsgent(fp);
	CHECK(entry != NULL);
	if (entry != NULL) {
		CHECK(strcmp(entry->sg_namp, "long") == 0);
		CHECK(strcmp(entry->sg_passwd, "!") == 0);
		CHECK(entry->sg_adm && entry->sg_adm[0] &&
		      strcmp(entry->sg_adm[0], "root") == 0 && !entry->sg_adm[1]);
		CHECK(entry->sg_mem && entry->sg_mem[0] &&
		      strcmp(entry->sg_mem[0], member) == 0 && entry->sg_mem[1] &&
		      strcmp(entry->sg_mem[1], "tail") == 0 && !entry->sg_mem[2]);
	}
	entry = fgetsgent(fp);
	CHECK(entry != NULL && strcmp(entry->sg_namp, "next") == 0);
	CHECK(fgetsgent(fp) == NULL && feof(fp));
	CHECK(fclose(fp) == 0);
}

static void test_writer(void)
{
	static char *bad_admin[] = { "bad,name", NULL };
	static char *bad_member[] = { "bad:name", NULL };
	struct sgrp bad[] = {
		{ "bad:name", "!", NULL, NULL },
		{ "group", "bad\npassword", NULL, NULL },
		{ "group", "!", bad_admin, NULL },
		{ "group", "!", NULL, bad_member },
	};
	struct sgrp empty = { "group", NULL, NULL, NULL };
	char *people[] = { "alice", "bob", NULL };
	struct sgrp valid = { "group", "!", people, people };
	char line[32];
	FILE *fp = tmpfile();
	size_t i;

	if (fp == NULL) {
		CHECK(fp != NULL);
		return;
	}
	for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		errno = 0;
		CHECK(putsgent(&bad[i], fp) == -1 && errno == EINVAL);
		CHECK(ftell(fp) == 0);
	}
	CHECK(putsgent(&empty, fp) == 0);
	rewind(fp);
	CHECK(fgets(line, sizeof line, fp) != NULL &&
	      strcmp(line, "group:::\n") == 0);
	CHECK(fclose(fp) == 0);

	/* A read-only FILE reports an error immediately, even when buffered. */
	fp = fopen("/dev/null", "r");
	if (fp == NULL) {
		CHECK(fp != NULL);
		return;
	}
	CHECK(putsgent(&valid, fp) != 0);
	CHECK(ferror(fp));
	CHECK(fclose(fp) == 0);
}

int main(void)
{
	alarm(4);
	test_reader();
	test_writer();
	return failures != 0;
}
