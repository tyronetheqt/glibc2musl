/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * Stream/string parsing for the shadow and shadow-group databases:
 * sgetspent[_r], fgetspent_r, sgetsgent[_r] and fgetsgent_r.  These are the
 * entry points that take attacker-influenced text (a file or a string), so
 * every malformed and boundary case is checked explicitly.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <gshadow.h>
#include <shadow.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

static void test_sgetspent_r(void)
{
	struct spwd sp;
	struct spwd *res = (struct spwd *)0x1;
	char buf[512];
	const char *line = "user:$6$salt$hash:19000:0:99999:7:14:20000:1";
	int r;

	memset(&sp, 0, sizeof sp);
	r = sgetspent_r(line, &sp, buf, sizeof buf, &res);
	CHECK(r == 0);
	CHECK(res == &sp);
	CHECK(strcmp(sp.sp_namp, "user") == 0);
	CHECK(strcmp(sp.sp_pwdp, "$6$salt$hash") == 0);
	CHECK(sp.sp_lstchg == 19000);
	CHECK(sp.sp_min == 0);
	CHECK(sp.sp_max == 99999);
	CHECK(sp.sp_warn == 7);
	CHECK(sp.sp_inact == 14);
	CHECK(sp.sp_expire == 20000);
	CHECK(sp.sp_flag == 1);

	/* Empty numeric fields take the documented -1 defaults. */
	memset(&sp, 0, sizeof sp);
	r = sgetspent_r("user:pw:1:2:3:4:5:6:7", &sp, buf, sizeof buf, &res);
	CHECK(r == 0 && res == &sp);
	memset(&sp, 0, sizeof sp);
	r = sgetspent_r("user:pw:1:2:3::::", &sp, buf, sizeof buf, &res);
	CHECK(r == 0 && res == &sp);
	CHECK(sp.sp_warn == -1 && sp.sp_inact == -1 && sp.sp_expire == -1);
	CHECK(sp.sp_flag == (unsigned long)-1);

	/* The old two-field form has no aging data at all. */
	memset(&sp, 0, sizeof sp);
	r = sgetspent_r("user:pw:1:2:3", &sp, buf, sizeof buf, &res);
	CHECK(r == 0 && res == &sp);
	CHECK(sp.sp_warn == -1 && sp.sp_inact == -1 && sp.sp_expire == -1);
	CHECK(sp.sp_flag == (unsigned long)-1);

	/* "+" and "-" entries have no password or aging fields. */
	memset(&sp, 0, sizeof sp);
	r = sgetspent_r("+", &sp, buf, sizeof buf, &res);
	CHECK(r == 0 && res == &sp);
	CHECK(strcmp(sp.sp_namp, "+") == 0);
	CHECK(sp.sp_pwdp == NULL);
	CHECK(sp.sp_lstchg == 0 && sp.sp_warn == -1);
	CHECK(sp.sp_flag == (unsigned long)-1);

	/* Malformed lines: no colon-separated fields. */
	res = (struct spwd *)0x1;
	errno = 0;
	r = sgetspent_r("user", &sp, buf, sizeof buf, &res);
	CHECK(r != 0);
	CHECK(res == NULL);

	/* Numeric overflow is malformed, but must not be reported as ERANGE
	   (sgetspent() retries on ERANGE and would loop forever). */
	res = (struct spwd *)0x1;
	errno = 0;
	r = sgetspent_r("user:pw:999999999999999999999999", &sp, buf,
			sizeof buf, &res);
	CHECK(r == EINVAL);
	CHECK(res == NULL);

	/* A trailing newline is stripped. */
	memset(&sp, 0, sizeof sp);
	r = sgetspent_r("user:pw:1:2:3\n", &sp, buf, sizeof buf, &res);
	CHECK(r == 0 && res == &sp);
	CHECK(strcmp(sp.sp_namp, "user") == 0);
	CHECK(sp.sp_max == 3);

	/* Buffer exactly large enough for the string, when it is copied. */
	{
		char tight[64];

		memset(tight, 0, sizeof tight);
		memset(&sp, 0, sizeof sp);
		r = sgetspent_r("u:p:1:2:3", &sp, tight, 11, &res);
		CHECK(r == 0 && res == &sp);
		/* One byte less: the copy is truncated. */
		res = (struct spwd *)0x1;
		r = sgetspent_r("u:p:1:2:3", &sp, tight, 9, &res);
		CHECK(r == ERANGE);
	}

	/* string inside the caller buffer is parsed in place. */
	{
		char inplace[64];

		strcpy(inplace, "u:p:7:8:9");
		memset(&sp, 0, sizeof sp);
		r = sgetspent_r(inplace, &sp, inplace, sizeof inplace, &res);
		CHECK(r == 0 && res == &sp);
		CHECK(sp.sp_max == 9);
		CHECK(strcmp(sp.sp_namp, "u") == 0);
	}

	/* Argument validation. */
	CHECK(sgetspent_r("u:p:1:2:3", &sp, NULL, 10, &res) == ERANGE);
	CHECK(sgetspent_r("u:p:1:2:3", &sp, buf, 0, &res) == ERANGE);
	CHECK(sgetspent_r("u:p:1:2:3", &sp, buf, sizeof buf, NULL) == EINVAL);
}

static void test_fgetspent_r(void)
{
	static const char text[] =
		"# a comment\n"
		"\n"
		"one:pw:1:2:3::::\n"
		"malformed\n"
		"two:pw:4:5:6:7:8:9:0\n";
	FILE *fp = fmemopen((void *)text, sizeof text - 1, "r");
	struct spwd sp;
	struct spwd *res;
	char buf[256];
	int r;

	if (fp == NULL) {
		printf("FAIL: fmemopen: %s\n", strerror(errno));
		failures++;
		return;
	}
	memset(&sp, 0, sizeof sp);
	r = fgetspent_r(fp, &sp, buf, sizeof buf, &res);
	CHECK(r == 0 && res == &sp);
	CHECK(strcmp(sp.sp_namp, "one") == 0);
	CHECK(sp.sp_lstchg == 1 && sp.sp_max == 3);

	memset(&sp, 0, sizeof sp);
	r = fgetspent_r(fp, &sp, buf, sizeof buf, &res);
	CHECK(r == 0 && res == &sp);
	CHECK(strcmp(sp.sp_namp, "two") == 0);
	CHECK(sp.sp_warn == 7 && sp.sp_expire == 9 && sp.sp_flag == 0);

	/* EOF reports ENOENT with no entry. */
	res = (struct spwd *)0x1;
	r = fgetspent_r(fp, &sp, buf, sizeof buf, &res);
	CHECK(r == ENOENT);
	CHECK(res == NULL);
	fclose(fp);

	/* A line longer than the buffer is ERANGE, and the stream is rewound
	   so a retry with a bigger buffer returns the entry. */
	{
		char big[600];
		char small[16];
		FILE *f2;

		memset(big, 'a', sizeof big);
		memcpy(big, "long:", 5);
		memcpy(big + 505, ":1:2:3\n", 8);
		big[513] = 0;
		f2 = fmemopen(big, strlen(big), "r");
		CHECK(f2 != NULL);
		if (f2) {
			r = fgetspent_r(f2, &sp, small, sizeof small, &res);
			CHECK(r == ERANGE);
			{
				char large[1024];

				r = fgetspent_r(f2, &sp, large,
						sizeof large, &res);
				CHECK(r == 0 && res == &sp);
				CHECK(strcmp(sp.sp_namp, "long") == 0);
			}
			fclose(f2);
		}
	}

	/* Invalid arguments. */
	{
		FILE *f3 = fmemopen((void *)text, sizeof text - 1, "r");

		CHECK(f3 != NULL);
		if (f3) {
			CHECK(fgetspent_r(f3, &sp, buf, 2, &res) == ERANGE);
			CHECK(fgetspent_r(f3, &sp, buf, sizeof buf, NULL)
			      == EINVAL);
			CHECK(fgetspent_r(NULL, &sp, buf, sizeof buf, &res)
			      == EINVAL);
			fclose(f3);
		}
	}
}

static void test_sgetsgent(void)
{
	struct sgrp sg;
	struct sgrp *res = (struct sgrp *)0x1;
	char buf[256];
	int r;

	memset(&sg, 0, sizeof sg);
	r = sgetsgent_r("wheel:pw:root,admin:alice,bob", &sg, buf,
			sizeof buf, &res);
	CHECK(r == 0 && res == &sg);
	CHECK(strcmp(sg.sg_namp, "wheel") == 0);
	CHECK(strcmp(sg.sg_passwd, "pw") == 0);
	CHECK(sg.sg_adm != NULL && sg.sg_adm[0] != NULL);
	CHECK(strcmp(sg.sg_adm[0], "root") == 0);
	CHECK(strcmp(sg.sg_adm[1], "admin") == 0);
	CHECK(sg.sg_adm[2] == NULL);
	CHECK(sg.sg_mem[0] != NULL && strcmp(sg.sg_mem[0], "alice") == 0);
	CHECK(strcmp(sg.sg_mem[1], "bob") == 0);
	CHECK(sg.sg_mem[2] == NULL);

	/* "+" and "-" compatibility entries. */
	memset(&sg, 0, sizeof sg);
	r = sgetsgent_r("+", &sg, buf, sizeof buf, &res);
	CHECK(r == 0 && res == &sg);
	CHECK(strcmp(sg.sg_namp, "+") == 0);
	CHECK(sg.sg_passwd == NULL && sg.sg_adm == NULL
	      && sg.sg_mem == NULL);

	/* Newline is stripped. */
	memset(&sg, 0, sizeof sg);
	r = sgetsgent_r("g:p::\n", &sg, buf, sizeof buf, &res);
	CHECK(r == 0 && res == &sg);
	CHECK(strcmp(sg.sg_namp, "g") == 0);
	CHECK(sg.sg_adm != NULL && sg.sg_adm[0] == NULL);

	/* Too small a buffer: ERANGE.  Like glibc, the copy failure happens
	   before *result is assigned, so the caller's value is untouched. */
	res = (struct sgrp *)0x1;
	r = sgetsgent_r("g:p:a:b", &sg, buf, 4, &res);
	CHECK(r == ERANGE);

	/* No terminating NUL inside the buffer when the string is inside. */
	{
		char unterminated[8];

		memset(unterminated, 'x', sizeof unterminated);
		res = (struct sgrp *)0x1;
		r = sgetsgent_r(unterminated, &sg, unterminated,
				sizeof unterminated, &res);
		CHECK(r == ERANGE);
		CHECK(res == NULL);
	}

	/* Argument validation. */
	CHECK(sgetsgent_r("g:p::", NULL, buf, sizeof buf, &res) == EINVAL);
	CHECK(sgetsgent_r("g:p::", &sg, NULL, sizeof buf, &res) == EINVAL);
	CHECK(sgetsgent_r("g:p::", &sg, buf, 0, &res) == EINVAL);
	CHECK(sgetsgent_r("g:p::", &sg, buf, sizeof buf, NULL) == EINVAL);
}

static void test_sgetsgent_wrapper(void)
{
	struct sgrp *sg;

	/* The non-_r wrapper grows its buffer for a long line. */
	{
		char *line = malloc(8192);

		CHECK(line != NULL);
		if (line) {
			int i;
			int pos = snprintf(line, 8192, "big:pw:");
			int n = 0;

			for (i = 0; i < 300; i++)
				pos += snprintf(line + pos, 8192 - pos,
						"%suser%d", n++ ? "," : "",
						i);
			pos += snprintf(line + pos, 8192 - pos, ":");
			for (i = 0; i < 300; i++)
				pos += snprintf(line + pos, 8192 - pos,
						"%smem%d", i ? "," : "", i);
			sg = sgetsgent(line);
			CHECK(sg != NULL);
			if (sg) {
				int count = 0;

				CHECK(strcmp(sg->sg_namp, "big") == 0);
				while (sg->sg_adm && sg->sg_adm[count])
					count++;
				CHECK(count == 300);
			}
			free(line);
		}
	}
	sg = sgetsgent("+");
	CHECK(sg != NULL && strcmp(sg->sg_namp, "+") == 0);
}

static void test_fgetsgent_r(void)
{
	static const char text[] =
		"# comment\n"
		"\n"
		"g1:pw:a1,a2:m1\n"
		"g2:::\n";
	FILE *fp = fmemopen((void *)text, sizeof text - 1, "r");
	struct sgrp sg;
	struct sgrp *res;
	char buf[256];
	int r;

	if (fp == NULL) {
		printf("FAIL: fmemopen: %s\n", strerror(errno));
		failures++;
		return;
	}
	memset(&sg, 0, sizeof sg);
	r = fgetsgent_r(fp, &sg, buf, sizeof buf, &res);
	CHECK(r == 0 && res == &sg);
	CHECK(strcmp(sg.sg_namp, "g1") == 0);
	CHECK(sg.sg_adm && strcmp(sg.sg_adm[0], "a1") == 0);

	memset(&sg, 0, sizeof sg);
	r = fgetsgent_r(fp, &sg, buf, sizeof buf, &res);
	CHECK(r == 0 && res == &sg);
	CHECK(strcmp(sg.sg_namp, "g2") == 0);

	res = (struct sgrp *)0x1;
	r = fgetsgent_r(fp, &sg, buf, sizeof buf, &res);
	CHECK(r == ENOENT);
	CHECK(res == NULL);
	fclose(fp);
}

int main(void)
{
	test_sgetspent_r();
	test_fgetspent_r();
	test_sgetsgent();
	test_sgetsgent_wrapper();
	test_fgetsgent_r();
	if (failures) {
		printf("shadow_stream_parse: %d failure(s)\n", failures);
		return 1;
	}
	puts("shadow_stream_parse OK");
	return 0;
}
