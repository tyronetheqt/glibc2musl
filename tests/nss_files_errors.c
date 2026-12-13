/*
 * glibc-linked checks for the buffer and error handling of
 * src/lib/nss_files.c: fgetspent_r/fgetsgent_r argument validation and the
 * non-seekable ESPIPE path, sgetspent_r's counted-string and ERANGE
 * handling, and the reentrant shadow/gshadow entry points (including an
 * unreadable /etc/shadow or /etc/gshadow, which must be an error and never
 * a fabricated success).
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <gshadow.h>
#include <shadow.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n",\
				__FILE__, __LINE__, #cond, errno,	\
				strerror(errno));			\
			failures++;					\
		}							\
	} while (0)

#define CHECK_EQ(what, got, want)					\
	do {								\
		long long g_ = (long long)(got), w_ = (long long)(want);	\
		if (g_ != w_) {						\
			fprintf(stderr,					\
				"FAIL %s:%d: %s: got %lld, want %lld\n",\
				__FILE__, __LINE__, what, g_, w_);	\
			failures++;					\
		}							\
	} while (0)

static FILE *tmp_with(const char *contents)
{
	FILE *fp = tmpfile();

	if (fp == NULL)
		return NULL;
	fputs(contents, fp);
	rewind(fp);
	return fp;
}

static void test_fget_errors(void)
{
	char buf[256];
	struct spwd sp;
	struct spwd *res = NULL;
	struct sgrp sg;
	struct sgrp *sres = NULL;
	FILE *fp;

	/* Argument validation. */
	CHECK_EQ("fgetspent_r NULL stream",
		 fgetspent_r(NULL, &sp, buf, sizeof buf, &res), EINVAL);
	CHECK_EQ("fgetspent_r NULL result",
		 fgetspent_r(stdin, &sp, buf, sizeof buf, NULL), EINVAL);
	fp = tmp_with("u:p:1:2:3:4:5:6:7\n");
	CHECK(fp != NULL);
	if (fp) {
		CHECK_EQ("fgetspent_r NULL buffer",
			 fgetspent_r(fp, &sp, NULL, sizeof buf, &res), EINVAL);
		CHECK_EQ("fgetspent_r NULL buf struct",
			 fgetspent_r(fp, NULL, buf, sizeof buf, &res), EINVAL);
		CHECK_EQ("fgetspent_r short buffer",
			 fgetspent_r(fp, &sp, buf, 2, &res), ERANGE);
		CHECK(res == NULL);
		fclose(fp);
	}

	/* A pipe cannot be rewound after a too-long line: ESPIPE, not a
	   silent truncation or a bogus ERANGE retry. */
	{
		int p[2];

		CHECK_EQ("pipe", pipe(p), 0);
		if (write(p[1], "u:p:1:2:3:4:5:6:7\n", 18) == 18) {
			FILE *pf;

			close(p[1]);
			pf = fdopen(p[0], "r");
			CHECK(pf != NULL);
			if (pf) {
				CHECK_EQ("fgetspent_r pipe",
					 fgetspent_r(pf, &sp, buf, 8, &res),
					 ESPIPE);
				CHECK(res == NULL);
				fclose(pf);
			} else {
				close(p[0]);
			}
		} else {
			close(p[0]);
			close(p[1]);
		}
	}

	/* The same through the gshadow stream helper. */
	CHECK_EQ("fgetsgent_r NULL result",
		 fgetsgent_r(stdin, &sg, buf, sizeof buf, NULL), EINVAL);
	fp = tmp_with("grp:x:a:b\n");
	CHECK(fp != NULL);
	if (fp) {
		CHECK_EQ("fgetsgent_r NULL buffer",
			 fgetsgent_r(fp, &sg, NULL, sizeof buf, &sres),
			 EINVAL);
		CHECK_EQ("fgetsgent_r short buffer",
			 fgetsgent_r(fp, &sg, buf, 2, &sres), ERANGE);
		CHECK(sres == NULL);
		fclose(fp);
	}
}

static void test_sgetspent_edges(void)
{
	char buf[256];
	char inside[256];
	struct spwd sp;
	struct spwd *res = NULL;
	int ret;

	/* result is mandatory */
	CHECK_EQ("sgetspent_r NULL result",
		 sgetspent_r("u:p:1", &sp, buf, sizeof buf, NULL), EINVAL);
	/* buffer is mandatory */
	CHECK_EQ("sgetspent_r NULL buffer",
		 sgetspent_r("u:p:1", &sp, NULL, 0, &res), ERANGE);
	CHECK_EQ("sgetspent_r zero buffer",
		 sgetspent_r("u:p:1", &sp, buf, 0, &res), ERANGE);

	/* The counted string must fit in the caller buffer. */
	{
		char huge[600];

		memset(huge, 'a', sizeof huge - 1);
		huge[sizeof huge - 1] = 0;
		errno = 0;
		CHECK_EQ("sgetspent_r too long",
			 sgetspent_r(huge, &sp, buf, sizeof buf, &res), ERANGE);
		CHECK(res == NULL);
		/* glibc sets errno=ERANGE here; the shim may leave it untouched. */
		CHECK(errno == 0 || errno == ERANGE);
	}

	/* The old five-field form leaves the newer fields at their
	   documented defaults. */
	memset(&sp, 0x5a, sizeof sp);
	CHECK_EQ("sgetspent_r old form",
		 sgetspent_r("u:p:1:2:3", &sp, buf, sizeof buf, &res), 0);
	CHECK(res == &sp);
	CHECK_EQ("old warn", sp.sp_warn, -1);
	CHECK_EQ("old inact", sp.sp_inact, -1);
	CHECK_EQ("old expire", sp.sp_expire, -1);
	CHECK_EQ("old flag", sp.sp_flag, ~0UL);

	/* Empty numeric fields mean -1, not a parse error. */
	CHECK_EQ("sgetspent_r empty numbers",
		 sgetspent_r("u:p:::::::", &sp, buf, sizeof buf, &res), 0);
	CHECK_EQ("empty lstchg", sp.sp_lstchg, -1);
	CHECK_EQ("empty flag", sp.sp_flag, ~0UL);

	/* The string may live inside the caller buffer; it is split in
	   place, and a valid parse must report the result. */
	snprintf(inside, sizeof inside, "in:p:9:8:7:6:5:4:3");
	CHECK_EQ("sgetspent_r inside",
		 sgetspent_r(inside, &sp, inside, sizeof inside, &res), 0);
	CHECK(res == &sp);
	CHECK(strcmp(sp.sp_namp, "in") == 0);

	/* A line with an overflowing numeric field is malformed (EINVAL),
	   never ERANGE: the retrying wrapper would loop forever. */
	errno = 0;
	ret = sgetspent_r("u:p:999999999999999999999", &sp, buf, sizeof buf,
			  &res);
	CHECK_EQ("sgetspent_r overflow", ret, EINVAL);
	CHECK_EQ("sgetspent_r overflow errno", errno, EINVAL);
	CHECK(res == NULL);
}

static void test_stream_entries(void)
{
	char buf[1024];
	struct spwd sp;
	struct spwd *res;
	struct sgrp sg;
	struct sgrp *sres;
	int ret;

	/* Shadow: with or without a readable /etc/shadow, the API must
	   never claim success without filling *result. */
	setspent();
	res = (struct spwd *)1;
	ret = getspent_r(&sp, buf, sizeof buf, &res);
	CHECK(ret == 0 || ret == ENOENT || ret == EACCES || ret == ERANGE);
	CHECK((ret == 0) == (res != NULL));
	endspent();

	CHECK_EQ("getspent_r NULL result",
		 getspent_r(&sp, buf, sizeof buf, NULL), EINVAL);
	CHECK_EQ("getspent_r NULL buffer",
		 getspent_r(&sp, NULL, sizeof buf, &res), EINVAL);
	CHECK_EQ("getspent_r NULL spwd",
		 getspent_r(NULL, buf, sizeof buf, &res), EINVAL);

	CHECK_EQ("getspnam_r NULL name",
		 getspnam_r(NULL, &sp, buf, sizeof buf, &res), EINVAL);
	CHECK_EQ("getspnam_r NULL buffer",
		 getspnam_r("root", &sp, NULL, sizeof buf, &res), EINVAL);
	res = (struct spwd *)1;
	ret = getspnam_r("g2m-no-such-user-xyz", &sp, buf, sizeof buf, &res);
	/* Missing user is 0/NULL; an unreadable /etc/shadow is EACCES. */
	CHECK(ret == 0 || ret == EACCES);
	if (ret == 0)
		CHECK(res == NULL);

	/* Gshadow stream entry points. */
	setsgent();
	sres = (struct sgrp *)1;
	ret = getsgent_r(&sg, buf, sizeof buf, &sres);
	CHECK(ret == 0 || ret == ENOENT || ret == EACCES || ret == ERANGE);
	CHECK((ret == 0) == (sres != NULL));
	endsgent();
	/* After end, the next call reopens the stream. */
	ret = getsgent_r(&sg, buf, sizeof buf, &sres);
	CHECK(ret == 0 || ret == ENOENT || ret == EACCES || ret == ERANGE);
	endsgent();

	CHECK_EQ("getsgent_r NULL result",
		 getsgent_r(&sg, buf, sizeof buf, NULL), EINVAL);
	CHECK_EQ("getsgnam_r NULL name",
		 getsgnam_r(NULL, &sg, buf, sizeof buf, &sres), EINVAL);
	CHECK_EQ("getsgnam_r NULL buffer",
		 getsgnam_r("root", &sg, NULL, sizeof buf, &sres), EINVAL);
	sres = (struct sgrp *)1;
	ret = getsgnam_r("g2m-no-such-group-xyz", &sg, buf, sizeof buf,
			 &sres);
	CHECK(ret == 0 || ret == EACCES);
	if (ret == 0)
		CHECK(sres == NULL);
}

int main(void)
{
	test_fget_errors();
	test_sgetspent_edges();
	test_stream_entries();

	printf("nss_files_errors: %d failure(s)\n", failures);
	return failures ? 1 : 0;
}
