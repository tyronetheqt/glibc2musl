/*
 * glibc-linked checks for the stream readers in src/lib/nss_files.c.
 *
 * tests/nss_files.c checks the _nss_files_parse_* line parsers directly.
 * This fixture drives the shared stream helper through the public
 * fgetspent_r/fgetsgent_r/sgetspent_r entry points with temporary files:
 * comment and blank lines, leading whitespace, malformed lines being
 * skipped, ERANGE with the file position rewound, EOF, too-small buffers
 * and a non-seekable stream.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <dlfcn.h>
#include <gshadow.h>
#include <shadow.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

static FILE *write_temp(const char *text)
{
	FILE *f = tmpfile();

	if (f == NULL)
		return NULL;
	if (fwrite(text, 1, strlen(text), f) != strlen(text)) {
		fclose(f);
		return NULL;
	}
	rewind(f);
	return f;
}

static void test_shadow_stream(void)
{
	static const char text[] =
		"# comment\n"
		"\n"
		"alice:$6$hash:19000:0:99999:7:::\n"
		"   bob:$1$hash:18000:1:90000:14:3:20000:42\n"
		"broken-line-without-colons\n"
		"carol:!:17000:0:99999::::\n";
	FILE *f = write_temp(text);
	struct spwd sp, *res = NULL;
	char buf[512];

	CHECK(f != NULL);
	if (f == NULL)
		return;

	/* The first entry skips the comment, blank and leading spaces. */
	CHECK(fgetspent_r(f, &sp, buf, sizeof buf, &res) == 0);
	CHECK(res == &sp);
	CHECK(strcmp(sp.sp_namp, "alice") == 0);
	CHECK(strcmp(sp.sp_pwdp, "$6$hash") == 0);
	CHECK(sp.sp_lstchg == 19000 && sp.sp_max == 99999);

	CHECK(fgetspent_r(f, &sp, buf, sizeof buf, &res) == 0);
	CHECK(res == &sp);
	CHECK(strcmp(sp.sp_namp, "bob") == 0);
	CHECK(sp.sp_min == 1 && sp.sp_warn == 14 && sp.sp_inact == 3);
	CHECK(sp.sp_expire == 20000 && sp.sp_flag == 42);

	/* The malformed line is skipped, not returned as an error. */
	CHECK(fgetspent_r(f, &sp, buf, sizeof buf, &res) == 0);
	CHECK(res == &sp && strcmp(sp.sp_namp, "carol") == 0);

	/* EOF reports ENOENT and clears the result. */
	res = &sp;
	CHECK(fgetspent_r(f, &sp, buf, sizeof buf, &res) == ENOENT);
	CHECK(res == NULL);

	/* Too-small buffer is ERANGE, and the position is rewound so a
	 * retry with a larger buffer reads the same record. */
	rewind(f);
	res = &sp;
	CHECK(fgetspent_r(f, &sp, buf, 4, &res) == ERANGE);
	CHECK(res == NULL);
	CHECK(fgetspent_r(f, &sp, buf, sizeof buf, &res) == 0);
	CHECK(res == &sp && strcmp(sp.sp_namp, "alice") == 0);

	/* Invalid arguments are rejected by the shim; glibc dereferences
	 * some of them, so only check this when the shim is loaded. */
	if (dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") != NULL) {
		CHECK(fgetspent_r(NULL, &sp, buf, sizeof buf, &res) == EINVAL);
		CHECK(fgetspent_r(f, NULL, buf, sizeof buf, &res) == EINVAL);
		CHECK(fgetspent_r(f, &sp, NULL, sizeof buf, &res) == EINVAL);
		CHECK(fgetspent_r(f, &sp, buf, sizeof buf, NULL) == EINVAL);
	}
	fclose(f);
}

static void test_shadow_string(void)
{
	struct spwd sp, *res = NULL;
	char buf[64];
	char longline[2200];

	CHECK(sgetspent_r("dave:pw:1:2:3:4:5:6:7", &sp, buf, sizeof buf,
			  &res) == 0);
	CHECK(res == &sp && strcmp(sp.sp_namp, "dave") == 0);
	CHECK(sp.sp_lstchg == 1 && sp.sp_flag == 7);

	res = &sp;
	/* The early "string does not fit" return leaves *result alone. */
	CHECK(sgetspent_r("dave:pw:1:2:3:4:5:6:7", &sp, buf, 4, &res)
	      == ERANGE);

	/* The public sgetspent() wrapper grows its static buffer when the
	 * entry does not fit the initial 1024 bytes. */
	memset(longline, 'x', sizeof longline);
	memcpy(longline, "erin:", 5);
	longline[5] = '$';
	memcpy(longline + sizeof longline - 15, ":1:2:3:4:5:6:7", 14);
	longline[sizeof longline - 1] = '\0';
	{
		struct spwd *got = sgetspent(longline);

		CHECK(got != NULL);
		if (got != NULL) {
			CHECK(strcmp(got->sp_namp, "erin") == 0);
			CHECK(strlen(got->sp_pwdp) > 1024);
		}
	}
}

static void test_gshadow_stream(void)
{
	static const char text[] =
		"# gshadow comment\n"
		"adm:!:: \n"
		"wheel:*:root,daemon:alice,bob\n"
		"users:!:carol:dave,eve\n";
	FILE *f = write_temp(text);
	struct sgrp sg, *res = NULL;
	char buf[512];

	CHECK(f != NULL);
	if (f == NULL)
		return;
	CHECK(fgetsgent_r(f, &sg, buf, sizeof buf, &res) == 0);
	CHECK(res == &sg);
	CHECK(strcmp(sg.sg_namp, "adm") == 0);
	CHECK(sg.sg_adm != NULL && sg.sg_adm[0] == NULL);
	CHECK(sg.sg_mem != NULL && sg.sg_mem[0] == NULL);

	CHECK(fgetsgent_r(f, &sg, buf, sizeof buf, &res) == 0);
	CHECK(res == &sg && strcmp(sg.sg_namp, "wheel") == 0);
	CHECK(sg.sg_adm != NULL && strcmp(sg.sg_adm[0], "root") == 0);
	CHECK(sg.sg_adm[1] != NULL && strcmp(sg.sg_adm[1], "daemon") == 0);
	CHECK(sg.sg_mem != NULL && strcmp(sg.sg_mem[0], "alice") == 0);

	CHECK(fgetsgent_r(f, &sg, buf, sizeof buf, &res) == 0);
	CHECK(res == &sg && strcmp(sg.sg_namp, "users") == 0);

	res = &sg;
	CHECK(fgetsgent_r(f, &sg, buf, sizeof buf, &res) == ENOENT);
	CHECK(res == NULL);

	rewind(f);
	CHECK(fgetsgent_r(f, &sg, buf, 4, &res) == ERANGE);
	CHECK(fgetsgent_r(f, &sg, buf, sizeof buf, &res) == 0);

	if (dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") != NULL)
		CHECK(fgetsgent_r(f, &sg, buf, sizeof buf, NULL) == EINVAL);
	fclose(f);
}

/* A pipe is not seekable: a line that does not fit must report ESPIPE
 * instead of silently losing data. */
static void test_unseekable(void)
{
	int fds[2];
	FILE *f;
	char line[256];
	char buf[64];
	struct spwd sp, *res;
	ssize_t n;

	if (pipe(fds) != 0) {
		CHECK(0);
		return;
	}
	f = fdopen(fds[0], "r");
	CHECK(f != NULL);
	if (f == NULL) {
		close(fds[0]);
		close(fds[1]);
		return;
	}
	memset(line, 'y', sizeof line - 2);
	memcpy(line, "frank:", 6);
	line[sizeof line - 2] = '\n';
	line[sizeof line - 1] = '\0';
	n = write(fds[1], line, strlen(line));
	CHECK(n == (ssize_t)strlen(line));
	close(fds[1]);

	res = &sp;
	CHECK(fgetspent_r(f, &sp, buf, sizeof buf, &res) == ESPIPE);
	CHECK(res == NULL);
	fclose(f);
}

int main(void)
{
	test_shadow_stream();
	test_shadow_string();
	test_gshadow_stream();
	test_unseekable();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("nss_stream OK");
	return 0;
}
