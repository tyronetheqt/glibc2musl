/*
 * glibc-linked checks for the address-text and file-change helpers in
 * src/lib/remainder_misc.c: __inet_aton_exact, __inet_pton_length,
 * __inet6_scopeid_pton, __file_change_detection_for_{stat,path,fp} and
 * __file_is_unchanged.
 *
 * These are glibc-internal symbols (some only GLIBC_PRIVATE), so they are
 * bound with dlsym at run time instead of linked.  Expected values for the
 * address parsers follow inet_aton/inet_pton, and the file-change checks
 * use real files so the stat branches are genuine.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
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

/* glibc's private struct file_change_detection layout (x86-64). */
struct timespec64_ref {
	int64_t tv_sec;
	int32_t tv_nsec;
	int32_t pad;
};

struct fcd_ref {
	off_t size;
	ino_t ino;
	struct timespec64_ref mtime;
	struct timespec64_ref ctime;
};

typedef int (*aton_fn)(const char *, struct in_addr *);
typedef int (*pton_len_fn)(int, const char *, size_t, void *);
typedef int (*scopeid_fn)(const struct in6_addr *, const char *, uint32_t *);
typedef void (*fcd_stat_fn)(struct fcd_ref *, const struct stat *);
typedef bool (*fcd_path_fn)(struct fcd_ref *, const char *);
typedef bool (*fcd_fp_fn)(struct fcd_ref *, FILE *);
typedef bool (*unchanged_fn)(const struct fcd_ref *, const struct fcd_ref *);

static void test_aton(aton_fn aton)
{
	struct in_addr a;
	unsigned long want;

	/* Whole-string forms, including the historical hex/octal and
	   a.b.c shorthand. */
	struct {
		const char *text;
		unsigned long addr;
		int ok;
	} cases[] = {
		{ "127.0.0.1", 0x7f000001UL, 1 },
		{ "0x7f.1", 0x7f000001UL, 1 },
		{ "0177.1", 0x7f000001UL, 1 },
		{ "1.2.3.4", 0x01020304UL, 1 },
		{ "1.2.65535", 0x0102ffffUL, 1 },
		{ "192.168.1", 0xc0a80001UL, 1 },
		{ "4294967295", 0xffffffffUL, 1 },
		{ "0", 0, 1 },
		/* rejected: trailing space, overflow, empty and bad octets */
		{ "1.2.3.4 ", 0, 0 },
		{ " 1.2.3.4", 0, 0 },
		{ "4294967296", 0, 0 },
		{ "1.2.3.256", 0, 0 },
		{ "1.2.3.4.5", 0, 0 },
		{ "1..2", 0, 0 },
		{ "", 0, 0 },
		{ "0x", 0, 0 },
		{ "1.2.3.4x", 0, 0 },
	};
	size_t i;

	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		memset(&a, 0x5a, sizeof a);
		errno = 777;
		int r = aton(cases[i].text, &a);

		CHECK_EQ(cases[i].text, r, cases[i].ok);
		if (r) {
			want = cases[i].addr;
			CHECK_EQ(cases[i].text, ntohl(a.s_addr), want);
		}
		/* The helper saves and restores errno on every path. */
		CHECK_EQ("errno preserved", errno, 777);
	}
	errno = 123;
	CHECK_EQ("aton(NULL)", aton(NULL, &a), 0);
	CHECK_EQ("aton(NULL) errno", errno, 123);
}

static void test_pton_length(pton_len_fn pton_len)
{
	struct in_addr a4;
	struct in6_addr a6;
	const char *v4 = "1.2.3.4";
	const char *v6 = "::1";
	char embedded[] = { '1', '.', '2', '.', '3', '.', '4', '\0', 'x' };

	memset(&a4, 0, sizeof a4);
	CHECK_EQ("pton4", pton_len(AF_INET, v4, strlen(v4), &a4), 1);
	CHECK_EQ("pton4 value", ntohl(a4.s_addr), 0x01020304UL);
	/* A short count is not padded: inet_pton sees the prefix only. */
	CHECK_EQ("pton4 short", pton_len(AF_INET, v4, 3, &a4), 0);
	/* An embedded NUL is rejected even though inet_pton would stop. */
	CHECK_EQ("pton4 embedded NUL",
		 pton_len(AF_INET, embedded, sizeof embedded, &a4), 0);
	memset(&a6, 0, sizeof a6);
	CHECK_EQ("pton6", pton_len(AF_INET6, v6, strlen(v6), &a6), 1);
	CHECK(IN6_IS_ADDR_LOOPBACK(&a6));
	CHECK_EQ("pton6 bad", pton_len(AF_INET6, "::g", 3, &a6), 0);
	CHECK_EQ("pton empty", pton_len(AF_INET, "", 0, &a4), 0);

	errno = 0;
	CHECK_EQ("pton AF_UNIX", pton_len(AF_UNIX, v4, strlen(v4), &a4), -1);
	CHECK_EQ("pton AF_UNIX errno", errno, EAFNOSUPPORT);
	errno = 0;
	CHECK_EQ("pton NULL src", pton_len(AF_INET, NULL, 0, &a4), -1);
	CHECK_EQ("pton NULL src errno", errno, EINVAL);
	errno = 0;
	CHECK_EQ("pton NULL dst", pton_len(AF_INET, v4, strlen(v4), NULL), -1);
	CHECK_EQ("pton NULL dst errno", errno, EINVAL);
}

static void test_scopeid(scopeid_fn scopeid)
{
	struct in6_addr link, global, mcast;
	uint32_t result = 0;

	CHECK(inet_pton(AF_INET6, "fe80::1", &link) == 1);
	CHECK(inet_pton(AF_INET6, "2001:db8::1", &global) == 1);
	CHECK(inet_pton(AF_INET6, "ff02::1", &mcast) == 1);

	/* Link-local addresses resolve an interface name. */
	CHECK_EQ("scope lo", scopeid(&link, "lo", &result), 0);
	CHECK_EQ("scope lo value", result, if_nametoindex("lo"));
	CHECK_EQ("scope numeric", scopeid(&link, "42", &result), 0);
	CHECK_EQ("scope numeric value", result, 42);
	CHECK_EQ("scope mcast numeric", scopeid(&mcast, "7", &result), 0);
	CHECK_EQ("scope mcast value", result, 7);

	/* A global address only accepts a number, not a name. */
	errno = 0;
	CHECK_EQ("scope global name", scopeid(&global, "lo", &result), -1);
	CHECK_EQ("scope global name errno", errno, EINVAL);
	CHECK_EQ("scope global numeric", scopeid(&global, "99", &result), 0);
	CHECK_EQ("scope global value", result, 99);

	/* Bad numbers are EINVAL: empty, trailing junk, overflow. */
	errno = 0;
	CHECK_EQ("scope empty", scopeid(&global, "", &result), -1);
	CHECK_EQ("scope empty errno", errno, EINVAL);
	errno = 0;
	CHECK_EQ("scope junk", scopeid(&global, "12x", &result), -1);
	CHECK_EQ("scope junk errno", errno, EINVAL);
	errno = 0;
	CHECK_EQ("scope huge", scopeid(&global, "4294967296", &result), -1);
	CHECK_EQ("scope huge errno", errno, EINVAL);
	errno = 0;
	CHECK_EQ("scope NULL addr", scopeid(NULL, "1", &result), -1);
	CHECK_EQ("scope NULL addr errno", errno, EINVAL);
	errno = 0;
	CHECK_EQ("scope NULL result", scopeid(&global, "1", NULL), -1);
	CHECK_EQ("scope NULL result errno", errno, EINVAL);
}

static void test_file_change(fcd_stat_fn fcd_stat, fcd_path_fn fcd_path,
			     fcd_fp_fn fcd_fp, unchanged_fn unchanged)
{
	char dir[] = "/tmp/g2m-fcd.XXXXXX";
	char file[sizeof dir + 16], sub[sizeof dir + 16], loop[sizeof dir + 16];
	struct fcd_ref f1, f2, f3;
	struct stat st;
	FILE *fp;
	int fd;

	CHECK(mkdtemp(dir) != NULL);
	snprintf(file, sizeof file, "%s/file", dir);
	snprintf(sub, sizeof sub, "%s/sub", dir);
	snprintf(loop, sizeof loop, "%s/loop", dir);

	fd = open(file, O_CREAT | O_WRONLY, 0600);
	CHECK(fd >= 0);
	if (fd >= 0) {
		CHECK(write(fd, "hello", 5) == 5);
		close(fd);
	}
	CHECK(mkdir(sub, 0700) == 0);
	CHECK(symlink("loop", loop) == 0);

	if (fcd_stat) {
		CHECK(stat(file, &st) == 0);
		memset(&f1, 0x5a, sizeof f1);
		fcd_stat(&f1, &st);
		CHECK_EQ("stat regular size", f1.size, 5);
		CHECK_EQ("stat regular ino", f1.ino, st.st_ino);
		CHECK_EQ("stat regular mtime", f1.mtime.tv_sec,
			 st.st_mtim.tv_sec);

		CHECK(stat(sub, &st) == 0);
		fcd_stat(&f2, &st);
		CHECK_EQ("stat dir size", f2.size, 0);

		CHECK(stat("/dev/null", &st) == 0);
		fcd_stat(&f3, &st);
		CHECK_EQ("stat non-regular size", f3.size, -1);
	}

	if (fcd_path) {
		/* A regular file is cached by identity. */
		CHECK(fcd_path(&f1, file) == true);
		CHECK_EQ("path regular size", f1.size, 5);
		/* Directories are treated as empty. */
		CHECK(fcd_path(&f2, sub) == true);
		CHECK_EQ("path dir size", f2.size, 0);
		/* Missing, dangling and looping paths are "empty". */
		CHECK(fcd_path(&f2, "/nonexistent/g2m") == true);
		CHECK_EQ("path missing size", f2.size, 0);
		CHECK(fcd_path(&f2, loop) == true);
		CHECK_EQ("path ELOOP size", f2.size, 0);
		CHECK(fcd_path(&f2, "/etc/passwd/x") == true);
		CHECK_EQ("path ENOTDIR size", f2.size, 0);
		/* A non-regular, non-directory file cannot be cached. */
		CHECK(fcd_path(&f2, "/dev/null") == true);
		CHECK_EQ("path char dev size", f2.size, -1);
	}

	if (fcd_fp) {
		fp = fopen(file, "r");
		CHECK(fp != NULL);
		if (fp) {
			CHECK(fcd_fp(&f1, fp) == true);
			CHECK_EQ("fp regular size", f1.size, 5);
			fclose(fp);
		}
		fp = fopen("/dev/null", "r");
		CHECK(fp != NULL);
		if (fp) {
			CHECK(fcd_fp(&f2, fp) == true);
			CHECK_EQ("fp char dev size", f2.size, -1);
			fclose(fp);
		}
		/* NULL stream is the empty marker. */
		CHECK(fcd_fp(&f2, NULL) == true);
		CHECK_EQ("fp NULL size", f2.size, 0);
		/* No descriptor behind the stream: fstat fails. */
		{
			char mbuf[16];
			FILE *mem = fmemopen(mbuf, sizeof mbuf, "r");

			CHECK(mem != NULL);
			if (mem) {
				CHECK(fcd_fp(&f3, mem) == false);
				fclose(mem);
			}
		}
	}

	if (unchanged) {
		memset(&f1, 0, sizeof f1);
		memset(&f2, 0, sizeof f2);
		/* Two empty/missing markers compare equal. */
		CHECK(unchanged(&f1, &f2) == true);
		/* A negative marker never matches. */
		f1.size = -1;
		CHECK(unchanged(&f1, &f2) == false);
		f1.size = 5;
		f2.size = 5;
		f1.ino = f2.ino = 42;
		f1.mtime.tv_sec = f2.mtime.tv_sec = 100;
		f1.ctime.tv_sec = f2.ctime.tv_sec = 200;
		CHECK(unchanged(&f1, &f2) == true);
		f2.ctime.tv_nsec = 1;
		CHECK(unchanged(&f1, &f2) == false);
	}

	unlink(file);
	unlink(loop);
	rmdir(sub);
	rmdir(dir);
}

int main(void)
{
	aton_fn aton = (aton_fn)dlsym(RTLD_DEFAULT, "__inet_aton_exact");
	pton_len_fn pton_len =
		(pton_len_fn)dlsym(RTLD_DEFAULT, "__inet_pton_length");
	scopeid_fn scopeid =
		(scopeid_fn)dlsym(RTLD_DEFAULT, "__inet6_scopeid_pton");
	fcd_stat_fn fcd_stat = (fcd_stat_fn)dlsym(
		RTLD_DEFAULT, "__file_change_detection_for_stat");
	fcd_path_fn fcd_path = (fcd_path_fn)dlsym(
		RTLD_DEFAULT, "__file_change_detection_for_path");
	fcd_fp_fn fcd_fp = (fcd_fp_fn)dlsym(
		RTLD_DEFAULT, "__file_change_detection_for_fp");
	unchanged_fn unchanged =
		(unchanged_fn)dlsym(RTLD_DEFAULT, "__file_is_unchanged");

	if (!aton || !pton_len || !scopeid || !fcd_path || !fcd_fp) {
		printf("inet_exact: required internal symbols unavailable\n");
		return 77;
	}
	test_aton(aton);
	test_pton_length(pton_len);
	test_scopeid(scopeid);
	test_file_change(fcd_stat, fcd_path, fcd_fp, unchanged);

	printf("inet_exact: %d failure(s)\n", failures);
	return failures ? 1 : 0;
}
