/*
 * glibc-linked checks for the additional fortify wrappers in
 * src/lib/fortify_extra.c.
 *
 * Calls go through volatile function pointers so the compiler cannot fold
 * them into builtins or into the plain function: the _chk symbols must really
 * be imported and resolved through the shim.  Overflow cases run in a forked
 * child because the expected result is an abort.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mqueue.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wchar.h>

extern int __wctomb_chk(char *, wchar_t, size_t);
extern mqd_t __mq_open_2(const char *, int);
extern wchar_t *__fgetws_chk(wchar_t *, size_t, int, FILE *);
extern wchar_t *__fgetws_unlocked_chk(wchar_t *, size_t, int, FILE *);
extern int __ptsname_r_chk(int, char *, size_t, size_t);
extern size_t __strlcat_chk(char *, const char *, size_t, size_t);
extern size_t __wcslcpy_chk(wchar_t *, const wchar_t *, size_t, size_t);
extern size_t __wcslcat_chk(wchar_t *, const wchar_t *, size_t, size_t);
extern size_t __wcsrtombs_chk(char *, const wchar_t **, size_t, mbstate_t *,
			      size_t);
extern size_t __wcsnrtombs_chk(char *, const wchar_t **, size_t, size_t,
			       mbstate_t *, size_t);

static int (*volatile p_wctomb_chk)(char *, wchar_t, size_t) = __wctomb_chk;
static mqd_t (*volatile p_mq_open_2)(const char *, int) = __mq_open_2;
static wchar_t *(*volatile p_fgetws_chk)(wchar_t *, size_t, int, FILE *) =
	__fgetws_chk;
static wchar_t *(*volatile p_fgetws_unlocked_chk)(wchar_t *, size_t, int,
						 FILE *) =
	__fgetws_unlocked_chk;
static int (*volatile p_ptsname_r_chk)(int, char *, size_t, size_t) =
	__ptsname_r_chk;
static size_t (*volatile p_strlcat_chk)(char *, const char *, size_t,
				       size_t) = __strlcat_chk;
static size_t (*volatile p_wcslcpy_chk)(wchar_t *, const wchar_t *, size_t,
				       size_t) = __wcslcpy_chk;
static size_t (*volatile p_wcslcat_chk)(wchar_t *, const wchar_t *, size_t,
				       size_t) = __wcslcat_chk;
static size_t (*volatile p_wcsrtombs_chk)(char *, const wchar_t **, size_t,
					 mbstate_t *, size_t) = __wcsrtombs_chk;
static size_t (*volatile p_wcsnrtombs_chk)(char *, const wchar_t **, size_t,
					  size_t, mbstate_t *, size_t) =
	__wcsnrtombs_chk;

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

/* Run FN in a child and report whether it died with SIGABRT. */
static int expect_abort(void (*fn)(void))
{
	pid_t pid = fork();
	int status = 0;

	if (pid == 0) {
		struct rlimit no_core = { 0, 0 };
		int devnull = open("/dev/null", O_WRONLY);

		setrlimit(RLIMIT_CORE, &no_core);
		if (devnull >= 0) {
			dup2(devnull, STDERR_FILENO);
			dup2(devnull, STDOUT_FILENO);
		}
		fn();
		_exit(0);
	}
	if (pid < 0)
		return 0;
	waitpid(pid, &status, 0);
	return WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
}

/* Create a wide-oriented temporary file holding TEXT, rewound for reading. */
static FILE *wide_tmpfile(const wchar_t *text)
{
	FILE *f = tmpfile();

	if (!f)
		return NULL;
	if (fputws(text, f) == WEOF) {
		fclose(f);
		return NULL;
	}
	rewind(f);
	return f;
}

/* ---- __fgetws_chk / __fgetws_unlocked_chk ----------------------------- */

static FILE *abort_ws_file;
static wchar_t abort_ws_buf[8];

static void abort_fgetws(void)
{
	(void)p_fgetws_chk(abort_ws_buf, 8, 64, abort_ws_file);
}

static void abort_fgetws_unlocked(void)
{
	(void)p_fgetws_unlocked_chk(abort_ws_buf, 8, 64, abort_ws_file);
}

static void test_fgetws(void)
{
	wchar_t buf[16];
	wchar_t small[8];
	FILE *f;

	f = wide_tmpfile(L"hello\nworld\n");
	CHECK(f != NULL);
	if (f) {
		CHECK(p_fgetws_chk(buf, 16, 16, f) == buf);
		CHECK(wcscmp(buf, L"hello\n") == 0);
		fclose(f);
	}

	/* n < size: the ordinary fgetws limit applies. */
	f = wide_tmpfile(L"hello\nworld\n");
	CHECK(f != NULL);
	if (f) {
		CHECK(p_fgetws_chk(buf, 16, 4, f) == buf);
		CHECK(wcscmp(buf, L"hel") == 0);
		fclose(f);
	}

	/* n > size but a short line: must not abort, must include newline. */
	f = wide_tmpfile(L"123456\n");
	CHECK(f != NULL);
	if (f) {
		CHECK(p_fgetws_chk(small, 8, 64, f) == small);
		CHECK(wcscmp(small, L"123456\n") == 0);
		fclose(f);
	}

	/* Largest line that still leaves room for the terminator. */
	f = wide_tmpfile(L"1234567");
	CHECK(f != NULL);
	if (f) {
		CHECK(p_fgetws_chk(small, 8, 64, f) == small);
		CHECK(wcscmp(small, L"1234567") == 0);
		fclose(f);
	}

	/* n <= 0 is rejected without touching the buffer. */
	f = wide_tmpfile(L"x");
	CHECK(f != NULL);
	if (f) {
		CHECK(p_fgetws_chk(small, 8, 0, f) == NULL);
		fclose(f);
	}

	/* A read that fills the object has no room for the terminator. */
	abort_ws_file = wide_tmpfile(L"12345678");
	CHECK(abort_ws_file != NULL);
	if (abort_ws_file) {
		CHECK(expect_abort(abort_fgetws));
		fclose(abort_ws_file);
	}

	/* Even a newline as the last object element does not fit. */
	abort_ws_file = wide_tmpfile(L"1234567\n");
	CHECK(abort_ws_file != NULL);
	if (abort_ws_file) {
		CHECK(expect_abort(abort_fgetws));
		fclose(abort_ws_file);
	}

	/* The unlocked entry point has the same boundary. */
	f = wide_tmpfile(L"wide\n");
	CHECK(f != NULL);
	if (f) {
		CHECK(p_fgetws_unlocked_chk(buf, 16, 16, f) == buf);
		CHECK(wcscmp(buf, L"wide\n") == 0);
		fclose(f);
	}

	abort_ws_file = wide_tmpfile(L"12345678");
	CHECK(abort_ws_file != NULL);
	if (abort_ws_file) {
		CHECK(expect_abort(abort_fgetws_unlocked));
		fclose(abort_ws_file);
	}
}

/* ---- __strlcat_chk --------------------------------------------------- */

static char abort_str_dst[8];

static void abort_strlcat(void)
{
	(void)p_strlcat_chk(abort_str_dst, "x", sizeof abort_str_dst + 1,
			    sizeof abort_str_dst);
}

static void test_strlcat(void)
{
	char dst[8];

	strcpy(dst, "ab");
	CHECK(p_strlcat_chk(dst, "cd", sizeof dst, sizeof dst) == 4);
	CHECK(strcmp(dst, "abcd") == 0);

	/* Exact boundary: n == dstlen is allowed. */
	strcpy(dst, "ab");
	CHECK(p_strlcat_chk(dst, "cdef", sizeof dst, sizeof dst) == 6);
	CHECK(strcmp(dst, "abcdef") == 0);

	/* Truncation still returns the length it tried to create. */
	strcpy(dst, "ab");
	CHECK(p_strlcat_chk(dst, "cdef", 4, sizeof dst) == 6);
	CHECK(strcmp(dst, "abc") == 0);

	CHECK(expect_abort(abort_strlcat));
}

/* ---- __wcslcpy_chk / __wcslcat_chk ------------------------------------ */

static wchar_t abort_ws_dst[8];

static void abort_wcslcpy(void)
{
	(void)p_wcslcpy_chk(abort_ws_dst, L"x", sizeof abort_ws_dst + 1,
			    sizeof abort_ws_dst);
}

static void abort_wcslcat(void)
{
	wcscpy(abort_ws_dst, L"ab");
	(void)p_wcslcat_chk(abort_ws_dst, L"x", sizeof abort_ws_dst + 1,
			    sizeof abort_ws_dst);
}

static void test_wcsl(void)
{
	wchar_t dst[8];

	CHECK(p_wcslcpy_chk(dst, L"abc", sizeof dst, sizeof dst) == 3);
	CHECK(wcscmp(dst, L"abc") == 0);

	/* Exact boundary: source including terminator fills the object. */
	CHECK(p_wcslcpy_chk(dst, L"abcdefg", sizeof dst, sizeof dst) == 7);
	CHECK(wcscmp(dst, L"abcdefg") == 0);

	/* Truncation returns the source length and terminates the copy. */
	CHECK(p_wcslcpy_chk(dst, L"abcdef", 4, sizeof dst) == 6);
	CHECK(wcscmp(dst, L"abc") == 0);

	CHECK(expect_abort(abort_wcslcpy));

	wcscpy(dst, L"ab");
	CHECK(p_wcslcat_chk(dst, L"cd", sizeof dst, sizeof dst) == 4);
	CHECK(wcscmp(dst, L"abcd") == 0);

	/* Exact boundary: n == dstlen is allowed and the result fits. */
	wcscpy(dst, L"abc");
	CHECK(p_wcslcat_chk(dst, L"defg", sizeof dst, sizeof dst) == 7);
	CHECK(wcscmp(dst, L"abcdefg") == 0);

	/* Truncation still returns the length it tried to create. */
	wcscpy(dst, L"ab");
	CHECK(p_wcslcat_chk(dst, L"cdef", 4, sizeof dst) == 6);
	CHECK(wcscmp(dst, L"abc") == 0);

	/* n == 0 is allowed and must leave the destination untouched. */
	wcscpy(dst, L"xy");
	CHECK(p_wcslcat_chk(dst, L"abc", 0, 0) == 3);
	CHECK(wcscmp(dst, L"xy") == 0);

	CHECK(expect_abort(abort_wcslcat));
}

/* ---- __wcsrtombs_chk / __wcsnrtombs_chk ------------------------------- */

static void abort_wcsrtombs(void)
{
	char dst[4];
	const wchar_t *src = L"abcdef";
	mbstate_t st;

	memset(&st, 0, sizeof st);
	(void)p_wcsrtombs_chk(dst, &src, 8, &st, sizeof dst);
}

static void abort_wcsnrtombs(void)
{
	char dst[4];
	const wchar_t *src = L"abcdef";
	mbstate_t st;

	memset(&st, 0, sizeof st);
	(void)p_wcsnrtombs_chk(dst, &src, 6, 8, &st, sizeof dst);
}

static void test_wcsrtombs(void)
{
	char dst[8];
	const wchar_t *src;
	mbstate_t st;

	memset(&st, 0, sizeof st);
	src = L"abcd";
	CHECK(p_wcsrtombs_chk(dst, &src, sizeof dst, &st, sizeof dst) == 4);
	CHECK(strcmp(dst, "abcd") == 0);
	CHECK(src == NULL);

	memset(&st, 0, sizeof st);
	src = L"abcd";
	CHECK(p_wcsrtombs_chk(dst, &src, 2, &st, sizeof dst) == 2);
	CHECK(strncmp(dst, "ab", 2) == 0);
	CHECK(src != NULL && wcscmp(src, L"cd") == 0);

	memset(&st, 0, sizeof st);
	src = L"abcd";
	CHECK(p_wcsnrtombs_chk(dst, &src, 2, sizeof dst, &st, sizeof dst) == 2);
	CHECK(strncmp(dst, "ab", 2) == 0);
	CHECK(src != NULL && wcscmp(src, L"cd") == 0);

	memset(&st, 0, sizeof st);
	src = L"abcd";
	CHECK(p_wcsnrtombs_chk(dst, &src, 4, sizeof dst, &st, sizeof dst) == 4);
	CHECK(src != NULL && wcscmp(src, L"") == 0);

	CHECK(expect_abort(abort_wcsrtombs));
	CHECK(expect_abort(abort_wcsnrtombs));
}

/* ---- __wctomb_chk ---------------------------------------------------- */

static void abort_wctomb(void)
{
	char dst[MB_LEN_MAX];

	(void)p_wctomb_chk(dst, L'A', 0);
}

static void test_wctomb(void)
{
	char dst[64];

	memset(dst, 0, sizeof dst);
	CHECK(p_wctomb_chk(dst, L'A', sizeof dst) == 1);
	CHECK(dst[0] == 'A');

	/* Exact boundary: MB_CUR_MAX is the smallest valid object. */
	CHECK(p_wctomb_chk(dst, L'B', MB_CUR_MAX) == 1);
	CHECK(dst[0] == 'B');

	/* Unknown object size never aborts. */
	CHECK(p_wctomb_chk(dst, L'C', (size_t)-1) == 1);
	CHECK(dst[0] == 'C');

	CHECK(expect_abort(abort_wctomb));
}

/* ---- __ptsname_r_chk ------------------------------------------------- */

static int abort_pts_fd = -1;

static void abort_ptsname(void)
{
	char buf[128];

	(void)p_ptsname_r_chk(abort_pts_fd, buf, sizeof buf + 1, sizeof buf);
}

static void test_ptsname(void)
{
	int fd = posix_openpt(O_RDWR | O_NOCTTY);

	CHECK(fd >= 0);
	if (fd < 0)
		return;
	CHECK(grantpt(fd) == 0);
	CHECK(unlockpt(fd) == 0);

	{
		char name[128];

		/* Exact boundary: buflen == object size is allowed. */
		CHECK(p_ptsname_r_chk(fd, name, sizeof name, sizeof name) == 0);
		CHECK(strncmp(name, "/dev/pts/", 9) == 0);
	}

	abort_pts_fd = fd;
	CHECK(expect_abort(abort_ptsname));
	close(fd);
	abort_pts_fd = -1;
}

/* ---- __mq_open_2 ----------------------------------------------------- */

static void abort_mq_open(void)
{
	(void)p_mq_open_2("/g2m-fortify-abort", O_CREAT | O_RDWR);
}

static void test_mq_open(void)
{
	char name[64];
	mqd_t q, q2;

	snprintf(name, sizeof name, "/g2m-fortify-%ld", (long)getpid());
	q = mq_open(name, O_CREAT | O_RDWR, 0600, NULL);
	CHECK(q != (mqd_t)-1);
	if (q != (mqd_t)-1) {
		/* Without O_CREAT the two-argument form is exactly mq_open. */
		q2 = p_mq_open_2(name, O_RDONLY);
		CHECK(q2 != (mqd_t)-1);
		if (q2 != (mqd_t)-1)
			CHECK(mq_close(q2) == 0);
		CHECK(mq_close(q) == 0);
		CHECK(mq_unlink(name) == 0);
	}

	/* A missing queue reports ENOENT instead of aborting. */
	errno = 0;
	q = p_mq_open_2("/g2m-fortify-does-not-exist", O_RDONLY);
	CHECK(q == (mqd_t)-1);
	CHECK(errno == ENOENT);

	/* O_CREAT needs mode and attributes; the two-argument form aborts. */
	CHECK(expect_abort(abort_mq_open));
}

int main(void)
{
	test_fgetws();
	test_strlcat();
	test_wcsl();
	test_wcsrtombs();
	test_wctomb();
	test_ptsname();
	test_mq_open();

	if (failures) {
		printf("%d fortify_extra check(s) failed\n", failures);
		return 1;
	}
	puts("fortify_extra OK");
	return 0;
}
