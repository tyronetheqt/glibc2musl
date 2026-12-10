/*
 * glibc-linked checks for the additional fortify wrappers in
 * src/lib/fortify_extra.c.
 *
 * Calls go through volatile function pointers so the compiler cannot fold
 * them into builtins or into the plain function: the _chk symbols must really
 * be imported and resolved through the shim.  Overflow cases run in a forked
 * child because the expected result is an abort.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#include <mqueue.h>
#include <obstack.h>
#include <poll.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syslog.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

#define N(a) (sizeof (a) / sizeof ((a)[0]))

/* Required by the obstack_init macro in <obstack.h>. */
#define obstack_chunk_alloc malloc
#define obstack_chunk_free free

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

extern size_t __strlcpy_chk(char *, const char *, size_t, size_t);
extern size_t __wcstombs_chk(char *, const wchar_t *, size_t, size_t);
extern int __obstack_printf_chk(struct obstack *, int, const char *, ...);
extern int __obstack_vprintf_chk(struct obstack *, int, const char *,
				va_list);
extern ssize_t __read_chk(int, void *, size_t, size_t);
extern ssize_t __readlink_chk(const char *, char *, size_t, size_t);
extern ssize_t __readlinkat_chk(int, const char *, char *, size_t, size_t);
extern char *__getcwd_chk(char *, size_t, size_t);
extern char *__getwd_chk(char *, size_t);
extern char *__gets_chk(char *, size_t);
extern int __gethostname_chk(char *, size_t, size_t);
extern int __getdomainname_chk(char *, size_t, size_t);
extern int __getgroups_chk(int, gid_t *, size_t);
extern int __getlogin_r_chk(char *, size_t, size_t);
extern int __ttyname_r_chk(int, char *, size_t, size_t);
extern size_t __confstr_chk(int, char *, size_t, size_t);
extern char *__realpath_chk(const char *, char *, size_t);
extern int __poll_chk(struct pollfd *, nfds_t, int, size_t);
extern int __ppoll_chk(struct pollfd *, nfds_t, const struct timespec *,
		       const sigset_t *, size_t);
extern ssize_t __recv_chk(int, void *, size_t, size_t, int);
extern ssize_t __recvfrom_chk(int, void *, size_t, size_t, int,
			      struct sockaddr *, socklen_t *);
extern ssize_t __pread_chk(int, void *, size_t, off_t, size_t);
extern ssize_t __pread64_chk(int, void *, size_t, off_t, size_t);
extern long int __fdelt_chk(long int);
extern long int __fdelt_warn(long int);
extern void __explicit_bzero_chk(void *, size_t, size_t);
extern void __longjmp_chk(jmp_buf, int);
extern void __syslog_chk(int, int, const char *, ...);
extern void __vsyslog_chk(int, int, const char *, va_list);
extern size_t __mbsrtowcs_chk(wchar_t *, const char **, size_t, mbstate_t *,
			      size_t);
extern size_t __mbsnrtowcs_chk(wchar_t *, const char **, size_t, size_t,
			       mbstate_t *, size_t);
extern size_t __mbstowcs_chk(wchar_t *, const char *, size_t, size_t);
extern size_t __wcrtomb_chk(char *, wchar_t, mbstate_t *, size_t);

static size_t (*volatile p_strlcpy_chk)(char *, const char *, size_t, size_t) =
	__strlcpy_chk;
static size_t (*volatile p_wcstombs_chk)(char *, const wchar_t *, size_t,
					size_t) = __wcstombs_chk;
static int (*volatile p_obstack_printf_chk)(struct obstack *, int,
					   const char *, ...) =
	__obstack_printf_chk;
static int (*volatile p_obstack_vprintf_chk)(struct obstack *, int,
					    const char *, va_list) =
	__obstack_vprintf_chk;
static ssize_t (*volatile p_read_chk)(int, void *, size_t, size_t) =
	__read_chk;
static ssize_t (*volatile p_readlink_chk)(const char *, char *, size_t,
					  size_t) = __readlink_chk;
static ssize_t (*volatile p_readlinkat_chk)(int, const char *, char *, size_t,
					   size_t) = __readlinkat_chk;
static char *(*volatile p_getcwd_chk)(char *, size_t, size_t) =
	__getcwd_chk;
static char *(*volatile p_getwd_chk)(char *, size_t) = __getwd_chk;
static char *(*volatile p_gets_chk)(char *, size_t) = __gets_chk;
static int (*volatile p_gethostname_chk)(char *, size_t, size_t) =
	__gethostname_chk;
static int (*volatile p_getdomainname_chk)(char *, size_t, size_t) =
	__getdomainname_chk;
static int (*volatile p_getgroups_chk)(int, gid_t *, size_t) =
	__getgroups_chk;
static int (*volatile p_getlogin_r_chk)(char *, size_t, size_t) =
	__getlogin_r_chk;
static int (*volatile p_ttyname_r_chk)(int, char *, size_t, size_t) =
	__ttyname_r_chk;
static size_t (*volatile p_confstr_chk)(int, char *, size_t, size_t) =
	__confstr_chk;
static char *(*volatile p_realpath_chk)(const char *, char *, size_t) =
	__realpath_chk;
static int (*volatile p_poll_chk)(struct pollfd *, nfds_t, int, size_t) =
	__poll_chk;
static int (*volatile p_ppoll_chk)(struct pollfd *, nfds_t,
				  const struct timespec *, const sigset_t *,
				  size_t) = __ppoll_chk;
static ssize_t (*volatile p_recv_chk)(int, void *, size_t, size_t, int) =
	__recv_chk;
static ssize_t (*volatile p_recvfrom_chk)(int, void *, size_t, size_t, int,
					 struct sockaddr *, socklen_t *) =
	__recvfrom_chk;
static ssize_t (*volatile p_pread_chk)(int, void *, size_t, off_t, size_t) =
	__pread_chk;
static ssize_t (*volatile p_pread64_chk)(int, void *, size_t, off_t, size_t) =
	__pread64_chk;
static long int (*volatile p_fdelt_chk)(long int) = __fdelt_chk;
static long int (*volatile p_fdelt_warn)(long int) = __fdelt_warn;
static void (*volatile p_explicit_bzero_chk)(void *, size_t, size_t) =
	__explicit_bzero_chk;
static void (*volatile p_longjmp_chk)(jmp_buf, int) = __longjmp_chk;
static void (*volatile p_syslog_chk)(int, int, const char *, ...) =
	__syslog_chk;
static void (*volatile p_vsyslog_chk)(int, int, const char *, va_list) =
	__vsyslog_chk;
static size_t (*volatile p_mbsrtowcs_chk)(wchar_t *, const char **, size_t,
					 mbstate_t *, size_t) =
	__mbsrtowcs_chk;
static size_t (*volatile p_mbsnrtowcs_chk)(wchar_t *, const char **, size_t,
					  size_t, mbstate_t *, size_t) =
	__mbsnrtowcs_chk;
static size_t (*volatile p_mbstowcs_chk)(wchar_t *, const char *, size_t,
					size_t) = __mbstowcs_chk;
static size_t (*volatile p_wcrtomb_chk)(char *, wchar_t, mbstate_t *,
				       size_t) = __wcrtomb_chk;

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

/* Create a byte-oriented temporary file holding TEXT, rewound for reading. */
static FILE *text_file(const char *text)
{
	FILE *f = tmpfile();

	if (!f)
		return NULL;
	if (fputs(text, f) == EOF) {
		fclose(f);
		return NULL;
	}
	rewind(f);
	return f;
}

/* Run FN in a child and return its exit status, or -1 if it did not exit.
 * exit() rather than _exit() so a coverage-instrumented build records the
 * child's counters too. */
static int child_exit(int (*fn)(void))
{
	pid_t pid = fork();
	int status = 0;

	if (pid == 0)
		exit(fn());
	if (pid < 0 || waitpid(pid, &status, 0) < 0)
		return -1;
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}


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


static wchar_t abort_ws_dst[8];

static void abort_wcslcpy(void)
{
	(void)p_wcslcpy_chk(abort_ws_dst, L"x", N(abort_ws_dst) + 1,
			    N(abort_ws_dst));
}

static void abort_wcslcat(void)
{
	wcscpy(abort_ws_dst, L"ab");
	(void)p_wcslcat_chk(abort_ws_dst, L"x", N(abort_ws_dst) + 1,
			    N(abort_ws_dst));
}

static void test_wcsl(void)
{
	wchar_t dst[8];

	CHECK(p_wcslcpy_chk(dst, L"abc", N(dst), N(dst)) == 3);
	CHECK(wcscmp(dst, L"abc") == 0);

	/* Exact boundary: source including terminator fills the object. */
	CHECK(p_wcslcpy_chk(dst, L"abcdefg", N(dst), N(dst)) == 7);
	CHECK(wcscmp(dst, L"abcdefg") == 0);

	/* Truncation returns the source length and terminates the copy. */
	CHECK(p_wcslcpy_chk(dst, L"abcdef", 4, N(dst)) == 6);
	CHECK(wcscmp(dst, L"abc") == 0);

	CHECK(expect_abort(abort_wcslcpy));

	wcscpy(dst, L"ab");
	CHECK(p_wcslcat_chk(dst, L"cd", N(dst), N(dst)) == 4);
	CHECK(wcscmp(dst, L"abcd") == 0);

	/* Exact boundary: n == dstlen is allowed and the result fits. */
	wcscpy(dst, L"abc");
	CHECK(p_wcslcat_chk(dst, L"defg", N(dst), N(dst)) == 7);
	CHECK(wcscmp(dst, L"abcdefg") == 0);

	/* Truncation still returns the length it tried to create. */
	wcscpy(dst, L"ab");
	CHECK(p_wcslcat_chk(dst, L"cdef", 4, N(dst)) == 6);
	CHECK(wcscmp(dst, L"abc") == 0);

	/* n == 0 is allowed and must leave the destination untouched. */
	wcscpy(dst, L"xy");
	CHECK(p_wcslcat_chk(dst, L"abc", 0, 0) == 3);
	CHECK(wcscmp(dst, L"xy") == 0);

	CHECK(expect_abort(abort_wcslcat));
}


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

/* ------------------------------------------ extra string / wide shims */

static void abort_strlcpy(void)
{
	char dst[8];

	(void)p_strlcpy_chk(dst, "x", sizeof dst + 1, sizeof dst);
}

static void test_strlcpy(void)
{
	char a[8], b[8];

	CHECK(p_strlcpy_chk(b, "hello", sizeof b, sizeof b) ==
	      strlcpy(a, "hello", sizeof a));
	CHECK(strcmp(a, b) == 0);

	/* Truncation still returns the full source length. */
	CHECK(p_strlcpy_chk(b, "0123456789", sizeof b, sizeof b) ==
	      strlcpy(a, "0123456789", sizeof a));
	CHECK(strcmp(a, b) == 0);

	CHECK(expect_abort(abort_strlcpy));
}

static void abort_wcstombs(void)
{
	char dst[8];
	const wchar_t src[] = L"abcdef";

	(void)p_wcstombs_chk(dst, src, sizeof dst + 1, sizeof dst);
}

static void test_wcstombs(void)
{
	const wchar_t src[] = L"hello";
	char a[16], b[16];

	memset(a, 0x5a, sizeof a);
	memset(b, 0x5a, sizeof b);
	CHECK(p_wcstombs_chk(b, src, sizeof b, sizeof b) ==
	      wcstombs(a, src, sizeof a));
	CHECK(strcmp(a, b) == 0);

	memset(a, 0x5a, sizeof a);
	memset(b, 0x5a, sizeof b);
	CHECK(p_wcstombs_chk(b, src, 3, sizeof b) == wcstombs(a, src, 3));
	CHECK(memcmp(a, b, 3) == 0);

	CHECK(expect_abort(abort_wcstombs));
}

static int call_obstack_vprintf_chk(struct obstack *ob, const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_obstack_vprintf_chk(ob, 1, fmt, ap);
	va_end(ap);
	return r;
}

static void test_obstack_printf(void)
{
	struct obstack ob;
	char *s;

	obstack_init(&ob);
	CHECK(p_obstack_printf_chk(&ob, 1, "%d-%s", 42, "x") == 4);
	obstack_1grow(&ob, '\0');
	s = obstack_finish(&ob);
	CHECK(strcmp(s, "42-x") == 0);

	CHECK(call_obstack_vprintf_chk(&ob, "%s-%d", "abc", 7) == 5);
	obstack_1grow(&ob, '\0');
	s = obstack_finish(&ob);
	CHECK(strcmp(s, "abc-7") == 0);
	obstack_free(&ob, NULL);
}


/* ------------------------------------------------ fd / path / process */

static int abort_read_fd = -1;

static void abort_read(void)
{
	char buf[8];

	(void)p_read_chk(abort_read_fd, buf, sizeof buf + 1, sizeof buf);
}

static void test_read(void)
{
	FILE *fa = text_file("0123456789");
	FILE *fb = text_file("0123456789");
	char a[16], b[16];
	ssize_t ra, rb;

	CHECK(fa != NULL && fb != NULL);
	if (!fa || !fb) {
		if (fa)
			fclose(fa);
		if (fb)
			fclose(fb);
		return;
	}
	fflush(fa);
	fflush(fb);

	memset(a, 0, sizeof a);
	memset(b, 0, sizeof b);
	ra = read(fileno(fa), a, 8);
	rb = p_read_chk(fileno(fb), b, 8, sizeof b);
	CHECK(ra == rb);
	CHECK(memcmp(a, b, (size_t)ra) == 0);

	/* Exact boundary: nbytes == buflen. */
	memset(a, 0, sizeof a);
	memset(b, 0, sizeof b);
	ra = read(fileno(fa), a, sizeof a);
	rb = p_read_chk(fileno(fb), b, sizeof b, sizeof b);
	CHECK(ra == rb);
	CHECK(memcmp(a, b, (size_t)ra) == 0);

	abort_read_fd = fileno(fa);
	CHECK(expect_abort(abort_read));
	abort_read_fd = -1;
	fclose(fa);
	fclose(fb);
}

static char link_path[PATH_MAX];

static void abort_readlink(void)
{
	char buf[16];

	(void)p_readlink_chk(link_path, buf, sizeof buf + 1, sizeof buf);
}

static void abort_readlinkat(void)
{
	char buf[16];

	(void)p_readlinkat_chk(AT_FDCWD, link_path, buf, sizeof buf + 1,
			       sizeof buf);
}

static void test_readlink(void)
{
	char dir[] = "/tmp/g2m-fortify-XXXXXX";
	char a[16], b[16];
	ssize_t ra, rb;

	if (!mkdtemp(dir)) {
		CHECK(!"mkdtemp");
		return;
	}
	snprintf(link_path, sizeof link_path, "%s/link", dir);
	if (symlink("target", link_path) != 0) {
		CHECK(!"symlink");
		rmdir(dir);
		return;
	}

	/* Exact boundary: len == buflen is allowed. */
	memset(a, 0x5a, sizeof a);
	memset(b, 0x5a, sizeof b);
	ra = readlink(link_path, a, sizeof a);
	rb = p_readlink_chk(link_path, b, sizeof b, sizeof b);
	CHECK(ra == rb);
	CHECK(ra > 0 && memcmp(a, b, (size_t)ra) == 0);

	memset(a, 0x5a, sizeof a);
	memset(b, 0x5a, sizeof b);
	ra = readlinkat(AT_FDCWD, link_path, a, sizeof a);
	rb = p_readlinkat_chk(AT_FDCWD, link_path, b, sizeof b, sizeof b);
	CHECK(ra == rb);
	CHECK(ra > 0 && memcmp(a, b, (size_t)ra) == 0);

	CHECK(expect_abort(abort_readlink));
	CHECK(expect_abort(abort_readlinkat));
	unlink(link_path);
	rmdir(dir);
}

static void abort_getcwd(void)
{
	char buf[PATH_MAX];

	(void)p_getcwd_chk(buf, sizeof buf + 1, sizeof buf);
}

static void abort_getwd(void)
{
	char tiny[1];

	if (chdir("/tmp") != 0)
		_exit(2);
	(void)p_getwd_chk(tiny, sizeof tiny);
}

static void test_getcwd(void)
{
	char a[PATH_MAX], b[PATH_MAX];
	char *ra, *rb;

	ra = getcwd(a, sizeof a);
	rb = p_getcwd_chk(b, sizeof b, sizeof b);
	CHECK(ra != NULL && rb != NULL);
	if (ra && rb)
		CHECK(strcmp(a, b) == 0);

	ra = getcwd(a, sizeof a);
	rb = p_getwd_chk(b, sizeof b);
	CHECK(ra != NULL && rb != NULL);
	if (ra && rb)
		CHECK(strcmp(a, b) == 0);

	CHECK(expect_abort(abort_getcwd));
	/* __getwd_chk aborts only when getcwd reports ERANGE. */
	CHECK(expect_abort(abort_getwd));
}

static int gets_valid_child(void)
{
	FILE *f = text_file("hello\n");
	char buf[16];
	char *r;

	if (!f)
		return 1;
	if (dup2(fileno(f), STDIN_FILENO) < 0)
		return 2;
	r = p_gets_chk(buf, sizeof buf);
	if (r != buf)
		return 3;
	if (strcmp(buf, "hello") != 0)
		return 4;
	fclose(f);
	return 0;
}

static int gets_boundary_child(void)
{
	FILE *f = text_file("abc\n");
	char buf[4];
	char *r;

	if (!f)
		return 1;
	if (dup2(fileno(f), STDIN_FILENO) < 0)
		return 2;
	r = p_gets_chk(buf, sizeof buf);
	if (r != buf)
		return 3;
	if (strcmp(buf, "abc") != 0)
		return 4;
	fclose(f);
	return 0;
}

static void abort_gets_size(void)
{
	char buf[8];

	(void)p_gets_chk(buf, 0);
}

static void abort_gets_null(void)
{
	(void)p_gets_chk(NULL, 8);
}

/* A line that fills the object aborts, as in glibc's __gets_chk. */
static void abort_gets_full(void)
{
	FILE *f = text_file("abcd");
	char buf[4];

	if (!f)
		_exit(2);
	if (dup2(fileno(f), STDIN_FILENO) < 0)
		_exit(3);
	(void)p_gets_chk(buf, sizeof buf);
	_exit(0);
}

static void test_gets(void)
{
	CHECK(child_exit(gets_valid_child) == 0);
	/* A line that exactly fits is returned without the newline. */
	CHECK(child_exit(gets_boundary_child) == 0);
	CHECK(expect_abort(abort_gets_size));
	CHECK(expect_abort(abort_gets_null));
	CHECK(expect_abort(abort_gets_full));
}

static void abort_gethostname(void)
{
	char buf[128];

	(void)p_gethostname_chk(buf, sizeof buf + 1, sizeof buf);
}

static void abort_getdomainname(void)
{
	char buf[128];

	(void)p_getdomainname_chk(buf, sizeof buf + 1, sizeof buf);
}

static void test_hostname(void)
{
	char a[256], b[256];
	int ra, rb, ea, eb;

	errno = 0;
	ra = gethostname(a, sizeof a);
	ea = errno;
	errno = 0;
	rb = p_gethostname_chk(b, sizeof b, sizeof b);
	eb = errno;
	CHECK(ra == rb);
	if (ra == 0)
		CHECK(strcmp(a, b) == 0);
	else
		CHECK(ea == eb);

	errno = 0;
	ra = getdomainname(a, sizeof a);
	ea = errno;
	errno = 0;
	rb = p_getdomainname_chk(b, sizeof b, sizeof b);
	eb = errno;
	CHECK(ra == rb);
	if (ra == 0)
		CHECK(strcmp(a, b) == 0);
	else
		CHECK(ea == eb);

	CHECK(expect_abort(abort_gethostname));
	CHECK(expect_abort(abort_getdomainname));
}

static void abort_getgroups(void)
{
	gid_t list[8];

	(void)p_getgroups_chk(9, list, sizeof list);
}

static void abort_getgroups_neg(void)
{
	gid_t list[8];

	(void)p_getgroups_chk(-1, list, sizeof list);
}

static void test_getgroups(void)
{
	gid_t a[64], b[64];
	int ra, rb;

	ra = getgroups(64, a);
	rb = p_getgroups_chk(64, b, sizeof b);
	CHECK(ra == rb);
	if (ra > 0)
		CHECK(memcmp(a, b, (size_t)ra * sizeof(gid_t)) == 0);

	/* Exact boundary: listlen is exactly size * sizeof(gid_t). */
	ra = getgroups(64, a);
	rb = p_getgroups_chk(64, b, sizeof(gid_t) * 64);
	CHECK(ra == rb);

	CHECK(expect_abort(abort_getgroups));
	CHECK(expect_abort(abort_getgroups_neg));
}

static void abort_getlogin_r(void)
{
	char buf[64];

	(void)p_getlogin_r_chk(buf, sizeof buf + 1, sizeof buf);
}

static void test_getlogin_r(void)
{
	char a[LOGIN_NAME_MAX], b[LOGIN_NAME_MAX];
	int ra, rb, ea, eb;

	errno = 0;
	ra = getlogin_r(a, sizeof a);
	ea = errno;
	errno = 0;
	rb = p_getlogin_r_chk(b, sizeof b, sizeof b);
	eb = errno;
	CHECK(ra == rb);
	if (ra == 0)
		CHECK(strcmp(a, b) == 0);
	else
		CHECK(ea == eb);

	CHECK(expect_abort(abort_getlogin_r));
}

static void abort_ttyname_r(void)
{
	char buf[64];

	(void)p_ttyname_r_chk(0, buf, sizeof buf + 1, sizeof buf);
}

static void test_ttyname_r(void)
{
	char a[128], b[128];
	int fd, ra, rb, ea, eb;

	fd = open("/dev/null", O_RDONLY);
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	errno = 0;
	ra = ttyname_r(fd, a, sizeof a);
	ea = errno;
	errno = 0;
	rb = p_ttyname_r_chk(fd, b, sizeof b, sizeof b);
	eb = errno;
	CHECK(ra == rb);
	if (ra == 0)
		CHECK(strcmp(a, b) == 0);
	else
		CHECK(ea == eb);
	close(fd);

	CHECK(expect_abort(abort_ttyname_r));
}

static void abort_confstr(void)
{
	char buf[64];

	(void)p_confstr_chk(_CS_PATH, buf, sizeof buf + 1, sizeof buf);
}

static void test_confstr(void)
{
	char a[256], b[256];
	size_t ra, rb;

	memset(a, 0, sizeof a);
	memset(b, 0, sizeof b);
	ra = confstr(_CS_PATH, a, sizeof a);
	rb = p_confstr_chk(_CS_PATH, b, sizeof b, sizeof b);
	CHECK(ra == rb);
	if (ra > 0)
		CHECK(strcmp(a, b) == 0);

	CHECK(expect_abort(abort_confstr));
}

static void abort_realpath(void)
{
	char buf[64];

	(void)p_realpath_chk(".", buf, sizeof buf);
}

static void test_realpath(void)
{
	char a[PATH_MAX], b[PATH_MAX];
	char *ra, *rb;

	ra = realpath(".", a);
	rb = p_realpath_chk(".", b, sizeof b);
	CHECK(ra != NULL && rb != NULL);
	if (ra && rb)
		CHECK(strcmp(a, b) == 0);

	CHECK(expect_abort(abort_realpath));
}

static void abort_poll(void)
{
	struct pollfd fds[2] = { { 0, POLLIN, 0 }, { 0, POLLIN, 0 } };

	(void)p_poll_chk(fds, 2, 0, sizeof(struct pollfd));
}

static void abort_ppoll(void)
{
	struct pollfd fds[2] = { { 0, POLLIN, 0 }, { 0, POLLIN, 0 } };
	struct timespec ts = { 0, 0 };

	(void)p_ppoll_chk(fds, 2, &ts, NULL, sizeof(struct pollfd));
}

static void test_poll(void)
{
	int pipefd[2] = { -1, -1 };
	struct pollfd a[1], b[1];
	struct timespec ts = { 0, 0 };
	int ra, rb;

	CHECK(pipe(pipefd) == 0);
	if (pipefd[0] < 0)
		return;

	a[0].fd = b[0].fd = pipefd[0];
	a[0].events = b[0].events = POLLIN;
	a[0].revents = b[0].revents = 0;
	ra = poll(a, 1, 0);
	rb = p_poll_chk(b, 1, 0, sizeof b);
	CHECK(ra == rb);
	CHECK(a[0].revents == b[0].revents);

	CHECK(write(pipefd[1], "x", 1) == 1);
	a[0].revents = b[0].revents = 0;
	ra = poll(a, 1, 0);
	rb = p_poll_chk(b, 1, 0, sizeof b);
	CHECK(ra == 1 && rb == 1);
	CHECK(a[0].revents == b[0].revents);
	CHECK((a[0].revents & POLLIN) != 0);

	a[0].revents = b[0].revents = 0;
	ra = ppoll(a, 1, &ts, NULL);
	rb = p_ppoll_chk(b, 1, &ts, NULL, sizeof b);
	CHECK(ra == rb);
	CHECK(a[0].revents == b[0].revents);

	CHECK(expect_abort(abort_poll));
	CHECK(expect_abort(abort_ppoll));
	close(pipefd[0]);
	close(pipefd[1]);
}

static int recv_sock = -1;

static void abort_recv(void)
{
	char buf[8];

	(void)p_recv_chk(recv_sock, buf, sizeof buf + 1, sizeof buf, 0);
}

static void abort_recvfrom(void)
{
	char buf[8];

	(void)p_recvfrom_chk(recv_sock, buf, sizeof buf + 1, sizeof buf, 0,
			     NULL, NULL);
}

static void test_recv(void)
{
	int sv[2] = { -1, -1 };
	char a[16], b[16];
	ssize_t ra, rb;

	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	if (sv[0] < 0)
		return;

	CHECK(send(sv[1], "hello", 5, 0) == 5);
	ra = recv(sv[0], a, sizeof a, 0);
	CHECK(send(sv[1], "hello", 5, 0) == 5);
	rb = p_recv_chk(sv[0], b, sizeof b, sizeof b, 0);
	CHECK(ra == 5 && rb == 5);
	CHECK(memcmp(a, b, 5) == 0);

	CHECK(send(sv[1], "world", 5, 0) == 5);
	ra = recvfrom(sv[0], a, sizeof a, 0, NULL, NULL);
	CHECK(send(sv[1], "world", 5, 0) == 5);
	rb = p_recvfrom_chk(sv[0], b, sizeof b, sizeof b, 0, NULL, NULL);
	CHECK(ra == 5 && rb == 5);
	CHECK(memcmp(a, b, 5) == 0);

	recv_sock = sv[0];
	CHECK(expect_abort(abort_recv));
	CHECK(expect_abort(abort_recvfrom));
	recv_sock = -1;
	close(sv[0]);
	close(sv[1]);
}

static int pread_fd = -1;

static void abort_pread(void)
{
	char buf[8];

	(void)p_pread_chk(pread_fd, buf, sizeof buf + 1, 0, sizeof buf);
}

static void abort_pread64(void)
{
	char buf[8];

	(void)p_pread64_chk(pread_fd, buf, sizeof buf + 1, 0, sizeof buf);
}

static void test_pread(void)
{
	FILE *f = text_file("0123456789");
	char a[8], b[8];
	ssize_t ra, rb;

	CHECK(f != NULL);
	if (!f)
		return;
	fflush(f);

	memset(a, 0, sizeof a);
	memset(b, 0, sizeof b);
	ra = pread(fileno(f), a, sizeof a, 2);
	rb = p_pread_chk(fileno(f), b, sizeof b, 2, sizeof b);
	CHECK(ra == rb);
	CHECK(memcmp(a, b, (size_t)ra) == 0);

	memset(a, 0, sizeof a);
	memset(b, 0, sizeof b);
	ra = pread(fileno(f), a, sizeof a, 2);
	rb = p_pread64_chk(fileno(f), b, sizeof b, 2, sizeof b);
	CHECK(ra == rb);
	CHECK(memcmp(a, b, (size_t)ra) == 0);

	pread_fd = fileno(f);
	CHECK(expect_abort(abort_pread));
	CHECK(expect_abort(abort_pread64));
	pread_fd = -1;
	fclose(f);
}

static void abort_fdelt(void)
{
	(void)p_fdelt_chk(FD_SETSIZE);
}

static void abort_fdelt_neg(void)
{
	(void)p_fdelt_chk(-1);
}

static void abort_fdelt_warn(void)
{
	(void)p_fdelt_warn(FD_SETSIZE);
}

static void test_fdelt(void)
{
	long int want = (FD_SETSIZE - 1) / (8 * sizeof(long));

	CHECK(p_fdelt_chk(0) == 0);
	CHECK(p_fdelt_chk(FD_SETSIZE - 1) == want);
	CHECK(p_fdelt_warn(0) == 0);
	CHECK(p_fdelt_warn(FD_SETSIZE - 1) == want);

	CHECK(expect_abort(abort_fdelt));
	CHECK(expect_abort(abort_fdelt_neg));
	/* glibc 2.41 makes __fdelt_warn a strong alias of __fdelt_chk. */
	CHECK(expect_abort(abort_fdelt_warn));
}

static void abort_bzero(void)
{
	char buf[8];

	p_explicit_bzero_chk(buf, sizeof buf + 1, sizeof buf);
}

static void test_bzero(void)
{
	char buf[16];

	memset(buf, 'x', sizeof buf);
	p_explicit_bzero_chk(buf, 8, sizeof buf);
	CHECK(memcmp(buf, "\0\0\0\0\0\0\0\0", 8) == 0);
	CHECK(buf[8] == 'x' && buf[15] == 'x');

	CHECK(expect_abort(abort_bzero));
}

static jmp_buf lj_env;

static void test_longjmp(void)
{
	volatile int marker = 0;
	int r = setjmp(lj_env);

	if (r == 0) {
		marker = 1;
		p_longjmp_chk(lj_env, 42);
		CHECK(!"__longjmp_chk returned");
	} else {
		CHECK(r == 42);
		CHECK(marker == 1);
	}

	/* A zero value is reported as 1, like longjmp. */
	r = setjmp(lj_env);
	if (r == 0)
		p_longjmp_chk(lj_env, 0);
	else
		CHECK(r == 1);
	/*
	 * glibc additionally aborts when the jump crosses to an unsafe
	 * stack; the shim does not implement that check, so only the
	 * same-stack path is exercised here.
	 */
}

static void call_vsyslog_chk(int pri, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	p_vsyslog_chk(pri, 1, fmt, ap);
	va_end(ap);
}

static void test_syslog(void)
{
	/* Both are void; the check is that the wrappers run and return. */
	openlog("g2m-fortify", LOG_PID, LOG_USER);
	p_syslog_chk(LOG_DEBUG, 1, "g2m fortify %s %d", "test", 7);
	call_vsyslog_chk(LOG_DEBUG, "g2m fortify %s %d", "test", 7);
	closelog();
}


/* ------------------------------------------------- multibyte conversions */

static void abort_mbsrtowcs(void)
{
	wchar_t dst[16];
	const char *src = "hello";
	mbstate_t st;

	memset(&st, 0, sizeof st);
	(void)p_mbsrtowcs_chk(dst, &src, N(dst) + 1, &st, N(dst));
}

static void abort_mbsrtowcs_null(void)
{
	const char *src = "hello";
	mbstate_t st;

	memset(&st, 0, sizeof st);
	/* glibc aborts whenever dstlen < len, even for a NULL destination
	 * (a length query). */
	(void)p_mbsrtowcs_chk(NULL, &src, 4, &st, 2);
}

static void test_mbsrtowcs(void)
{
	wchar_t a[16], b[16];
	const char *sa, *sb;
	mbstate_t sta, stb;
	size_t ra, rb;

	memset(&sta, 0, sizeof sta);
	memset(&stb, 0, sizeof stb);
	sa = sb = "hello";
	wmemset(a, L'Q', N(a));
	wmemset(b, L'Q', N(b));
	ra = mbsrtowcs(a, &sa, N(a), &sta);
	rb = p_mbsrtowcs_chk(b, &sb, N(b), &stb, N(b));
	CHECK(ra == rb);
	CHECK(wcscmp(a, b) == 0);
	CHECK(sa == NULL && sb == NULL);

	/* Truncating conversion: both leave the same remainder. */
	memset(&sta, 0, sizeof sta);
	memset(&stb, 0, sizeof stb);
	sa = sb = "hello";
	wmemset(a, L'Q', N(a));
	wmemset(b, L'Q', N(b));
	ra = mbsrtowcs(a, &sa, 3, &sta);
	rb = p_mbsrtowcs_chk(b, &sb, 3, &stb, N(b));
	CHECK(ra == rb);
	CHECK(wmemcmp(a, b, 3) == 0);
	CHECK(sa && sb && strcmp(sa, sb) == 0);

	CHECK(expect_abort(abort_mbsrtowcs));
	CHECK(expect_abort(abort_mbsrtowcs_null));
}

static void abort_mbsnrtowcs(void)
{
	wchar_t dst[16];
	const char *src = "hello";
	mbstate_t st;

	memset(&st, 0, sizeof st);
	(void)p_mbsnrtowcs_chk(dst, &src, 5, N(dst) + 1, &st, N(dst));
}

static void abort_mbsnrtowcs_null(void)
{
	const char *src = "hello";
	mbstate_t st;

	memset(&st, 0, sizeof st);
	(void)p_mbsnrtowcs_chk(NULL, &src, 5, 4, &st, 2);
}

static void test_mbsnrtowcs(void)
{
	wchar_t a[16], b[16];
	const char *sa, *sb;
	mbstate_t sta, stb;
	size_t ra, rb;

	memset(&sta, 0, sizeof sta);
	memset(&stb, 0, sizeof stb);
	sa = sb = "hello";
	wmemset(a, L'Q', N(a));
	wmemset(b, L'Q', N(b));
	ra = mbsnrtowcs(a, &sa, 5, N(a), &sta);
	rb = p_mbsnrtowcs_chk(b, &sb, 5, N(b), &stb, N(b));
	CHECK(ra == rb);
	/* The 5-byte limit stops before the terminator: no NUL is written
	 * and the source pointer stays on the remainder. */
	CHECK(wmemcmp(a, b, ra) == 0);
	CHECK(sa && sb && strcmp(sa, sb) == 0);

	/* Limit both the input bytes and the output elements. */
	memset(&sta, 0, sizeof sta);
	memset(&stb, 0, sizeof stb);
	sa = sb = "hello";
	wmemset(a, L'Q', N(a));
	wmemset(b, L'Q', N(b));
	ra = mbsnrtowcs(a, &sa, 4, 2, &sta);
	rb = p_mbsnrtowcs_chk(b, &sb, 4, 2, &stb, N(b));
	CHECK(ra == rb);
	CHECK(wmemcmp(a, b, 2) == 0);

	CHECK(expect_abort(abort_mbsnrtowcs));
	CHECK(expect_abort(abort_mbsnrtowcs_null));
}

static void abort_mbstowcs(void)
{
	wchar_t dst[16];

	(void)p_mbstowcs_chk(dst, "hello", N(dst) + 1, N(dst));
}

static void abort_mbstowcs_null(void)
{
	(void)p_mbstowcs_chk(NULL, "hello", 4, 2);
}

static void test_mbstowcs(void)
{
	wchar_t a[16], b[16];
	size_t ra, rb;

	wmemset(a, L'Q', N(a));
	wmemset(b, L'Q', N(b));
	ra = mbstowcs(a, "hello", N(a));
	rb = p_mbstowcs_chk(b, "hello", N(b), N(b));
	CHECK(ra == rb);
	CHECK(wcscmp(a, b) == 0);

	wmemset(a, L'Q', N(a));
	wmemset(b, L'Q', N(b));
	ra = mbstowcs(a, "hello", 3);
	rb = p_mbstowcs_chk(b, "hello", 3, N(b));
	CHECK(ra == rb);
	CHECK(wmemcmp(a, b, 3) == 0);

	CHECK(expect_abort(abort_mbstowcs));
	CHECK(expect_abort(abort_mbstowcs_null));
}

static void abort_wcrtomb(void)
{
	char dst[16];
	mbstate_t st;

	memset(&st, 0, sizeof st);
	(void)p_wcrtomb_chk(dst, L'A', &st, 0);
}

/* In UTF-8, a one-byte object is enough for an ASCII character: glibc
 * aborts only when the converted sequence does not fit. */
static int wcrtomb_utf8_child(void)
{
	mbstate_t st;
	char buf[8];
	size_t r;

	if (!setlocale(LC_CTYPE, "C.UTF-8"))
		return 77;
	memset(&st, 0, sizeof st);
	r = p_wcrtomb_chk(buf, L'A', &st, 1);
	return r == 1 && buf[0] == 'A' ? 0 : 1;
}

static void test_wcrtomb(void)
{
	char a[16], b[16];
	mbstate_t sa, sb;
	size_t ra, rb;

	memset(&sa, 0, sizeof sa);
	memset(&sb, 0, sizeof sb);
	memset(a, 0x5a, sizeof a);
	memset(b, 0x5a, sizeof b);
	ra = wcrtomb(a, L'A', &sa);
	rb = p_wcrtomb_chk(b, L'A', &sb, sizeof b);
	CHECK(ra == rb);
	CHECK(memcmp(a, b, ra) == 0);

	/* Exact boundary: the object is as large as MB_CUR_MAX. */
	memset(&sa, 0, sizeof sa);
	memset(&sb, 0, sizeof sb);
	ra = wcrtomb(a, L'B', &sa);
	rb = p_wcrtomb_chk(b, L'B', &sb, MB_CUR_MAX);
	CHECK(ra == rb);
	CHECK(memcmp(a, b, ra) == 0);

	CHECK(expect_abort(abort_wcrtomb));
	CHECK(child_exit(wcrtomb_utf8_child) == 0);
}

int main(void)
{
	test_fgetws();
	test_strlcat();
	test_strlcpy();
	test_wcsl();
	test_wcsrtombs();
	test_wctomb();
	test_wcstombs();
	test_obstack_printf();
	test_ptsname();
	test_mq_open();
	test_read();
	test_readlink();
	test_getcwd();
	test_gets();
	test_hostname();
	test_getgroups();
	test_getlogin_r();
	test_ttyname_r();
	test_confstr();
	test_realpath();
	test_poll();
	test_recv();
	test_pread();
	test_fdelt();
	test_bzero();
	test_longjmp();
	test_syslog();
	test_mbsrtowcs();
	test_mbsnrtowcs();
	test_mbstowcs();
	test_wcrtomb();

	if (failures) {
		printf("%d fortify_extra check(s) failed\n", failures);
		return 1;
	}
	puts("fortify_extra OK");
	return 0;
}
