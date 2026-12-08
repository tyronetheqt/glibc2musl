/*
 * glibc-linked checks for src/lib/gnu_misc3.c.
 *
 * Expected values were taken from the documented interfaces and, where the
 * behaviour is observable, from the glibc 2.41 test fixture.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <locale.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

/*
 * The glibc headers declare these only in C23 mode; declare them here with
 * the same ABI so the test can also be built in the default gnu17 mode.
 */
typedef unsigned char test_char8_t;
extern size_t mbrtoc8(test_char8_t *, const char *, size_t, mbstate_t *);
extern size_t c8rtomb(char *, test_char8_t, mbstate_t *);
extern int timespec_getres(struct timespec *, int);

static int failures;

static void check_int(const char *what, long long got, long long want)
{
	if (got != want) {
		printf("FAIL %s: got %lld, want %lld\n", what, got, want);
		failures++;
	}
}

static void check_true(const char *what, int cond)
{
	if (!cond) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

static void check_str(const char *what, const char *got, const char *want)
{
	if ((got == NULL) != (want == NULL) ||
	    (got && want && strcmp(got, want) != 0)) {
		printf("FAIL %s: got %s, want %s\n", what,
		       got ? got : "(null)", want ? want : "(null)");
		failures++;
	}
}

/* ---- signal / errno descriptions ------------------------------------ */

static void test_signal_errno(void)
{
	check_str("sigabbrev SEGV", sigabbrev_np(SIGSEGV), "SEGV");
	check_str("sigabbrev INT", sigabbrev_np(SIGINT), "INT");
	check_true("sigabbrev unknown", sigabbrev_np(12345) == NULL);
	check_str("sigdescr SEGV", sigdescr_np(SIGSEGV), "Segmentation fault");
	check_str("sigdescr INT", sigdescr_np(SIGINT), "Interrupt");
	check_true("sigdescr unknown", sigdescr_np(12345) == NULL);
	check_str("errdesc EINVAL", strerrordesc_np(EINVAL), "Invalid argument");
	check_true("errdesc unknown", strerrordesc_np(9999) == NULL);
}

/* ---- wide string helpers ------------------------------------------- */

static void test_wide(void)
{
	wchar_t buf[8];
	wchar_t dst[8];
	wchar_t *p;
	const wchar_t *s = L"abc";

	p = wcschrnul(s, L'b');
	check_int("wcschrnul found", (long long)(p - s), 1);
	p = wcschrnul(s, L'z');
	check_int("wcschrnul missing", (long long)(p - s), 3);
	check_int("wcschrnul terminator", (int)*p, 0);

	check_int("wcslcpy length", (long long)wcslcpy(buf, L"abc", 8), 3);
	check_true("wcslcpy content", wcscmp(buf, L"abc") == 0);
	check_int("wcslcpy trunc length",
		  (long long)wcslcpy(buf, L"abcdef", 4), 6);
	check_true("wcslcpy trunc content", wcscmp(buf, L"abc") == 0);

	wcscpy(buf, L"ab");
	check_int("wcslcat length", (long long)wcslcat(buf, L"cdef", 5), 6);
	check_true("wcslcat content", wcscmp(buf, L"abcd") == 0);

	wmemset(dst, 0, 8);
	p = wmempcpy(dst, L"xy", 3);
	check_int("wmempcpy offset", (long long)(p - dst), 3);
	check_true("wmempcpy content", dst[0] == L'x' && dst[1] == L'y' &&
		   dst[2] == L'\0');
}

/* ---- glob_pattern_p ------------------------------------------------ */

static void test_glob(void)
{
	check_int("glob abc", glob_pattern_p("abc", 0), 0);
	check_int("glob a*", glob_pattern_p("a*", 0), 1);
	check_int("glob [a]", glob_pattern_p("[a]", 0), 1);
	check_int("glob [abc", glob_pattern_p("[abc", 0), 0);
	check_int("glob quoted star", glob_pattern_p("\\*", 1), 0);
	check_int("glob unquoted star", glob_pattern_p("\\*", 0), 1);
}

/* ---- getpt --------------------------------------------------------- */

static void test_getpt(void)
{
	int fd = getpt();

	if (fd < 0) {
		printf("FAIL getpt: %d\n", errno);
		failures++;
		return;
	}
	check_true("getpt usable fd", fcntl(fd, F_GETFD) != -1);
	close(fd);
}

/* ---- hostid / time ------------------------------------------------- */

static void test_hostid_time(void)
{
	struct timespec ts;
	long id = gethostid();

	(void)id; /* just has to return without crashing */
	check_int("timespec_getres base", timespec_getres(&ts, TIME_UTC),
		  TIME_UTC);
	check_true("timespec_getres value", ts.tv_sec >= 0 && ts.tv_nsec >= 0);
	check_int("timespec_getres bad base", timespec_getres(&ts, 99), 0);
}

/* ---- getcpu -------------------------------------------------------- */

static void test_getcpu(void)
{
	unsigned int cpu = 0xffffffffu, node = 0xffffffffu;

	check_int("getcpu return", getcpu(&cpu, &node), 0);
	check_true("getcpu cpu valid", cpu < 4096);
	check_true("getcpu node valid", node < 64);
}

/* ---- memory protection keys --------------------------------------- */

static void test_pkey(void)
{
	int key = pkey_alloc(0, 0);

	if (key < 0) {
		if (errno == ENOSYS || errno == EINVAL) {
			printf("SKIP pkey: kernel or CPU has no protection keys\n");
			return;
		}
		printf("FAIL pkey_alloc: %d\n", errno);
		failures++;
		return;
	}
	check_true("pkey_get range", pkey_get(key) >= 0);
	check_int("pkey_free", pkey_free(key), 0);
}

/* ---- mbrtoc8 / c8rtomb --------------------------------------------- */

static void test_c8(void)
{
	mbstate_t st;
	test_char8_t c8[8];
	char out[16];
	const char *src = "\xC3\xA9"; /* U+00E9 in UTF-8 */
	size_t used, nc = 0, no = 0, r, i;

	setlocale(LC_CTYPE, "C.UTF-8");
	memset(&st, 0, sizeof st);
	r = mbrtoc8(&c8[nc], src, 2, &st);
	if (r == (size_t)-1 || r == (size_t)-2 || r == 0) {
		used = 0;
	} else {
		used = r;
		nc++;
		while ((r = mbrtoc8(&c8[nc], NULL, 0, &st)) == (size_t)-3)
			nc++;
	}
	check_int("mbrtoc8 consumed", (long long)used, 2);
	check_int("mbrtoc8 produced", (long long)nc, 2);

	memset(&st, 0, sizeof st);
	for (i = 0; i < nc; i++) {
		r = c8rtomb(out + no, c8[i], &st);
		if (r == (size_t)-1)
			break;
		no += r;
	}
	check_int("c8rtomb produced", (long long)no, 2);
	check_true("c8 round trip", no == 2 && memcmp(out, src, 2) == 0);
}

/* ---- on_exit ------------------------------------------------------- */

static void onexit_cb(int status, void *arg)
{
	int fd = *(int *)arg;
	char c = 'X';

	(void)status;
	(void)write(fd, &c, 1);
}

static void test_on_exit(void)
{
	int fds[2];
	pid_t pid;
	int status = 0;
	char c = 0;

	if (pipe(fds) != 0) {
		printf("FAIL on_exit pipe: %d\n", errno);
		failures++;
		return;
	}
	pid = fork();
	if (pid == 0) {
		close(fds[0]);
		if (on_exit(onexit_cb, &fds[1]) != 0)
			_exit(1);
		exit(0);
	}
	close(fds[1]);
	(void)read(fds[0], &c, 1);
	close(fds[0]);
	waitpid(pid, &status, 0);
	check_true("on_exit callback ran", c == 'X');
	check_true("on_exit child status",
		   WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* ---- getdate_r ----------------------------------------------------- */

static void test_getdate(void)
{
	char path[] = "/tmp/g2m-getdate-XXXXXX";
	static const char tmpl[] = "%Y-%m-%d %H:%M:%S\n";
	struct tm tm;
	int fd, rc;

	fd = mkstemp(path);
	if (fd < 0) {
		printf("FAIL getdate mkstemp: %d\n", errno);
		failures++;
		return;
	}
	if (write(fd, tmpl, sizeof tmpl - 1) != (ssize_t)(sizeof tmpl - 1)) {
		close(fd);
		unlink(path);
		printf("FAIL getdate write\n");
		failures++;
		return;
	}
	close(fd);
	setenv("DATEMSK", path, 1);

	memset(&tm, 0, sizeof tm);
	tm.tm_isdst = -1;
	rc = getdate_r("2024-02-29 13:14:15", &tm);
	check_int("getdate_r match", rc, 0);
	check_int("getdate_r year", tm.tm_year + 1900, 2024);
	check_int("getdate_r month", tm.tm_mon + 1, 2);
	check_int("getdate_r day", tm.tm_mday, 29);
	check_int("getdate_r hour", tm.tm_hour, 13);
	check_int("getdate_r minute", tm.tm_min, 14);
	check_int("getdate_r second", tm.tm_sec, 15);

	memset(&tm, 0, sizeof tm);
	check_int("getdate_r no match", getdate_r("not a date", &tm), 7);

	unlink(path);
	unsetenv("DATEMSK");
}

/* ---- fcloseall ----------------------------------------------------- */

static void test_fcloseall(void)
{
	FILE *a = tmpfile();
	FILE *b = tmpfile();
	FILE *c = tmpfile();
	int fa, fb, fc;

	if (!a || !b || !c) {
		printf("FAIL fcloseall tmpfile: %d\n", errno);
		failures++;
		return;
	}
	fa = fileno(a);
	fb = fileno(b);
	fc = fileno(c);
	check_int("fcloseall return", fcloseall(), 0);
	errno = 0;
	check_true("fcloseall closed a", fcntl(fa, F_GETFD) == -1 &&
		   errno == EBADF);
	errno = 0;
	check_true("fcloseall closed b", fcntl(fb, F_GETFD) == -1 &&
		   errno == EBADF);
	errno = 0;
	check_true("fcloseall closed c", fcntl(fc, F_GETFD) == -1 &&
		   errno == EBADF);
	check_true("fcloseall kept stdout", fcntl(STDOUT_FILENO, F_GETFD) != -1);
}

int main(void)
{
	test_signal_errno();
	test_wide();
	test_glob();
	test_getpt();
	test_hostid_time();
	test_getcpu();
	test_pkey();
	test_c8();
	test_on_exit();
	test_getdate();
	test_fcloseall();

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
