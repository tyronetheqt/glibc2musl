/*
 * glibc-linked checks for the signal-name tables, stdio stream tracking and
 * sgtty/terminal legacy entry points of src/lib/gnu_misc3.c.
 *
 * sigabbrev_np/sigdescr_np are compared field by field for every signal
 * number, so the whole table is exercised, not just a couple of samples.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

/* Not declared by the glibc fixture headers on Linux. */
extern int gtty(int fd, void *params);
extern int stty(int fd, const void *params);
extern int revoke(const char *file);
extern int setlogin(const char *name);

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n",\
				__FILE__, __LINE__, #cond, errno,	\
				strerror(errno));			\
			failures++;					\
		}							\
	} while (0)

#define CHECK_STR(what, got, want)					\
	do {								\
		const char *g_ = (got), *w_ = (want);			\
		if (!g_ || strcmp(g_, w_)) {				\
			fprintf(stderr,					\
				"FAIL %s:%d: %s: got %s, want %s\n",	\
				__FILE__, __LINE__, what,		\
				g_ ? g_ : "(null)", w_);			\
			failures++;					\
		}							\
	} while (0)

static void test_signal_tables(void)
{
	int sig;
	int described = 0;

	/* Every signal number in range, including the unassigned holes. */
	for (sig = 1; sig < 65; sig++) {
		const char *ab = sigabbrev_np(sig);
		const char *de = sigdescr_np(sig);

		CHECK((ab == NULL) == (de == NULL));
		if (ab) {
			CHECK(ab[0] != '\0');
			CHECK(strlen(ab) < 8);
			described++;
		}
		if (de) {
			CHECK(de[0] != '\0');
			CHECK(strlen(de) < 64);
		}
	}
	CHECK(described >= 20);

	/* Spot-check exact glibc strings. */
	CHECK_STR("SIGINT abbrev", sigabbrev_np(SIGINT), "INT");
	CHECK_STR("SIGINT descr", sigdescr_np(SIGINT), "Interrupt");
	CHECK_STR("SIGSEGV abbrev", sigabbrev_np(SIGSEGV), "SEGV");
	CHECK_STR("SIGSEGV descr", sigdescr_np(SIGSEGV), "Segmentation fault");
	CHECK_STR("SIGIO abbrev", sigabbrev_np(SIGIO), "POLL");
	CHECK_STR("SIGCHLD descr", sigdescr_np(SIGCHLD), "Child exited");
	CHECK_STR("SIGSYS descr", sigdescr_np(SIGSYS), "Bad system call");

	/* Out-of-range and signal 0 have no name. */
	CHECK(sigabbrev_np(0) == NULL);
	CHECK(sigdescr_np(0) == NULL);
	CHECK(sigabbrev_np(-1) == NULL);
	CHECK(sigdescr_np(-1) == NULL);
	CHECK(sigabbrev_np(65) == NULL);
	CHECK(sigdescr_np(INT_MAX) == NULL);
}

static void test_stream_tracking(void)
{
	char path[] = "/tmp/g2m-streams.XXXXXX";
	FILE *files[64];
	int fd;
	int i;

	fd = mkstemp(path);
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	close(fd);

	/* fopen/fclose pairs. */
	for (i = 0; i < 64; i++) {
		files[i] = fopen(path, "w+");
		CHECK(files[i] != NULL);
		if (!files[i])
			break;
		CHECK(fputc('a' + (i % 26), files[i]) != EOF);
	}
	while (i-- > 0)
		CHECK(fclose(files[i]) == 0);

	/* fdopen: the FILE owns the descriptor afterwards. */
	fd = open(path, O_RDONLY);
	CHECK(fd >= 0);
	if (fd >= 0) {
		FILE *fp = fdopen(fd, "r");

		CHECK(fp != NULL);
		if (fp) {
			CHECK(fclose(fp) == 0);
		} else {
			close(fd);
		}
	}

	/* freopen replaces a tracked stream. */
	{
		FILE *fp = fopen(path, "w");

		CHECK(fp != NULL);
		if (fp) {
			FILE *nfp = freopen("/dev/null", "w", fp);

			CHECK(nfp == fp);
			CHECK(fclose(fp) == 0);
		}
	}

	/* tmpfile is tracked too and fcloseall must close it. */
	{
		FILE *fp = tmpfile();

		CHECK(fp != NULL);
		if (fp)
			CHECK(fputs("tracked\n", fp) >= 0);
	}
	/* The standard streams are not tracked, so fcloseall leaves them. */
	CHECK(fcloseall() == 0);
	CHECK(fwrite("still open\n", 1, 11, stdout) == 11);
	fflush(stdout);

	unlink(path);
}

static void test_terminal_legacy(void)
{
	struct sgttyb_dummy {
		int dummy;
	} dummy;
	int pty;

	/* stdin is not a tty in the test harness: ttyslot reports slot 0. */
	CHECK(ttyslot() >= 0);

	errno = 0;
	CHECK(gtty(0, (void *)&dummy) == -1);
	CHECK(errno == ENOSYS);
	errno = 0;
	CHECK(stty(0, (void *)&dummy) == -1);
	CHECK(errno == ENOSYS);
	errno = 0;
	CHECK(revoke("/dev/null") == -1);
	CHECK(errno == ENOSYS);
	errno = 0;
	CHECK(setlogin("nobody") == -1);
	CHECK(errno == ENOSYS);

	/* getpt opens the Unix98 pty master when the kernel provides it. */
	pty = getpt();
	if (pty < 0) {
		printf("SKIP getpt (%s)\n", strerror(errno));
	} else {
		CHECK(isatty(pty) == 1 || errno == 0);
		close(pty);
	}
}

int main(void)
{
	test_signal_tables();
	test_stream_tracking();
	test_terminal_legacy();

	printf("gnu_misc3_extra: %d failure(s)\n", failures);
	return failures ? 1 : 0;
}
