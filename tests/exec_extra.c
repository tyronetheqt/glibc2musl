/*
 * glibc-linked checks for the exec wrapper interposers in
 * src/lib/exec_path.c: execv, execvp, execvpe, execveat and fexecve must
 * forward to the real entry point (preserving errno), and AT_EMPTY_PATH /
 * fd-based execs must actually run the target.  Each case runs in a forked
 * child so the test process survives the successful execs.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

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

/* Run BODY in a child.  The child is expected to _exit with a small code;
   an exec that succeeds replaces it entirely. */
static int in_child(void (*body)(void))
{
	pid_t pid = fork();
	int st = -1;

	if (pid == 0) {
		body();
		_exit(99);
	}
	CHECK(pid > 0);
	if (pid > 0)
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
	if (!WIFEXITED(st))
		return -1;
	return WEXITSTATUS(st);
}

static char *bad_argv[] = { (char *)"prog", NULL };
static char *true_argv[] = { (char *)"true", NULL };

static void child_execv_bad(void)
{
	execv("/nonexistent/g2m/x", bad_argv);
	_exit(errno == ENOENT ? 0 : 1);
}

static void child_execvp_bad(void)
{
	execvp("g2m-definitely-not-a-program", bad_argv);
	_exit(errno == ENOENT ? 0 : 1);
}

static void child_execvpe_bad(void)
{
	execvpe("g2m-definitely-not-a-program", bad_argv, environ);
	_exit(errno == ENOENT ? 0 : 1);
}

static void child_execveat_bad(void)
{
	execveat(AT_FDCWD, "/nonexistent/g2m/x", bad_argv, environ, 0);
	_exit(errno == ENOENT ? 0 : 1);
}

static void child_fexecve_bad(void)
{
	fexecve(-1, bad_argv, environ);
	_exit(errno == EBADF ? 0 : 1);
}

static void child_execv_true(void)
{
	execv("/bin/true", true_argv);
	_exit(1);
}

static void child_execvp_true(void)
{
	execvp("true", true_argv);
	_exit(1);
}

static void child_execvpe_slash(void)
{
	execvpe("/bin/true", true_argv, environ);
	_exit(1);
}

static char script_path[256];

static void child_fexecve_script(void)
{
	int fd = open(script_path, O_RDONLY);

	if (fd < 0)
		_exit(1);
	fexecve(fd, true_argv, environ);
	_exit(1);
}

static void child_execveat_empty(void)
{
	int fd = open(script_path, O_RDONLY);

	if (fd < 0)
		_exit(1);
	execveat(fd, "", true_argv, environ, AT_EMPTY_PATH);
	_exit(1);
}

int main(void)
{
	int fd;

	/* A script that exits 5, for the fd-based execs. */
	snprintf(script_path, sizeof script_path, "/tmp/g2m-exec.XXXXXX");
	fd = mkstemp(script_path);
	CHECK(fd >= 0);
	if (fd < 0)
		return 1;
	CHECK(write(fd, "#!/bin/sh\nexit 5\n", 17) == 17);
	close(fd);
	CHECK(chmod(script_path, 0700) == 0);

	CHECK_EQ("execv bad", in_child(child_execv_bad), 0);
	CHECK_EQ("execvp bad", in_child(child_execvp_bad), 0);
	CHECK_EQ("execvpe bad", in_child(child_execvpe_bad), 0);
	CHECK_EQ("execveat bad", in_child(child_execveat_bad), 0);
	CHECK_EQ("fexecve bad", in_child(child_fexecve_bad), 0);

	CHECK_EQ("execv true", in_child(child_execv_true), 0);
	CHECK_EQ("execvp true", in_child(child_execvp_true), 0);
	CHECK_EQ("execvpe slash", in_child(child_execvpe_slash), 0);
	CHECK_EQ("fexecve script", in_child(child_fexecve_script), 5);
	CHECK_EQ("execveat empty", in_child(child_execveat_empty), 5);

	unlink(script_path);
	printf("exec_extra: %d failure(s)\n", failures);
	return failures ? 1 : 0;
}
