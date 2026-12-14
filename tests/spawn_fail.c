/*
 * glibc-linked checks for the child-side failure handling of the spawn
 * executor in src/lib/spawn_compat.c: file actions that fail during the
 * fork/pidfd replay must be reported by posix_spawn[p] (never as a
 * successful spawn of a child that exited 127), and the pidfd executor
 * must not leak the descriptor on failure.
 *
 * The successful action paths live in tests/spawn_compat.c,
 * tests/spawn_actions.c and tests/spawn_ext.c; this test only injects
 * failures.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static char *argv_true[] = { (char []){"true"}, NULL };

/* Spawn with one action and return posix_spawn's status.  The child must
   never be created on failure, so no waitpid is done for a nonzero result. */
static int spawn_with(int (*add)(posix_spawn_file_actions_t *), int *spawned)
{
	posix_spawn_file_actions_t fa;
	pid_t pid = -1;
	int r, st;

	*spawned = 0;
	CHECK_EQ("actions init", posix_spawn_file_actions_init(&fa), 0);
	r = add(&fa);
	CHECK_EQ("add action", r, 0);
	r = posix_spawn(&pid, "/bin/true", &fa, NULL, argv_true, environ);
	CHECK_EQ("actions destroy", posix_spawn_file_actions_destroy(&fa), 0);
	if (r == 0) {
		*spawned = 1;
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
		CHECK(WIFEXITED(st));
	}
	return r;
}

static int add_open_missing(posix_spawn_file_actions_t *fa)
{
	return posix_spawn_file_actions_addopen(fa, 9,
					       "/nonexistent/g2m/file",
					       O_RDONLY, 0);
}

static int add_chdir_missing(posix_spawn_file_actions_t *fa)
{
	return posix_spawn_file_actions_addchdir_np(fa,
						   "/nonexistent/g2m/dir");
}

static int add_fchdir_closed(posix_spawn_file_actions_t *fa)
{
	return posix_spawn_file_actions_addfchdir_np(fa, 1000);
}

static int add_dup2_closed(posix_spawn_file_actions_t *fa)
{
	return posix_spawn_file_actions_adddup2(fa, 1000, 1);
}

static int add_tcsetpgrp_notty(posix_spawn_file_actions_t *fa)
{
	return posix_spawn_file_actions_addtcsetpgrp_np(fa, 0);
}

static void test_child_failures(void)
{
	int spawned, r;

	r = spawn_with(add_open_missing, &spawned);
	CHECK_EQ("open missing status", r, ENOENT);
	CHECK_EQ("open missing no child", spawned, 0);

	r = spawn_with(add_chdir_missing, &spawned);
	CHECK_EQ("chdir missing status", r, ENOENT);
	CHECK_EQ("chdir missing no child", spawned, 0);

	r = spawn_with(add_fchdir_closed, &spawned);
	CHECK_EQ("fchdir closed status", r, EBADF);
	CHECK_EQ("fchdir closed no child", spawned, 0);

	r = spawn_with(add_dup2_closed, &spawned);
	CHECK_EQ("dup2 closed status", r, EBADF);
	CHECK_EQ("dup2 closed no child", spawned, 0);

	if (!isatty(0)) {
		r = spawn_with(add_tcsetpgrp_notty, &spawned);
		CHECK_EQ("tcsetpgrp notty status", r, ENOTTY);
		CHECK_EQ("tcsetpgrp notty no child", spawned, 0);
	}
}

/* The fork-based (slow) executor reports a missing program through its
   error pipe; this is the path that closefrom selects. */
static void test_slow_path_enoent(void)
{
	posix_spawn_file_actions_t fa;
	pid_t pid = -1;
	int r, st;
	char *missing[] = { (char []){"prog"}, NULL };

	CHECK_EQ("slow init", posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ("slow closefrom",
		 posix_spawn_file_actions_addclosefrom_np(&fa, 3), 0);
	r = posix_spawnp(&pid, "g2m-definitely-not-a-program", &fa, NULL,
			 missing, environ);
	CHECK_EQ("slow spawnp missing", r, ENOENT);
	CHECK_EQ("slow no child", pid, -1);
	CHECK_EQ("slow destroy", posix_spawn_file_actions_destroy(&fa), 0);
	(void)st;
}

/* pidfd_spawn must not hand back a descriptor for a failed exec. */
static void test_pidfd_failure(void)
{
	int pidfd = -1;
	int r;
	char *missing[] = { (char []){"prog"}, NULL };

	r = pidfd_spawn(&pidfd, "/nonexistent/g2m/prog", NULL, NULL, missing,
			environ);
	CHECK_EQ("pidfd_spawn missing", r, ENOENT);
	if (r != 0) {
		CHECK_EQ("pidfd_spawn no fd", pidfd, -1);
	} else if (pidfd >= 0) {
		int st;

		while (waitpid(-1, &st, 0) < 0 && errno == EINTR)
			;
		close(pidfd);
	}
}

int main(void)
{
	test_child_failures();
	test_slow_path_enoent();
	test_pidfd_failure();

	printf("spawn_fail: %d failure(s)\n", failures);
	return failures ? 1 : 0;
}
