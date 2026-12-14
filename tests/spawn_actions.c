/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * posix_spawn file actions, attribute handling and pidfd_spawn[p]
 * (src/lib/spawn_compat.c).  The closefrom action and pidfd variants take
 * the fork/CLONE_PIDFD executors, so they are exercised separately from
 * the plain musl fast path.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int failures;
static char dir[] = "/tmp/g2m-spawn.XXXXXX";

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

static char *path_in(const char *name)
{
	static char paths[8][256];
	static int slot;

	char *p = paths[slot++ % 8];

	snprintf(p, 256, "%s/%s", dir, name);
	return p;
}

static void write_script(const char *path, const char *body)
{
	FILE *fp = fopen(path, "w");

	if (fp == NULL) {
		printf("FAIL: fopen(%s): %s\n", path, strerror(errno));
		failures++;
		return;
	}
	fputs("#!/bin/sh\n", fp);
	fputs(body, fp);
	fclose(fp);
	chmod(path, 0755);
}

static int spawn_wait(const char *file, posix_spawn_file_actions_t *fa,
		      posix_spawnattr_t *attr, char *const argv[])
{
	pid_t pid = -1;
	int r, st;

	r = posix_spawn(&pid, file, fa, attr, argv, environ);
	if (r != 0)
		return -1000 - r;
	if (waitpid(pid, &st, 0) < 0)
		return -2000 - errno;
	if (!WIFEXITED(st))
		return -3000 - (WIFSIGNALED(st) ? WTERMSIG(st) : 0);
	return WEXITSTATUS(st);
}

static void test_file_actions(void)
{
	posix_spawn_file_actions_t fa;
	char sh[] = "sh", command_option[] = "-c", hello[] = "echo hello";
	char *argv[] = { sh, command_option, hello, NULL };
	char buf[64];
	const char *out = path_in("out.txt");
	FILE *fp;
	int fd;

	CHECK(posix_spawn_file_actions_init(&fa) == 0);
	CHECK(posix_spawn_file_actions_addopen(&fa, 9, out,
					      O_WRONLY | O_CREAT | O_TRUNC,
					      0644) == 0);
	CHECK(posix_spawn_file_actions_adddup2(&fa, 9, 1) == 0);
	CHECK(posix_spawn_file_actions_addclose(&fa, 9) == 0);
	CHECK(spawn_wait("/bin/sh", &fa, NULL, argv) == 0);
	CHECK(posix_spawn_file_actions_destroy(&fa) == 0);
	fp = fopen(out, "r");
	CHECK(fp != NULL);
	if (fp) {
		CHECK(fgets(buf, sizeof buf, fp) != NULL);
		CHECK(strcmp(buf, "hello\n") == 0);
		fclose(fp);
	}

	/* chdir runs before the exec and affects later actions. */
	{
		char sub[256];
		char command[] = "test -f marker";
		char *test_argv[] = { sh, command_option, command, NULL };
		int marker;

		snprintf(sub, sizeof sub, "%s/sub", dir);
		CHECK(mkdir(sub, 0700) == 0 || errno == EEXIST);
		marker = open(path_in("sub/marker"), O_CREAT | O_WRONLY, 0644);
		CHECK(marker >= 0);
		if (marker >= 0)
			close(marker);
		CHECK(posix_spawn_file_actions_init(&fa) == 0);
		CHECK(posix_spawn_file_actions_addchdir_np(&fa, sub) == 0);
		CHECK(spawn_wait("/bin/sh", &fa, NULL, test_argv) == 0);
		CHECK(posix_spawn_file_actions_destroy(&fa) == 0);

		/* Same through fchdir. */
		{
			int dfd = open(sub, O_RDONLY | O_DIRECTORY);

			CHECK(dfd >= 0);
			CHECK(posix_spawn_file_actions_init(&fa) == 0);
			CHECK(posix_spawn_file_actions_addfchdir_np(&fa, dfd)
			      == 0);
			CHECK(spawn_wait("/bin/sh", &fa, NULL, test_argv) == 0);
			CHECK(posix_spawn_file_actions_destroy(&fa) == 0);
			close(dfd);
		}
	}

	/* closefrom takes the fork executor: fd 100 must be gone in the
	   child, and the shell itself still works. */
	{
		char command[] = "test ! -e /proc/self/fd/100";
		char *check_argv[] = { sh, command_option, command, NULL };
		int null_fd = open("/dev/null", O_RDONLY);
		int high = fcntl(null_fd, F_DUPFD, 100);

		if (null_fd >= 0)
			close(null_fd);
		CHECK(high == 100);
		CHECK(posix_spawn_file_actions_init(&fa) == 0);
		CHECK(posix_spawn_file_actions_addclosefrom_np(&fa, 100) == 0);
		CHECK(spawn_wait("/bin/sh", &fa, NULL, check_argv) == 0);
		CHECK(posix_spawn_file_actions_destroy(&fa) == 0);
		close(high);
	}

	/* stdin redirection from a file. */
	{
		char command[] = "cat > /dev/null";
		char *cat_argv[] = { sh, command_option, command, NULL };
		int in = open(path_in("out.txt"), O_RDONLY);

		CHECK(in >= 0);
		CHECK(posix_spawn_file_actions_init(&fa) == 0);
		CHECK(posix_spawn_file_actions_addopen(&fa, 0,
						      path_in("out.txt"),
						      O_RDONLY, 0) == 0);
		CHECK(spawn_wait("/bin/sh", &fa, NULL, cat_argv) == 0);
		CHECK(posix_spawn_file_actions_destroy(&fa) == 0);
		close(in);
	}

	/* Invalid arguments. */
	CHECK(posix_spawn_file_actions_init(&fa) == 0);
	CHECK(posix_spawn_file_actions_addopen(&fa, -1, out, O_RDONLY, 0)
	      == EBADF);
	CHECK(posix_spawn_file_actions_addopen(&fa, 1, NULL, O_RDONLY, 0)
	      == EINVAL);
	CHECK(posix_spawn_file_actions_addclose(&fa, -1) == EBADF);
	CHECK(posix_spawn_file_actions_adddup2(&fa, 0, -1) == EBADF);
	CHECK(posix_spawn_file_actions_addchdir_np(&fa, NULL) == EINVAL);
	CHECK(posix_spawn_file_actions_addclosefrom_np(&fa, -1) == EBADF);
	CHECK(posix_spawn_file_actions_addtcsetpgrp_np(&fa, -1) == EBADF);
	CHECK(posix_spawn_file_actions_destroy(&fa) == 0);

	/* fd beyond the open-file limit is rejected. */
	CHECK(posix_spawn_file_actions_init(&fa) == 0);
	fd = (int)sysconf(_SC_OPEN_MAX) + 1;
	CHECK(posix_spawn_file_actions_addclose(&fa, fd) == EBADF);
	CHECK(posix_spawn_file_actions_destroy(&fa) == 0);
}

static void test_attrs(void)
{
	posix_spawnattr_t attr;
	sigset_t set, got;
	struct sched_param sp;
	int policy, cgroup;
	short flags;

	CHECK(posix_spawnattr_init(&attr) == 0);
	CHECK(posix_spawnattr_getflags(&attr, &flags) == 0);
	CHECK(posix_spawnattr_setflags(&attr,
				      POSIX_SPAWN_SETSIGMASK
				      | POSIX_SPAWN_SETSIGDEF) == 0);
	CHECK(posix_spawnattr_getflags(&attr, &flags) == 0);
	CHECK(flags == (POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF));

	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	CHECK(posix_spawnattr_setsigmask(&attr, &set) == 0);
	CHECK(posix_spawnattr_getsigmask(&attr, &got) == 0);
	CHECK(sigismember(&got, SIGUSR1) == 1);
	sigemptyset(&set);
	sigaddset(&set, SIGUSR2);
	CHECK(posix_spawnattr_setsigdefault(&attr, &set) == 0);
	CHECK(posix_spawnattr_getsigdefault(&attr, &got) == 0);
	CHECK(sigismember(&got, SIGUSR2) == 1);

	CHECK(posix_spawnattr_setpgroup(&attr, 1234) == 0);
	{
		pid_t pg = -1;

		CHECK(posix_spawnattr_getpgroup(&attr, &pg) == 0);
		CHECK(pg == 1234);
	}

	/* The shim provides the glibc sched accessors (spawn_compat.c), so
	   these must succeed and round-trip, unlike musl's ENOSYS stubs. */
	sp.sched_priority = 0;
	{
		int r1 = posix_spawnattr_setschedparam(&attr, &sp);
		int r2 = posix_spawnattr_getschedparam(&attr, &sp);
		int r3 = posix_spawnattr_setschedpolicy(&attr, SCHED_OTHER);
		int r4 = posix_spawnattr_getschedpolicy(&attr, &policy);

		CHECK(r1 == 0);
		CHECK(r2 == 0);
		CHECK(r3 == 0);
		CHECK(r4 == 0);
		CHECK(policy == SCHED_OTHER);
	}

	/* The cgroup extension is not implemented: it reports ENOTSUP and
	   must not leave a flag behind that would break later spawns. */
	CHECK(posix_spawnattr_setcgroup_np(&attr, 1) == -1);
	CHECK(errno == ENOTSUP);
	CHECK(posix_spawnattr_getcgroup_np(&attr, &cgroup) == -1);
	CHECK(errno == ENOTSUP);

	CHECK(posix_spawnattr_destroy(&attr) == 0);

	/* Attributes are actually applied to the child: blocked SIGUSR1
	   stays blocked across the exec. */
	{
		posix_spawnattr_t a;
		char *argv[] = { (char []){"sh"}, (char []){"-c"},
				 (char []){"kill -USR1 $$; exit 0"}, NULL };
		sigset_t m;

		sigemptyset(&m);
		sigaddset(&m, SIGUSR1);
		CHECK(posix_spawnattr_init(&a) == 0);
		CHECK(posix_spawnattr_setflags(&a, POSIX_SPAWN_SETSIGMASK) == 0);
		CHECK(posix_spawnattr_setsigmask(&a, &m) == 0);
		/* Blocked SIGUSR1 is ignored by the shell's kill, so the
		   script exits normally. */
		CHECK(spawn_wait("/bin/sh", NULL, &a, argv) == 0);
		CHECK(posix_spawnattr_destroy(&a) == 0);
	}
}

static void test_pidfd(void)
{
	char script[256];
	char *argv[] = { (char []){"sh"}, (char []){"-c"},
			 (char []){"exit 5"}, NULL };
	char *missing[] = { (char []){"g2m-definitely-missing"}, NULL };
	int pidfd = -1;
	int r;
	siginfo_t si;

	snprintf(script, sizeof script, "%s", path_in("pidfd-script"));
	write_script(script, "exit 5\n");
	{
		char *script_argv[] = { script, NULL };

		r = pidfd_spawn(&pidfd, script, NULL, NULL, script_argv,
				environ);
	}
	CHECK(r == 0);
	CHECK(pidfd >= 0);
	if (r == 0 && pidfd >= 0) {
		memset(&si, 0, sizeof si);
		CHECK(waitid(P_PIDFD, (id_t)pidfd, &si, WEXITED) == 0);
		CHECK(si.si_code == CLD_EXITED);
		CHECK(si.si_status == 5);
		close(pidfd);
		pidfd = -1;
	}

	/* PATH search through pidfd_spawnp. */
	r = pidfd_spawnp(&pidfd, "sh", NULL, NULL, argv, environ);
	CHECK(r == 0);
	CHECK(pidfd >= 0);
	if (r == 0 && pidfd >= 0) {
		memset(&si, 0, sizeof si);
		CHECK(waitid(P_PIDFD, (id_t)pidfd, &si, WEXITED) == 0);
		CHECK(si.si_code == CLD_EXITED);
		CHECK(si.si_status == 5);
		close(pidfd);
		pidfd = -1;
	}

	/* A missing program still reports ENOENT (the pidfd child uses the
	   raw execve path, so errno is reliable even under instrumentation),
	   and a failed spawn leaves the output parameter untouched. */
	r = pidfd_spawnp(&pidfd, "g2m-definitely-missing", NULL, NULL, missing,
			 environ);
	CHECK(r == ENOENT);
	CHECK(pidfd == -1);
	if (pidfd >= 0)
		close(pidfd);
}

int main(void)
{
	if (mkdtemp(dir) == NULL) {
		printf("FAIL: mkdtemp: %s\n", strerror(errno));
		return 1;
	}
	test_file_actions();
	test_attrs();
	test_pidfd();
	{
		char cmd[300];

		snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
		if (system(cmd) != 0)
			puts("note: could not remove the temporary directory");
	}
	if (failures) {
		printf("spawn_actions: %d failure(s)\n", failures);
		return 1;
	}
	puts("spawn_actions OK");
	return 0;
}
