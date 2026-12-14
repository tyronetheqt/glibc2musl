/*
 * glibc-linked checks for the pidfd spawn entry points and the spawn
 * argument-validation paths of src/lib/spawn_compat.c.
 *
 * pidfd_spawn/pidfd_spawnp are glibc extensions (bits/spawn_ext.h); the
 * returned descriptor is verified with poll() and waitid(P_PIDFD), so the
 * test checks the pidfd really names the child instead of a recycled pid.
 * File actions are replayed through the pidfd path as well.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

/* Wait for the child named by PIDFD and return its exit status in *CODE
 * (or 128+signal).  poll() first proves the pidfd is pollable. */
static int wait_pidfd(int pidfd, int *code)
{
	struct pollfd pfd = { pidfd, POLLIN, 0 };
	siginfo_t si;

	if (poll(&pfd, 1, 5000) != 1)
		return -1;
	memset(&si, 0, sizeof si);
	if (waitid(P_PIDFD, (id_t)pidfd, &si, WEXITED) != 0)
		return -1;
	if (si.si_code == CLD_EXITED)
		*code = si.si_status;
	else
		*code = 128 + si.si_status;
	return 0;
}

static void test_pidfd_spawn(void)
{
	char *argv[] = { (char []){"/bin/sh"}, (char []){"-c"},
			 (char []){"exit 7"}, NULL };
	int pidfd = -1, code = -1;

	CHECK(pidfd_spawn(&pidfd, "/bin/sh", NULL, NULL, argv, environ) == 0);
	CHECK(pidfd >= 0);
	if (pidfd >= 0) {
		CHECK(fcntl(pidfd, F_GETFD) >= 0);
		CHECK(wait_pidfd(pidfd, &code) == 0);
		CHECK(code == 7);
		close(pidfd);
	}
}

static void test_pidfd_spawnp(void)
{
	char dir[] = "/tmp/g2m-spawn-ext.XXXXXX";
	char prog[256];
	char log[256];
	char *argv[] = { (char []){"g2m-pidfd-probe"}, (char []){"5"}, NULL };
	char *oldpath = getenv("PATH");
	char newpath[512];
	int pidfd = -1, code = -1, fd;

	CHECK(mkdtemp(dir) != NULL);
	snprintf(prog, sizeof prog, "%s/g2m-pidfd-probe", dir);
	fd = open(prog, O_CREAT | O_WRONLY | O_TRUNC, 0755);
	CHECK(fd >= 0);
	if (fd >= 0) {
		const char script[] = "#!/bin/sh\nexit \"$1\"\n";

		CHECK(write(fd, script, sizeof script - 1) ==
		      (ssize_t)(sizeof script - 1));
		close(fd);
	}
	snprintf(newpath, sizeof newpath, "%s:/bin:/usr/bin", dir);
	CHECK(setenv("PATH", newpath, 1) == 0);
	CHECK(pidfd_spawnp(&pidfd, "g2m-pidfd-probe", NULL, NULL, argv,
			   environ) == 0);
	CHECK(pidfd >= 0);
	if (pidfd >= 0) {
		CHECK(wait_pidfd(pidfd, &code) == 0);
		CHECK(code == 5);
		close(pidfd);
	}
	if (oldpath != NULL)
		setenv("PATH", oldpath, 1);
	else
		unsetenv("PATH");

	/* The missing program is reported, and the pidfd is untouched. */
	pidfd = -1;
	CHECK(pidfd_spawnp(&pidfd, "g2m-definitely-missing", NULL, NULL,
			   argv, environ) == ENOENT);
	CHECK(pidfd == -1);

	snprintf(log, sizeof log, "%s/log", dir);
	unlink(prog);
	unlink(log);
	rmdir(dir);
}

static void test_pidfd_actions(void)
{
	char path[] = "/tmp/g2m-spawn-ext-log.XXXXXX";
	char buf[64];
	char *argv[] = { (char []){"/bin/sh"}, (char []){"-c"},
			 (char []){"echo pidfd-action"}, NULL };
	posix_spawn_file_actions_t fa;
	int pidfd = -1, code = -1, fd, n;

	fd = mkstemp(path);
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	close(fd);
	CHECK(posix_spawn_file_actions_init(&fa) == 0);
	CHECK(posix_spawn_file_actions_addopen(&fa, 30, path,
					      O_WRONLY | O_CREAT | O_TRUNC,
					      0600) == 0);
	CHECK(posix_spawn_file_actions_adddup2(&fa, 30, 1) == 0);
	CHECK(posix_spawn_file_actions_addclose(&fa, 30) == 0);
	CHECK(pidfd_spawn(&pidfd, "/bin/sh", &fa, NULL, argv, environ) == 0);
	CHECK(posix_spawn_file_actions_destroy(&fa) == 0);
	if (pidfd >= 0) {
		CHECK(wait_pidfd(pidfd, &code) == 0);
		CHECK(code == 0);
		close(pidfd);
	}
	fd = open(path, O_RDONLY);
	CHECK(fd >= 0);
	if (fd >= 0) {
		n = (int)read(fd, buf, sizeof buf - 1);
		CHECK(n > 0);
		if (n > 0) {
			buf[n] = '\0';
			CHECK(strcmp(buf, "pidfd-action\n") == 0);
		}
		close(fd);
	}
	unlink(path);
}

static void test_pidfd_errors(void)
{
	char *argv[] = { (char []){"/bin/sh"}, (char []){"-c"},
			 (char []){"exit 0"}, NULL };
	posix_spawn_file_actions_t bad_fa;
	posix_spawnattr_t attr;
	char storage[sizeof(posix_spawnattr_t) + 1];
	int pidfd = -1;

	CHECK(pidfd_spawn(&pidfd, "/nonexistent/g2m-spawn", NULL, NULL, argv,
			  environ) == ENOENT);
	CHECK(pidfd == -1);

	/* The remaining checks are defensive validation the shim adds on
	 * top of glibc; real glibc neither rejects nor reports them the
	 * same way, so only assert when the shim is loaded. */
	if (dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") == NULL)
		return;

	CHECK(pidfd_spawn(&pidfd, NULL, NULL, NULL, argv, environ) == EINVAL);

	/* A corrupted file-actions object is rejected before any child. */
	memset(&bad_fa, 0xff, sizeof bad_fa);
	CHECK(pidfd_spawn(&pidfd, "/bin/sh", &bad_fa, NULL, argv, environ)
	      == EINVAL);

	/* Unaligned attributes are refused. */
	memset(storage, 0, sizeof storage);
	CHECK(pidfd_spawn(&pidfd, "/bin/sh", NULL,
			  (posix_spawnattr_t *)(void *)(storage + 1), argv,
			  environ) == EINVAL);

	/* POSIX_SPAWN_SETCGROUP has no emulation. */
	CHECK(posix_spawnattr_init(&attr) == 0);
	attr.__flags |= POSIX_SPAWN_SETCGROUP;
	CHECK(pidfd_spawn(&pidfd, "/bin/sh", NULL, &attr, argv, environ)
	      == ENOTSUP);
	posix_spawnattr_destroy(&attr);

	/* The same validation guards posix_spawn. */
	{
		pid_t pid = -1;

		CHECK(posix_spawn(&pid, NULL, NULL, NULL, argv, environ)
		      == EINVAL);
		CHECK(posix_spawn(&pid, "/bin/sh", &bad_fa, NULL, argv,
				  environ) == EINVAL);
	}
}

int main(void)
{
	test_pidfd_spawn();
	test_pidfd_spawnp();
	test_pidfd_actions();
	test_pidfd_errors();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("spawn_ext OK");
	return 0;
}
