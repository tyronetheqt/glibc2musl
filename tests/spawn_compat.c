/*
 * Tests for the shim's glibc-layout posix_spawn bridge.
 *
 * This is a glibc-linked binary (built by scripts/build-glibc-test.sh) run
 * through the musl loader stub with the shim preloaded.  The file-actions
 * object is glibc's 80-byte layout; the shim must own every entry point
 * that touches it.  Children are ordinary /bin/sh processes, so the
 * probes use shell redirections and /proc/self/fd rather than assuming a
 * helper binary exists.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n", \
				__FILE__, __LINE__, #cond, errno, \
				strerror(errno)); \
			failures++; \
		} \
	} while (0)

#define CHECK_EQ(a, b) \
	do { \
		long long _a = (long long)(a), _b = (long long)(b); \
		if (_a != _b) { \
			fprintf(stderr, "FAIL %s:%d: %s == %lld, want %lld\n", \
				__FILE__, __LINE__, #a, _a, _b); \
			failures++; \
		} \
	} while (0)

static char *make_temp_dir(void)
{
	char t[] = "/tmp/g2m-spawn.XXXXXX";
	char *d = mkdtemp(t);
	char *r;

	if (!d) {
		perror("mkdtemp");
		exit(2);
	}
	r = strdup(d);
	if (!r) {
		perror("strdup");
		exit(2);
	}
	return r;
}

static int make_temp_file(char *path, size_t len)
{
	int fd;

	snprintf(path, len, "/tmp/g2m-spawn-file.XXXXXX");
	fd = mkstemp(path);
	return fd;
}

static int read_all(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, cap - 1);
	close(fd);
	if (n < 0)
		return -1;
	buf[n] = 0;
	return (int)n;
}

static int write_all(const char *path, const char *data, mode_t mode)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
	size_t len = strlen(data);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = write(fd, data, len);
	close(fd);
	return n == (ssize_t)len ? 0 : -1;
}

/*
 * Spawn /bin/sh -c SCRIPT with the given actions/attributes and wait for
 * it.  Returns the spawn errno (0 on success) and stores the shell's exit
 * status in *code (or 1000+signal when it was killed).
 */
static int run_script(const char *script, posix_spawn_file_actions_t *fa,
		      posix_spawnattr_t *attr, int *code)
{
	char *command = strdup(script);
	char *argv[] = { (char []){"/bin/sh"}, (char []){"-c"}, command, NULL };
	pid_t pid;
	int r, st;

	if (!command)
		return ENOMEM;
	r = posix_spawn(&pid, "/bin/sh", fa, attr, argv, environ);
	free(command);
	if (r)
		return r;
	while (waitpid(pid, &st, 0) < 0)
		if (errno != EINTR)
			return errno;
	if (WIFEXITED(st))
		*code = WEXITSTATUS(st);
	else if (WIFSIGNALED(st))
		*code = 1000 + WTERMSIG(st);
	else
		*code = -1;
	return 0;
}

/* The glibc object is the documented 80-byte layout, and our entry
 * points (not musl's) must be the ones that write it. */
static void test_layout(void)
{
	posix_spawn_file_actions_t fa;

	CHECK_EQ(sizeof fa, 80);
	memset(&fa, 0xaa, sizeof fa);
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(fa.__allocated, 0);
	CHECK_EQ(fa.__used, 0);
	CHECK(fa.__actions == NULL);
	CHECK_EQ(posix_spawn_file_actions_addclose(&fa, 7), 0);
	CHECK_EQ(fa.__used, 1);
	CHECK(fa.__allocated >= 1);
	CHECK(fa.__actions != NULL);
	CHECK_EQ(posix_spawn_file_actions_addclose(&fa, -1), EBADF);
	CHECK_EQ(posix_spawn_file_actions_adddup2(&fa, 0, -1), EBADF);
	CHECK_EQ(posix_spawn_file_actions_addopen(&fa, -1, "/x", O_RDONLY, 0),
		 EBADF);
	CHECK_EQ(posix_spawn_file_actions_addclosefrom_np(&fa, -1), EBADF);
	CHECK_EQ(posix_spawn_file_actions_addtcsetpgrp_np(&fa, -1), EBADF);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);
}

/* Actions run in insertion order: open a file, dup it, then close the
 * original; the child sees the dup but not the original. */
static void test_open_dup2_close(void)
{
	char path[64];
	char buf[64];
	posix_spawn_file_actions_t fa;
	int fd, code = -1, r;

	fd = make_temp_file(path, sizeof path);
	CHECK(fd >= 0);
	if (fd >= 0)
		close(fd);

	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addopen(&fa, 10, path,
			O_WRONLY | O_CREAT | O_TRUNC, 0600), 0);
	CHECK_EQ(posix_spawn_file_actions_adddup2(&fa, 10, 11), 0);
	CHECK_EQ(posix_spawn_file_actions_addclose(&fa, 10), 0);
	r = run_script("echo one 1>&11 || exit 3; "
		       "[ -e /proc/self/fd/10 ] && exit 4; exit 0",
		       &fa, NULL, &code);
	CHECK_EQ(r, 0);
	CHECK_EQ(code, 0);
	CHECK(read_all(path, buf, sizeof buf) >= 0);
	CHECK_EQ(strcmp(buf, "one\n"), 0);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);
	unlink(path);
}

static void test_chdir_fchdir(void)
{
	char *dir = make_temp_dir();
	char log[PATH_MAX], real[PATH_MAX], buf[PATH_MAX];
	char rel[PATH_MAX];
	posix_spawn_file_actions_t fa;
	int fd, code = -1, r;

	snprintf(log, sizeof log, "%s/log", dir);
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addopen(&fa, 14, log,
			O_WRONLY | O_CREAT | O_TRUNC, 0600), 0);
	CHECK_EQ(posix_spawn_file_actions_adddup2(&fa, 14, 1), 0);
	CHECK_EQ(posix_spawn_file_actions_addclose(&fa, 14), 0);
	CHECK_EQ(posix_spawn_file_actions_addchdir_np(&fa, dir), 0);
	r = run_script("pwd -P", &fa, NULL, &code);
	CHECK_EQ(r, 0);
	CHECK_EQ(code, 0);
	CHECK(read_all(log, buf, sizeof buf) >= 0);
	buf[strcspn(buf, "\n")] = 0;
	CHECK(realpath(dir, real) != NULL);
	CHECK_EQ(strcmp(buf, real), 0);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);

	/* fchdir through a directory descriptor. */
	fd = open(dir, O_RDONLY | O_DIRECTORY);
	CHECK(fd >= 0);
	snprintf(log, sizeof log, "%s/log2", dir);
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addopen(&fa, 14, log,
			O_WRONLY | O_CREAT | O_TRUNC, 0600), 0);
	CHECK_EQ(posix_spawn_file_actions_adddup2(&fa, 14, 1), 0);
	CHECK_EQ(posix_spawn_file_actions_addclose(&fa, 14), 0);
	CHECK_EQ(posix_spawn_file_actions_addfchdir_np(&fa, fd), 0);
	r = run_script("pwd -P", &fa, NULL, &code);
	CHECK_EQ(r, 0);
	CHECK_EQ(code, 0);
	CHECK(read_all(log, buf, sizeof buf) >= 0);
	buf[strcspn(buf, "\n")] = 0;
	CHECK_EQ(strcmp(buf, real), 0);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);
	close(fd);

	/* chdir before a relative open: insertion order matters. */
	snprintf(rel, sizeof rel, "%s/relative.txt", dir);
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addchdir_np(&fa, dir), 0);
	CHECK_EQ(posix_spawn_file_actions_addopen(&fa, 15, "relative.txt",
			O_WRONLY | O_CREAT | O_TRUNC, 0600), 0);
	CHECK_EQ(posix_spawn_file_actions_addclose(&fa, 15), 0);
	r = run_script("exit 0", &fa, NULL, &code);
	CHECK_EQ(r, 0);
	CHECK_EQ(code, 0);
	CHECK_EQ(access(rel, F_OK), 0);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);

	unlink(rel);
	unlink(log);
	snprintf(rel, sizeof rel, "%s/log", dir);
	unlink(rel);
	snprintf(rel, sizeof rel, "%s/log2", dir);
	unlink(rel);
	rmdir(dir);
	free(dir);
}

/*
 * closefrom has no musl equivalent, so it takes the fork path.  Ordering
 * against open/dup2 must be exact, and descriptors below the range (and
 * the exec-error pipe) must survive.
 */
static void test_closefrom(void)
{
	char log[64], log2[64], script[256], buf[64];
	posix_spawn_file_actions_t fa;
	int sentinel, fd, code = -1, r;
	long maxfd = sysconf(_SC_OPEN_MAX);
	int high = maxfd > 0 ? (int)maxfd - 1 : 1000000;

	sentinel = open("/dev/null", O_RDONLY);
	CHECK(sentinel >= 3);
	CHECK(high > sentinel);
	fd = make_temp_file(log, sizeof log);
	CHECK(fd >= 0);
	if (fd >= 0)
		close(fd);
	fd = make_temp_file(log2, sizeof log2);
	CHECK(fd >= 0);
	if (fd >= 0)
		close(fd);

	/* closefrom first: later open/dup2 actions run after it. */
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addclosefrom_np(&fa, 3), 0);
	CHECK_EQ(posix_spawn_file_actions_addopen(&fa, 21, log,
			O_WRONLY | O_CREAT | O_TRUNC, 0600), 0);
	CHECK_EQ(posix_spawn_file_actions_adddup2(&fa, 21, 22), 0);
	CHECK_EQ(posix_spawn_file_actions_addclose(&fa, 21), 0);
	snprintf(script, sizeof script,
		 "echo ok 1>&22 || exit 3; "
		 "[ -e /proc/self/fd/%d ] && exit 4; exit 0", sentinel);
	r = run_script(script, &fa, NULL, &code);
	CHECK_EQ(r, 0);
	CHECK_EQ(code, 0);
	CHECK(read_all(log, buf, sizeof buf) >= 0);
	CHECK_EQ(strcmp(buf, "ok\n"), 0);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);

	/* open/dup2 first: closefrom removes the dup'd descriptor. */
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addopen(&fa, 21, log2,
			O_WRONLY | O_CREAT | O_TRUNC, 0600), 0);
	CHECK_EQ(posix_spawn_file_actions_adddup2(&fa, 21, 22), 0);
	CHECK_EQ(posix_spawn_file_actions_addclose(&fa, 21), 0);
	CHECK_EQ(posix_spawn_file_actions_addclosefrom_np(&fa, 3), 0);
	r = run_script("[ -e /proc/self/fd/22 ] && exit 4; exit 0",
		       &fa, NULL, &code);
	CHECK_EQ(r, 0);
	CHECK_EQ(code, 0);
	CHECK(read_all(log2, buf, sizeof buf) >= 0);
	CHECK_EQ(strcmp(buf, ""), 0);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);

	/* A range above every descriptor is a no-op. */
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addclosefrom_np(&fa, high), 0);
	snprintf(script, sizeof script,
		 "[ -e /proc/self/fd/%d ] || exit 5; exit 0", sentinel);
	r = run_script(script, &fa, NULL, &code);
	CHECK_EQ(r, 0);
	CHECK_EQ(code, 0);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);

	close(sentinel);
	unlink(log);
	unlink(log2);
}

/* closefrom(0) closes the pipe the parent watches unless the child
 * protects it; an exec failure must still be reported, not success. */
static void test_closefrom_zero(void)
{
	char path[64], script[128];
	posix_spawn_file_actions_t fa;
	pid_t pid;
	int fd, code = -1, r;
	char *argv[] = { (char []){"/nonexistent/g2m-spawn-probe"}, NULL };

	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addclosefrom_np(&fa, 0), 0);
	r = posix_spawn(&pid, argv[0], &fa, NULL, argv, environ);
	CHECK_EQ(r, ENOENT);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);

	fd = make_temp_file(path, sizeof path);
	CHECK(fd >= 0);
	if (fd >= 0)
		close(fd);
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addclosefrom_np(&fa, 0), 0);
	r = posix_spawn(&pid, path, &fa, NULL, argv, environ);
	CHECK_EQ(r, EACCES);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);
	unlink(path);

	/* Successful exec with stdio closed must still report success. */
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addclosefrom_np(&fa, 0), 0);
	snprintf(script, sizeof script, "exit 0");
	r = run_script(script, &fa, NULL, &code);
	CHECK_EQ(r, 0);
	CHECK_EQ(code, 0);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);
}

struct kill_spawn_args {
	const char *fifo;
	int killed;
};

/* First direct child of this process, or -1. */
static pid_t find_child(void)
{
	DIR *d = opendir("/proc");
	struct dirent *de;
	pid_t found = -1;

	if (!d)
		return -1;
	while ((de = readdir(d)) != NULL) {
		char path[64], buf[512];
		char *end, *pp;
		long pid;
		ssize_t n;
		int fd;

		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		pid = strtol(de->d_name, &end, 10);
		if (*end || pid <= 0 || pid == (long)getpid())
			continue;
		snprintf(path, sizeof path, "/proc/%ld/status", pid);
		fd = open(path, O_RDONLY);
		if (fd < 0)
			continue;
		n = read(fd, buf, sizeof buf - 1);
		close(fd);
		if (n <= 0)
			continue;
		buf[n] = 0;
		pp = strstr(buf, "\nPPid:");
		if (pp && atol(pp + 6) == (long)getpid()) {
			found = (pid_t)pid;
			break;
		}
	}
	closedir(d);
	return found;
}

static void *kill_spawn_child(void *arg)
{
	struct kill_spawn_args *ka = arg;
	int i;

	for (i = 0; i < 5000; i++) {
		pid_t c = find_child();

		if (c > 0 && kill(c, SIGKILL) == 0) {
			ka->killed = 1;
			return NULL;
		}
		usleep(1000);
	}
	/* Unblock the child so a failed probe fails the test, not hangs. */
	{
		int fd = open(ka->fifo, O_RDWR | O_NONBLOCK);

		if (fd >= 0) {
			usleep(10000);
			close(fd);
		}
	}
	return NULL;
}

/*
 * A child that dies before exec must not be reported as a successful
 * spawn.  The closefrom action forces the fork-based executor; the open
 * action then blocks the child on a FIFO, where a helper thread kills it.
 * Reading EOF from the exec-error pipe used to mean success, handing the
 * caller a zombie; the child now writes a handshake byte before exec, so
 * EOF without it is a failure.
 */
static void test_preexec_death(void)
{
	char *dir = make_temp_dir();
	char fifo[PATH_MAX];
	char *argv[] = { (char []){"/bin/sh"}, (char []){"-c"},
			 (char []){"exit 127"}, NULL };
	posix_spawn_file_actions_t fa;
	struct kill_spawn_args ka;
	pthread_t th;
	pid_t pid = -1;
	int st, r, code = -1;
	long maxfd = sysconf(_SC_OPEN_MAX);
	int high = maxfd > 0 ? (int)maxfd - 1 : 1000000;

	snprintf(fifo, sizeof fifo, "%s/fifo", dir);
	CHECK_EQ(mkfifo(fifo, 0600), 0);
	ka.fifo = fifo;
	ka.killed = 0;
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addclosefrom_np(&fa, high), 0);
	CHECK_EQ(posix_spawn_file_actions_addopen(&fa, 31, fifo, O_RDONLY, 0),
		 0);
	CHECK_EQ(pthread_create(&th, NULL, kill_spawn_child, &ka), 0);
	r = posix_spawn(&pid, "/bin/sh", &fa, NULL, argv, environ);
	pthread_join(th, NULL);
	CHECK_EQ(ka.killed, 1);
	CHECK_EQ(r, ECHILD);
	if (r == 0) {
		/* Old behavior: the shim returned a zombie as success. */
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
	}
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);

	/* A child that execs and exits 127 is still a successful spawn. */
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	CHECK_EQ(posix_spawn_file_actions_addclosefrom_np(&fa, high), 0);
	r = run_script("exit 127", &fa, NULL, &code);
	CHECK_EQ(r, 0);
	CHECK_EQ(code, 127);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);

	unlink(fifo);
	rmdir(dir);
	free(dir);
}

static void test_spawnp(void)
{
	char *dir = make_temp_dir();
	char prog[PATH_MAX], newpath[PATH_MAX], *oldpath;
	posix_spawn_file_actions_t fa;
	char *argv[] = { (char []){"g2m-spawnp-probe"}, NULL };
	pid_t pid;
	int st;

	snprintf(prog, sizeof prog, "%s/g2m-spawnp-probe", dir);
	CHECK_EQ(write_all(prog, "#!/bin/sh\nexit 7\n", 0755), 0);
	oldpath = getenv("PATH");
	snprintf(newpath, sizeof newpath, "%s:/usr/bin:/bin", dir);
	CHECK_EQ(setenv("PATH", newpath, 1), 0);

	CHECK_EQ(posix_spawnp(&pid, "g2m-spawnp-probe", NULL, NULL,
			      argv, environ), 0);
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	CHECK(WIFEXITED(st));
	CHECK_EQ(WEXITSTATUS(st), 7);

	CHECK_EQ(posix_spawnp(&pid, "g2m-definitely-missing", NULL, NULL,
			      argv, environ), ENOENT);

	/* Same search through the fork path (closefrom present). */
	CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
	{
		long maxfd = sysconf(_SC_OPEN_MAX);

		CHECK_EQ(posix_spawn_file_actions_addclosefrom_np(&fa,
				maxfd > 0 ? (int)maxfd - 1 : 1000000), 0);
	}
	CHECK_EQ(posix_spawnp(&pid, "g2m-spawnp-probe", &fa, NULL,
			      argv, environ), 0);
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	CHECK(WIFEXITED(st));
	CHECK_EQ(WEXITSTATUS(st), 7);
	CHECK_EQ(posix_spawn_file_actions_destroy(&fa), 0);

	/* A PATH where nothing exists must report ENOENT, not success with a
	   child that silently exits 127.  This is instrumentation-sensitive:
	   the exec must leave the errno the spawn child reads intact. */
	CHECK_EQ(setenv("PATH", "/nonexistent", 1), 0);
	pid = -1;
	CHECK_EQ(posix_spawnp(&pid, "g2m-definitely-missing", NULL, NULL,
			      argv, environ), ENOENT);
	CHECK_EQ(pid, -1);

	if (oldpath)
		setenv("PATH", oldpath, 1);
	else
		unsetenv("PATH");
	unlink(prog);
	rmdir(dir);
	free(dir);
}

static void test_attr_pgroup(void)
{
	posix_spawnattr_t attr;
	char *argv[] = { (char []){"/bin/sh"}, (char []){"-c"},
			 (char []){"sleep 1"}, NULL };
	pid_t pid;
	int st;

	CHECK_EQ(posix_spawnattr_init(&attr), 0);
	CHECK_EQ(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP), 0);
	CHECK_EQ(posix_spawnattr_setpgroup(&attr, 0), 0);
	CHECK_EQ(posix_spawn(&pid, "/bin/sh", NULL, &attr, argv, environ), 0);
	CHECK_EQ(getpgid(pid), pid);
	kill(-pid, SIGKILL);
	waitpid(pid, &st, 0);
	posix_spawnattr_destroy(&attr);
}

static void test_attr_sigmask(void)
{
	sigset_t block, empty, old;
	posix_spawnattr_t attr;
	char *argv[] = { (char []){"/bin/sh"}, (char []){"-c"},
			 (char []){"kill -USR1 $$"}, NULL };
	pid_t pid;
	int st;

	signal(SIGUSR1, SIG_DFL);
	sigemptyset(&block);
	sigaddset(&block, SIGUSR1);
	CHECK_EQ(pthread_sigmask(SIG_BLOCK, &block, &old), 0);

	sigemptyset(&empty);
	CHECK_EQ(posix_spawnattr_init(&attr), 0);
	CHECK_EQ(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK), 0);
	CHECK_EQ(posix_spawnattr_setsigmask(&attr, &empty), 0);
	CHECK_EQ(posix_spawn(&pid, "/bin/sh", NULL, &attr, argv, environ), 0);
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	CHECK(WIFSIGNALED(st));
	CHECK_EQ(WTERMSIG(st), SIGUSR1);
	posix_spawnattr_destroy(&attr);

	/* Without SETSIGMASK the parent's blocked mask is inherited. */
	CHECK_EQ(posix_spawnattr_init(&attr), 0);
	CHECK_EQ(posix_spawn(&pid, "/bin/sh", NULL, &attr, argv, environ), 0);
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	CHECK(WIFEXITED(st));
	CHECK_EQ(WEXITSTATUS(st), 0);
	posix_spawnattr_destroy(&attr);

	pthread_sigmask(SIG_SETMASK, &old, NULL);
}

static void test_attr_sched(void)
{
	posix_spawnattr_t attr;
	struct sched_param sp, got;
	int policy = -1;
	char *argv[] = { (char []){"/bin/sh"}, (char []){"-c"},
			 (char []){"exit 0"}, NULL };
	pid_t pid;
	int st;

	/* glibc stores the values and rejects an unknown policy. */
	CHECK_EQ(posix_spawnattr_init(&attr), 0);
	memset(&sp, 0, sizeof sp);
	sp.sched_priority = 1;
	CHECK_EQ(posix_spawnattr_setschedparam(&attr, &sp), 0);
	memset(&got, 0xff, sizeof got);
	CHECK_EQ(posix_spawnattr_getschedparam(&attr, &got), 0);
	CHECK_EQ(got.sched_priority, sp.sched_priority);
	CHECK_EQ(posix_spawnattr_setschedpolicy(&attr, SCHED_FIFO), 0);
	CHECK_EQ(posix_spawnattr_getschedpolicy(&attr, &policy), 0);
	CHECK_EQ(policy, SCHED_FIFO);
	CHECK_EQ(posix_spawnattr_setschedpolicy(&attr, 12345), EINVAL);
	CHECK_EQ(posix_spawnattr_getschedpolicy(&attr, &policy), 0);
	CHECK_EQ(policy, SCHED_FIFO);
	posix_spawnattr_destroy(&attr);

	/* The fast path applies a valid policy/param to the child. */
	CHECK_EQ(posix_spawnattr_init(&attr), 0);
	CHECK_EQ(posix_spawnattr_setflags(&attr,
					 POSIX_SPAWN_SETSCHEDPARAM |
					 POSIX_SPAWN_SETSCHEDULER), 0);
	memset(&sp, 0, sizeof sp);
	CHECK_EQ(posix_spawnattr_setschedparam(&attr, &sp), 0);
	CHECK_EQ(posix_spawnattr_setschedpolicy(&attr, SCHED_OTHER), 0);
	CHECK_EQ(posix_spawn(&pid, "/bin/sh", NULL, &attr, argv, environ), 0);
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	CHECK(WIFEXITED(st));
	CHECK_EQ(WEXITSTATUS(st), 0);
	posix_spawnattr_destroy(&attr);

	/* closefrom forces the fork-based executor; it must apply the same
	 * attributes there. */
	{
		posix_spawn_file_actions_t fa;

		CHECK_EQ(posix_spawn_file_actions_init(&fa), 0);
		CHECK_EQ(posix_spawn_file_actions_addclosefrom_np(&fa, 3), 0);
		CHECK_EQ(posix_spawnattr_init(&attr), 0);
		CHECK_EQ(posix_spawnattr_setflags(&attr,
						 POSIX_SPAWN_SETSCHEDULER), 0);
		CHECK_EQ(posix_spawnattr_setschedpolicy(&attr, SCHED_OTHER), 0);
		CHECK_EQ(posix_spawn(&pid, "/bin/sh", &fa, &attr, argv,
				     environ), 0);
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
		CHECK(WIFEXITED(st));
		CHECK_EQ(WEXITSTATUS(st), 0);
		posix_spawnattr_destroy(&attr);
		posix_spawn_file_actions_destroy(&fa);
	}
}

static void test_no_actions(void)
{
	int code = -1;

	CHECK_EQ(run_script("exit 5", NULL, NULL, &code), 0);
	CHECK_EQ(code, 5);
}

static long rss_kb(void)
{
	FILE *fp = fopen("/proc/self/status", "r");
	char line[256];
	long v = -1;

	if (!fp)
		return -1;
	while (fgets(line, sizeof line, fp))
		if (sscanf(line, "VmRSS: %ld kB", &v) == 1)
			break;
	fclose(fp);
	return v;
}

/* A destroy that misses the action array or the copied paths shows up
 * as tens of megabytes of RSS after many iterations. */
static void test_destroy_no_leak(void)
{
	long before = rss_kb();
	long after;
	int i, bad = 0;

	for (i = 0; i < 100000 && !bad; i++) {
		posix_spawn_file_actions_t fa;

		if (posix_spawn_file_actions_init(&fa) ||
		    posix_spawn_file_actions_addopen(&fa, 3,
				"/tmp/g2m-spawn-leak-probe", O_RDONLY, 0) ||
		    posix_spawn_file_actions_addchdir_np(&fa, "/tmp") ||
		    posix_spawn_file_actions_addclosefrom_np(&fa, 3) ||
		    posix_spawn_file_actions_addtcsetpgrp_np(&fa, 3) ||
		    posix_spawn_file_actions_destroy(&fa))
			bad = 1;
	}
	CHECK_EQ(bad, 0);
	after = rss_kb();
	if (before >= 0 && after >= 0)
		CHECK(after - before < 8192);
}

int main(void)
{
	test_layout();
	test_open_dup2_close();
	test_chdir_fchdir();
	test_closefrom();
	test_closefrom_zero();
	test_preexec_death();
	test_spawnp();
	test_attr_pgroup();
	test_attr_sigmask();
	test_attr_sched();
	test_no_actions();
	test_destroy_no_leak();

	if (failures) {
		fprintf(stderr, "spawn_compat: %d failure(s)\n", failures);
		return 1;
	}
	puts("spawn_compat: all tests passed");
	return 0;
}
