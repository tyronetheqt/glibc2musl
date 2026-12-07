/*
 * exec_path.c -- /proc/self/exe compatibility hook.
 *
 * In shim mode the process really runs on musl's loader, so the kernel
 * reports musl's loader for /proc/self/exe.  The loader records the real
 * program path in G2M_EXEC_PATH and src/lib/exec_path.c returns it to
 * glibc callers.  This test compares the interposed readlink/readlinkat
 * against the raw syscall, which always shows kernel truth.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s\n",		\
				__FILE__, __LINE__, #cond);		\
			failures++;					\
		}							\
	} while (0)

static ssize_t raw_readlink(const char *path, char *buf, size_t size)
{
	return (ssize_t)syscall(SYS_readlink, path, buf, size);
}

static ssize_t raw_readlinkat(int dirfd, const char *path, char *buf,
			     size_t size)
{
	return (ssize_t)syscall(SYS_readlinkat, dirfd, path, buf, size);
}

/* The interposed call must behave exactly like the kernel for PATH. */
static void check_forwarded(const char *path)
{
	char got[PATH_MAX];
	char want[PATH_MAX];
	ssize_t ngot, nwant;
	int egot, ewante;

	errno = 0;
	ngot = readlink(path, got, sizeof got);
	egot = errno;
	errno = 0;
	nwant = raw_readlink(path, want, sizeof want);
	ewante = errno;

	CHECK(ngot == nwant);
	if (ngot < 0) {
		CHECK(egot == ewante);
	} else {
		CHECK(memcmp(got, want, (size_t)ngot) == 0);
	}
}

int main(void)
{
	const char *recorded = getenv("G2M_EXEC_PATH");
	const char *longpath =
		"/g2m/this/is/a/long/recorded/program/path/that/keeps/going"
		"/for/truncation/and/no/nul/terminator";
	char pidpath[64];
	char buf[PATH_MAX];
	char raw[PATH_MAX];
	char dir[] = "/tmp/g2m-execpath.XXXXXX";
	char link[sizeof dir + 16];
	const char target[] = "some/relative/target";
	size_t len;
	ssize_t n, rn;
	int pfd;

	/* The loader recorded the program path, and the hook returns it. */
	CHECK(recorded != NULL);
	CHECK(recorded != NULL && recorded[0] == '/');
	n = readlink("/proc/self/exe", buf, sizeof buf);
	rn = raw_readlink("/proc/self/exe", raw, sizeof raw);
	CHECK(recorded && n == (ssize_t)strlen(recorded));
	CHECK(recorded && n > 0 &&
	      memcmp(buf, recorded, (size_t)n) == 0);
	/* Kernel truth is musl's loader here, not the recorded path. */
	CHECK(rn > 0);
	CHECK(recorded && ((size_t)rn != strlen(recorded) ||
			   memcmp(raw, recorded, (size_t)rn) != 0));

	/* readlinkat with AT_FDCWD and with a dirfd argument. */
	n = readlinkat(AT_FDCWD, "/proc/self/exe", buf, sizeof buf);
	CHECK(recorded && n == (ssize_t)strlen(recorded));
	CHECK(recorded && n > 0 &&
	      memcmp(buf, recorded, (size_t)n) == 0);

	/* /proc/<own pid>/exe is recognized; other pids are not. */
	snprintf(pidpath, sizeof pidpath, "/proc/%ld/exe", (long)getpid());
	n = readlink(pidpath, buf, sizeof buf);
	CHECK(recorded && n == (ssize_t)strlen(recorded));
	CHECK(recorded && n > 0 &&
	      memcmp(buf, recorded, (size_t)n) == 0);
	check_forwarded("/proc/1/exe");

	/* Truncation: at most BUFSIZ bytes, never a NUL terminator. */
	CHECK(setenv("G2M_EXEC_PATH", longpath, 1) == 0);
	len = strlen(longpath);
	memset(buf, 'Z', sizeof buf);
	n = readlink("/proc/self/exe", buf, 10);
	CHECK(n == 10);
	CHECK(memcmp(buf, longpath, 10) == 0);
	CHECK(buf[10] == 'Z');

	memset(buf, 'Z', sizeof buf);
	n = readlinkat(AT_FDCWD, "/proc/self/exe", buf, len);
	CHECK(n == (ssize_t)len);
	CHECK(memcmp(buf, longpath, len) == 0);
	CHECK(buf[len] == 'Z');

	memset(buf, 'Z', sizeof buf);
	n = readlink("/proc/self/exe", buf, len + 1);
	CHECK(n == (ssize_t)len);
	CHECK(memcmp(buf, longpath, len) == 0);
	CHECK(buf[len] == 'Z');

	/* bufsiz 0 stores nothing and never returns the recorded path. */
	n = readlink("/proc/self/exe", buf, 0);
	CHECK(n <= 0);

	/* Unrelated paths are forwarded unchanged. */
	CHECK(mkdtemp(dir) != NULL);
	snprintf(link, sizeof link, "%s/link", dir);
	CHECK(symlink(target, link) == 0);
	n = readlink(link, buf, sizeof buf);
	CHECK(n == (ssize_t)strlen(target));
	CHECK(memcmp(buf, target, (size_t)n) == 0);
	check_forwarded(link);
	n = readlinkat(AT_FDCWD, link, buf, sizeof buf);
	CHECK(n == (ssize_t)strlen(target));
	check_forwarded("/proc/self/cwd");
	check_forwarded("/proc/self/root");
	unlink(link);
	rmdir(dir);

	/* Without the recorded path the hook forwards even for exe. */
	CHECK(unsetenv("G2M_EXEC_PATH") == 0);
	check_forwarded("/proc/self/exe");
	check_forwarded(pidpath);

	/* A directory fd is not consulted for an absolute path, but the
	 * call must still forward when the path does not match. */
	pfd = open("/proc/self", O_RDONLY | O_DIRECTORY);
	if (pfd >= 0) {
		n = readlinkat(pfd, "exe", buf, sizeof buf);
		rn = raw_readlinkat(pfd, "exe", raw, sizeof raw);
		CHECK(n == rn);
		CHECK(n < 0 || memcmp(buf, raw, (size_t)n) == 0);
		close(pfd);
	}

	if (failures) {
		fprintf(stderr, "exec_path: %d failure(s)\n", failures);
		return 1;
	}
	puts("exec_path OK");
	return 0;
}
