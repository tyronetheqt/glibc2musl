/*
 * exec_redirect.c -- /proc/self/exe exec redirection for glibc callers.
 *
 * The shim redirects execve/execv/execvp/execvpe/execveat of
 * /proc/self/exe (or /proc/<own-pid>/exe) to G2M_EXEC_PATH.  To observe the
 * redirect, the parent copies this executable to a temporary directory and
 * points G2M_EXEC_PATH at the copy.  A child that execs /proc/self/exe must
 * then run the copy: it reports dladdr(main)->dli_fname (musl's app.name,
 * the string $ORIGIN is derived from) and the argv it received.
 *
 * AT_EXECFN is reported but cannot identify the application here: after the
 * loader stub re-execs into musl's loader, the last exec's AT_EXECFN is
 * musl's loader path.  It is checked to be an absolute non-/proc path.
 *
 * A true DT_RPATH=$ORIGIN dlopen check is not possible in this harness:
 * tests are linked by tests/run.sh, which offers no way to add -Wl,-rpath
 * to a test and is outside this file's ownership.  Instead the child
 * dlopens a DSO from the redirected program's directory through
 * LD_LIBRARY_PATH, and that DSO's own $ORIGIN RUNPATH is exercised.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/wait.h>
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

#define CHILD_ENV	"G2M_EXEC_REDIRECT_CHILD"
#define EXPECT_DLI_ENV	"G2M_EXEC_REDIRECT_DLI"
#define EXPECT_ARGV0_ENV "G2M_EXEC_REDIRECT_ARGV0"
#define REPORT_FD	3

struct report {
	char dli_fname[1024];
	char argv0[512];
	char execfn[512];
	int argc;
	int marker;
	int dlopen_ok;
};

enum mode {
	M_EXECVE = 0,
	M_EXECV,
	M_EXECVP,
	M_EXECVPE,
	M_EXECVEAT,
	M_DIRECT,
	M_EXECVEAT_EMPTY,
	M_EXECVEAT_RELATIVE
};

static int run_child(enum mode mode, const char *exec_path,
		     const char *argv0, const char *expect_dli)
{
	int fds[2];
	pid_t pid;
	struct report rep;
	size_t got = 0;
	int status = 0;

	if (pipe(fds) != 0)
		return -1;
	pid = fork();
	if (pid == 0) {
		char *newargv[3];

		/* Close the read end before dup2: it may itself be fd 3. */
		close(fds[0]);
		if (fds[1] != REPORT_FD) {
			dup2(fds[1], REPORT_FD);
			close(fds[1]);
		}
		setenv(CHILD_ENV, "1", 1);
		setenv(EXPECT_DLI_ENV, expect_dli, 1);
		setenv(EXPECT_ARGV0_ENV, argv0, 1);
		newargv[0] = (char *)argv0;
		newargv[1] = (char *)"marker";
		newargv[2] = NULL;

		switch (mode) {
		case M_EXECVE:
			execve(exec_path, newargv, environ);
			break;
		case M_EXECV:
			execv(exec_path, newargv);
			break;
		case M_EXECVP:
			execvp(exec_path, newargv);
			break;
		case M_EXECVPE:
			execvpe(exec_path, newargv, environ);
			break;
		case M_EXECVEAT:
			execveat(AT_FDCWD, exec_path, newargv, environ, 0);
			break;
		case M_DIRECT:
			execve(exec_path, newargv, environ);
			break;
		case M_EXECVEAT_EMPTY: {
			/* AT_EMPTY_PATH must be forwarded unchanged: run
			 * /bin/true through an fd. */
			int fd = open("/bin/true", O_RDONLY);
			char *targv[] = { (char *)"true", NULL };
			if (fd >= 0)
				execveat(fd, "", targv, environ,
					 AT_EMPTY_PATH);
			break;
		}
		case M_EXECVEAT_RELATIVE: {
			/* Relative pathname through an fd: forwarded, the
			 * loader still resolves the real program for us. */
			char dir[1024];
			const char *slash = strrchr(exec_path, '/');
			int dfd;

			if (!slash)
				break;
			snprintf(dir, sizeof dir, "%.*s",
				 (int)(slash - exec_path), exec_path);
			dfd = open(dir, O_RDONLY | O_DIRECTORY);
			if (dfd >= 0)
				execveat(dfd, slash + 1, newargv, environ, 0);
			break;
		}
		}
		_exit(111);
	}
	close(fds[1]);
	while (got < sizeof rep) {
		ssize_t n = read(fds[0], (char *)&rep + got,
				 sizeof rep - got);
		if (n <= 0)
			break;
		got += (size_t)n;
	}
	close(fds[0]);
	waitpid(pid, &status, 0);

	if (mode == M_EXECVEAT_EMPTY) {
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		return 0;
	}
	if (got != sizeof rep) {
		fprintf(stderr,
			"FAIL: no child report for mode %d (read %zu, status %#x)\n",
			mode, got, (unsigned)status);
		failures++;
		return -1;
	}
	if (strcmp(rep.dli_fname, expect_dli) != 0)
		fprintf(stderr, "mode %d: dli_fname='%s', expected '%s'\n",
			mode, rep.dli_fname, expect_dli);
	CHECK(strcmp(rep.dli_fname, expect_dli) == 0);
	/* argv[0] is never rewritten. */
	CHECK(strcmp(rep.argv0, argv0) == 0);
	CHECK(rep.argc == 2);
	CHECK(rep.marker == 1);
	CHECK(rep.dlopen_ok);
	/* AT_EXECFN belongs to the loader's final exec, not the app. */
	CHECK(rep.execfn[0] == '/');
	CHECK(strncmp(rep.execfn, "/proc/", 6) != 0);
	return 0;
}

static int copy_file(const char *from, const char *to, mode_t mode)
{
	char buf[65536];
	int in = open(from, O_RDONLY);
	int out;
	ssize_t n;

	if (in < 0)
		return -1;
	out = open(to, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (out < 0) {
		close(in);
		return -1;
	}
	while ((n = read(in, buf, sizeof buf)) > 0) {
		char *p = buf;
		while (n > 0) {
			ssize_t w = write(out, p, (size_t)n);
			if (w <= 0) {
				close(in);
				close(out);
				return -1;
			}
			p += w;
			n -= w;
		}
	}
	close(in);
	close(out);
	return n < 0 ? -1 : 0;
}

int main(int argc, char **argv)
{
	const char *self = getenv("G2M_EXEC_PATH");
	const char *child = getenv(CHILD_ENV);

	if (child) {
		struct report rep;
		const char *execfn = (const char *)getauxval(AT_EXECFN);
		Dl_info info;
		void *h;

		memset(&rep, 0, sizeof rep);
		if (dladdr((void *)main, &info) && info.dli_fname)
			snprintf(rep.dli_fname, sizeof rep.dli_fname, "%s",
				 info.dli_fname);
		snprintf(rep.argv0, sizeof rep.argv0, "%s",
			 argv[0] ? argv[0] : "(null)");
		snprintf(rep.execfn, sizeof rep.execfn, "%s",
			 execfn ? execfn : "(null)");
		rep.argc = argc;
		rep.marker = argc > 1 && strcmp(argv[1], "marker") == 0;
		h = dlopen("libg2m_origin_test.so", RTLD_NOW);
		rep.dlopen_ok = h != NULL;
		if (h)
			dlclose(h);
		if (write(REPORT_FD, &rep, sizeof rep) != (ssize_t)sizeof rep)
			_exit(112);
		_exit(0);
	}

	CHECK(self != NULL);
	CHECK(self != NULL && self[0] == '/');
	if (!self)
		return 1;

	{
		char tmp[] = "/tmp/g2m-exec-redir.XXXXXX";
		char prog[sizeof tmp + 16];
		char dso[sizeof tmp + 32];
		char loader[sizeof tmp + 32];
		const char *libdir = getenv("G2M_LIBDIR");
		int have_dso = 0;

		CHECK(mkdtemp(tmp) != NULL);
		snprintf(prog, sizeof prog, "%s/prog", tmp);
		snprintf(dso, sizeof dso, "%s/libg2m_origin_test.so", tmp);
		snprintf(loader, sizeof loader, "%s/libglibc2musl.so.1", tmp);
		CHECK(copy_file(self, prog, 0755) == 0);
		if (libdir) {
			char src[1024];
			snprintf(src, sizeof src, "%s/libresolv.so.2", libdir);
			if (access(src, R_OK) == 0
			    && copy_file(src, dso, 0644) == 0) {
				snprintf(src, sizeof src,
					 "%s/libglibc2musl.so.1", libdir);
				if (access(src, R_OK) == 0
				    && copy_file(src, loader, 0755) != 0)
					have_dso = 0;
				else
					have_dso = 1;
			}
		}
		/* The DSO is found through this directory, and its own
		 * $ORIGIN RUNPATH points at the shim copied beside it. */
		setenv("LD_LIBRARY_PATH", tmp, 1);
		setenv("G2M_EXEC_PATH", prog, 1);
		(void)have_dso;

		/* All exec wrappers redirect /proc/self/exe to the copy.
		 * argv[0] stays the literal /proc path. */
		run_child(M_EXECVE, "/proc/self/exe", "/proc/self/exe",
			  prog);
		run_child(M_EXECV, "/proc/self/exe", "/proc/self/exe",
			  prog);
		run_child(M_EXECVP, "/proc/self/exe", "/proc/self/exe",
			  prog);
		run_child(M_EXECVPE, "/proc/self/exe", "/proc/self/exe",
			  prog);
		run_child(M_EXECVEAT, "/proc/self/exe", "/proc/self/exe",
			  prog);

		/* A path that is not /proc/self/exe is forwarded as-is. */
		run_child(M_DIRECT, prog, prog, prog);
		/* Relative pathname through an fd: forwarded unchanged. */
		run_child(M_EXECVEAT_RELATIVE, prog, prog, prog);
		/* AT_EMPTY_PATH is forwarded unchanged. */
		run_child(M_EXECVEAT_EMPTY, "/proc/self/exe",
			  "/proc/self/exe", "");

		unlink(prog);
		unlink(dso);
		unlink(loader);
		rmdir(tmp);
	}

	if (failures) {
		fprintf(stderr, "exec_redirect: %d failure(s)\n", failures);
		return 1;
	}
	puts("exec_redirect OK");
	return 0;
}
