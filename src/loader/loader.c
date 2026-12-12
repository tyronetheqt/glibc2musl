/*
 * glibc2musl loader stub
 *
 * Installed as /lib64/ld-linux-x86-64.so.2 (or the architecture's glibc
 * interpreter path).  It translates glibc loader invocation into musl's
 * loader invocation and preloads the compatibility shim.
 *
 * Copyright (c) 2026 glibc2musl contributors
 * Notice added 2026-12-06.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later OR MIT
 *
 * glibc2musl is distributed under the GNU Lesser General Public License,
 * version 3 or later (LGPL-3.0-or-later).  This file is also made available
 * under the MIT License reproduced below.  Both grants apply; the MIT
 * permission is not removed or restricted.  See THIRD_PARTY_NOTICES.md in
 * the source root.
 *
 * MIT License
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/*
 * The loader is x86-64 Linux LP64 or i386 Linux ILP32: it reads the target's
 * ELF program headers through ElfW and passes the target's auxv/register
 * assumptions to musl's loader.  Keep this check self-contained (this file
 * does not include "g2m.h") and before any system header so a wrong-target
 * build fails with this message.
 */
#if !defined(__linux__)
# error "glibc2musl loader supports only Linux targets (__linux__ is not defined)"
#elif !defined(__x86_64__) && !defined(__i386__)
# error "glibc2musl loader supports only x86-64 targets and i386 (__x86_64__ and __i386__ are not defined)"
#elif defined(__x86_64__) && !defined(__LP64__)
# error "glibc2musl loader supports only the LP64 data model (__LP64__ is not defined)"
#endif

#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/wait.h>

#ifndef G2M_LIBDIR
#define G2M_LIBDIR "/usr/lib/glibc2musl"
#endif
#ifndef G2M_MUSL_LOADER
#if defined(__i386__)
#define G2M_MUSL_LOADER "/lib/ld-musl-i386.so.1"
#else
#define G2M_MUSL_LOADER "/lib/ld-musl-x86_64.so.1"
#endif
#endif
#define SHIM_NAME "libglibc2musl.so.1"

extern const ElfW(Ehdr) __ehdr_start;

/*
 * Set when running as another program's PT_INTERP: AT_PHDR and friends
 * then describe that program, not us, which breaks musl's static-PIE
 * TLS setup.  __wrap___libc_start_main rewrites them to describe us;
 * it needs -Wl,--wrap=__libc_start_main (see Makefile).
 */
static int run_as_interp;

int __wrap___libc_start_main(int (*)(int, char **, char **), int, char **,
	void (*)(void), void (*)(void), void (*)(void));
int __real___libc_start_main(int (*)(int, char **, char **), int, char **,
	void (*)(void), void (*)(void), void (*)(void));

__attribute__((no_stack_protector))
int __wrap___libc_start_main(int (*main_fn)(int, char **, char **), int argc,
	char **argv, void (*init)(void), void (*fini)(void), void (*ldso)(void))
{
	char **envp = argv + argc + 1;
	size_t *auxv;

	while (*envp) envp++;
	for (auxv = (size_t *)(envp + 1); auxv[0]; auxv += 2)
		if (auxv[0] == AT_BASE && auxv[1]) run_as_interp = 1;
	if (run_as_interp)
		for (auxv = (size_t *)(envp + 1); auxv[0]; auxv += 2) {
			if (auxv[0] == AT_PHDR)
				auxv[1] = (size_t)&__ehdr_start + __ehdr_start.e_phoff;
			else if (auxv[0] == AT_PHENT)
				auxv[1] = __ehdr_start.e_phentsize;
			else if (auxv[0] == AT_PHNUM)
				auxv[1] = __ehdr_start.e_phnum;
		}
	return __real___libc_start_main(main_fn, argc, argv, init, fini, ldso);
}

static void eprint(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	fputs("glibc2musl: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

/* getauxval() returning 0 cannot distinguish a zero value from a missing
 * entry, so clear errno first: musl sets ENOENT for a missing type. */
static int auxv_value(unsigned long type, unsigned long *val)
{
	errno = 0;
	*val = getauxval(type);
	return errno == 0;
}

/*
 * Secure execution.  The kernel sets AT_SECURE for setuid/setgid and
 * file-capability execs.  A process that already held elevated credentials
 * when it exec'd a non-privileged file keeps them without AT_SECURE, so a
 * real/effective uid or gid mismatch is treated as secure too -- the same
 * rule musl uses for libc.secure (vendor/musl-1.2.6/ldso/dynlink.c).  Missing
 * identity entries are treated as secure, also matching musl.
 *
 * Refusing is deliberate.  This stub re-execs musl's loader with
 * --preload/--library-path on argv, and musl honours those options even
 * when it considers the process secure (it only gates the LD_* environment
 * variables).  Carrying on would therefore inject DSOs chosen from
 * G2M_LIBDIR/LD_PRELOAD/LD_LIBRARY_PATH into a privileged process while the
 * kernel recomputes AT_SECURE for the (non-setuid) musl loader exec.
 */
static int secure_exec(void)
{
	unsigned long uid, euid, gid, egid;

	if (getauxval(AT_SECURE)) return 1;
	if (!auxv_value(AT_UID, &uid) || !auxv_value(AT_EUID, &euid) ||
	    !auxv_value(AT_GID, &gid) || !auxv_value(AT_EGID, &egid))
		return 1;
	return uid != euid || gid != egid;
}

static int invoked_directly(void)
{
	return !run_as_interp;
}

static char *concat3(const char *a, const char *b, const char *c)
{
	size_t la = a ? strlen(a) : 0;
	size_t lb = b ? strlen(b) : 0;
	size_t lc = c ? strlen(c) : 0;
	size_t lab;
	char *r;

	/* Refuse lengths whose total (plus the terminator) would wrap. */
	if (la > SIZE_MAX - lb) {
		eprint("out of memory");
		exit(127);
	}
	lab = la + lb;
	if (lc >= SIZE_MAX - lab) {
		eprint("out of memory");
		exit(127);
	}
	r = malloc(lab + lc + 1);
	if (!r) {
		eprint("out of memory");
		exit(127);
	}
	if (a) memcpy(r, a, la);
	if (b) memcpy(r + la, b, lb);
	if (c) memcpy(r + la + lb, c, lc);
	r[la + lb + lc] = 0;
	return r;
}

static char *append_list(char *list, const char *part)
{
	if (!part || !*part) return list;
	if (!list) return concat3(part, NULL, NULL);
	char *n = concat3(list, ":", part);
	free(list);
	return n;
}

static void usage(FILE *f, const char *self)
{
	fprintf(f,
		"glibc2musl loader stub\n"
		"Usage: %s [OPTION]... PROGRAM [ARGUMENT]...\n"
		"\n"
		"  --library-path PATH   use PATH for library search\n"
		"  --preload LIST        preload libraries (colon/space separated)\n"
		"  --argv0 STRING        set argv[0] of the program\n"
		"  --list                list dependencies\n"
		"  --verify              check the program with musl --list\n"
		"  --inhibit-cache       ignored (musl has no ld cache)\n"
		"  --help                this help\n"
		"  --version             version\n", self);
}

static char *read_exe_path(void)
{
	char buf[4096];
	ssize_t n = readlink("/proc/self/exe", buf, sizeof buf);
	if (n < 0) return NULL;
	/* readlink truncates at the buffer size: a full buffer means the
	 * path did not fit, while n == sizeof buf - 1 still leaves room for
	 * the terminator (PATH_MAX-1 is a valid path length). */
	if ((size_t)n >= sizeof buf) {
		errno = ENAMETOOLONG;
		return NULL;
	}
	buf[n] = 0;
	return strdup(buf);
}

int main(int argc, char **argv)
{
	const char *self = "ld.so";
	const char *libdir;
	char *musl_loader;
	const char *user_path = 0, *user_preload = 0;
	char *user_argv0 = 0;
	int list_mode = 0, verify_mode = 0;
	int i, first_arg, args_start;
	char *prog;
	int prog_owned = 0;
	char *preloads = 0, *paths = 0;
	char **newargv = 0;
	int n = 0;
	int status = 127;
	char default_loader[] = G2M_MUSL_LOADER;
	char opt_preload[] = "--preload";
	char opt_library_path[] = "--library-path";
	char opt_argv0[] = "--argv0";
	char opt_list[] = "--list";
	char opt_end[] = "--";

	if (argc > 0 && argv[0]) self = argv[0];
	if (secure_exec()) {
		eprint("secure execution is not supported");
		return 127;
	}
	libdir = getenv("G2M_LIBDIR");
	musl_loader = getenv("G2M_MUSL_LOADER");
	if (!libdir || !*libdir) libdir = G2M_LIBDIR;
	if (!musl_loader || !*musl_loader) musl_loader = default_loader;

	if (invoked_directly()) {
		for (i = 1; i < argc; i++) {
			char *a = argv[i];
			char *opt, *val, *eq;
			if (!strcmp(a, "--")) { i++; break; }
			if (strncmp(a, "--", 2)) break;
			opt = a + 2;
			val = 0;
			eq = strchr(opt, '=');
			if (eq) { *eq = 0; val = eq + 1; }
			if (!strcmp(opt, "library-path")) {
				if (!val) { if (i + 1 < argc) val = argv[++i]; else { usage(stderr, self); return 1; } }
				user_path = val;
			} else if (!strcmp(opt, "preload")) {
				if (!val) { if (i + 1 < argc) val = argv[++i]; else { usage(stderr, self); return 1; } }
				user_preload = val;
			} else if (!strcmp(opt, "argv0")) {
				if (!val) { if (i + 1 < argc) val = argv[++i]; else { usage(stderr, self); return 1; } }
				user_argv0 = val;
			} else if (!strcmp(opt, "list")) {
				list_mode = 1;
			} else if (!strcmp(opt, "verify")) {
				verify_mode = 1;
			} else if (!strcmp(opt, "inhibit-cache")) {
				/* musl has no cache */
			} else if (!strcmp(opt, "help")) {
				usage(stdout, self);
				return 0;
			} else if (!strcmp(opt, "version")) {
				puts("glibc2musl loader 0.2");
				return 0;
			} else {
				eprint("unsupported option: --%s", opt);
				return 1;
			}
		}
		first_arg = i;
		if (first_arg >= argc) { usage(stderr, self); return 1; }
		prog = argv[first_arg];
		args_start = first_arg + 1;
		/* Record the real program for the /proc/self/exe
		 * compatibility hook: after the re-exec the kernel reports
		 * musl's loader.  AT_SECURE was rejected above, so the
		 * environment is not privileged here. */
		{
			char *real = realpath(prog, NULL);
			if (real) {
				setenv("G2M_EXEC_PATH", real, 1);
				free(real);
			} else {
				setenv("G2M_EXEC_PATH", prog, 1);
			}
		}
	} else {
		/* Interpreter mode: argv[0] is the program as the kernel saw it. */
		prog = read_exe_path();
		if (!prog) {
			eprint("cannot resolve /proc/self/exe: %s", strerror(errno));
			return 127;
		}
		prog_owned = 1;
		user_argv0 = argv[0];
		first_arg = 0;
		args_start = 1;
		setenv("G2M_EXEC_PATH", prog, 1);
	}

	/* An explicit G2M_MUSL_LOADER naming the program itself would make
	 * the stub re-exec itself forever (each exec starts the same loop
	 * again).  Refuse that configuration up front. */
	if (getenv("G2M_MUSL_LOADER")) {
		struct stat loader_st, prog_st;
		if (stat(musl_loader, &loader_st) == 0 &&
		    stat(prog, &prog_st) == 0 &&
		    loader_st.st_dev == prog_st.st_dev &&
		    loader_st.st_ino == prog_st.st_ino) {
			eprint("G2M_MUSL_LOADER names the program to run");
			goto out;
		}
	}

	/* The shim directory must win over everything the app brings. */
	paths = append_list(0, libdir);
	if (user_path)
		paths = append_list(paths, user_path);
	else
		paths = append_list(paths, getenv("LD_LIBRARY_PATH"));

	if (strpbrk(libdir, ": \t\n\r\v\f")) {
		eprint("G2M_LIBDIR contains a library-list separator");
		goto out;
	}
	preloads = concat3(libdir, "/", SHIM_NAME);
	if (access(preloads, R_OK) != 0) {
		eprint("cannot read %s: %s", preloads, strerror(errno));
		goto out;
	}
	preloads = append_list(preloads, user_preload);
	preloads = append_list(preloads, getenv("LD_PRELOAD"));

	newargv = calloc((size_t)(argc - first_arg) + 16, sizeof(char *));
	if (!newargv || !paths || !preloads || !prog) {
		eprint("out of memory");
		goto out;
	}
	newargv[n++] = musl_loader;
	newargv[n++] = opt_preload;
	newargv[n++] = preloads;
	newargv[n++] = opt_library_path;
	newargv[n++] = paths;
	if (user_argv0) {
		newargv[n++] = opt_argv0;
		newargv[n++] = user_argv0;
	}
	if (list_mode || verify_mode) newargv[n++] = opt_list;
	newargv[n++] = opt_end;
	newargv[n++] = prog;
	for (i = args_start; i < argc; i++) newargv[n++] = argv[i];
	newargv[n] = 0;

	if (getenv("G2M_DEBUG")) {
		eprint("musl loader: %s", musl_loader);
		eprint("library path: %s", paths);
		eprint("preload: %s", preloads);
		eprint("program: %s", prog);
	}

	if (verify_mode) {
		pid_t pid;
		int wstatus = 0;
		/* An inherited SIG_IGN for SIGCHLD would auto-reap the child,
		 * making waitpid fail with ECHILD and losing its status. */
		signal(SIGCHLD, SIG_DFL);
		pid = fork();
		if (pid == 0) {
			int fd = open("/dev/null", O_WRONLY);
			if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); }
			execv(musl_loader, newargv);
			_exit(127);
		}
		if (pid < 0) { eprint("fork: %s", strerror(errno)); goto out; }
		while (waitpid(pid, &wstatus, 0) < 0)
			if (errno != EINTR) goto out;
		if (WIFEXITED(wstatus))
			status = WEXITSTATUS(wstatus) ? 1 : 0;
		else
			status = 1;
		goto out;
	}

	execv(musl_loader, newargv);
	eprint("cannot execute %s: %s", musl_loader, strerror(errno));
out:
	free(newargv);
	free(preloads);
	free(paths);
	if (prog_owned) free(prog);
	return status;
}
