/*
 * posix_spawn compatibility for glibc-layout callers.
 *
 * glibc's x86-64 posix_spawn_file_actions_t is an 80-byte object:
 *
 *	int __allocated;                  offset 0
 *	int __used;                       offset 4
 *	struct __spawn_action *__actions; offset 8
 *	int __pad[16];                    offset 16
 *
 * musl's object is the same size but offset 8 is the head of a private
 * fdop list.  Any musl file-actions entry point called with a glibc
 * object would therefore reinterpret the glibc action pointer as a fdop
 * list.  This file owns every file-actions entry point and keeps the
 * glibc layout; musl objects are only ever created and consumed
 * internally, through the real musl functions resolved with
 * dlsym(RTLD_NEXT).
 *
 * posix_spawn/posix_spawnp replay the action log into a temporary musl
 * file-actions object for the actions musl understands.  closefrom and
 * tcsetpgrp have no musl equivalent, so those (and only those) fall back
 * to a fork-based executor: the child applies every action in insertion
 * order with raw syscalls, preserving the exec-error pipe, and the
 * parent reports the exec errno instead of a false success.  The child
 * writes a handshake byte just before exec, so pipe EOF alone is never
 * taken as success: EOF after the byte means exec, EOF without it means
 * the child died first.
 *
 * pidfd_spawn/pidfd_spawnp reuse that executor, but create the child with
 * CLONE_PIDFD so the returned descriptor names it atomically; the child
 * uses raw execve there because a non-CLONE_VM clone does not inherit
 * fork()'s full loader-lock state.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef O_LARGEFILE
#define O_LARGEFILE 0
#endif
#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x00001000
#endif
#ifndef P_PIDFD
#define P_PIDFD 3
#endif

/* glibc's POSIX_SPAWN_SETCGROUP (__USE_GNU); musl has no equivalent. */
#define G2M_SPAWN_SETCGROUP 0x100

/*
 * glibc's posix_spawn_file_actions_t: two ints, the action pointer, then
 * __pad[16].  On i386 the pointer is 4 bytes, so the object is 76 bytes
 * (posix/spawn.h and bits/types/struct_spawn_file_actions.h); on x86-64 it
 * is 80.
 */
#if G2M_WORDSIZE == 64
#define G2M_FA_BYTES 80
#else
#define G2M_FA_BYTES 76
#endif
#define G2M_ACTION_GROW 8
#define G2M_ACTION_MAX 1000000

/*
 * Exec handshake.  The child writes this byte immediately before exec;
 * the pipe is close-on-exec, so a successful exec leaves the byte in the
 * pipe and closes the write end.  Pipe data outlives the writer, so a
 * program that exits at once still leaves the byte behind.  A child that
 * dies before reaching exec leaves neither the byte nor an errno; only a
 * fatal signal in the few instructions between the write and execve
 * remains ambiguous, and userspace cannot close that window.
 */
#define G2M_SPAWN_EXEC_SENTINEL 0xff

/* Same order as glibc's __spawn_action tags. */
enum g2m_spawn_tag {
	G2M_SPAWN_CLOSE = 0,
	G2M_SPAWN_DUP2,
	G2M_SPAWN_OPEN,
	G2M_SPAWN_CHDIR,
	G2M_SPAWN_FCHDIR,
	G2M_SPAWN_CLOSEFROM,
	G2M_SPAWN_TCSETPGRP
};

struct g2m_spawn_action {
	int tag;
	union {
		struct { int fd; } close_action;
		struct { int fd; int newfd; } dup2_action;
		struct {
			int fd;
			char *path;
			int oflag;
			mode_t mode;
		} open_action;
		struct { char *path; } chdir_action;
		struct { int fd; } fchdir_action;
		struct { int from; } closefrom_action;
		struct { int fd; } setpgrp_action;
	} action;
};

/* The glibc layout.  may_alias keeps -O2 from assuming the caller's
 * object has musl's (incompatible) type. */
typedef struct {
	int allocated;
	int used;
	struct g2m_spawn_action *actions;
	int pad[16];
} __attribute__((may_alias)) g2m_fa;

_Static_assert(sizeof(g2m_fa) == G2M_FA_BYTES, "glibc file-actions size");
_Static_assert(offsetof(g2m_fa, allocated) == 0, "glibc __allocated offset");
_Static_assert(offsetof(g2m_fa, used) == 4, "glibc __used offset");
_Static_assert(offsetof(g2m_fa, actions) == 8, "glibc __actions offset");

static g2m_fa *g2m_fa_of(posix_spawn_file_actions_t *fa)
{
	return (g2m_fa *)(void *)fa;
}

static const g2m_fa *g2m_fa_cof(const posix_spawn_file_actions_t *fa)
{
	return (const g2m_fa *)(const void *)fa;
}

typedef int (*g2m_spawn_fn)(pid_t *, const char *,
			    const posix_spawn_file_actions_t *,
			    const posix_spawnattr_t *, char *const[],
			    char *const[]);
typedef int (*g2m_fa_init_fn)(posix_spawn_file_actions_t *);
typedef int (*g2m_fa_destroy_fn)(posix_spawn_file_actions_t *);
typedef int (*g2m_addopen_fn)(posix_spawn_file_actions_t *, int,
			     const char *, int, mode_t);
typedef int (*g2m_addclose_fn)(posix_spawn_file_actions_t *, int);
typedef int (*g2m_adddup2_fn)(posix_spawn_file_actions_t *, int, int);
typedef int (*g2m_addchdir_fn)(posix_spawn_file_actions_t *, const char *);
typedef int (*g2m_addfchdir_fn)(posix_spawn_file_actions_t *, int);

static void *g2m_sym_spawn;
static void *g2m_sym_fa_init;
static void *g2m_sym_fa_destroy;
static void *g2m_sym_addopen;
static void *g2m_sym_addclose;
static void *g2m_sym_adddup2;
static void *g2m_sym_addchdir;
static void *g2m_sym_addfchdir;

/*
 * RTLD_NEXT skips this shim, so these are musl's implementations, never
 * the interposing definitions below.  Pointer stores are idempotent and
 * a resolved slot is never cleared, so concurrent first calls are safe.
 */
static void *g2m_next_sym(void *volatile *slot, const char *name)
{
	void *p = *slot;

	if (!p) {
		p = dlsym(RTLD_NEXT, name);
		*slot = p;
	}
	return p;
}

static int g2m_valid_fd(int fd)
{
	long maxfd;

	if (fd < 0)
		return 0;
	maxfd = sysconf(_SC_OPEN_MAX);
	return maxfd < 0 || fd < maxfd;
}

static int g2m_fa_check(const g2m_fa *fa)
{
	if (!fa)
		return EINVAL;
	if (fa->allocated < 0 || fa->used < 0 || fa->used > fa->allocated)
		return EINVAL;
	if (fa->used > G2M_ACTION_MAX)
		return EINVAL;
	if (fa->used > 0 && !fa->actions)
		return EINVAL;
	return 0;
}

/*
 * Scan the action log.  Unknown tags are rejected for every spawn entry
 * point; SLOW, when non-NULL, reports actions the musl fast path cannot
 * replay (closefrom/tcsetpgrp).
 */
static int g2m_fa_check_actions(const g2m_fa *fa, int *slow)
{
	int i;

	if (slow)
		*slow = 0;
	if (!fa)
		return 0;
	for (i = 0; i < fa->used; i++) {
		switch (fa->actions[i].tag) {
		case G2M_SPAWN_CLOSE:
		case G2M_SPAWN_DUP2:
		case G2M_SPAWN_OPEN:
		case G2M_SPAWN_CHDIR:
		case G2M_SPAWN_FCHDIR:
			break;
		case G2M_SPAWN_CLOSEFROM:
		case G2M_SPAWN_TCSETPGRP:
			if (slow)
				*slow = 1;
			break;
		default:
			return ENOTSUP;
		}
	}
	return 0;
}

static int g2m_fa_reserve(g2m_fa *fa)
{
	struct g2m_spawn_action *p;
	int n;

	if (fa->used < fa->allocated)
		return 0;
	if (fa->allocated > INT_MAX - G2M_ACTION_GROW)
		return ENOMEM;
	n = fa->allocated + G2M_ACTION_GROW;
	p = realloc(fa->actions, (size_t)n * sizeof *p);
	if (!p)
		return ENOMEM;
	fa->actions = p;
	fa->allocated = n;
	return 0;
}

G2M_EXPORT int posix_spawn_file_actions_init(posix_spawn_file_actions_t *fa)
{
	if (!fa)
		return EINVAL;
	memset(fa, 0, G2M_FA_BYTES);
	return 0;
}

G2M_EXPORT int
posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *fa)
{
	g2m_fa *f = g2m_fa_of(fa);
	int i, r;

	r = g2m_fa_check(f);
	if (r)
		return r;
	for (i = 0; i < f->used; i++) {
		struct g2m_spawn_action *a = &f->actions[i];

		switch (a->tag) {
		case G2M_SPAWN_OPEN:
			free(a->action.open_action.path);
			break;
		case G2M_SPAWN_CHDIR:
			free(a->action.chdir_action.path);
			break;
		default:
			break;
		}
	}
	free(f->actions);
	return 0;
}

G2M_EXPORT int
posix_spawn_file_actions_addopen(posix_spawn_file_actions_t *restrict fa,
				int fd, const char *restrict path, int oflag,
				mode_t mode)
{
	g2m_fa *f = g2m_fa_of(fa);
	struct g2m_spawn_action *a;
	char *copy;
	int r;

	if (!g2m_valid_fd(fd))
		return EBADF;
	if (!path)
		return EINVAL;
	r = g2m_fa_check(f);
	if (r)
		return r;
	copy = strdup(path);
	if (!copy)
		return ENOMEM;
	r = g2m_fa_reserve(f);
	if (r) {
		free(copy);
		return r;
	}
	a = &f->actions[f->used];
	memset(a, 0, sizeof *a);
	a->tag = G2M_SPAWN_OPEN;
	a->action.open_action.fd = fd;
	a->action.open_action.path = copy;
	a->action.open_action.oflag = oflag;
	a->action.open_action.mode = mode;
	f->used++;
	return 0;
}

G2M_EXPORT int
posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *fa, int fd)
{
	g2m_fa *f = g2m_fa_of(fa);
	struct g2m_spawn_action *a;
	int r;

	if (!g2m_valid_fd(fd))
		return EBADF;
	r = g2m_fa_check(f);
	if (r)
		return r;
	r = g2m_fa_reserve(f);
	if (r)
		return r;
	a = &f->actions[f->used];
	memset(a, 0, sizeof *a);
	a->tag = G2M_SPAWN_CLOSE;
	a->action.close_action.fd = fd;
	f->used++;
	return 0;
}

G2M_EXPORT int
posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *fa, int fd,
				int newfd)
{
	g2m_fa *f = g2m_fa_of(fa);
	struct g2m_spawn_action *a;
	int r;

	if (!g2m_valid_fd(fd) || !g2m_valid_fd(newfd))
		return EBADF;
	r = g2m_fa_check(f);
	if (r)
		return r;
	r = g2m_fa_reserve(f);
	if (r)
		return r;
	a = &f->actions[f->used];
	memset(a, 0, sizeof *a);
	a->tag = G2M_SPAWN_DUP2;
	a->action.dup2_action.fd = fd;
	a->action.dup2_action.newfd = newfd;
	f->used++;
	return 0;
}

G2M_EXPORT int
posix_spawn_file_actions_addchdir_np(posix_spawn_file_actions_t *restrict fa,
				    const char *restrict path)
{
	g2m_fa *f = g2m_fa_of(fa);
	struct g2m_spawn_action *a;
	char *copy;
	int r;

	if (!path)
		return EINVAL;
	r = g2m_fa_check(f);
	if (r)
		return r;
	copy = strdup(path);
	if (!copy)
		return ENOMEM;
	r = g2m_fa_reserve(f);
	if (r) {
		free(copy);
		return r;
	}
	a = &f->actions[f->used];
	memset(a, 0, sizeof *a);
	a->tag = G2M_SPAWN_CHDIR;
	a->action.chdir_action.path = copy;
	f->used++;
	return 0;
}

G2M_EXPORT int
posix_spawn_file_actions_addfchdir_np(posix_spawn_file_actions_t *fa, int fd)
{
	g2m_fa *f = g2m_fa_of(fa);
	struct g2m_spawn_action *a;
	int r;

	r = g2m_fa_check(f);
	if (r)
		return r;
	r = g2m_fa_reserve(f);
	if (r)
		return r;
	a = &f->actions[f->used];
	memset(a, 0, sizeof *a);
	a->tag = G2M_SPAWN_FCHDIR;
	a->action.fchdir_action.fd = fd;
	f->used++;
	return 0;
}

G2M_EXPORT int
posix_spawn_file_actions_addclosefrom_np(posix_spawn_file_actions_t *fa,
					int from)
{
	g2m_fa *f = g2m_fa_of(fa);
	struct g2m_spawn_action *a;
	int r;

	if (!g2m_valid_fd(from))
		return EBADF;
	r = g2m_fa_check(f);
	if (r)
		return r;
	r = g2m_fa_reserve(f);
	if (r)
		return r;
	a = &f->actions[f->used];
	memset(a, 0, sizeof *a);
	a->tag = G2M_SPAWN_CLOSEFROM;
	a->action.closefrom_action.from = from;
	f->used++;
	return 0;
}

G2M_EXPORT int
posix_spawn_file_actions_addtcsetpgrp_np(posix_spawn_file_actions_t *fa,
					int fd)
{
	g2m_fa *f = g2m_fa_of(fa);
	struct g2m_spawn_action *a;
	int r;

	if (!g2m_valid_fd(fd))
		return EBADF;
	r = g2m_fa_check(f);
	if (r)
		return r;
	r = g2m_fa_reserve(f);
	if (r)
		return r;
	a = &f->actions[f->used];
	memset(a, 0, sizeof *a);
	a->tag = G2M_SPAWN_TCSETPGRP;
	a->action.setpgrp_action.fd = fd;
	f->used++;
	return 0;
}

/*
 * execve with PATH search, usable in the forked child.  It mirrors
 * musl's __execvpe: only EACCES/ENOENT/ENOTDIR continue the search and
 * an empty component means the current directory.
 *
 * RAW selects the kernel entry point directly.  The CLONE_PIDFD child
 * has a private address space but not fork()'s full atfork lock state,
 * so it must not enter the shim's execve interposer, which lazily calls
 * dlsym and can deadlock on a loader lock inherited from another thread.
 */
static int g2m_do_exec(int raw, const char *path, char *const argv[],
		       char *const envp[])
{
	if (!raw)
		return execve(path, argv, envp);
#ifdef SYS_execve
	return (int)syscall(SYS_execve, path, argv, envp);
#else
	errno = ENOSYS;
	return -1;
#endif
}

static int g2m_execvpe_mode(const char *file, char *const argv[],
			    char *const envp[], int raw)
{
	const char *path, *p;
	size_t flen;
	int seen_eacces = 0;
	char buf[PATH_MAX];

	if (!file || !*file) {
		errno = ENOENT;
		return -1;
	}
	if (strchr(file, '/'))
		return g2m_do_exec(raw, file, argv, envp);
	path = getenv("PATH");
	if (!path)
		path = "/usr/local/bin:/bin:/usr/bin";
	flen = strlen(file);
	if (flen > NAME_MAX) {
		errno = ENAMETOOLONG;
		return -1;
	}
	errno = ENOENT;
	for (p = path;;) {
		const char *z = strchr(p, ':');
		size_t dlen = z ? (size_t)(z - p) : strlen(p);

		if (flen + 2 <= sizeof buf
		    && dlen <= sizeof buf - flen - 2) {
			if (dlen == 0) {
				memcpy(buf, file, flen + 1);
			} else {
				memcpy(buf, p, dlen);
				buf[dlen] = '/';
				memcpy(buf + dlen + 1, file, flen + 1);
			}
			g2m_do_exec(raw, buf, argv, envp);
			if (errno == EACCES)
				seen_eacces = 1;
			else if (errno != ENOENT && errno != ENOTDIR)
				return -1;
		}
		if (!z)
			break;
		p = z + 1;
	}
	if (seen_eacces)
		errno = EACCES;
	return -1;
}

/*
 * musl calls attr->__fn with exactly these three arguments.  The spawn
 * child reads musl's errno after this returns, so do not call the
 * interposed execve: RTLD_NEXT can bind another libc's execve, which sets
 * that libc's errno instead, and with --coverage GCC wraps the call in
 * __gcov_dump/__gcov_reset, which clobbers errno when exec fails.  The
 * kernel entry point is exactly what musl's own execve does.
 */
static int g2m_execvpe(const char *file, char *const argv[],
		       char *const envp[])
{
	return g2m_execvpe_mode(file, argv, envp, 1);
}

struct g2m_fork_args {
	const char *path;
	char *const *argv;
	char *const *envp;
	const struct g2m_spawn_action *actions;
	int nactions;
	posix_spawnattr_t attr;
	sigset_t oldmask;
	int errfd;
	int readfd;
	int use_path;
	int raw_exec;
};

/*
 * Keep the exec-error pipe away from an action that targets (or reads)
 * its descriptor.  Moving it makes the action see the same descriptor
 * state the parent had, where the pipe does not exist.
 */
static int g2m_guard(int *p, int fd)
{
	int n;

	if (fd != *p)
		return 0;
	n = (int)syscall(SYS_fcntl, *p, F_DUPFD_CLOEXEC, 0);
	if (n < 0) {
		n = (int)syscall(SYS_fcntl, *p, F_DUPFD, 0);
		if (n < 0)
			return -1;
		syscall(SYS_fcntl, n, F_SETFD, FD_CLOEXEC);
	}
	syscall(SYS_close, *p);
	*p = n;
	return 0;
}

static int g2m_parse_fd_name(const char *name)
{
	long v = 0;

	if (name[0] < '0' || name[0] > '9')
		return -1;
	for (; *name; name++) {
		if (*name < '0' || *name > '9')
			return -1;
		v = v * 10 + (*name - '0');
		if (v > INT_MAX)
			return -1;
	}
	return (int)v;
}

struct g2m_dirent64 {
	uint64_t d_ino;
	int64_t d_off;
	unsigned short d_reclen;
	unsigned char d_type;
	char d_name[];
};

static int g2m_closefrom_scan(int from, int keep)
{
	char buf[1024];
	int dfd;

	dfd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/fd",
			   O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
	if (dfd < 0)
		return -1;
	for (;;) {
		long n = syscall(SYS_getdents64, dfd, buf, sizeof buf);
		long off = 0;

		if (n < 0) {
			syscall(SYS_close, dfd);
			return -1;
		}
		if (n == 0)
			break;
		while (off < n) {
			struct g2m_dirent64 *d = (void *)(buf + off);
			int fd;

			if (d->d_reclen == 0
			    || (long)d->d_reclen > n - off)
				break;
			fd = g2m_parse_fd_name(d->d_name);
			if (fd >= from && fd != keep && fd != dfd)
				syscall(SYS_close, fd);
			off += d->d_reclen;
		}
	}
	syscall(SYS_close, dfd);
	return 0;
}

static int g2m_closefrom_rlimit(int from, int keep)
{
	struct rlimit rl;
	rlim_t fd;

	/*
	 * Use the libc wrapper, not the raw syscall: on i386 musl's
	 * SYS_getrlimit is ugetrlimit, whose kernel struct rlimit is two
	 * 32-bit words, while this file's struct rlimit has 64-bit rlim_t
	 * fields.  getrlimit() uses prlimit64 and converts correctly.
	 */
	if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
		return -1;
	if (rl.rlim_cur == RLIM_INFINITY || rl.rlim_cur > (1U << 20)) {
		errno = ENOTSUP;
		return -1;
	}
	for (fd = (rlim_t)from; fd < rl.rlim_cur; fd++)
		if ((int)fd != keep)
			syscall(SYS_close, (int)fd);
	return 0;
}

/* Close everything >= from in the child, preserving the error pipe. */
static int g2m_closefrom(int from, int keep)
{
	if (from < 0)
		from = 0;
#ifdef SYS_close_range
	{
		int ok = 1;

		if (keep >= from) {
			if (keep > from &&
			    syscall(SYS_close_range, (long)from,
				    (long)keep - 1, 0) != 0)
				ok = 0;
			if (ok && syscall(SYS_close_range, (long)keep + 1,
					 (long)0xffffffffU, 0) != 0)
				ok = 0;
		} else if (syscall(SYS_close_range, (long)from,
				   (long)0xffffffffU, 0) != 0) {
			ok = 0;
		}
		if (ok)
			return 0;
	}
#endif
	if (g2m_closefrom_scan(from, keep) == 0)
		return 0;
	return g2m_closefrom_rlimit(from, keep);
}

static void g2m_fork_child(struct g2m_fork_args *a) __attribute__((noreturn));

static void g2m_fork_child(struct g2m_fork_args *a)
{
	unsigned flags = (unsigned)a->attr.__flags;
	int p = a->errfd;
	int err = 0;
	int i, sig;

	syscall(SYS_close, a->readfd);

	/* No handler from the parent may run in this shared-memory child. */
	for (sig = 1; sig < _NSIG; sig++) {
		struct sigaction sa;

		if ((flags & POSIX_SPAWN_SETSIGDEF) &&
		    sigismember(&a->attr.__def, sig)) {
			memset(&sa, 0, sizeof sa);
			sa.sa_handler = SIG_DFL;
			sigemptyset(&sa.sa_mask);
			sigaction(sig, &sa, 0);
		} else if (sigaction(sig, 0, &sa) == 0 &&
			   sa.sa_handler != SIG_DFL &&
			   sa.sa_handler != SIG_IGN) {
			sa.sa_handler = SIG_DFL;
			sa.sa_flags = 0;
			sigemptyset(&sa.sa_mask);
			sigaction(sig, &sa, 0);
		}
	}

	if ((flags & (POSIX_SPAWN_SETSCHEDPARAM | POSIX_SPAWN_SETSCHEDULER)) ==
	    POSIX_SPAWN_SETSCHEDPARAM) {
		struct sched_param sp;

		memset(&sp, 0, sizeof sp);
		sp.sched_priority = a->attr.__prio;
		if (syscall(SYS_sched_setparam, 0, &sp) != 0) {
			err = errno;
			goto fail;
		}
	} else if (flags & POSIX_SPAWN_SETSCHEDULER) {
		struct sched_param sp;

		memset(&sp, 0, sizeof sp);
		sp.sched_priority = a->attr.__prio;
		if (syscall(SYS_sched_setscheduler, 0, a->attr.__pol,
			    &sp) != 0) {
			err = errno;
			goto fail;
		}
	}

	if ((flags & POSIX_SPAWN_SETSID) &&
	    syscall(SYS_setsid) < 0) {
		err = errno;
		goto fail;
	}
	if ((flags & POSIX_SPAWN_SETPGROUP) &&
	    syscall(SYS_setpgid, 0, a->attr.__pgrp) != 0) {
		err = errno;
		goto fail;
	}
	if (flags & POSIX_SPAWN_RESETIDS) {
		if (syscall(SYS_setgid, syscall(SYS_getgid)) != 0 ||
		    syscall(SYS_setuid, syscall(SYS_getuid)) != 0) {
			err = errno;
			goto fail;
		}
	}

	for (i = 0; i < a->nactions; i++) {
		const struct g2m_spawn_action *act = &a->actions[i];

		switch (act->tag) {
		case G2M_SPAWN_CLOSE:
			if (g2m_guard(&p, act->action.close_action.fd)) {
				err = errno;
				goto fail;
			}
			syscall(SYS_close, act->action.close_action.fd);
			break;
		case G2M_SPAWN_DUP2: {
			int src = act->action.dup2_action.fd;
			int dst = act->action.dup2_action.newfd;

			if (g2m_guard(&p, src) || g2m_guard(&p, dst)) {
				err = errno;
				goto fail;
			}
			if (src == dst) {
				long fl = syscall(SYS_fcntl, dst, F_GETFD, 0);

				if (fl < 0 ||
				    syscall(SYS_fcntl, dst, F_SETFD,
					    fl & ~FD_CLOEXEC) < 0) {
					err = errno;
					goto fail;
				}
			} else if (syscall(SYS_dup2, src, dst) != dst) {
				err = errno;
				goto fail;
			}
			break;
		}
		case G2M_SPAWN_OPEN: {
			int fd = act->action.open_action.fd;
			int n;

			if (g2m_guard(&p, fd)) {
				err = errno;
				goto fail;
			}
			/* POSIX: an already-open target is closed first. */
			syscall(SYS_close, fd);
			n = (int)syscall(SYS_openat, AT_FDCWD,
					 act->action.open_action.path,
					 act->action.open_action.oflag |
					 O_LARGEFILE,
					 act->action.open_action.mode);
			if (n < 0) {
				err = errno;
				goto fail;
			}
			if (n != fd) {
				if (syscall(SYS_dup2, n, fd) != fd) {
					err = errno;
					goto fail;
				}
				syscall(SYS_close, n);
			}
			break;
		}
		case G2M_SPAWN_CHDIR:
			if (syscall(SYS_chdir,
				    act->action.chdir_action.path) != 0) {
				err = errno;
				goto fail;
			}
			break;
		case G2M_SPAWN_FCHDIR:
			if (g2m_guard(&p, act->action.fchdir_action.fd)) {
				err = errno;
				goto fail;
			}
			if (syscall(SYS_fchdir,
				    act->action.fchdir_action.fd) != 0) {
				err = errno;
				goto fail;
			}
			break;
		case G2M_SPAWN_CLOSEFROM:
			if (g2m_closefrom(act->action.closefrom_action.from,
					  p) != 0) {
				err = errno ? errno : ENOTSUP;
				goto fail;
			}
			break;
		case G2M_SPAWN_TCSETPGRP: {
			int fd = act->action.setpgrp_action.fd;
			pid_t pg;

			if (g2m_guard(&p, fd)) {
				err = errno;
				goto fail;
			}
			pg = ((flags & POSIX_SPAWN_SETPGROUP) &&
			      a->attr.__pgrp != 0)
			     ? a->attr.__pgrp
			     : (pid_t)syscall(SYS_getpgid, 0);
			if (syscall(SYS_ioctl, fd, TIOCSPGRP, &pg) != 0) {
				err = errno;
				goto fail;
			}
			break;
		}
		default:
			err = ENOTSUP;
			goto fail;
		}
	}

	pthread_sigmask(SIG_SETMASK,
			(flags & POSIX_SPAWN_SETSIGMASK)
			? &a->attr.__mask : &a->oldmask, 0);

	syscall(SYS_fcntl, p, F_SETFD, FD_CLOEXEC);

	/* Last thing before exec: see G2M_SPAWN_EXEC_SENTINEL. */
	{
		unsigned char sentinel = G2M_SPAWN_EXEC_SENTINEL;
		ssize_t wn;

		do {
			wn = syscall(SYS_write, p, &sentinel, 1);
		} while (wn < 0 && errno == EINTR);
		if (wn != 1) {
			err = errno ? errno : EIO;
			goto fail;
		}
	}

	if (a->use_path)
		g2m_execvpe_mode(a->path, a->argv, a->envp, a->raw_exec);
	else
		g2m_do_exec(a->raw_exec, a->path, a->argv, a->envp);
	err = errno;

fail:
	if (!err)
		err = ECHILD;
	while (syscall(SYS_write, p, &err, sizeof err) < 0 && errno == EINTR)
		;
	_exit(127);
}

/*
 * Read the child handshake from the exec-error pipe.  Returns 1 when the
 * child reached exec (EOF right after the sentinel), 0 when it reported
 * an errno in *ERR, and -1 when it died without completing the protocol.
 */
static int g2m_read_exec_status(int fd, int *err)
{
	unsigned char buf[1 + sizeof(int)];
	size_t got = 0;
	ssize_t n;

	for (;;) {
		n = read(fd, buf + got, sizeof buf - got);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		got += (size_t)n;
		if (got == sizeof buf)
			break;
	}
	if (got == 1 && buf[0] == G2M_SPAWN_EXEC_SENTINEL)
		return 1;
	if (got == sizeof buf && buf[0] == G2M_SPAWN_EXEC_SENTINEL) {
		memcpy(err, buf + 1, sizeof *err);
		return 0;
	}
	/* An action failed before the child reached the sentinel. */
	if (got == sizeof(int)) {
		memcpy(err, buf, sizeof *err);
		return 0;
	}
	return -1;
}

static int g2m_fork_spawn(pid_t *pid, const char *path, const g2m_fa *fa,
			  const posix_spawnattr_t *attr, char *const argv[],
			  char *const envp[], int use_path)
{
	sigset_t all, oldmask;
	int p[2];
	int r, err;
	pid_t child;

	if (pipe2(p, O_CLOEXEC) != 0)
		return errno;
	sigfillset(&all);
	r = pthread_sigmask(SIG_BLOCK, &all, &oldmask);
	if (r) {
		close(p[0]);
		close(p[1]);
		return r;
	}
	child = fork();
	if (child == 0) {
		struct g2m_fork_args args;

		memset(&args, 0, sizeof args);
		args.path = path;
		args.argv = argv;
		args.envp = envp;
		args.actions = fa ? fa->actions : NULL;
		args.nactions = fa ? fa->used : 0;
		if (attr)
			args.attr = *attr;
		args.oldmask = oldmask;
		args.errfd = p[1];
		args.readfd = p[0];
		args.use_path = use_path;
		g2m_fork_child(&args);
	}
	err = errno;
	pthread_sigmask(SIG_SETMASK, &oldmask, 0);
	if (child < 0) {
		close(p[0]);
		close(p[1]);
		return err;
	}
	close(p[1]);
	r = g2m_read_exec_status(p[0], &err);
	close(p[0]);
	if (r > 0) {
		if (pid)
			*pid = child;
		return 0;
	}
	/*
	 * The child is ours and did not exec: reap it.  It may have died
	 * before writing anything (r < 0), in which case there is no errno
	 * to report; ECHILD is the same "unknown child failure" the child
	 * itself uses.  On r == 0 the errno came from the child.
	 */
	{
		int status;

		while (waitpid(child, &status, 0) < 0 && errno == EINTR)
			;
	}
	return r < 0 ? ECHILD : err;
}

static int g2m_validate_attr(const posix_spawnattr_t *attr)
{
	if (!attr)
		return 0;
	if ((uintptr_t)attr & (sizeof(void *) - 1))
		return EINVAL;
	if (((const unsigned short *)(const void *)attr)[0] &
	    G2M_SPAWN_SETCGROUP)
		return ENOTSUP;
	return 0;
}

/*
 * Scheduling attribute accessors.  musl returns ENOSYS from all four, while
 * glibc stores them in the attribute and posix_spawn applies them when the
 * matching POSIX_SPAWN_SETSCHED* flag is set.  The glibc and musl attribute
 * layouts coincide (__sp.sched_priority/__policy here are musl's
 * __prio/__pol at the same offsets), so the stored values are seen by both
 * spawn paths.
 */
G2M_EXPORT int posix_spawnattr_getschedparam(const posix_spawnattr_t *attr,
					    struct sched_param *schedparam)
{
	int prio = attr->__prio;

	/* The caller's object is glibc's struct sched_param (one int, 4-byte
	 * aligned).  musl's type also carries a time_t, so it requires
	 * 8-byte alignment; copying the single ABI field avoids both the
	 * misaligned access and the type mismatch. */
	memcpy(schedparam, &prio, sizeof prio);
	return 0;
}

G2M_EXPORT int posix_spawnattr_setschedparam(posix_spawnattr_t *attr,
					    const struct sched_param *schedparam)
{
	int prio;

	memcpy(&prio, schedparam, sizeof prio);
	attr->__prio = prio;
	return 0;
}

G2M_EXPORT int posix_spawnattr_getschedpolicy(const posix_spawnattr_t *attr,
					     int *schedpolicy)
{
	*schedpolicy = attr->__pol;
	return 0;
}

G2M_EXPORT int posix_spawnattr_setschedpolicy(posix_spawnattr_t *attr,
					     int schedpolicy)
{
	if (schedpolicy != SCHED_OTHER && schedpolicy != SCHED_FIFO &&
	    schedpolicy != SCHED_RR)
		return EINVAL;
	attr->__pol = schedpolicy;
	return 0;
}

/*
 * pidfd_spawn[p] must obtain the pidfd from the child's creation, not by
 * opening the child's pid afterwards: by then the child may have exited
 * and the pid may already belong to an unrelated process.  CLONE_PIDFD is
 * therefore handed to the real musl clone(2) wrapper, which - unlike the
 * raw syscall - performs musl's post-fork bookkeeping when CLONE_VM is
 * absent.  The child runs the same g2m_fork_child executor on a private,
 * separately mapped stack and reports exec failures through the same pipe
 * as the fork-based posix_spawn path.
 */

typedef int (*g2m_clone_fn)(int (*)(void *), void *, int, void *, ...);

#define G2M_PIDFD_STACK (256 * 1024)

/*
 * waitid(P_PIDFD) appeared in Linux 5.4, after CLONE_PIDFD (5.2), and is
 * what makes a returned pidfd usable.  INT_MAX is a valid shape of
 * descriptor number that the kernel never allocates, so EBADF means the
 * id type is understood.  This runs before any child is created; there is
 * no fallback to opening a pidfd after a plain spawn.
 */
static int g2m_pidfd_waitable(void)
{
	siginfo_t si;
	int r;

	do {
		r = waitid(P_PIDFD, (id_t)INT_MAX, &si, WEXITED | WNOHANG);
	} while (r < 0 && errno == EINTR);
	return r < 0 && errno == EBADF;
}

static int g2m_pidfd_child(void *arg)
{
	g2m_fork_child(arg);
	return 127;
}

/* Reap a failed child by its pidfd.  ECHILD means a SIGCHLD handler or
 * SA_NOCLDWAIT already collected it; never fall back to a numeric pid. */
static void g2m_reap_pidfd(int pidfd)
{
	siginfo_t si;
	int r;

	if (pidfd < 0)
		return;
	do {
		r = waitid(P_PIDFD, (id_t)pidfd, &si, WEXITED);
	} while (r < 0 && errno == EINTR);
}

static int g2m_spawn_pidfd(int *pidfd_out, const char *path,
			   const posix_spawn_file_actions_t *fa,
			   const posix_spawnattr_t *attr, char *const argv[],
			   char *const envp[], int use_path)
{
	const g2m_fa *f = fa ? g2m_fa_cof(fa) : NULL;
	struct g2m_fork_args args;
	sigset_t all, oldmask;
	g2m_clone_fn clone_fn;
	void *stack = MAP_FAILED;
	size_t total = 0;
	long page;
	int p[2] = { -1, -1 };
	int pidfd = -1;
	int r, err = 0;
	int oldstate;
	int h;

	if (!path || !argv)
		return EINVAL;
	r = g2m_validate_attr(attr);
	if (r)
		return r;
	if (f) {
		r = g2m_fa_check(f);
		if (r)
			return r;
		r = g2m_fa_check_actions(f, NULL);
		if (r)
			return r;
	}

	if (!g2m_pidfd_waitable())
		return ENOSYS;

	/*
	 * Own every resource acquired below until it is handed off or
	 * cleaned up.  Cancellation is disabled first: an asynchronous
	 * cancellation after this point could otherwise leak the stack,
	 * the pipe or the pidfd.
	 */
	r = pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &oldstate);
	if (r)
		return r;

	clone_fn = (g2m_clone_fn)dlsym(RTLD_NEXT, "clone");
	if (!clone_fn) {
		r = ENOSYS;
		goto out;
	}

	page = sysconf(_SC_PAGESIZE);
	if (page <= 0)
		page = 4096;
	total = G2M_PIDFD_STACK + (size_t)page;
	stack = mmap(NULL, total, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (stack == MAP_FAILED) {
		r = errno;
		goto out;
	}
	/* One guard page below the stack, like a thread stack. */
	if (mprotect(stack, (size_t)page, PROT_NONE) != 0) {
		r = errno;
		goto out;
	}
	if (pipe2(p, O_CLOEXEC) != 0) {
		r = errno;
		goto out;
	}

	memset(&args, 0, sizeof args);
	args.path = path;
	args.argv = argv;
	args.envp = envp;
	args.actions = f ? f->actions : NULL;
	args.nactions = f ? f->used : 0;
	if (attr)
		args.attr = *attr;
	args.errfd = p[1];
	args.readfd = p[0];
	args.use_path = use_path;
	args.raw_exec = 1;

	sigfillset(&all);
	r = pthread_sigmask(SIG_BLOCK, &all, &oldmask);
	if (r)
		goto out;
	args.oldmask = oldmask;
	r = clone_fn(g2m_pidfd_child, (char *)stack + total,
		     SIGCHLD | CLONE_PIDFD, &args, &pidfd);
	err = errno;
	pthread_sigmask(SIG_SETMASK, &oldmask, 0);

	/*
	 * Without CLONE_VM the child has its own address space, so the
	 * parent's stack mapping and pipe ends are independent of it.
	 */
	munmap(stack, total);
	stack = MAP_FAILED;
	if (r < 0) {
		r = err;
		goto out;
	}
	close(p[1]);
	p[1] = -1;
	h = g2m_read_exec_status(p[0], &err);
	close(p[0]);
	p[0] = -1;

	if (h == 0) {
		g2m_reap_pidfd(pidfd);
		r = err;
		goto out;
	}
	if (h < 0) {
		/* The child died before exec: collect it rather than hand
		 * the caller a pidfd to a zombie. */
		g2m_reap_pidfd(pidfd);
		r = ECHILD;
		goto out;
	}
	if (pidfd < 0) {
		/*
		 * clone() did not forward CLONE_PIDFD.  musl 1.2.5 and
		 * 1.2.6 both do; this guards against a libc that strips
		 * it.  The child has already exec'd, so there is nothing
		 * safe to collect: report the missing facility rather
		 * than invent a descriptor or touch a numeric pid.
		 */
		r = ENOSYS;
		goto out;
	}
	if (pidfd_out) {
		*pidfd_out = pidfd;
		pidfd = -1;	/* ownership handed to the caller */
	}
	r = 0;
out:
	if (p[0] >= 0)
		close(p[0]);
	if (p[1] >= 0)
		close(p[1]);
	if (pidfd >= 0)
		close(pidfd);
	if (stack != MAP_FAILED)
		munmap(stack, total);
	pthread_setcancelstate(oldstate, NULL);
	return r;
}

G2M_EXPORT int pidfd_spawn(int *pidfd, const char *path,
			   const posix_spawn_file_actions_t *file_actions,
			   const posix_spawnattr_t *attrp, char *const argv[],
			   char *const envp[])
{
	return g2m_spawn_pidfd(pidfd, path, file_actions, attrp, argv, envp, 0);
}

G2M_EXPORT int pidfd_spawnp(int *pidfd, const char *file,
			    const posix_spawn_file_actions_t *file_actions,
			    const posix_spawnattr_t *attrp,
			    char *const argv[], char *const envp[])
{
	return g2m_spawn_pidfd(pidfd, file, file_actions, attrp, argv, envp, 1);
}


static int g2m_replay(const g2m_fa *fa, posix_spawn_file_actions_t *out)
{
	g2m_fa_init_fn init;
	g2m_fa_destroy_fn destroy;
	int i, r;

	init = (g2m_fa_init_fn)g2m_next_sym(&g2m_sym_fa_init,
					   "posix_spawn_file_actions_init");
	destroy = (g2m_fa_destroy_fn)
		g2m_next_sym(&g2m_sym_fa_destroy,
			     "posix_spawn_file_actions_destroy");
	if (!init || !destroy)
		return ENOSYS;
	r = init(out);
	if (r)
		return r;
	for (i = 0; i < fa->used; i++) {
		const struct g2m_spawn_action *a = &fa->actions[i];

		switch (a->tag) {
		case G2M_SPAWN_CLOSE: {
			g2m_addclose_fn f = (g2m_addclose_fn)
				g2m_next_sym(&g2m_sym_addclose,
					     "posix_spawn_file_actions_addclose");

			r = f ? f(out, a->action.close_action.fd) : ENOSYS;
			break;
		}
		case G2M_SPAWN_DUP2: {
			g2m_adddup2_fn f = (g2m_adddup2_fn)
				g2m_next_sym(&g2m_sym_adddup2,
					     "posix_spawn_file_actions_adddup2");

			r = f ? f(out, a->action.dup2_action.fd,
				  a->action.dup2_action.newfd) : ENOSYS;
			break;
		}
		case G2M_SPAWN_OPEN: {
			g2m_addopen_fn f = (g2m_addopen_fn)
				g2m_next_sym(&g2m_sym_addopen,
					     "posix_spawn_file_actions_addopen");

			r = f ? f(out, a->action.open_action.fd,
				  a->action.open_action.path,
				  a->action.open_action.oflag,
				  a->action.open_action.mode) : ENOSYS;
			break;
		}
		case G2M_SPAWN_CHDIR: {
			g2m_addchdir_fn f = (g2m_addchdir_fn)
				g2m_next_sym(&g2m_sym_addchdir,
					     "posix_spawn_file_actions_addchdir_np");

			r = f ? f(out, a->action.chdir_action.path) : ENOSYS;
			break;
		}
		case G2M_SPAWN_FCHDIR: {
			g2m_addfchdir_fn f = (g2m_addfchdir_fn)
				g2m_next_sym(&g2m_sym_addfchdir,
					     "posix_spawn_file_actions_addfchdir_np");

			r = f ? f(out, a->action.fchdir_action.fd) : ENOSYS;
			break;
		}
		default:
			r = ENOTSUP;
			break;
		}
		if (r) {
			destroy(out);
			return r;
		}
	}
	return 0;
}

static int g2m_spawn(pid_t *pid, const char *path,
		     const posix_spawn_file_actions_t *fa,
		     const posix_spawnattr_t *attr, char *const argv[],
		     char *const envp[], int use_path)
{
	const g2m_fa *f = fa ? g2m_fa_cof(fa) : NULL;
	posix_spawn_file_actions_t temp;
	posix_spawn_file_actions_t *tfa = NULL;
	posix_spawnattr_t copy;
	const posix_spawnattr_t *ap = attr;
	g2m_spawn_fn spawn;
	int slow = 0;
	int r;

	if (!path || !argv)
		return EINVAL;
	r = g2m_validate_attr(attr);
	if (r)
		return r;
	if (f) {
		r = g2m_fa_check(f);
		if (r)
			return r;
		r = g2m_fa_check_actions(f, &slow);
		if (r)
			return r;
	}
	if (slow)
		return g2m_fork_spawn(pid, path, f, attr, argv, envp,
				      use_path);
	if (f && f->used > 0) {
		r = g2m_replay(f, &temp);
		if (r)
			return r;
		tfa = &temp;
	}
	if (use_path) {
		if (attr)
			copy = *attr;
		else
			memset(&copy, 0, sizeof copy);
		copy.__fn = (void *)g2m_execvpe;
		ap = &copy;
	}
	spawn = (g2m_spawn_fn)g2m_next_sym(&g2m_sym_spawn, "posix_spawn");
	if (!spawn) {
		if (tfa)
			((g2m_fa_destroy_fn)
			 g2m_next_sym(&g2m_sym_fa_destroy,
				      "posix_spawn_file_actions_destroy"))(tfa);
		return ENOSYS;
	}
	r = spawn(pid, path, tfa, ap, argv, envp);
	if (tfa)
		((g2m_fa_destroy_fn)
		 g2m_next_sym(&g2m_sym_fa_destroy,
			      "posix_spawn_file_actions_destroy"))(tfa);
	return r;
}

G2M_EXPORT int posix_spawn(pid_t *restrict pid, const char *restrict path,
			   const posix_spawn_file_actions_t *restrict fa,
			   const posix_spawnattr_t *restrict attr,
			   char *const argv[restrict],
			   char *const envp[restrict])
{
	return g2m_spawn(pid, path, fa, attr, argv, envp, 0);
}

G2M_EXPORT int posix_spawnp(pid_t *restrict pid, const char *restrict file,
			    const posix_spawn_file_actions_t *restrict fa,
			    const posix_spawnattr_t *restrict attr,
			    char *const argv[restrict],
			    char *const envp[restrict])
{
	return g2m_spawn(pid, file, fa, attr, argv, envp, 1);
}
