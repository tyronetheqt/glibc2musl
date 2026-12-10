/*
 * Large-file (*64) ABI aliases.
 *
 * glibc binaries built with _FILE_OFFSET_BITS=64 reference open64, stat64,
 * pread64, fopen64, ... .  musl has 64-bit off_t natively but does not
 * export the *64 names, so every one of them has to exist here.
 *
 * On LP64 systems the glibc *64 types are layout-identical to musl's
 * regular types, so the aliases are direct casts.  On 32-bit systems the
 * struct layouts differ; those entry points are provided but return
 * ENOSYS until per-architecture converters exist.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <aio.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <glob.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>
#include <wchar.h>

typedef long long g2m_off64_t;

#if defined(__LP64__) || defined(_LP64)
#define G2M_LP64 1
#else
#define G2M_LP64 0
#endif

#define NEEDS_OPEN_MODE(flags) (((flags) & O_CREAT) || ((flags) & O_TMPFILE) == O_TMPFILE)

/* Defined in fortify.c; glibc's fortify wrappers call it before aborting. */
G2M_EXPORT void __fortify_fail(const char *msg);

/* ---- file descriptors ------------------------------------------------ */

G2M_EXPORT int open64(const char *path, int flags, ...)
{
	mode_t mode = 0;
	if (NEEDS_OPEN_MODE(flags)) {
		va_list ap;
		va_start(ap, flags);
		mode = va_arg(ap, mode_t);
		va_end(ap);
	}
	return open(path, flags, mode);
}

G2M_EXPORT int openat64(int dirfd, const char *path, int flags, ...)
{
	mode_t mode = 0;
	if (NEEDS_OPEN_MODE(flags)) {
		va_list ap;
		va_start(ap, flags);
		mode = va_arg(ap, mode_t);
		va_end(ap);
	}
	return openat(dirfd, path, flags, mode);
}

G2M_EXPORT int __open64(const char *path, int flags, ...)
{
	mode_t mode = 0;
	if (NEEDS_OPEN_MODE(flags)) {
		va_list ap;
		va_start(ap, flags);
		mode = va_arg(ap, mode_t);
		va_end(ap);
	}
	return open(path, flags, mode);
}

/*
 * Fortified two-argument open entry points.  The compiler redirects a
 * call with a non-constant flags word and no mode here; glibc's versions
 * abort when the flags still require a mode instead of creating the file
 * with an indeterminate one.  Keep the same messages and behaviour.
 */
G2M_EXPORT int __open_2(const char *path, int flags)
{
	if (NEEDS_OPEN_MODE(flags))
		__fortify_fail("invalid open call: O_CREAT or O_TMPFILE without mode");
	return open(path, flags, 0);
}

G2M_EXPORT int __open64_2(const char *path, int flags)
{
	if (NEEDS_OPEN_MODE(flags))
		__fortify_fail("invalid open64 call: O_CREAT or O_TMPFILE without mode");
	return open(path, flags, 0);
}

G2M_EXPORT int __openat_2(int dirfd, const char *path, int flags)
{
	if (NEEDS_OPEN_MODE(flags))
		__fortify_fail("invalid openat call: O_CREAT or O_TMPFILE without mode");
	return openat(dirfd, path, flags, 0);
}

G2M_EXPORT int __openat64_2(int dirfd, const char *path, int flags)
{
	if (NEEDS_OPEN_MODE(flags))
		__fortify_fail("invalid openat64 call: O_CREAT or O_TMPFILE without mode");
	return openat(dirfd, path, flags, 0);
}

G2M_EXPORT int creat64(const char *path, mode_t mode)
{
	return creat(path, mode);
}

/*
 * Commands whose third fcntl argument is absent.  musl's fcntl consumes one
 * variadic argument unconditionally, so forward an explicit zero for these
 * rather than calling it with only two arguments (which would leave it
 * reading an indeterminate register).
 */
static int g2m_fcntl_has_arg(int cmd)
{
	switch (cmd) {
	case F_GETFD:
	case F_GETFL:
	case F_GETOWN:
	case F_GETSIG:
	case F_GETLEASE:
	case F_GETPIPE_SZ:
	case F_GET_SEALS:
	case F_CANCELLK:
		return 0;
	default:
		return 1;
	}
}

/*
 * Forward one fcntl call.  Integer and pointer arguments share the same
 * full-width argument slot, and musl's fcntl reads that slot as unsigned
 * long, casting it to a pointer only for the pointer commands (F_GETLK,
 * F_SETLK, F_SETLKW, F_*OWN_EX, F_OFD_*, the RW-hint commands, ...).
 * Fetching the slot as unsigned long preserves both kinds: narrowing it to
 * int would truncate pointer arguments, while fetching it as a pointer
 * would misrepresent integer arguments and the encoding of negative
 * F_SETOWN process-group ids.
 */
static int g2m_fcntl_forward(int fd, int cmd, va_list ap)
{
	unsigned long arg = 0;

	if (g2m_fcntl_has_arg(cmd))
		arg = va_arg(ap, unsigned long);
	return fcntl(fd, cmd, arg);
}

G2M_EXPORT int fcntl64(int fd, int cmd, ...)
{
	va_list ap;
	int ret;

	va_start(ap, cmd);
	ret = g2m_fcntl_forward(fd, cmd, ap);
	va_end(ap);
	return ret;
}

G2M_EXPORT int __libc_fcntl64(int fd, int cmd, ...)
{
	va_list ap;
	int ret;

	va_start(ap, cmd);
	ret = g2m_fcntl_forward(fd, cmd, ap);
	va_end(ap);
	return ret;
}

G2M_EXPORT g2m_off64_t lseek64(int fd, g2m_off64_t offset, int whence)
{
	return lseek(fd, (off_t)offset, whence);
}

G2M_EXPORT ssize_t pread64(int fd, void *buf, size_t n, g2m_off64_t off)
{
	return pread(fd, buf, n, (off_t)off);
}

G2M_EXPORT ssize_t pwrite64(int fd, const void *buf, size_t n, g2m_off64_t off)
{
	return pwrite(fd, buf, n, (off_t)off);
}

G2M_EXPORT ssize_t __pread64(int fd, void *buf, size_t n, g2m_off64_t off)
{
	return pread(fd, buf, n, (off_t)off);
}

G2M_EXPORT ssize_t __pwrite64(int fd, const void *buf, size_t n, g2m_off64_t off)
{
	return pwrite(fd, buf, n, (off_t)off);
}

G2M_EXPORT ssize_t preadv64(int fd, const struct iovec *iov, int cnt, g2m_off64_t off)
{
	return preadv(fd, iov, cnt, (off_t)off);
}

G2M_EXPORT ssize_t pwritev64(int fd, const struct iovec *iov, int cnt, g2m_off64_t off)
{
	return pwritev(fd, iov, cnt, (off_t)off);
}

/*
 * POSIX AIO *64 aliases.  On x86-64 glibc's struct aiocb64 and musl's struct
 * aiocb are both 168 bytes, and every public member (including aio_offset,
 * which glibc only widens under _FILE_OFFSET_BITS=64) lives at the same
 * offset.  The remaining members are implementation-private on both sides,
 * so handing the caller's control block straight to musl is ABI-safe.
 */
_Static_assert(sizeof(struct aiocb) == 168,
	       "musl aiocb must match the glibc x86-64 aiocb64 size");
_Static_assert(offsetof(struct aiocb, aio_offset) == 128,
	       "musl aiocb aio_offset must match glibc x86-64 aiocb64");

G2M_EXPORT int aio_read64(void *cb) { return aio_read((struct aiocb *)cb); }
G2M_EXPORT int aio_write64(void *cb) { return aio_write((struct aiocb *)cb); }
G2M_EXPORT int aio_error64(const void *cb) { return aio_error((const struct aiocb *)cb); }
G2M_EXPORT ssize_t aio_return64(void *cb) { return aio_return((struct aiocb *)cb); }
G2M_EXPORT int aio_cancel64(int fd, void *cb) { return aio_cancel(fd, (struct aiocb *)cb); }
G2M_EXPORT int aio_fsync64(int op, void *cb) { return aio_fsync(op, (struct aiocb *)cb); }

G2M_EXPORT int aio_suspend64(const void *const list[], int nent,
			    const struct timespec *timeout)
{
	return aio_suspend((const struct aiocb *const *)list, nent, timeout);
}

G2M_EXPORT int lio_listio64(int mode, void *const list[], int nent,
			   struct sigevent *sig)
{
	return lio_listio(mode, (struct aiocb *const *)list, nent, sig);
}

G2M_EXPORT int truncate64(const char *path, g2m_off64_t len)
{
	return truncate(path, (off_t)len);
}

G2M_EXPORT int ftruncate64(int fd, g2m_off64_t len)
{
	return ftruncate(fd, (off_t)len);
}

G2M_EXPORT int lockf64(int fd, int cmd, g2m_off64_t len)
{
	return lockf(fd, cmd, (off_t)len);
}

G2M_EXPORT int posix_fallocate64(int fd, g2m_off64_t off, g2m_off64_t len)
{
	return posix_fallocate(fd, (off_t)off, (off_t)len);
}

G2M_EXPORT int posix_fadvise64(int fd, g2m_off64_t off, g2m_off64_t len, int advice)
{
	return posix_fadvise(fd, (off_t)off, (off_t)len, advice);
}

G2M_EXPORT int fallocate64(int fd, int mode, g2m_off64_t off, g2m_off64_t len)
{
	return fallocate(fd, mode, (off_t)off, (off_t)len);
}

G2M_EXPORT ssize_t sendfile64(int out, int in, g2m_off64_t *offset, size_t count)
{
	off_t o;
	ssize_t r;
	if (offset) o = (off_t)*offset;
	r = sendfile(out, in, offset ? &o : NULL, count);
	if (offset && r >= 0) *offset = o;
	return r;
}

G2M_EXPORT void *mmap64(void *addr, size_t len, int prot, int flags, int fd, g2m_off64_t off)
{
	return mmap(addr, len, prot, flags, fd, (off_t)off);
}

/* ---- stat family ---------------------------------------------------- */

/*
 * glibc's compatibility xstat entry points take a version tag describing the
 * layout of the caller's struct stat.  x86-64 only ever used the Linux
 * layout: sysdeps/unix/sysv/linux/x86/xstatver.h defines _STAT_VER_KERNEL 0,
 * _STAT_VER_LINUX 1 and _STAT_VER as _STAT_VER_LINUX.  A caller passing
 * anything else gets EINVAL, exactly as glibc's xstat64.c does.
 */
#define G2M_STAT_VER 1

static int g2m_stat_ver_ok(int ver)
{
	if (ver == G2M_STAT_VER)
		return 1;
	errno = EINVAL;
	return 0;
}

G2M_EXPORT int stat64(const char *path, void *buf)
{
#if G2M_LP64
	return stat(path, (struct stat *)buf);
#else
	(void)path; (void)buf; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int fstat64(int fd, void *buf)
{
#if G2M_LP64
	return fstat(fd, (struct stat *)buf);
#else
	(void)fd; (void)buf; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int __fstat64(int fd, void *buf)
{
#if G2M_LP64
	return fstat(fd, (struct stat *)buf);
#else
	(void)fd; (void)buf; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int lstat64(const char *path, void *buf)
{
#if G2M_LP64
	return lstat(path, (struct stat *)buf);
#else
	(void)path; (void)buf; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int fstatat64(int dirfd, const char *path, void *buf, int flags)
{
#if G2M_LP64
	return fstatat(dirfd, path, (struct stat *)buf, flags);
#else
	(void)dirfd; (void)path; (void)buf; (void)flags; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int __xstat64(int ver, const char *path, void *buf)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
#if G2M_LP64
	return stat(path, (struct stat *)buf);
#else
	(void)path; (void)buf; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int __fxstat64(int ver, int fd, void *buf)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
#if G2M_LP64
	return fstat(fd, (struct stat *)buf);
#else
	(void)fd; (void)buf; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int __lxstat64(int ver, const char *path, void *buf)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
#if G2M_LP64
	return lstat(path, (struct stat *)buf);
#else
	(void)path; (void)buf; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int __fxstatat64(int ver, int dirfd, const char *path, void *buf, int flags)
{
	if (!g2m_stat_ver_ok(ver)) return -1;
#if G2M_LP64
	return fstatat(dirfd, path, (struct stat *)buf, flags);
#else
	(void)dirfd; (void)path; (void)buf; (void)flags; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int statfs64(const char *path, void *buf)
{
#if G2M_LP64
	return statfs(path, (struct statfs *)buf);
#else
	(void)path; (void)buf; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int fstatfs64(int fd, void *buf)
{
#if G2M_LP64
	return fstatfs(fd, (struct statfs *)buf);
#else
	(void)fd; (void)buf; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int statvfs64(const char *path, void *buf)
{
#if G2M_LP64
	return statvfs(path, (struct statvfs *)buf);
#else
	(void)path; (void)buf; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int fstatvfs64(int fd, void *buf)
{
#if G2M_LP64
	return fstatvfs(fd, (struct statvfs *)buf);
#else
	(void)fd; (void)buf; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int getrlimit64(int resource, void *rlim)
{
#if G2M_LP64
	return getrlimit(resource, (struct rlimit *)rlim);
#else
	(void)resource; (void)rlim; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int setrlimit64(int resource, const void *rlim)
{
#if G2M_LP64
	return setrlimit(resource, (const struct rlimit *)rlim);
#else
	(void)resource; (void)rlim; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int g2m_prlimit64(pid_t pid, int resource, const void *newlim, void *oldlim)
	__asm__("prlimit64");

G2M_EXPORT int g2m_prlimit64(pid_t pid, int resource, const void *newlim, void *oldlim)
{
#if G2M_LP64
	return prlimit(pid, resource, (const struct rlimit *)newlim, (struct rlimit *)oldlim);
#else
	(void)pid; (void)resource; (void)newlim; (void)oldlim; errno = ENOSYS; return -1;
#endif
}

/* ---- stdio ---------------------------------------------------------- */

G2M_EXPORT FILE *fopen64(const char *path, const char *mode) { return fopen(path, mode); }
G2M_EXPORT FILE *freopen64(const char *path, const char *mode, FILE *f) { return freopen(path, mode, f); }
G2M_EXPORT FILE *tmpfile64(void) { return tmpfile(); }

G2M_EXPORT int fseeko64(FILE *f, g2m_off64_t off, int whence)
{
	return fseeko(f, (off_t)off, whence);
}

G2M_EXPORT g2m_off64_t ftello64(FILE *f)
{
	return (g2m_off64_t)ftello(f);
}

G2M_EXPORT int __fseeko64(FILE *f, g2m_off64_t off, int whence)
{
	return fseeko(f, (off_t)off, whence);
}

G2M_EXPORT g2m_off64_t __ftello64(FILE *f)
{
	return (g2m_off64_t)ftello(f);
}

/*
 * glibc's fpos64_t is 16 bytes on x86-64 (off64_t plus mbstate_t).  musl's
 * fpos_t must fit in it: fgetpos64 zero-fills the remainder and fsetpos64
 * reads exactly sizeof (fpos_t) back.
 */
#define G2M_FPOS64_SIZE 16
_Static_assert(sizeof(fpos_t) <= G2M_FPOS64_SIZE,
	       "musl fpos_t does not fit glibc's fpos64_t");

G2M_EXPORT int fgetpos64(FILE *f, void *pos)
{
	fpos_t p;
	int r = fgetpos(f, &p);
	if (!r && pos) {
		memset(pos, 0, G2M_FPOS64_SIZE);
		memcpy(pos, &p, sizeof p);
	}
	return r;
}

G2M_EXPORT int fsetpos64(FILE *f, const void *pos)
{
	fpos_t p;
	if (!pos) { errno = EINVAL; return -1; }
	memcpy(&p, pos, sizeof p);
	return fsetpos(f, &p);
}

G2M_EXPORT int _IO_fgetpos64(FILE *f, void *pos) { return fgetpos64(f, pos); }
G2M_EXPORT int _IO_fsetpos64(FILE *f, const void *pos) { return fsetpos64(f, pos); }

/* ---- directory traversal -------------------------------------------- */

G2M_EXPORT void *readdir64(DIR *d)
{
	return (void *)readdir(d);
}

/*
 * glibc's struct dirent64 is the same as its struct dirent on x86-64: ino_t
 * and off_t are already 64-bit.  musl's struct dirent uses the same field
 * order and offsets (its d_name is a flexible array member), so the caller's
 * dirent64 buffer is valid for readdir_r.
 */
_Static_assert(offsetof(struct dirent, d_ino) == 0, "dirent d_ino layout");
_Static_assert(offsetof(struct dirent, d_off) == 8, "dirent d_off layout");
_Static_assert(offsetof(struct dirent, d_reclen) == 16, "dirent d_reclen layout");
_Static_assert(offsetof(struct dirent, d_type) == 18, "dirent d_type layout");
_Static_assert(offsetof(struct dirent, d_name) == 19, "dirent d_name layout");

G2M_EXPORT int readdir64_r(DIR *d, void *entry, void **result)
{
	return readdir_r(d, (struct dirent *)entry, (struct dirent **)result);
}

static int g2m_scandir_dir(DIR *d, void ***namelist,
			  int (*filter)(const void *),
			  int (*compar)(const void **, const void **))
{
	size_t cap = 32, n = 0;
	void **list = malloc(cap * sizeof *list);
	struct dirent *e;

	if (!list) return -1;
	while ((e = readdir(d))) {
		size_t namelen, sz;
		void *copy;
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
		namelen = strlen(e->d_name) + 1;
		if (__builtin_add_overflow(sizeof(struct dirent) - sizeof(e->d_name),
					  namelen, &sz))
			goto fail;
		copy = malloc(sz);
		if (!copy) goto fail;
		memcpy(copy, e, sz);
		if (filter && !filter(copy)) { free(copy); continue; }
		if (n == cap) {
			void **nl;
			if (cap > SIZE_MAX / 2 / sizeof *list) {
				free(copy);
				goto fail;
			}
			cap *= 2;
			nl = realloc(list, cap * sizeof *list);
			if (!nl) { free(copy); goto fail; }
			list = nl;
		}
		list[n++] = copy;
	}
	if (compar)
		qsort(list, n, sizeof *list,
		      (int (*)(const void *, const void *))compar);
	*namelist = list;
	return (int)n;
fail:
	for (size_t i = 0; i < n; i++) free(list[i]);
	free(list);
	return -1;
}

G2M_EXPORT int scandir64(const char *path, void ***namelist,
			 int (*filter)(const void *),
			 int (*compar)(const void **, const void **))
{
	DIR *d;
	int r;
	if (!path) { errno = EFAULT; return -1; }
	d = opendir(path);
	if (!d) return -1;
	r = g2m_scandir_dir(d, namelist, filter, compar);
	closedir(d);
	return r;
}

G2M_EXPORT int scandirat64(int dirfd, const char *path, void ***namelist,
			   int (*filter)(const void *),
			   int (*compar)(const void **, const void **))
{
	DIR *d;
	int r;
	if (!path || path[0] == '/' || dirfd == AT_FDCWD)
		return scandir64(path, namelist, filter, compar);
	int fd = openat(dirfd, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) return -1;
	d = fdopendir(fd);
	if (!d) {
		int saved = errno;

		close(fd);
		errno = saved;
		return -1;
	}
	r = g2m_scandir_dir(d, namelist, filter, compar);
	closedir(d);
	return r;
}

G2M_EXPORT int scandirat(int dirfd, const char *path, struct dirent ***namelist,
			 int (*filter)(const struct dirent *),
			 int (*compar)(const struct dirent **, const struct dirent **))
{
	return scandirat64(dirfd, path, (void ***)namelist,
			   (int (*)(const void *))filter,
			   (int (*)(const void **, const void **))compar);
}

G2M_EXPORT int alphasort64(const void **a, const void **b)
{
	return alphasort((const struct dirent **)a, (const struct dirent **)b);
}

G2M_EXPORT int versionsort64(const void **a, const void **b)
{
	return versionsort((const struct dirent **)a, (const struct dirent **)b);
}

G2M_EXPORT int glob64(const char *pattern, int flags,
		      int (*errfunc)(const char *, int), void *pglob)
{
	return glob(pattern, flags, errfunc, (glob_t *)pglob);
}

G2M_EXPORT void globfree64(void *pglob)
{
	globfree((glob_t *)pglob);
}

G2M_EXPORT int ftw64(const char *path, int (*fn)(const char *, const void *, int), int fd_limit)
{
#if G2M_LP64
	return ftw(path, (int (*)(const char *, const struct stat *, int))fn, fd_limit);
#else
	(void)path; (void)fn; (void)fd_limit; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int nftw64(const char *path, int (*fn)(const char *, const void *, int, void *),
		      int fd_limit, int flags)
{
#if G2M_LP64
	return nftw(path, (int (*)(const char *, const struct stat *, int, struct FTW *))fn,
		    fd_limit, flags);
#else
	(void)path; (void)fn; (void)fd_limit; (void)flags; errno = ENOSYS; return -1;
#endif
}

G2M_EXPORT int getdents64(unsigned int fd, void *dirp, unsigned int count)
{
	return (int)syscall(SYS_getdents64, fd, dirp, count);
}

G2M_EXPORT ssize_t getdirentries64(int fd, char *buf, size_t nbytes, g2m_off64_t *basep)
{
	ssize_t r = (ssize_t)syscall(SYS_getdents64, fd, buf, nbytes);
	if (r >= 0 && basep)
		*basep = (g2m_off64_t)lseek(fd, 0, SEEK_CUR);
	return r;
}

/* ---- mkstemp family ------------------------------------------------- */

G2M_EXPORT int mkstemp64(char *tmpl) { return mkstemp(tmpl); }
G2M_EXPORT int mkostemp64(char *tmpl, int flags) { return mkostemp(tmpl, flags); }
G2M_EXPORT int mkstemps64(char *tmpl, int suffixlen) { return mkstemps(tmpl, suffixlen); }
G2M_EXPORT int mkostemps64(char *tmpl, int suffixlen, int flags)
{
	return mkostemps(tmpl, suffixlen, flags);
}

/* ---- _Float64 (C23) ------------------------------------------------- */

double g2m_strtof64(const char *s, char **end) __asm__("strtof64");
double g2m_strtof64(const char *s, char **end) { return strtod(s, end); }

double g2m_wcstof64(const wchar_t *s, wchar_t **end) __asm__("wcstof64");
double g2m_wcstof64(const wchar_t *s, wchar_t **end) { return wcstod(s, end); }

