/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * i386 glibc layout checks: the shim's mirrors are asserted against these
 * same numbers.  struct stat is 88 bytes (not the 104 of the generic
 * non-x86 definition) and stat64 is 96.
 */
#ifdef __i386__
_Static_assert(sizeof(struct stat) == 88, "glibc i386 struct stat");
_Static_assert(sizeof(struct stat64) == 96, "glibc i386 struct stat64");
_Static_assert(sizeof(fpos_t) == 12, "glibc i386 fpos_t");
_Static_assert(sizeof(fpos64_t) == 16, "glibc i386 fpos64_t");
_Static_assert(sizeof(struct dirent) == 268, "glibc i386 struct dirent");
_Static_assert(sizeof(struct dirent64) == 276, "glibc i386 struct dirent64");
_Static_assert(sizeof(struct statfs64) == 84, "glibc i386 statfs64");
_Static_assert(sizeof(struct statvfs64) == 96, "glibc i386 statvfs64");
_Static_assert(sizeof(struct rlimit) == 8, "glibc i386 rlimit");
_Static_assert(sizeof(struct rlimit64) == 16, "glibc i386 rlimit64");
#endif

/* <fcntl.h> declares these only when _FORTIFY_SOURCE is active. */
extern int __open_2(const char *, int);
extern int __open64_2(const char *, int);
extern int __openat_2(int, const char *, int);
extern int __openat64_2(int, const char *, int);

/*
 * The xstat compatibility entry points are no longer declared by glibc
 * 2.41 headers, but they remain exported (GLIBC_2.2.5/2.4).  The version
 * tag for the x86-64 Linux stat layout is 1.
 */
extern int __xstat64(int, const char *, struct stat64 *);
extern int __fxstat64(int, int, struct stat64 *);
extern int __lxstat64(int, const char *, struct stat64 *);
extern int __fxstatat64(int, int, const char *, struct stat64 *, int);
extern int __fstat64(int, struct stat64 *);

static int check_largefile(const char *path)
{
	const char *name = strrchr(path, '/') + 1;
	char buf[8];
	struct stat64 st;
	int fd;
	FILE *f;
	DIR *d;
	struct dirent64 *e;
	glob64_t g;
	int found = 0;

	fd = open64(path, O_TRUNC | O_RDWR);
	if (fd < 0) return 1;
	if (write(fd, "abcdef", 6) != 6) return 2;
	if (pread64(fd, buf, 3, 2) != 3 || memcmp(buf, "cde", 3)) return 3;
	if (pwrite64(fd, "XY", 2, 0) != 2) return 4;
	if (stat64(path, &st) != 0 || st.st_size != 6) return 5;
	if (fstat64(fd, &st) != 0) return 6;
	if (lseek64(fd, 0, SEEK_END) != 6) return 7;
	close(fd);

	f = fopen64(path, "r");
	if (!f) return 8;
	if (fseeko64(f, 1, SEEK_SET) != 0) return 9;
	if (fgetc(f) != 'Y') return 10;
	fclose(f);

	d = opendir("/tmp");
	if (!d) return 11;
	while ((e = readdir64(d))) {
		if (!strcmp(e->d_name, name)) found = 1;
	}
	closedir(d);
	if (!found) return 12;

	if (glob64(path, 0, NULL, &g) != 0) return 13;
	if (g.gl_pathc != 1) return 14;
	globfree64(&g);

	return 0;
}

/*
 * Exercise fcntl64 with the three argument shapes: no argument, an integer
 * argument, and a pointer argument.  All inputs are harmless and the same
 * calls succeed against glibc.
 */
static int check_fcntl(const char *path)
{
	struct f_owner_ex owner;
	struct flock fl;
	uint64_t hint, got;
	int fd, dupfd, p[2], mfd, size;

	fd = open64(path, O_RDWR);
	if (fd < 0) return 20;

	if (fcntl64(fd, F_GETFD) < 0) return 21;
	if (fcntl64(fd, F_SETFD, FD_CLOEXEC) < 0) return 22;
	if (!(fcntl64(fd, F_GETFD) & FD_CLOEXEC)) return 23;
	if (fcntl64(fd, F_SETFD, 0) < 0) return 24;
	if ((fcntl64(fd, F_GETFL) & O_ACCMODE) != O_RDWR) return 25;

	dupfd = fcntl64(fd, F_DUPFD, 100);
	if (dupfd < 100) return 26;
	close(dupfd);
	dupfd = fcntl64(fd, F_DUPFD_CLOEXEC, 110);
	if (dupfd < 110) return 27;
	if (!(fcntl64(dupfd, F_GETFD) & FD_CLOEXEC)) return 28;
	close(dupfd);

	if (fcntl64(fd, F_SETOWN, getpid()) < 0) return 29;
	if (fcntl64(fd, F_GETOWN) != getpid()) return 30;
	if (fcntl64(fd, F_SETSIG, SIGUSR1) < 0) return 31;
	if (fcntl64(fd, F_GETSIG) != SIGUSR1) return 32;
	if (fcntl64(fd, F_SETSIG, 0) < 0) return 33;
	if (fcntl64(fd, F_GETLEASE) != F_UNLCK) return 34;

	memset(&fl, 0, sizeof fl);
	fl.l_type = F_WRLCK;
	fl.l_whence = SEEK_SET;
	if (fcntl64(fd, F_SETLK, &fl) < 0) return 35;
	memset(&fl, 0, sizeof fl);
	fl.l_type = F_WRLCK;
	fl.l_whence = SEEK_SET;
	if (fcntl64(fd, F_GETLK, &fl) < 0) return 36;
	/* Locks held by this process are not reported by F_GETLK. */
	if (fl.l_type != F_UNLCK) return 37;
	fl.l_type = F_UNLCK;
	if (fcntl64(fd, F_SETLK, &fl) < 0) return 38;
	fl.l_type = F_WRLCK;
	if (fcntl64(fd, F_SETLKW, &fl) < 0) return 39;
	fl.l_type = F_UNLCK;
	if (fcntl64(fd, F_SETLKW, &fl) < 0) return 40;

	owner.type = F_OWNER_PID;
	owner.pid = getpid();
	if (fcntl64(fd, F_SETOWN_EX, &owner) < 0) return 41;
	owner.type = 0;
	owner.pid = 0;
	if (fcntl64(fd, F_GETOWN_EX, &owner) < 0) return 42;
	if (owner.type != F_OWNER_PID || owner.pid != getpid()) return 43;

	hint = RWH_WRITE_LIFE_SHORT;
	got = 0;
	if (fcntl64(fd, F_SET_RW_HINT, &hint) < 0) return 44;
	if (fcntl64(fd, F_GET_RW_HINT, &got) < 0) return 45;
	if (got != hint) return 46;

	if (pipe(p) < 0) return 47;
	size = fcntl64(p[0], F_GETPIPE_SZ);
	if (size <= 0) return 48;
	if (fcntl64(p[0], F_SETPIPE_SZ, size) != size) return 49;
	close(p[0]);
	close(p[1]);

	mfd = memfd_create("g2m-largefile", MFD_ALLOW_SEALING);
	if (mfd >= 0) {
		if (fcntl64(mfd, F_GET_SEALS) < 0) return 50;
		if (fcntl64(mfd, F_ADD_SEALS, F_SEAL_SEAL) < 0) return 51;
		if (!(fcntl64(mfd, F_GET_SEALS) & F_SEAL_SEAL)) return 52;
		close(mfd);
	}

	close(fd);
	return 0;
}

static void quiet_child(void)
{
	struct rlimit rl = { 0, 0 };
	int fd;

	setrlimit(RLIMIT_CORE, &rl);
	fd = open("/dev/null", O_WRONLY);
	if (fd >= 0) {
		dup2(fd, STDERR_FILENO);
		if (fd != STDERR_FILENO) close(fd);
	}
}

/*
 * The fortified two-argument entry points must abort when the flags still
 * require a mode.  Run the call in a child so the expected abort is part of
 * a normal test run; glibc behaves the same way.
 */
static int expect_abort(int which, const char *path)
{
	pid_t pid;
	int status;

	pid = fork();
	if (pid < 0) return 0;
	if (pid == 0) {
		quiet_child();
		switch (which) {
		case 0: (void)__open_2(path, O_CREAT | O_WRONLY); break;
		case 1: (void)__open64_2(path, O_CREAT | O_WRONLY); break;
		case 2: (void)__openat_2(AT_FDCWD, path, O_CREAT | O_WRONLY); break;
		case 3: (void)__openat64_2(AT_FDCWD, path, O_CREAT | O_WRONLY); break;
		case 4: (void)__open64_2("/tmp", O_TMPFILE | O_WRONLY); break;
		}
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid) return 0;
	unlink(path);
	return WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
}

static int check_fortify_open(const char *path)
{
	char tmp[] = "/tmp/g2m-fortify.XXXXXX";
	const char *name = strrchr(path, '/') + 1;
	int fd, dirfd, made, i;

	fd = __open_2(path, O_RDONLY);
	if (fd < 0) return 60;
	close(fd);
	fd = __open64_2(path, O_RDONLY);
	if (fd < 0) return 61;
	close(fd);

	dirfd = open("/tmp", O_RDONLY | O_DIRECTORY);
	if (dirfd < 0) return 62;
	fd = __openat_2(dirfd, name, O_RDONLY);
	if (fd < 0) return 63;
	close(fd);
	fd = __openat64_2(dirfd, name, O_RDONLY);
	if (fd < 0) return 64;
	close(fd);
	close(dirfd);

	made = mkstemp(tmp);
	if (made < 0) return 65;
	close(made);
	for (i = 0; i < 5; i++) {
		if (!expect_abort(i, tmp)) return 66 + i;
	}
	unlink(tmp);
	return 0;
}

static int fail(const char *what, int code)
{
	printf("FAIL: %s (%d)\n", what, code);
	return code;
}

/*
 * Cover the remaining *64 entry points: the ones that are thin aliases of
 * their non-LFS counterparts on x86-64, plus the glibc xstat wrappers.
 */
static int check_lfs_extras(const char *path)
{
	char file[] = "/tmp/g2m-lfs-file.XXXXXX";
	char stemps[] = "/tmp/g2m-lfs-stemps.XXXXXX.txt";
	char ostemp[] = "/tmp/g2m-lfs-ostemp.XXXXXX";
	char dir[] = "/tmp/g2m-lfs-dir.XXXXXX";
	char buf[16];
	struct statfs64 sfs, sfs2;
	struct statvfs64 svfs;
	struct rlimit64 rl;
	struct dirent64 ent, *res;
	struct {
		struct statfs64 s;
		unsigned char guard[32];
	} guarded;
	fpos64_t pos;
	glob64_t g;
	struct iovec iov[2], riov[2];
	char w1[] = "hello ", w2[] = "world";
	char r1[8] = { 0 }, r2[8] = { 0 };
	ssize_t n;
	FILE *f;
	DIR *d;
	int fd, tfd, i, nent, got, dirfd;
	struct dirent64 **list;

	/* creat64 + write/close */
	tfd = mkstemp(file);
	if (tfd < 0) return fail("mkstemp", 100);
	close(tfd);
	unlink(file);
	fd = creat64(file, 0644);
	if (fd < 0) return fail("creat64", 101);
	if (write(fd, "hello", 5) != 5) return fail("creat64 write", 102);
	if (close(fd) != 0) return fail("creat64 close", 103);
	fd = open64(file, O_RDONLY);
	if (fd < 0) return fail("creat64 reopen", 104);
	n = read(fd, buf, sizeof buf);
	close(fd);
	if (n != 5 || memcmp(buf, "hello", 5)) return fail("creat64 content", 105);

	/* fgetpos64 / fsetpos64 */
	f = fopen64(file, "r");
	if (!f) return fail("fopen64", 106);
	if (fgetpos64(f, &pos) != 0) return fail("fgetpos64", 107);
	got = fgetc(f);
	if (fsetpos64(f, &pos) != 0) return fail("fsetpos64", 108);
	if (fgetc(f) != got) return fail("fsetpos64 position", 109);
	fclose(f);

	/* statfs64 / fstatfs64 on /tmp, including a buffer-overrun guard */
	memset(&guarded, 0xA5, sizeof guarded);
	if (statfs64("/tmp", &guarded.s) != 0) return fail("statfs64", 110);
	for (i = 0; i < (int)sizeof guarded.guard; i++)
		if (guarded.guard[i] != 0xA5) return fail("statfs64 overrun", 111);
	if (guarded.s.f_bsize <= 0) return fail("statfs64 fields", 112);
	memset(&sfs, 0, sizeof sfs);
	if (statfs64("/tmp", &sfs) != 0) return fail("statfs64 second", 113);
	fd = open("/tmp", O_RDONLY | O_DIRECTORY);
	if (fd < 0) return fail("open /tmp", 114);
	memset(&sfs2, 0, sizeof sfs2);
	if (fstatfs64(fd, &sfs2) != 0) return fail("fstatfs64", 115);
	if (sfs2.f_type != sfs.f_type || sfs2.f_bsize != sfs.f_bsize)
		return fail("fstatfs64 mismatch", 116);

	/* fstatvfs64 */
	if (fstatvfs64(fd, &svfs) != 0) return fail("fstatvfs64", 117);
	if (svfs.f_bsize == 0) return fail("fstatvfs64 fields", 118);
	close(fd);

	/* mkostemp64 */
	fd = mkostemp64(ostemp, O_CLOEXEC);
	if (fd < 0) return fail("mkostemp64", 119);
	if (!(fcntl(fd, F_GETFD) & FD_CLOEXEC)) return fail("mkostemp64 cloexec", 120);
	close(fd);
	unlink(ostemp);

	/* mkstemps64 */
	fd = mkstemps64(stemps, 4);
	if (fd < 0) return fail("mkstemps64", 121);
	if (write(fd, "x", 1) != 1) return fail("mkstemps64 write", 122);
	close(fd);
	unlink(stemps);

	/* tmpfile64 */
	f = tmpfile64();
	if (!f) return fail("tmpfile64", 123);
	if (fputs("tmpfile64", f) < 0) return fail("tmpfile64 write", 124);
	rewind(f);
	if (!fgets(buf, sizeof buf, f) || strcmp(buf, "tmpfile64"))
		return fail("tmpfile64 read", 125);
	fclose(f);

	/* scandir64 + alphasort64 */
	if (!mkdtemp(dir)) return fail("mkdtemp", 126);
	for (i = 0; i < 3; i++) {
		char p[64];
		snprintf(p, sizeof p, "%s/%c", dir, "bca"[i]);
		fd = open(p, O_CREAT | O_WRONLY, 0644);
		if (fd < 0) return fail("create scandir entry", 127);
		close(fd);
	}
	nent = scandir64(dir, &list, NULL, alphasort64);
	if (nent != 3) return fail("scandir64 count", 128);
	if (strcmp(list[0]->d_name, "a") || strcmp(list[1]->d_name, "b") ||
	    strcmp(list[2]->d_name, "c"))
		return fail("scandir64 order", 129);
	for (i = 0; i < nent; i++) free(list[i]);
	free(list);

	/* A NULL path fails cleanly instead of reaching opendir(NULL). */
	errno = 0;
	if (scandir64(NULL, &list, NULL, alphasort64) != -1 ||
	    errno != EFAULT)
		return fail("scandir64 NULL", 144);

	/* The scandir copy must end at the entry's name.  Sizing it with
	 * sizeof(struct dirent) includes the tail padding after d_name and
	 * reads past short kernel records.  dirent64 is the layout the
	 * *64 walk produces on both targets, so its d_name offset is the
	 * expected header size. */
	{
		size_t (*copy_bytes)(const char *) = (size_t (*)(const char *))
			dlsym(RTLD_DEFAULT, "g2m_test_dirent_copy_bytes");

		if (copy_bytes == NULL) {
			printf("NOTE: g2m_test_dirent_copy_bytes not exported\n");
		} else {
			const char *name = "short";
			size_t want = offsetof(struct dirent64, d_name)
				+ strlen(name) + 1;

			if (copy_bytes(name) != want)
				return fail("dirent copy bytes", 145);
		}
	}

	/* scandirat64 through a dirfd takes the openat/fdopendir branch. */
	dirfd = open(dir, O_RDONLY | O_DIRECTORY);
	if (dirfd < 0) return fail("open scandirat dir", 141);
	nent = scandirat64(dirfd, ".", &list, NULL, alphasort64);
	close(dirfd);
	if (nent != 3) return fail("scandirat64 count", 142);
	if (strcmp(list[0]->d_name, "a") || strcmp(list[1]->d_name, "b") ||
	    strcmp(list[2]->d_name, "c"))
		return fail("scandirat64 order", 143);
	for (i = 0; i < nent; i++) free(list[i]);
	free(list);
	for (i = 0; i < 3; i++) {
		char p[64];
		snprintf(p, sizeof p, "%s/%c", dir, "bca"[i]);
		unlink(p);
	}
	rmdir(dir);

	/* readdir64_r loop */
	d = opendir("/tmp");
	if (!d) return fail("opendir", 130);
	got = 0;
	while (readdir64_r(d, &ent, &res) == 0 && res)
		got++;
	closedir(d);
	if (got <= 0) return fail("readdir64_r", 131);

	/* preadv64 / pwritev64 round trip at a non-zero offset */
	fd = open64(file, O_RDWR | O_TRUNC);
	if (fd < 0) return fail("open preadv", 132);
	iov[0].iov_base = w1;
	iov[0].iov_len = sizeof w1 - 1;
	iov[1].iov_base = w2;
	iov[1].iov_len = sizeof w2 - 1;
	n = pwritev64(fd, iov, 2, 10);
	if (n != (ssize_t)(sizeof w1 + sizeof w2 - 2))
		return fail("pwritev64", 133);
	riov[0].iov_base = r1;
	riov[0].iov_len = sizeof w1 - 1;
	riov[1].iov_base = r2;
	riov[1].iov_len = sizeof w2 - 1;
	n = preadv64(fd, riov, 2, 10);
	if (n != (ssize_t)(sizeof w1 + sizeof w2 - 2))
		return fail("preadv64", 134);
	if (memcmp(r1, w1, sizeof w1 - 1) || memcmp(r2, w2, sizeof w2 - 1))
		return fail("preadv64 content", 135);
	if (lseek64(fd, 0, SEEK_CUR) != 0) return fail("preadv64 offset", 136);
	close(fd);

	/* prlimit64(RLIMIT_NOFILE) */
	memset(&rl, 0, sizeof rl);
	if (prlimit64(0, RLIMIT_NOFILE, NULL, &rl) != 0)
		return fail("prlimit64", 137);
	if (rl.rlim_cur == 0) return fail("prlimit64 fields", 138);

	/* glob64 followed by globfree64 */
	if (glob64(file, 0, NULL, &g) != 0) return fail("glob64", 139);
	if (g.gl_pathc != 1) return fail("glob64 count", 140);
	globfree64(&g);

	unlink(file);
	return 0;
}

static int check_xstat(const char *path)
{
	struct stat64 ref, got;
	int fd;

	if (stat64(path, &ref) != 0) return fail("stat64 reference", 150);
	memset(&got, 0, sizeof got);
	if (__xstat64(1, path, &got) != 0) return fail("__xstat64", 151);
	if (got.st_ino != ref.st_ino || got.st_size != ref.st_size ||
	    got.st_dev != ref.st_dev)
		return fail("__xstat64 mismatch", 152);

	fd = open64(path, O_RDONLY);
	if (fd < 0) return fail("open xstat", 153);
	memset(&got, 0, sizeof got);
	if (__fxstat64(1, fd, &got) != 0) return fail("__fxstat64", 154);
	if (got.st_ino != ref.st_ino || got.st_size != ref.st_size)
		return fail("__fxstat64 mismatch", 155);
	memset(&got, 0, sizeof got);
	if (__fstat64(fd, &got) != 0) return fail("__fstat64", 156);
	if (got.st_ino != ref.st_ino || got.st_size != ref.st_size)
		return fail("__fstat64 mismatch", 157);
	close(fd);

	if (lstat64(path, &ref) != 0) return fail("lstat64 reference", 158);
	memset(&got, 0, sizeof got);
	if (__lxstat64(1, path, &got) != 0) return fail("__lxstat64", 159);
	if (got.st_ino != ref.st_ino || got.st_size != ref.st_size)
		return fail("__lxstat64 mismatch", 160);

	if (stat64(path, &ref) != 0) return fail("stat64 reference 2", 161);
	memset(&got, 0, sizeof got);
	if (__fxstatat64(1, AT_FDCWD, path, &got, 0) != 0)
		return fail("__fxstatat64", 162);
	if (got.st_ino != ref.st_ino || got.st_size != ref.st_size)
		return fail("__fxstatat64 mismatch", 163);

	errno = 0;
	if (__xstat64(99, path, &got) != -1 || errno != EINVAL)
		return fail("__xstat64 version check", 164);

	return 0;
}

/*
 * _TIME_BITS=64 stat entry points.  x86-64 glibc does not export these
 * names (time_t is already 64-bit there and its headers map them to the
 * plain functions), so resolve them at run time; the shim provides them.
 * On x86-64 struct stat64 is the caller type and has struct stat's shape,
 * so a struct stat buffer is the same ABI.  (On i386 the caller type is
 * the 108-byte struct __stat64_t64, which needs a _TIME_BITS=64 build.)
 */
#ifdef __x86_64__
static int check_stat_time64(const char *path)
{
	typedef int (*stat_time64_fn)(const char *, struct stat *);
	typedef int (*fstat_time64_fn)(int, struct stat *);
	typedef int (*lstat_time64_fn)(const char *, struct stat *);
	typedef int (*fstatat_time64_fn)(int, const char *, struct stat *, int);
	stat_time64_fn stat64_time64;
	fstat_time64_fn fstat64_time64;
	lstat_time64_fn lstat64_time64;
	fstatat_time64_fn fstatat64_time64;
	struct stat ref, got;
	int fd;

	*(void **)(&stat64_time64) = dlsym(RTLD_DEFAULT, "__stat64_time64");
	*(void **)(&fstat64_time64) = dlsym(RTLD_DEFAULT, "__fstat64_time64");
	*(void **)(&lstat64_time64) = dlsym(RTLD_DEFAULT, "__lstat64_time64");
	*(void **)(&fstatat64_time64) =
		dlsym(RTLD_DEFAULT, "__fstatat64_time64");
	if (!stat64_time64 || !fstat64_time64 || !lstat64_time64
	    || !fstatat64_time64)
		return fail("time64 stat symbols", 170);

	if (stat(path, &ref) != 0) return fail("stat reference", 171);
	memset(&got, 0, sizeof got);
	if (stat64_time64(path, &got) != 0)
		return fail("__stat64_time64", 172);
	if (got.st_ino != ref.st_ino || got.st_size != ref.st_size
	    || got.st_mtim.tv_sec != ref.st_mtim.tv_sec)
		return fail("__stat64_time64 mismatch", 173);

	fd = open(path, O_RDONLY);
	if (fd < 0) return fail("open time64", 174);
	memset(&got, 0, sizeof got);
	if (fstat64_time64(fd, &got) != 0)
		return fail("__fstat64_time64", 175);
	if (got.st_ino != ref.st_ino || got.st_size != ref.st_size)
		return fail("__fstat64_time64 mismatch", 176);
	memset(&got, 0, sizeof got);
	if (fstatat64_time64(fd, "", &got, AT_EMPTY_PATH) != 0)
		return fail("__fstatat64_time64", 177);
	if (got.st_ino != ref.st_ino)
		return fail("__fstatat64_time64 mismatch", 178);
	close(fd);

	memset(&got, 0, sizeof got);
	if (lstat64_time64(path, &got) != 0)
		return fail("__lstat64_time64", 179);
	if (got.st_ino != ref.st_ino)
		return fail("__lstat64_time64 mismatch", 180);
	return 0;
}
#endif

int main(void)
{
	char path[] = "/tmp/g2m-largefile.XXXXXX";
	int fd = mkstemp(path);
	int status;

	if (fd < 0) return 1;
	close(fd);
	status = check_largefile(path);
	if (!status) status = check_fcntl(path);
	if (!status) status = check_fortify_open(path);
	if (!status) status = check_lfs_extras(path);
	if (!status) status = check_xstat(path);
#ifdef __x86_64__
	if (!status) status = check_stat_time64(path);
#endif
	unlink(path);
	if (status == 0)
		puts("largefile OK");
	return status;
}
