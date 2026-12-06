#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* <fcntl.h> declares these only when _FORTIFY_SOURCE is active. */
extern int __open_2(const char *, int);
extern int __open64_2(const char *, int);
extern int __openat_2(int, const char *, int);
extern int __openat64_2(int, const char *, int);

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

	if (fcntl64(fd, F_GETFD) < 0) return 21;		/* no argument */
	if (fcntl64(fd, F_SETFD, FD_CLOEXEC) < 0) return 22;	/* int */
	if (!(fcntl64(fd, F_GETFD) & FD_CLOEXEC)) return 23;
	if (fcntl64(fd, F_SETFD, 0) < 0) return 24;
	if ((fcntl64(fd, F_GETFL) & O_ACCMODE) != O_RDWR) return 25;

	dupfd = fcntl64(fd, F_DUPFD, 100);			/* int */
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

	memset(&fl, 0, sizeof fl);				/* pointer */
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

	owner.type = F_OWNER_PID;				/* pointer */
	owner.pid = getpid();
	if (fcntl64(fd, F_SETOWN_EX, &owner) < 0) return 41;
	owner.type = 0;
	owner.pid = 0;
	if (fcntl64(fd, F_GETOWN_EX, &owner) < 0) return 42;
	if (owner.type != F_OWNER_PID || owner.pid != getpid()) return 43;

	hint = RWH_WRITE_LIFE_SHORT;				/* pointer */
	got = 0;
	if (fcntl64(fd, F_SET_RW_HINT, &hint) < 0) return 44;
	if (fcntl64(fd, F_GET_RW_HINT, &got) < 0) return 45;
	if (got != hint) return 46;

	if (pipe(p) < 0) return 47;
	size = fcntl64(p[0], F_GETPIPE_SZ);			/* no argument */
	if (size <= 0) return 48;
	if (fcntl64(p[0], F_SETPIPE_SZ, size) != size) return 49;	/* int */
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
	unlink(path);
	if (status == 0)
		puts("largefile OK");
	return status;
}
