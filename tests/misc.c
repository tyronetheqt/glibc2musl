#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char *__xpg_basename(char *);
extern char *basename(const char *);
extern int __xpg_strerror_r(int, char *, size_t);

/*
 * GNU <string.h> basename: the argument is const and never written to,
 * trailing slashes are not trimmed, and "" maps to "".  POSIX basename
 * would write into "/usr/lib/", return "/" for "/", and return "." for "".
 */
static int check_gnu_basename(void)
{
	const char *lit = "/usr/lib/";
	char buf[] = "/usr/lib/";

	if (strcmp(basename(lit), "") != 0) return 9;
	if (strcmp(lit, "/usr/lib/") != 0) return 10;
	if (strcmp(basename("/"), "") != 0) return 11;
	if (strcmp(basename(""), "") != 0) return 12;
	if (strcmp(basename("usr/lib"), "lib") != 0) return 13;
	/* A mutable buffer keeps its contents too, unlike POSIX basename. */
	if (strcmp(basename(buf), "") != 0) return 14;
	if (strcmp(buf, "/usr/lib/") != 0) return 15;
	if (strcmp(basename("/usr/lib"), "lib") != 0) return 16;
	if (strcmp(basename("//"), "") != 0) return 17;
	/* Without a slash GNU returns the argument pointer itself. */
	if (basename("usr") != "usr") return 18;
	return 0;
}

/*
 * POSIX strerror_r (__xpg_strerror_r) mirrors glibc: a known errnum with
 * buflen 0 is ERANGE, while an unknown errnum is EINVAL and formats
 * "Unknown error N" when there is room.
 */
static int check_xpg_strerror_r(void)
{
	const char *msg = strerror(ENOENT);
	size_t len = strlen(msg);
	char buf[128];

	memset(buf, 'X', sizeof buf);
	if (__xpg_strerror_r(ENOENT, buf, 0) != ERANGE) return 20;
	if (buf[0] != 'X') return 21;
	if (__xpg_strerror_r(ENOENT, buf, sizeof buf) != 0) return 22;
	if (strcmp(buf, msg) != 0) return 23;
	if (__xpg_strerror_r(ENOENT, buf, 4) != ERANGE) return 24;
	if (strncmp(buf, msg, 3) != 0 || buf[3] != 0) return 25;

	if (__xpg_strerror_r(12345, buf, sizeof buf) != EINVAL) return 26;
	if (strcmp(buf, "Unknown error 12345") != 0) return 27;
	memset(buf, 'X', sizeof buf);
	if (__xpg_strerror_r(12345, buf, 0) != EINVAL) return 28;
	if (buf[0] != 'X') return 29;
	/* Truncated fallback still reports EINVAL. */
	if (__xpg_strerror_r(12345, buf, 8) != EINVAL) return 30;
	if (strcmp(buf, "Unknown") != 0) return 31;
	/* Negative codes never reach musl's table-indexing strerror. */
	if (__xpg_strerror_r(-1, buf, sizeof buf) != EINVAL) return 32;
	if (strcmp(buf, "Unknown error -1") != 0) return 33;
	return 0;
}

int main(void)
{
	char *c = canonicalize_file_name("/tmp/..");
	char *d;
	char p[] = "/a/b/c.txt";
	void *h, *sym, *s2;
	int rc;
	void *(*libc_dlopen_mode)(const char *, int);
	void *(*libc_dlsym)(void *, const char *);

	if (!c) return 1;
	if (strcmp(c, "/") != 0) return 2;
	free(c);

	d = get_current_dir_name();
	if (!d) return 3;
	free(d);

	if (strcmp(__xpg_basename(p), "c.txt") != 0) return 4;

	rc = check_gnu_basename();
	if (rc) return rc;

	rc = check_xpg_strerror_r();
	if (rc) return rc;

	/* Modern glibc keeps these compatibility entry points private. */
	libc_dlopen_mode = (void *(*)(const char *, int))dlsym(RTLD_DEFAULT, "__libc_dlopen_mode");
	libc_dlsym = (void *(*)(void *, const char *))dlsym(RTLD_DEFAULT, "__libc_dlsym");
	if (!libc_dlopen_mode || !libc_dlsym) return 5;

	h = libc_dlopen_mode("libm.so.6", RTLD_LAZY);
	if (!h) return 6;
	sym = libc_dlsym(h, "cos");
	if (!sym) return 7;
	dlclose(h);

	s2 = dlvsym(RTLD_DEFAULT, "printf", "GLIBC_2.2.5");
	if (!s2) return 8;

	puts("misc OK");
	return 0;
}
