#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char *__xpg_basename(char *);
extern char *basename(const char *);

/*
 * GNU <string.h> basename: the argument is const and never written to,
 * trailing slashes are not trimmed, and "" maps to "".  POSIX basename
 * would write into "/usr/lib/", return "/" for "/", and return "." for "".
 */
static int check_gnu_basename(void)
{
	const char *lit = "/usr/lib/";
	char buf[] = "/usr/lib/";

	/* A string literal survives the call unchanged. */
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
