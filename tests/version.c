/*
 * glibc-linked checks for src/lib/version.c.
 *
 * The documented contract (README.md, docs/DESIGN.md, docs/RELEASE.md,
 * include/g2m.h) is: gnu_get_libc_version() reports glibc 2.36 by default,
 * G2M_GLIBC_VERSION in the environment overrides it at runtime (an empty
 * value falls back to the default), and gnu_get_libc_release() reports
 * "stable".  The private __gnu_get_libc_version alias must agree.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* <gnu/libc-version.h> is not present in every development sysroot. */
extern const char *gnu_get_libc_version(void);
extern const char *gnu_get_libc_release(void);

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s\n", \
				__FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

static void check_str(const char *what, const char *got, const char *want)
{
	if (!got || !want || strcmp(got, want) != 0) {
		fprintf(stderr, "FAIL %s: got %s, want %s\n", what,
			got ? got : "(null)", want);
		failures++;
	}
}

int main(void)
{
	const char *(*private_version)(void);
	const char *v;

	/* Default: the documented 2.36 floor from include/g2m.h. */
	unsetenv("G2M_GLIBC_VERSION");
	v = gnu_get_libc_version();
	CHECK(v != NULL && v[0] != '\0');
	check_str("default version", v, "2.36");
	check_str("release", gnu_get_libc_release(), "stable");

	/* Runtime override, re-read on every call. */
	CHECK(setenv("G2M_GLIBC_VERSION", "9.99-test", 1) == 0);
	check_str("override version", gnu_get_libc_version(), "9.99-test");
	CHECK(setenv("G2M_GLIBC_VERSION", "1.2.3", 1) == 0);
	check_str("override changed", gnu_get_libc_version(), "1.2.3");

	/* An empty override is not a version: fall back to the default. */
	CHECK(setenv("G2M_GLIBC_VERSION", "", 1) == 0);
	check_str("empty override", gnu_get_libc_version(), "2.36");

	/* The private alias some glibc consumers look up must agree.  It is
	 * not exported by glibc's libc.so.6, so reach the shim's copy by
	 * name (the loader stub preloads the shim). */
	private_version = (const char *(*)(void))
		dlsym(RTLD_DEFAULT, "__gnu_get_libc_version");
	CHECK(private_version != NULL);
	if (private_version) {
		unsetenv("G2M_GLIBC_VERSION");
		check_str("__gnu_get_libc_version default",
			 private_version(), "2.36");
		CHECK(setenv("G2M_GLIBC_VERSION", "7.8", 1) == 0);
		check_str("__gnu_get_libc_version override",
			 private_version(), "7.8");
	}

	unsetenv("G2M_GLIBC_VERSION");
	if (failures) {
		printf("version: %d failure(s)\n", failures);
		return 1;
	}
	puts("version OK");
	return 0;
}
