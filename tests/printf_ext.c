/*
 * glibc-linked checks for src/lib/printf_ext.c.
 *
 * The shim does not implement custom printf conversion dispatch: musl's
 * printf has no extension hook.  Registration is therefore rejected with
 * ENOSYS after glibc's argument validation, so libraries such as
 * libquadmath do not advertise conversions that would never be formatted.
 *
 * These checks force the real shim imports.  glibc's own
 * register_printf_specifier() returns 0 for a valid conversion character,
 * while the shim returns -1/ENOSYS; observing ENOSYS proves the shim's
 * definition is the one in effect.  The dlopen probe against libquadmath
 * (documented in printf_ext.c) showed that it tolerates this failure, and
 * musl rejects the unregistered conversion with -1/EINVAL rather than
 * emitting wrong output.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <printf.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int failures;

static void check_int(const char *what, long long got, long long want)
{
	if (got != want) {
		printf("FAIL %s: got %lld, want %lld\n", what, got, want);
		failures++;
	}
}

static void check_true(const char *what, int cond)
{
	if (!cond) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

/* Harmless callbacks: registration never succeeds, so they are never
 * invoked.  Their signatures still have to match glibc's typedefs. */
static int dummy_handler(FILE *stream, const struct printf_info *info,
			 const void *const *args)
{
	(void)stream;
	(void)info;
	(void)args;
	return 0;
}

static int dummy_arginfo_size(const struct printf_info *info, size_t n,
			      int *argtypes, int *size)
{
	(void)info;
	(void)n;
	(void)argtypes;
	(void)size;
	return 0;
}

static int dummy_arginfo(const struct printf_info *info, size_t n,
			 int *argtypes)
{
	(void)info;
	(void)n;
	(void)argtypes;
	return 0;
}

static void dummy_va_arg(void *mem, va_list *ap)
{
	(void)mem;
	(void)ap;
}

/* Every entry point must be present and come from the preloaded shim. */
static void test_imports(void)
{
	static const char *const names[] = {
		"register_printf_specifier",
		"register_printf_function",
		"register_printf_modifier",
		"register_printf_type",
	};
	size_t i;

	for (i = 0; i < sizeof names / sizeof names[0]; i++)
		check_true(names[i], dlsym(RTLD_DEFAULT, names[i]) != NULL);
}

/* glibc validates the conversion character before doing anything else. */
static void test_invalid_specifier(void)
{
	static const int bad[] = { -1, -2, 256, 257, INT_MAX, INT_MIN };
	size_t i;

	for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		errno = 0;
		check_int("register_printf_specifier(bad) return",
			  register_printf_specifier(bad[i], dummy_handler,
						    dummy_arginfo_size), -1);
		check_int("register_printf_specifier(bad) errno", errno,
			  EINVAL);
	}
}

/*
 * A valid conversion character passes validation but cannot be dispatched,
 * so the shim reports ENOSYS.  glibc would return 0 here: this is also the
 * check that the test reached the shim and not glibc.
 */
static void test_unsupported_specifier(void)
{
	static const int good[] = { 0, 'e', 'Q', 'x', UCHAR_MAX };
	size_t i;

	for (i = 0; i < sizeof good / sizeof good[0]; i++) {
		errno = 0;
		check_int("register_printf_specifier(good) return",
			  register_printf_specifier(good[i], dummy_handler,
						    dummy_arginfo_size), -1);
		check_int("register_printf_specifier(good) errno", errno,
			  ENOSYS);
	}

	/* NULL callbacks are glibc's way to unregister; still unsupported. */
	errno = 0;
	check_int("register_printf_specifier(NULL) return",
		  register_printf_specifier('Q', NULL, NULL), -1);
	check_int("register_printf_specifier(NULL) errno", errno, ENOSYS);

	/* The obsolete interface shares the same contract. */
	errno = 0;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
	check_int("register_printf_function(good) return",
		  register_printf_function('Q', dummy_handler, dummy_arginfo),
		  -1);
#pragma GCC diagnostic pop
	check_int("register_printf_function(good) errno", errno, ENOSYS);

	errno = 0;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
	check_int("register_printf_function(bad) return",
		  register_printf_function(256, dummy_handler, dummy_arginfo),
		  -1);
#pragma GCC diagnostic pop
	check_int("register_printf_function(bad) errno", errno, EINVAL);
}

static void test_modifier(void)
{
	wchar_t bad_char[] = { (wchar_t)-1, 0 };

	errno = 0;
	check_int("register_printf_modifier(NULL) return",
		  register_printf_modifier(NULL), -1);
	check_int("register_printf_modifier(NULL) errno", errno, EINVAL);

	errno = 0;
	check_int("register_printf_modifier(empty) return",
		  register_printf_modifier(L""), -1);
	check_int("register_printf_modifier(empty) errno", errno, EINVAL);

	errno = 0;
	check_int("register_printf_modifier(wide) return",
		  register_printf_modifier(L"\x100"), -1);
	check_int("register_printf_modifier(wide) errno", errno, EINVAL);

	errno = 0;
	check_int("register_printf_modifier(negative) return",
		  register_printf_modifier(bad_char), -1);
	check_int("register_printf_modifier(negative) errno", errno, EINVAL);

	errno = 0;
	check_int("register_printf_modifier(Q) return",
		  register_printf_modifier(L"Q"), -1);
	check_int("register_printf_modifier(Q) errno", errno, ENOSYS);
}

static void test_type(void)
{
	errno = 0;
	check_int("register_printf_type return",
		  register_printf_type(dummy_va_arg), -1);
	check_int("register_printf_type errno", errno, ENOSYS);

	/* Registration of a NULL handler is accepted by glibc; the shim
	 * cannot hand out any type number at all. */
	errno = 0;
	check_int("register_printf_type(NULL) return",
		  register_printf_type(NULL), -1);
	check_int("register_printf_type(NULL) errno", errno, ENOSYS);
}

/*
 * glibc lets a later registration replace an earlier one (specifier) or
 * allocate a fresh bit/type (modifier/type).  The shim has no registry, so
 * duplicates are indistinguishable from first attempts: every one fails
 * with the same error and leaves no state behind.
 */
static void test_duplicate_registration(void)
{
	int i;

	for (i = 0; i < 3; i++) {
		errno = 0;
		check_int("duplicate specifier return",
			  register_printf_specifier('Q', dummy_handler,
						    dummy_arginfo_size), -1);
		check_int("duplicate specifier errno", errno, ENOSYS);

		errno = 0;
		check_int("duplicate modifier return",
			  register_printf_modifier(L"Q"), -1);
		check_int("duplicate modifier errno", errno, ENOSYS);

		errno = 0;
		check_int("duplicate type return",
			  register_printf_type(dummy_va_arg), -1);
		check_int("duplicate type errno", errno, ENOSYS);
	}
}

/*
 * Lifecycle: there is no table to populate, replace or tear down.  After a
 * full sequence of registration attempts the observable state must be
 * identical to the initial state: parse_printf_format knows only the
 * standard conversions and ordinary printf still works.
 */
static void test_registry_lifecycle(void)
{
	int types[8];

	memset(types, 0xff, sizeof types);

	errno = 0;
	register_printf_type(dummy_va_arg);
	register_printf_modifier(L"Q");
	register_printf_specifier('Q', dummy_handler, dummy_arginfo_size);
	register_printf_specifier('Q', NULL, NULL);
	register_printf_modifier(L"");

	check_int("parse_printf_format(%Qe) count",
		  (long long)parse_printf_format("%Qe", 8, types), 0);
	check_int("parse_printf_format(%Qe) slot untouched",
		  types[0], -1);

	check_int("parse_printf_format(%d) count",
		  (long long)parse_printf_format("%d", 8, types), 1);
	check_int("parse_printf_format(%d) type", types[0], PA_INT);
}

/*
 * Honest fallback: with no handler registered, musl's printf rejects the
 * conversion with -1/EINVAL.  It never prints a bogus number.  The double
 * argument is inert (musl rejects the conversion before consuming an
 * argument); it only keeps the call well-typed if a plain-double path ever
 * consumed it.
 */
static void test_no_dispatch(void)
{
	char buf[64];
	int rc;

	strcpy(buf, "sentinel");
	errno = 0;
	rc = snprintf(buf, sizeof buf, "%Qe", 1.5);
	check_int("snprintf(%Qe) return", rc, -1);
	check_int("snprintf(%Qe) errno", errno, EINVAL);
	check_true("snprintf(%Qe) did not print a number",
		   strcmp(buf, "sentinel") == 0 || buf[0] == '\0');

	errno = 0;
	rc = snprintf(buf, sizeof buf, "%d", 42);
	check_int("snprintf(%d) return", rc, 2);
	check_true("snprintf(%d) output", strcmp(buf, "42") == 0);
}

/* No registry means no shared mutable state; concurrent callers must all
 * observe the same documented results. */
struct worker {
	int failures;
};

static void *registration_worker(void *arg)
{
	struct worker *w = arg;
	int i;

	for (i = 0; i < 250; i++) {
		errno = 0;
		if (register_printf_specifier('Q', dummy_handler,
					      dummy_arginfo_size) != -1
		    || errno != ENOSYS)
			w->failures++;
		errno = 0;
		if (register_printf_modifier(L"Q") != -1
		    || errno != ENOSYS)
			w->failures++;
		errno = 0;
		if (register_printf_type(dummy_va_arg) != -1
		    || errno != ENOSYS)
			w->failures++;
		errno = 0;
		if (register_printf_specifier(-1, dummy_handler,
					      dummy_arginfo_size) != -1
		    || errno != EINVAL)
			w->failures++;
	}
	return NULL;
}

static void test_concurrent_calls(void)
{
	enum { NTHREADS = 4 };
	pthread_t threads[NTHREADS];
	struct worker workers[NTHREADS];
	int i;

	memset(workers, 0, sizeof workers);
	for (i = 0; i < NTHREADS; i++)
		check_int("pthread_create",
			  pthread_create(&threads[i], NULL,
					 registration_worker, &workers[i]), 0);
	for (i = 0; i < NTHREADS; i++)
		check_int("pthread_join", pthread_join(threads[i], NULL), 0);
	for (i = 0; i < NTHREADS; i++)
		check_int("concurrent registration results",
			  workers[i].failures, 0);
}

int main(void)
{
	test_imports();
	test_invalid_specifier();
	test_unsupported_specifier();
	test_modifier();
	test_type();
	test_duplicate_registration();
	test_registry_lifecycle();
	test_no_dispatch();
	test_concurrent_calls();

	if (failures) {
		printf("printf_ext: %d failure(s)\n", failures);
		return 1;
	}
	puts("printf_ext OK");
	return 0;
}
