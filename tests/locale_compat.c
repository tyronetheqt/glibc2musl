/*
 * glibc locale_t ABI test.
 *
 * This is a glibc-compiled program: it is built against the glibc
 * development sysroot and run through the shim.  It reads the ctype
 * members that glibc exposes in struct __locale_struct, including for
 * high-byte and negative signed char values, and exercises
 * newlocale/duplocale/freelocale/uselocale (including thread-local
 * state).  Without the locale bridge the ctype read walks past musl's
 * 48-byte locale object and crashes.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <locale.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* The glibc headers themselves must describe the layout the shim builds:
 * 13 data pointers, the three ctype tables, then 13 name pointers. */
#if defined(__x86_64__)
_Static_assert(offsetof(struct __locale_struct, __ctype_b) == 0x68,
	       "glibc x86-64 __ctype_b offset");
_Static_assert(offsetof(struct __locale_struct, __ctype_tolower) == 0x70,
	       "glibc x86-64 __ctype_tolower offset");
_Static_assert(offsetof(struct __locale_struct, __ctype_toupper) == 0x78,
	       "glibc x86-64 __ctype_toupper offset");
_Static_assert(offsetof(struct __locale_struct, __names) == 0x80,
	       "glibc x86-64 __names offset");
_Static_assert(sizeof(struct __locale_struct) == 232,
	       "glibc x86-64 locale_t size");
#else
/* i386: 13 four-byte pointers, then the ctype tables at 52/56/60 and
 * __names at 64; 116 bytes total. */
_Static_assert(offsetof(struct __locale_struct, __ctype_b) == 52,
	       "glibc i386 __ctype_b offset");
_Static_assert(offsetof(struct __locale_struct, __ctype_tolower) == 56,
	       "glibc i386 __ctype_tolower offset");
_Static_assert(offsetof(struct __locale_struct, __ctype_toupper) == 60,
	       "glibc i386 __ctype_toupper offset");
_Static_assert(offsetof(struct __locale_struct, __names) == 64,
	       "glibc i386 __names offset");
_Static_assert(sizeof(struct __locale_struct) == 116,
	       "glibc i386 locale_t size");
#endif

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL %s:%d: %s\n",			\
			__FILE__, __LINE__, #cond);			\
		failures++;						\
	}								\
} while (0)

static void check_handle(locale_t loc)
{
	CHECK(loc != 0);
	if (!loc || loc == LC_GLOBAL_LOCALE)
		return;

	/* These live at glibc's offsets 0x68/0x70/0x78. */
	CHECK(loc->__ctype_b != 0);
	CHECK(loc->__ctype_tolower != 0);
	CHECK(loc->__ctype_toupper != 0);

	/* Ordinary ASCII classification still works. */
	CHECK(isdigit_l('0', loc));
	CHECK(isdigit_l('9', loc));
	CHECK(!isdigit_l('a', loc));
	CHECK(isalpha_l('A', loc));
	CHECK(isupper_l('A', loc));
	CHECK(isspace_l(' ', loc));

	/* High bytes: the read that used to walk off the musl handle. */
	CHECK(isdigit_l(0xE9, loc) == 0);
	CHECK(isdigit_l(0xFF, loc) == 0);
	CHECK(isalpha_l(0xE9, loc) == 0);

	/* Negative signed char values stay inside the 384-entry table. */
	CHECK(isdigit_l((signed char)0xE9, loc) == 0);
	CHECK(isalpha_l((signed char)0x80, loc) == 0);

	/* EOF is a legal index as well. */
	CHECK(isdigit_l(EOF, loc) == 0);

	/* Direct table access, like glibc's optimized macros. */
	CHECK((loc->__ctype_b['7'] & _ISdigit) != 0);
	CHECK(loc->__ctype_b[0xE9] == 0);
	CHECK(loc->__ctype_tolower['A'] == 'a');
	CHECK(loc->__ctype_toupper['a'] == 'A');
	CHECK(tolower_l('A', loc) == 'a');
	CHECK(toupper_l('z', loc) == 'Z');
	/* High-byte conversion must stay in bounds.  musl's conversion
	 * tables map non-ASCII bytes to zero, so no exact value is
	 * asserted here; the table comparison below pins them down. */
	(void)tolower_l(0xE9, loc);
	(void)toupper_l(0xE9, loc);

	/* +128 bias: negative indices are readable and zero. */
	CHECK(loc->__ctype_b[-128] == 0);
	CHECK(loc->__ctype_b[-1] == 0);
	CHECK(loc->__ctype_tolower[-128] == 0);
	CHECK(loc->__ctype_toupper[-1] == 0);
	CHECK(loc->__ctype_b[255] == 0);
}

/* The wrapper's tables must be exactly musl's tables, shifted by +128,
 * with the negative half zeroed. */
static void check_tables_match_musl(locale_t loc)
{
	const unsigned short int *mb = *__ctype_b_loc();
	const int *ml = *__ctype_tolower_loc();
	const int *mu = *__ctype_toupper_loc();
	int c;

	for (c = -128; c < 256; c++) {
		unsigned short int want_b = c < 0 ? 0 : mb[c];
		int want_l = c < 0 ? 0 : ml[c];
		int want_u = c < 0 ? 0 : mu[c];

		if (loc->__ctype_b[c] != want_b ||
		    loc->__ctype_tolower[c] != want_l ||
		    loc->__ctype_toupper[c] != want_u) {
			CHECK(!"ctype table differs from musl's");
			return;
		}
	}
}

static void *thread_main(void *arg)
{
	locale_t loc = arg;
	locale_t prev, cur;

	/* A new thread starts in the global locale. */
	prev = uselocale(loc);
	CHECK(prev == LC_GLOBAL_LOCALE);

	cur = uselocale(0);
	CHECK(cur == loc);
	CHECK(isdigit_l('7', cur));
	CHECK(isdigit_l(0xE9, cur) == 0);

	/* Restore and confirm the thread is back on the global locale. */
	CHECK(uselocale(prev) == loc);
	CHECK(uselocale(0) == LC_GLOBAL_LOCALE);
	return 0;
}

/*
 * Concurrency: the wrapper registry is a locked list.  Threads create,
 * switch and free their own locales while sharing two read-only wrappers,
 * and the fork loop checks that a child forked while another thread held
 * the registry lock does not deadlock (the atfork child handler
 * reinitializes it).  The child deliberately takes only paths that do not
 * allocate, since a fork child can inherit malloc's lock from a vanished
 * thread.
 */
#define LOC_THREADS 8
#define LOC_ROUNDS 300

static locale_t shared_a, shared_b;

struct loc_worker {
	int bad;
};

static void *loc_worker_main(void *arg)
{
	struct loc_worker *w = arg;
	int i;

	for (i = 0; i < LOC_ROUNDS; i++) {
		locale_t l = newlocale(LC_CTYPE_MASK, "C", (locale_t)0);
		locale_t d;

		if (!l) {
			w->bad++;
			continue;
		}
		if (uselocale(l) == 0)
			w->bad++;
		if (uselocale(0) != l)
			w->bad++;
		if (!isdigit_l('7', uselocale(0)))
			w->bad++;
		d = duplocale(l);
		if (!d)
			w->bad++;
		else
			freelocale(d);
		if (uselocale(LC_GLOBAL_LOCALE) == 0)
			w->bad++;
		/* Consume l as a newlocale base: on success the old handle
		 * is gone and the new one owns the locale. */
		{
			locale_t n = newlocale(LC_CTYPE_MASK, "C", l);

			if (!n)
				freelocale(l); /* base survives a failed call */
			else
				l = n;
		}
		freelocale(l);
		if (uselocale(shared_a) == 0)
			w->bad++;
		else if (uselocale(0) != shared_a)
			w->bad++;
		if (uselocale(shared_b) == 0)
			w->bad++;
		else if (uselocale(0) != shared_b)
			w->bad++;
		if (uselocale(0) == 0)
			w->bad++;
		if (uselocale(LC_GLOBAL_LOCALE) == 0)
			w->bad++;
	}
	return NULL;
}

static void test_handle_identity(void)
{
	locale_t a = newlocale(LC_CTYPE_MASK, "C", (locale_t)0);
	locale_t b = newlocale(LC_CTYPE_MASK, "C", (locale_t)0);
	locale_t c;

	CHECK(a != 0);
	CHECK(b != 0);
	if (!a || !b) {
		freelocale(a);
		freelocale(b);
		return;
	}
	/* newlocale("C") returns the same static musl object every time,
	 * so a reverse lookup by that object could hand out B instead. */
	CHECK(uselocale(a) == LC_GLOBAL_LOCALE);
	CHECK(uselocale(0) == a);
	CHECK(uselocale(b) == a);
	CHECK(uselocale(0) == b);
	CHECK(uselocale(LC_GLOBAL_LOCALE) == b);
	CHECK(uselocale(0) == LC_GLOBAL_LOCALE);
	freelocale(b);

	/* newlocale consumes an owning base; the returned handle is now
	 * the only handle for that locale. */
	c = newlocale(LC_CTYPE_MASK, "C", a);
	CHECK(c != 0);
	if (c) {
		CHECK(uselocale(c) == LC_GLOBAL_LOCALE);
		CHECK(uselocale(0) == c);
		CHECK(uselocale(LC_GLOBAL_LOCALE) == c);
		freelocale(c);
	} else {
		freelocale(a); /* base survives a failed call */
	}
}

static void test_fork_locale(void)
{
	pthread_t th[LOC_THREADS];
	struct loc_worker w[LOC_THREADS];
	int i;

	shared_a = newlocale(LC_ALL_MASK, "C", (locale_t)0);
	shared_b = shared_a ? duplocale(shared_a) : 0;
	CHECK(shared_a != 0);
	CHECK(shared_b != 0);
	if (!shared_a || !shared_b)
		return;
	/* Warm dlsym and the registry entries the child will look up. */
	{
		locale_t p = uselocale(shared_a);

		CHECK(p == LC_GLOBAL_LOCALE);
		CHECK(uselocale(p) == shared_a);
	}

	for (i = 0; i < LOC_THREADS; i++) {
		memset(&w[i], 0, sizeof w[i]);
		CHECK(pthread_create(&th[i], NULL, loc_worker_main,
				     &w[i]) == 0);
	}
	for (i = 0; i < 25; i++) {
		pid_t pid = fork();
		int status = 0;

		CHECK(pid >= 0);
		if (pid == 0) {
			locale_t prev, cur;

			alarm(10);
			prev = uselocale(shared_a);
			if (!prev)
				_exit(1);
			cur = uselocale(prev);
			/* musl shares one static "C" locale object between
			 * handles, but glibc preserves handle identity. */
			if (!cur || !isdigit_l('7', cur))
				_exit(2);
			if (cur != shared_a)
				_exit(3);
			if (uselocale(shared_b) == 0)
				_exit(4);
			if (uselocale(0) != shared_b)
				_exit(5);
			if (!isdigit_l('7', uselocale(0)))
				_exit(6);
			_exit(0);
		}
		if (pid > 0) {
			CHECK(waitpid(pid, &status, 0) == pid);
			if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0))
				fprintf(stderr,
					"locale fork child status %#x\n",
					status);
			CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		}
	}
	for (i = 0; i < LOC_THREADS; i++) {
		CHECK(pthread_join(th[i], NULL) == 0);
		CHECK(w[i].bad == 0);
	}
	freelocale(shared_a);
	freelocale(shared_b);
}

int main(void)
{
	locale_t loc, dup, derived, old;
	pthread_t th;

	loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
	CHECK(loc != 0);
	if (!loc)
		return 1;
	check_handle(loc);
	check_tables_match_musl(loc);

	/* duplocale creates an independent handle. */
	dup = duplocale(loc);
	CHECK(dup != 0);
	CHECK(dup != loc);
	if (dup) {
		check_handle(dup);
		freelocale(dup);
	}
	check_handle(loc); /* the original is unaffected */

	/* newlocale over an owning base consumes it, as glibc does; a
	 * fresh duplicate is the base so the original stays untouched. */
	derived = newlocale(LC_CTYPE_MASK, "C.UTF-8", duplocale(loc));
	CHECK(derived != 0);
	if (derived) {
		check_handle(derived);
		freelocale(derived);
	}
	check_handle(loc);

	/* glibc also accepts `1 << LC_ALL` as "all categories"; in glibc
	 * 2.41 LC_ALL is 6, so this is 0x40, not LC_ALL_MASK. */
	derived = newlocale(1 << LC_ALL, "C", (locale_t)0);
	CHECK(derived != 0);
	if (derived) {
		check_handle(derived);
		freelocale(derived);
	}

	/* LC_GLOBAL_LOCALE is a valid base, not a dereferenceable object. */
	derived = newlocale(LC_CTYPE_MASK, "C", LC_GLOBAL_LOCALE);
	CHECK(derived != 0);
	if (derived) {
		check_handle(derived);
		freelocale(derived);
	}

	/* Switch the thread and back; uselocale reports the previous
	 * locale, which for a fresh thread is the global sentinel. */
	old = uselocale(loc);
	CHECK(old == LC_GLOBAL_LOCALE);
	CHECK(uselocale(0) == loc);
	CHECK(isdigit_l('5', uselocale(0)));
	CHECK(isdigit_l(0xA9, uselocale(0)) == 0);

	/* Thread-local: the other thread gets its own locale setting. */
	CHECK(pthread_create(&th, 0, thread_main, loc) == 0);
	CHECK(pthread_join(th, 0) == 0);
	CHECK(uselocale(0) == loc); /* main thread was not changed */

	/* Restore the global locale. */
	CHECK(uselocale(old) == loc);
	CHECK(uselocale(0) == LC_GLOBAL_LOCALE);

	freelocale(loc);

	test_handle_identity();
	test_fork_locale();

	/* Error paths must fail cleanly, not return a fabricated handle. */
	errno = 0;
	CHECK(newlocale(0x4000, "C", (locale_t)0) == 0);
	CHECK(errno == EINVAL);
	errno = 0;
	CHECK(newlocale(LC_ALL_MASK, 0, (locale_t)0) == 0);
	CHECK(errno == EINVAL);
	CHECK(duplocale((locale_t)0) == 0);
	CHECK(uselocale((locale_t)0x1234) == 0);
	freelocale((locale_t)0);
	freelocale(LC_GLOBAL_LOCALE);

	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	puts("locale_compat OK");
	return 0;
}
