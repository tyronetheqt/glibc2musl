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

/* The glibc headers themselves must describe the layout the shim builds:
 * 13 data pointers, the three ctype tables, then 13 name pointers. */
_Static_assert(offsetof(struct __locale_struct, __ctype_b) == 0x68,
	       "glibc __ctype_b offset");
_Static_assert(offsetof(struct __locale_struct, __ctype_tolower) == 0x70,
	       "glibc __ctype_tolower offset");
_Static_assert(offsetof(struct __locale_struct, __ctype_toupper) == 0x78,
	       "glibc __ctype_toupper offset");
_Static_assert(offsetof(struct __locale_struct, __names) == 0x80,
	       "glibc __names offset");
_Static_assert(sizeof(struct __locale_struct) == 232,
	       "glibc locale_t size");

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
