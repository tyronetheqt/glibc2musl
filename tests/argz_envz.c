/*
 * glibc-linked checks for the argz/envz vector API, including the
 * __argz_* aliases implemented in src/lib/argz_envz.c.
 *
 * The vectors are NUL-separated strings with a trailing NUL; every length
 * counts the terminators too.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <argz.h>
#include <envz.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static int failures;

static void check_int(const char *what, int got, int want)
{
	if (got != want) {
		printf("FAIL %s: got %d, want %d\n", what, got, want);
		failures++;
	}
}

static void check_size(const char *what, size_t got, size_t want)
{
	if (got != want) {
		printf("FAIL %s: got %zu, want %zu\n", what, got, want);
		failures++;
	}
}

static void check_str(const char *what, const char *got, const char *want)
{
	if ((!got || !want) ? got != want : strcmp(got, want) != 0) {
		printf("FAIL %s: got %s, want %s\n", what,
		       got ? got : "(null)", want ? want : "(null)");
		failures++;
	}
}

static void check_ptr(const char *what, const void *got, const void *want)
{
	if (got != want) {
		printf("FAIL %s: got %p, want %p\n", what, got, want);
		failures++;
	}
}

/* Compare the entries of ARGZ with WANT[0..N-1]. */
static void check_entries(const char *what, const char *argz, size_t len,
			  const char *const *want, size_t n)
{
	char *entry = NULL;
	size_t i = 0;

	while ((entry = argz_next(argz, len, entry))) {
		char label[96];

		if (i >= n) {
			printf("FAIL %s: unexpected extra entry \"%s\"\n",
			       what, entry);
			failures++;
			return;
		}
		snprintf(label, sizeof label, "%s entry %zu", what, i);
		check_str(label, entry, want[i]);
		i++;
	}
	if (i != n) {
		printf("FAIL %s: got %zu entries, want %zu\n", what, i, n);
		failures++;
	}
}

static char *find_entry(char *argz, size_t len, const char *name)
{
	char *entry = NULL;

	while ((entry = argz_next(argz, len, entry)))
		if (strcmp(entry, name) == 0)
			return entry;
	return NULL;
}

/*
 * Map LEN bytes ending exactly at a guard page, so any read past the
 * declared length faults instead of quietly landing in heap slack.  Returns
 * the vector pointer and stores the mapping base in *BASE for munmap.
 */
static char *guard_vector(size_t len, void **base)
{
	long page = sysconf(_SC_PAGESIZE);
	char *p;

	if (page <= 0 || (size_t) page < len)
		return NULL;
	p = mmap(NULL, (size_t) page * 2, PROT_READ | PROT_WRITE,
		 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED)
		return NULL;
	if (mprotect(p + page, (size_t) page, PROT_NONE) != 0) {
		munmap(p, (size_t) page * 2);
		return NULL;
	}
	memset(p + page - len, 'A', len);
	*base = p;
	return p + page - len;
}

static void test_argz(void)
{
	static const char *const abc[] = { "a", "b", "c" };
	static const char *const abcde[] = { "a", "b", "c", "d", "e" };
	static const char *const axbcde[] = { "a", "x", "b", "c", "d", "e" };
	static const char *const abCCde[] = { "a", "b", "CC", "d", "e" };
	char *argz = NULL, *argz2 = NULL, *empty = NULL;
	size_t len = 0, len2 = 0, empty_len = 123;
	char *copy, *entry, *argv[8];
	unsigned int replaced = 0;

	check_int("argz_create_sep rc",
		  argz_create_sep("a:b::c", ':', &argz, &len), 0);
	check_size("argz_create_sep len", len, 6);
	check_size("argz_count", argz_count(argz, len), 3);
	check_str("argz first entry", argz, "a");
	check_entries("create_sep", argz, len, abc, 3);

	copy = malloc(len);
	memcpy(copy, argz, len);
	argz_stringify(copy, len, '/');
	check_str("argz_stringify", copy, "a/b/c");
	free(copy);

	check_int("argz_create_sep d:e",
		  argz_create_sep("d:e", ':', &argz2, &len2), 0);
	check_int("argz_append", argz_append(&argz, &len, argz2, len2), 0);
	free(argz2);
	check_size("argz_count after append", argz_count(argz, len), 5);
	check_entries("append", argz, len, abcde, 5);

	entry = find_entry(argz, len, "b");
	check_int("argz_insert", argz_insert(&argz, &len, entry, "x"), 0);
	check_size("argz_count after insert", argz_count(argz, len), 6);
	check_entries("insert", argz, len, axbcde, 6);

	entry = find_entry(argz, len, "x");
	argz_delete(&argz, &len, entry);
	check_size("argz_count after delete", argz_count(argz, len), 5);
	check_entries("delete", argz, len, abcde, 5);

	memset(argv, 0x7f, sizeof argv);
	argz_extract(argz, len, argv);
	check_str("extract 0", argv[0], "a");
	check_str("extract 1", argv[1], "b");
	check_str("extract 2", argv[2], "c");
	check_str("extract 3", argv[3], "d");
	check_str("extract 4", argv[4], "e");
	check_ptr("extract terminator", argv[5], NULL);

	check_int("argz_replace", argz_replace(&argz, &len, "c", "CC",
					       &replaced), 0);
	check_int("argz_replace count", (int)replaced, 1);
	check_entries("replace", argz, len, abCCde, 5);
	check_int("argz_replace no match",
		  argz_replace(&argz, &len, "zzz", "!", &replaced), 0);
	check_int("argz_replace count unchanged", (int)replaced, 1);

	check_int("argz_create_sep empty",
		  argz_create_sep("", ':', &empty, &empty_len), 0);
	check_ptr("empty argz", empty, NULL);
	check_size("empty len", empty_len, 0);
	check_size("argz_count empty", argz_count(empty, empty_len), 0);
	check_ptr("argz_next empty", argz_next(empty, empty_len, NULL), NULL);
	argz_extract(empty, empty_len, argv);
	check_ptr("argz_extract empty", argv[0], NULL);
	argz_stringify(empty, empty_len, ':');
	check_int("argz_append empty",
		  argz_append(&empty, &empty_len, NULL, 0), 0);
	argz_delete(&empty, &empty_len, NULL);
	check_int("argz_insert empty",
		  argz_insert(&empty, &empty_len, NULL, "solo"), 0);
	check_size("argz_count solo", argz_count(empty, empty_len), 1);
	entry = find_entry(empty, empty_len, "solo");
	argz_delete(&empty, &empty_len, entry);
	check_ptr("empty after delete", empty, NULL);
	check_size("empty len after delete", empty_len, 0);
	check_int("argz_replace empty",
		  argz_replace(&empty, &empty_len, "x", "y", NULL), 0);

	/* The __argz_* aliases.  Function pointers force the out-of-line
	 * symbols even though <argz.h> may provide extern inlines. */
	{
		size_t (*count_fn)(const char *, size_t) = __argz_count;
		/* volatile keeps the compiler from inlining the extern inline
		 * away, so the call really goes through the shim symbol. */
		char *(*volatile next_fn)(const char *, size_t, const char *) =
			__argz_next;
		void (*stringify_fn)(char *, size_t, int) = __argz_stringify;

		check_size("__argz_count", count_fn(argz, len), 5);
		check_ptr("__argz_next empty", next_fn(empty, empty_len,
						      NULL), NULL);

		copy = malloc(len);
		memcpy(copy, argz, len);
		stringify_fn(copy, len, '/');
		check_str("__argz_stringify", copy, "a/b/CC/d/e");
		free(copy);

		entry = NULL;
		entry = next_fn(argz, len, entry);
		check_str("__argz_next first", entry, "a");
		entry = next_fn(argz, len, entry);
		check_str("__argz_next second", entry, "b");

		/*
		 * Malformed vector regression: a one-byte vector with no
		 * terminator sits right before a guard page, so any read
		 * past the declared length faults instead of quietly
		 * landing in heap slack.
		 */
		{
			void *base = NULL;
			char *bad = guard_vector(1, &base);

			if (!bad)
				check_int("guard vector mmap", -1, 0);
			else {
				check_size("__argz_count unterminated",
					   count_fn(bad, 1), 0);
				check_ptr("__argz_next unterminated",
					  next_fn(bad, 1, bad), NULL);
				munmap(base,
				       (size_t) sysconf(_SC_PAGESIZE) * 2);
			}
		}

		/* A well-formed vector ending exactly at the guard page still
		 * works, and an empty entry is still an entry. */
		{
			void *base = NULL;
			char *vec = guard_vector(3, &base);

			if (!vec)
				check_int("guard vector mmap 2", -1, 0);
			else {
				memcpy(vec, "\0a\0", 3);
				check_size("__argz_count empty entry",
					   count_fn(vec, 3), 2);
				check_str("__argz_next empty entry",
					  next_fn(vec, 3, NULL), "");
				entry = next_fn(vec, 3, vec);
				check_str("__argz_next after empty entry",
					  entry, "a");
				check_ptr("__argz_next last entry",
					  next_fn(vec, 3, entry), NULL);
				munmap(base,
				       (size_t) sysconf(_SC_PAGESIZE) * 2);
			}
		}
	}

	free(argz);
}

static void test_envz(void)
{
	char *envz = NULL, *merge = NULL, *other = NULL;
	size_t envz_len = 0, merge_len = 0, other_len = 0;

	check_int("envz_add A", envz_add(&envz, &envz_len, "A", "1"), 0);
	check_int("envz_add B", envz_add(&envz, &envz_len, "B", "2"), 0);
	check_size("envz len", envz_len, 8);
	check_ptr("envz_entry A location", envz_entry(envz, envz_len, "A"),
		  envz);
	check_str("envz_entry A", envz_entry(envz, envz_len, "A"), "A=1");
	check_str("envz_get A", envz_get(envz, envz_len, "A"), "1");
	check_str("envz_get B", envz_get(envz, envz_len, "B"), "2");
	check_ptr("envz_entry missing", envz_entry(envz, envz_len, "Z"),
		  NULL);
	check_ptr("envz_get missing", envz_get(envz, envz_len, "Z"), NULL);
	check_str("envz_entry prefix is not a match",
		  envz_entry(envz, envz_len, "AA"), NULL);

	check_int("envz_add C", envz_add(&envz, &envz_len, "C", "3"), 0);
	check_size("envz count after C", argz_count(envz, envz_len), 3);
	check_str("envz_get C", envz_get(envz, envz_len, "C"), "3");

	/* Override merge replaces A and appends the new D. */
	check_int("merge add A=9", envz_add(&merge, &merge_len, "A", "9"), 0);
	check_int("merge add D=4", envz_add(&merge, &merge_len, "D", "4"), 0);
	check_int("envz_merge override",
		  envz_merge(&envz, &envz_len, merge, merge_len, 1), 0);
	free(merge);
	merge = NULL;
	check_str("override A", envz_get(envz, envz_len, "A"), "9");
	check_str("override D", envz_get(envz, envz_len, "D"), "4");
	check_str("override keeps B", envz_get(envz, envz_len, "B"), "2");
	check_str("override keeps C", envz_get(envz, envz_len, "C"), "3");
	check_size("envz count after override",
		   argz_count(envz, envz_len), 4);

	/* Non-override merge keeps the existing A and appends E. */
	check_int("other add A=7", envz_add(&other, &other_len, "A", "7"), 0);
	check_int("other add E=5", envz_add(&other, &other_len, "E", "5"), 0);
	check_int("envz_merge no override",
		  envz_merge(&envz, &envz_len, other, other_len, 0), 0);
	free(other);
	other = NULL;
	check_str("no-override A", envz_get(envz, envz_len, "A"), "9");
	check_str("no-override E", envz_get(envz, envz_len, "E"), "5");
	check_size("envz count after merge",
		   argz_count(envz, envz_len), 5);

	envz_remove(&envz, &envz_len, "B");
	check_ptr("removed B entry", envz_entry(envz, envz_len, "B"), NULL);
	check_str("remove keeps A", envz_get(envz, envz_len, "A"), "9");
	check_size("envz count after remove",
		   argz_count(envz, envz_len), 4);

	/* envz_strip drops null entries (no '='), not empty values. */
	check_int("envz_add null entry",
		  envz_add(&envz, &envz_len, "NULLENTRY", NULL), 0);
	check_int("envz_add empty value",
		  envz_add(&envz, &envz_len, "EMPTY", ""), 0);
	check_str("null entry present",
		  envz_entry(envz, envz_len, "NULLENTRY"), "NULLENTRY");
	envz_strip(&envz, &envz_len);
	check_ptr("null entry stripped",
		  envz_entry(envz, envz_len, "NULLENTRY"), NULL);
	check_str("empty value kept",
		  envz_get(envz, envz_len, "EMPTY"), "");
	check_str("strip keeps A", envz_get(envz, envz_len, "A"), "9");
	check_str("strip keeps C", envz_get(envz, envz_len, "C"), "3");
	check_size("envz count after strip",
		   argz_count(envz, envz_len), 5);

	free(envz);
}

int main(void)
{
	test_argz();
	test_envz();

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	return 0;
}
