/*
 * obstack_selftest.c -- self test for the obstack implementation.
 *
 * Compile normally to exercise the header's macro fast paths, or with
 * -DG2M_OBSTACK_NO_MACROS to exercise the exported function interface.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>
#include <obstack.h>

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			printf ("FAIL %s:%d: %s\n", __FILE__, __LINE__,	\
				#cond);					\
			failures++;					\
		}							\
	} while (0)

static void
abi_checks (void)
{
#if defined __x86_64__
	CHECK (sizeof (struct obstack) == 88);
	CHECK (offsetof (struct obstack, chunk_size) == 0);
	CHECK (offsetof (struct obstack, chunk) == 8);
	CHECK (offsetof (struct obstack, object_base) == 16);
	CHECK (offsetof (struct obstack, next_free) == 24);
	CHECK (offsetof (struct obstack, chunk_limit) == 32);
	CHECK (offsetof (struct obstack, temp) == 40);
	CHECK (offsetof (struct obstack, alignment_mask) == 48);
	CHECK (offsetof (struct obstack, chunkfun) == 56);
	CHECK (offsetof (struct obstack, freefun) == 64);
	CHECK (offsetof (struct obstack, extra_arg) == 72);
	CHECK (sizeof (struct _obstack_chunk) == 24);
	CHECK (offsetof (struct _obstack_chunk, limit) == 0);
	CHECK (offsetof (struct _obstack_chunk, prev) == 8);
	CHECK (offsetof (struct _obstack_chunk, contents) == 16);
#endif
}

static void
test_strings (void)
{
	struct obstack o;
	char *a, *b, *c;

	obstack_init (&o);

	a = obstack_copy (&o, "hello", 5);
	CHECK (a != NULL);
	CHECK (memcmp (a, "hello", 5) == 0);

	b = obstack_copy0 (&o, "world", 5);
	CHECK (b != NULL);
	CHECK (strcmp (b, "world") == 0);
	CHECK (b != a);	/* distinct objects */

	obstack_grow (&o, "abc", 3);
	obstack_1grow (&o, 'd');
	c = obstack_finish (&o);
	CHECK (c != NULL);
	CHECK (memcmp (c, "abcd", 4) == 0);

	CHECK (_obstack_allocated_p (&o, a));
	CHECK (_obstack_allocated_p (&o, b));
	CHECK (_obstack_allocated_p (&o, c));
	CHECK (!_obstack_allocated_p (&o, (void *) &failures));

	CHECK (_obstack_memory_used (&o) > 0);

	/* Free within the current chunk and reuse the space. */
	obstack_free (&o, c);
	{
		char *d = obstack_copy (&o, "xyz", 3);
		CHECK (d == c);
		CHECK (memcmp (d, "xyz", 3) == 0);
	}

	obstack_free (&o, NULL);
	CHECK (_obstack_memory_used (&o) == 0);
}

static void
test_growth (void)
{
	struct obstack o;
	char *first;
	char *big;
	int i;
	int ok = 1;

	obstack_init (&o);
	first = obstack_copy (&o, "first", 5);
	for (i = 0; i < 20000; i++)
		obstack_1grow (&o, (char) ('a' + i % 26));
	big = obstack_finish (&o);

	CHECK (memcmp (first, "first", 5) == 0);
	for (i = 0; i < 20000; i++)
		if (big[i] != (char) ('a' + i % 26))
			ok = 0;
	CHECK (ok);
	CHECK (big != first);
#if defined __x86_64__
	CHECK (((uintptr_t) big & 15) == 0);
#endif

	obstack_free (&o, NULL);
}

static void
test_blank_and_alloc (void)
{
	struct obstack o;
	int *arr;
	int i;

	obstack_init (&o);
	arr = obstack_alloc (&o, 16 * sizeof (int));
	CHECK (arr != NULL);
	for (i = 0; i < 16; i++)
		arr[i] = i * i;
	for (i = 0; i < 16; i++)
		CHECK (arr[i] == i * i);

	/* A zero-length object is still a valid object. */
	{
		void *empty = obstack_alloc (&o, 0);
		void *after = obstack_alloc (&o, 1);
		CHECK (empty != NULL);
		CHECK (after != NULL);
	}

	obstack_free (&o, NULL);
}

static void
test_ptr_int (void)
{
	struct obstack o;
	int x = 1234;
	void *out;

	obstack_init (&o);
	obstack_ptr_grow (&o, &x);
	obstack_int_grow (&o, 42);
	obstack_grow (&o, "tail", 4);
	out = obstack_finish (&o);

	{
		const void *got_p;
		int got_i;
		memcpy (&got_p, out, sizeof (got_p));
		memcpy (&got_i, (char *) out + sizeof (void *), sizeof (got_i));
		CHECK (got_p == &x);
		CHECK (got_i == 42);
		CHECK (memcmp ((char *) out + sizeof (void *) + sizeof (int),
			       "tail", 4) == 0);
	}
	obstack_free (&o, NULL);
}

static void
test_printf (void)
{
	struct obstack o;
	char *s;
	int n;

	obstack_init (&o);
	n = obstack_printf (&o, "%s-%d", "abc", 42);
	CHECK (n == 6);
	obstack_1grow (&o, '\0');
	s = obstack_finish (&o);
	CHECK (strcmp (s, "abc-42") == 0);

	/* printf appends to a growing object and does not finish it. */
	obstack_printf (&o, "x=%d", 7);
	obstack_printf (&o, ",y=%d", 8);
	obstack_1grow (&o, '\0');
	s = obstack_finish (&o);
	CHECK (strcmp (s, "x=7,y=8") == 0);

	/* Long output forces a new chunk. */
	obstack_printf (&o, "%05000d", 5);
	obstack_1grow (&o, '\0');
	s = obstack_finish (&o);
	CHECK (s != NULL);
	CHECK (strlen (s) == 5000);

	obstack_free (&o, NULL);
}

static void
test_fast (void)
{
	struct obstack o;
	void *ptr = (void *) 0x1234;
	const void *got_ptr;
	int got_int;
	char *out;

	obstack_init (&o);
	obstack_make_room (&o, 64);

	/* Keep pointer/integer fields aligned at the start. */
	obstack_ptr_grow_fast (&o, ptr);
	obstack_int_grow_fast (&o, 99);
	obstack_1grow_fast (&o, 'a');
	obstack_blank_fast (&o, 3);
	out = obstack_finish (&o);

	memcpy (&got_ptr, out, sizeof (got_ptr));
	memcpy (&got_int, (char *) out + sizeof (void *), sizeof (got_int));
	CHECK (got_ptr == ptr);
	CHECK (got_int == 99);
	CHECK (((char *) out)[sizeof (void *) + sizeof (int)] == 'a');

	obstack_free (&o, NULL);
}

static int alloc_count;
static int free_count;

static void *
counting_alloc (void *arg, size_t size)
{
	(void) arg;
	alloc_count++;
	return malloc (size);
}

static void
counting_free (void *arg, void *ptr)
{
	(void) arg;
	(void) ptr;
	free_count++;
	free (ptr);
}

static void
test_extra_arg_allocator (void)
{
	struct obstack o;
	int i;

	alloc_count = 0;
	free_count = 0;

	CHECK (_obstack_begin_1 (&o, 64, 0, counting_alloc, counting_free,
				 NULL) == 1);
	for (i = 0; i < 500; i++)
		obstack_1grow (&o, 'z');
	{
		char *s = obstack_finish (&o);
		CHECK (s[0] == 'z' && s[499] == 'z');
	}
	CHECK (alloc_count >= 2);
	obstack_free (&o, NULL);
	CHECK (free_count == alloc_count);
}

static void
test_free_to_older_chunk (void)
{
	struct obstack o;
	char *a, *b, *c;
	int i;

	obstack_init (&o);
	a = obstack_copy (&o, "aaa", 3);
	for (i = 0; i < 20000; i++)
		obstack_1grow (&o, 'q');
	b = obstack_finish (&o);
	CHECK (b != a);

	obstack_free (&o, a);
	c = obstack_copy (&o, "ccc", 3);
	CHECK (c == a);
	CHECK (memcmp (c, "ccc", 3) == 0);

	obstack_free (&o, NULL);
}

int
main (void)
{
	abi_checks ();
	test_strings ();
	test_growth ();
	test_blank_and_alloc ();
	test_ptr_int ();
	test_printf ();
	test_fast ();
	test_extra_arg_allocator ();
	test_free_to_older_chunk ();

	if (failures != 0)
		{
			printf ("obstack selftest: %d failure(s)\n", failures);
			return 1;
		}
	printf ("obstack selftest: all tests passed\n");
	return 0;
}
