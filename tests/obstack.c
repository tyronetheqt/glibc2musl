/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <obstack.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define obstack_chunk_alloc malloc
#define obstack_chunk_free free

int main(void)
{
	struct obstack ob;
	char *s, *t, *u, *v;

	obstack_init(&ob);
	s = obstack_copy0(&ob, "hello", 5);
	t = obstack_copy0(&ob, " world", 6);
	if (strcmp(s, "hello") || strcmp(t, " world")) return 1;

	obstack_grow0(&ob, "abc", 3);
	u = obstack_finish(&ob);
	if (strcmp(u, "abc")) return 2;

	if (obstack_printf(&ob, "%d-%s", 42, "x") != 4) return 3;
	obstack_1grow(&ob, '\0');
	v = obstack_finish(&ob);
	if (strcmp(v, "42-x")) return 4;

	/* The direct formatter must agree with printf byte for byte. */
	{
		char want[64];
		int n;

		n = snprintf(want, sizeof want, "%d %i %u %c %%",
			     -2147483647 - 1, 7, 4294967295u, 'Z');
		if (obstack_printf(&ob, "%d %i %u %c %%",
				   -2147483647 - 1, 7, 4294967295u, 'Z') != n)
			return 5;
		obstack_1grow(&ob, '\0');
		v = obstack_finish(&ob);
		if (strcmp(v, want)) return 6;

		n = snprintf(want, sizeof want, "%s|%s", (char *)NULL, "tail");
		if (obstack_printf(&ob, "%s|%s", (char *)NULL, "tail") != n)
			return 7;
		obstack_1grow(&ob, '\0');
		v = obstack_finish(&ob);
		if (strcmp(v, want)) return 8;

		/* Width/flags are outside the fast subset: vsnprintf path. */
		n = snprintf(want, sizeof want, "%08x %+ld", 0xabc, 123L);
		if (obstack_printf(&ob, "%08x %+ld", 0xabc, 123L) != n)
			return 9;
		obstack_1grow(&ob, '\0');
		v = obstack_finish(&ob);
		if (strcmp(v, want)) return 10;
	}

	/* Longer than one chunk: the fast path must grow the obstack. */
	{
		char want[8192];
		char big[5000];
		int n;

		memset(big, 'q', sizeof big - 1);
		big[sizeof big - 1] = '\0';
		n = snprintf(want, sizeof want, "%s-%d", big, 5);
		if (obstack_printf(&ob, "%s-%d", big, 5) != n) return 11;
		obstack_1grow(&ob, '\0');
		v = obstack_finish(&ob);
		if (strcmp(v, want)) return 12;
	}

	obstack_free(&ob, NULL);
	puts("obstack OK");
	return 0;
}
