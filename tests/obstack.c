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

	obstack_free(&ob, NULL);
	puts("obstack OK");
	return 0;
}
