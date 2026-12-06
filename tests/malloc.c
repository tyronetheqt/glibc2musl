#define _GNU_SOURCE
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void *__libc_malloc(size_t);
extern void __libc_free(void *);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);

int main(void)
{
	char *p = __libc_malloc(32);
	struct mallinfo mi;
	struct mallinfo2 mi2;
	FILE *f;
	void *q;

	if (!p) return 1;
	strcpy(p, "x");
	p = __libc_realloc(p, 64);
	__libc_free(p);

	mi = mallinfo();
	mi2 = mallinfo2();
	(void)mi;
	(void)mi2;

	f = tmpfile();
	if (!f) return 2;
	if (malloc_info(0, f) != 0) return 3;
	fclose(f);

	q = pvalloc(10);
	if (!q) return 4;
	free(q);

	puts("malloc OK");
	return 0;
}
