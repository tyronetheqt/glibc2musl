/*
 * glibc malloc internals.
 *
 * Programs normally call malloc/free directly (musl provides those).  A few
 * libraries reference the __libc_* names or the old hook variables; those
 * must exist and behave sanely.
 */
#include <errno.h>
#include <malloc.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "g2m.h"

void *pvalloc(size_t);

G2M_EXPORT void *__libc_malloc(size_t n) { return malloc(n); }
G2M_EXPORT void __libc_free(void *p) { free(p); }
G2M_EXPORT void *__libc_calloc(size_t n, size_t s) { return calloc(n, s); }
G2M_EXPORT void *__libc_realloc(void *p, size_t n) { return realloc(p, n); }
G2M_EXPORT void *__libc_memalign(size_t a, size_t n) { return memalign(a, n); }
G2M_EXPORT void *__libc_valloc(size_t n) { return valloc(n); }
G2M_EXPORT void *__libc_pvalloc(size_t n) { return pvalloc(n); }
G2M_EXPORT void *__libc_independent_calloc(size_t n, size_t s) { return calloc(n, s); }
G2M_EXPORT void *__libc_independent_realloc(void *p, size_t n) { return realloc(p, n); }

G2M_EXPORT void *pvalloc(size_t n)
{
	size_t page = (size_t)getpagesize();
	if (n > (size_t)-1 - page) { errno = ENOMEM; return NULL; }
	return valloc((n + page - 1) & ~(page - 1));
}

G2M_EXPORT int mallopt(int param, int value)
{
	(void)param; (void)value;
	return 1;
}

/* Legacy hook variables.  Modern glibc removed them; old libraries may
 * still assign to them, so give them real storage. */
G2M_EXPORT void *(*__malloc_hook)(size_t, const void *);
G2M_EXPORT void (*__free_hook)(void *, const void *);
G2M_EXPORT void *(*__realloc_hook)(void *, size_t, const void *);
G2M_EXPORT void *(*__memalign_hook)(size_t, size_t, const void *);
G2M_EXPORT void (*__after_morecore_hook)(void);
G2M_EXPORT void (*__malloc_initialize_hook)(void);

static void *g2m_morecore(long int size)
{
	return sbrk(size);
}
G2M_EXPORT void *(*__morecore)(long int) = g2m_morecore;

/* mallinfo ABI.  glibc's struct mallinfo is ten ints; mallinfo2 ten
 * size_t.  We report zeros: the fields are advisory statistics only. */
struct g2m_mallinfo {
	int arena, ordblks, smblks, hblks, hblkhd;
	int usmblks, fsmblks, uordblks, fordblks, keepcost;
};

struct g2m_mallinfo2 {
	size_t arena, ordblks, smblks, hblks, hblkhd;
	size_t usmblks, fsmblks, uordblks, fordblks, keepcost;
};

G2M_EXPORT struct g2m_mallinfo mallinfo(void)
{
	struct g2m_mallinfo m;
	memset(&m, 0, sizeof m);
	return m;
}

G2M_EXPORT struct g2m_mallinfo2 mallinfo2(void)
{
	struct g2m_mallinfo2 m;
	memset(&m, 0, sizeof m);
	return m;
}

G2M_EXPORT int malloc_info(int options, FILE *fp)
{
	/* glibc rejects unknown options with EINVAL. */
	if (options != 0) return EINVAL;
	if (!fp) return EINVAL;
	fputs("<malloc version=\"1\"></malloc>\n", fp);
	return 0;
}

G2M_EXPORT void malloc_stats(void)
{
}

G2M_EXPORT int malloc_trim(size_t pad)
{
	(void)pad;
	return 0;
}

G2M_EXPORT void mtrace(void)
{
}

G2M_EXPORT void muntrace(void)
{
}

G2M_EXPORT int mcheck(void (*abortfunc)(int))
{
	(void)abortfunc;
	return 0;
}

G2M_EXPORT int mcheck_pedantic(void (*abortfunc)(int))
{
	(void)abortfunc;
	return 0;
}

G2M_EXPORT int mprobe(void *p)
{
	(void)p;
	return 0;
}
