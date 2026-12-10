/*
 * glibc malloc internals.
 *
 * Programs normally call malloc/free directly (musl provides those).  A few
 * libraries reference the __libc_* names or the old hook variables; those
 * must exist and behave sanely.
 *
 * musl's mallocng exposes neither tunables nor statistics.  Everything here
 * that looks like allocator introspection is therefore either a no-op or
 * reports zeros.  Nothing in this file replaces or wraps the allocator.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <malloc.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void *pvalloc(size_t);

/*
 * glibc's SVID/XPG mallopt parameters.  musl's <malloc.h> does not define
 * them, so mirror glibc's numbers when the headers do not provide them.
 */
#ifndef M_MXFAST
#define M_MXFAST 1
#endif
#ifndef M_NLBLKS
#define M_NLBLKS 2
#endif
#ifndef M_GRAIN
#define M_GRAIN 3
#endif
#ifndef M_KEEP
#define M_KEEP 4
#endif
#ifndef M_TRIM_THRESHOLD
#define M_TRIM_THRESHOLD (-1)
#endif
#ifndef M_TOP_PAD
#define M_TOP_PAD (-2)
#endif
#ifndef M_MMAP_THRESHOLD
#define M_MMAP_THRESHOLD (-3)
#endif
#ifndef M_MMAP_MAX
#define M_MMAP_MAX (-4)
#endif
#ifndef M_CHECK_ACTION
#define M_CHECK_ACTION (-5)
#endif
#ifndef M_PERTURB
#define M_PERTURB (-6)
#endif
#ifndef M_ARENA_TEST
#define M_ARENA_TEST (-7)
#endif
#ifndef M_ARENA_MAX
#define M_ARENA_MAX (-8)
#endif

G2M_EXPORT void *__libc_malloc(size_t n) { return malloc(n); }
G2M_EXPORT void __libc_free(void *p) { free(p); }
G2M_EXPORT void *__libc_calloc(size_t n, size_t s) { return calloc(n, s); }
G2M_EXPORT void *__libc_realloc(void *p, size_t n) { return realloc(p, n); }
G2M_EXPORT void *__libc_memalign(size_t a, size_t n) { return memalign(a, n); }
G2M_EXPORT void *__libc_valloc(size_t n) { return valloc(n); }
G2M_EXPORT void *__libc_pvalloc(size_t n) { return pvalloc(n); }
G2M_EXPORT void *__libc_independent_calloc(size_t n, size_t s) { return calloc(n, s); }
G2M_EXPORT void *__libc_independent_realloc(void *p, size_t n) { return realloc(p, n); }

/*
 * pvalloc rounds the request up to a whole page and returns page-aligned
 * memory.  musl does not export pvalloc, so build it from memalign.
 */
G2M_EXPORT void *pvalloc(size_t n)
{
	size_t page = (size_t)getpagesize();
	size_t rounded;

	if (page == 0)
		page = 4096;
	if (n > (size_t)-1 - (page - 1)) {
		errno = ENOMEM;
		return NULL;
	}
	rounded = ((n + page - 1) / page) * page;
	return memalign(page, rounded);
}

/* Value stored by mallopt(M_CHECK_ACTION).  glibc's default is 3. */
static int g2m_check_action = 3;

/*
 * musl mallocng has no fastbins, mmap threshold, arenas, trim threshold or
 * perturb byte, so none of these settings can be honored.  Known parameters
 * are accepted so that programs probing or configuring glibc's allocator do
 * not mistake the shim for a broken libc, but they change nothing.  Unknown
 * parameters return 0, as glibc does.
 */
G2M_EXPORT int mallopt(int param, int value)
{
	switch (param) {
	case M_MXFAST:
	case M_NLBLKS:
	case M_GRAIN:
	case M_KEEP:
	case M_TRIM_THRESHOLD:
	case M_TOP_PAD:
	case M_MMAP_THRESHOLD:
	case M_MMAP_MAX:
	case M_PERTURB:
	case M_ARENA_TEST:
	case M_ARENA_MAX:
		return 1;
	case M_CHECK_ACTION:
		/* Kept for mcheck(), which cannot check anything here. */
		g2m_check_action = value;
		return 1;
	default:
		return 0;
	}
}

G2M_EXPORT int __libc_mallopt(int param, int value)
{
	return mallopt(param, value);
}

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

G2M_EXPORT struct g2m_mallinfo __libc_mallinfo(void)
{
	return mallinfo();
}

/*
 * Emit glibc's XML shape with zeroed counters.  musl mallocng does not
 * expose arena or size-class statistics, and inventing numbers would be
 * worse than reporting zeros.
 */
G2M_EXPORT int malloc_info(int options, FILE *fp)
{
	if (options != 0 || !fp) {
		errno = EINVAL;
		return -1;
	}
	fputs("<malloc version=\"1\">\n"
	      "<!-- musl mallocng does not expose statistics; counters are zero -->\n"
	      "<heap nr=\"0\">\n"
	      "<sizes>\n"
	      "</sizes>\n"
	      "<total type=\"fast\" count=\"0\" size=\"0\"/>\n"
	      "<total type=\"rest\" count=\"0\" size=\"0\"/>\n"
	      "<system type=\"current\" size=\"0\"/>\n"
	      "<system type=\"max\" size=\"0\"/>\n"
	      "<aspace type=\"total\" size=\"0\"/>\n"
	      "<aspace type=\"mprotect\" size=\"0\"/>\n"
	      "</heap>\n"
	      "<total type=\"fast\" count=\"0\" size=\"0\"/>\n"
	      "<total type=\"rest\" count=\"0\" size=\"0\"/>\n"
	      "<total type=\"mmap\" count=\"0\" size=\"0\"/>\n"
	      "<system type=\"current\" size=\"0\"/>\n"
	      "<system type=\"max\" size=\"0\"/>\n"
	      "<aspace type=\"total\" size=\"0\"/>\n"
	      "<aspace type=\"mprotect\" size=\"0\"/>\n"
	      "</malloc>\n", fp);
	if (ferror(fp)) {
		errno = EIO;
		return -1;
	}
	return 0;
}

G2M_EXPORT void malloc_stats(void)
{
	/* glibc prints per-arena totals; musl has none to print. */
	fputs("malloc_stats: musl mallocng does not expose arena statistics\n",
	      stderr);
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

/*
 * glibc's mcheck installs allocator wrappers that validate chunk headers.
 * The shim must never replace or wrap the allocator, and musl provides no
 * heap consistency checking, so there is no honest way to enable it.
 * Fail with ENOSYS instead of pretending that checking is active.
 */
G2M_EXPORT int mcheck(void (*abortfunc)(int))
{
	(void)abortfunc;
	(void)g2m_check_action;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int mcheck_pedantic(void (*abortfunc)(int))
{
	(void)abortfunc;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT void mcheck_check_all(void)
{
	/* No checking can be enabled, so there is nothing to check. */
}

/* mprobe's MCHECK_DISABLED, the glibc enum value for "no checking". */
G2M_EXPORT int mprobe(void *p)
{
	(void)p;
	return -1;
}

/*
 * Legacy hook variables from the pre-2.34 glibc malloc ABI.  They are
 * writable storage so old libraries can assign to them, but musl never
 * calls them.  All are weak so a program or another DSO may provide its
 * own definition.
 */
G2M_WEAK G2M_EXPORT void *(*__malloc_hook)(size_t, const void *);
G2M_WEAK G2M_EXPORT void (*__free_hook)(void *, const void *);
G2M_WEAK G2M_EXPORT void *(*__realloc_hook)(void *, size_t, const void *);
G2M_WEAK G2M_EXPORT void *(*__memalign_hook)(size_t, size_t, const void *);
G2M_WEAK G2M_EXPORT void (*__after_morecore_hook)(void);
G2M_WEAK G2M_EXPORT void (*__malloc_initialize_hook)(void);
G2M_WEAK G2M_EXPORT void *mallwatch;

static void *g2m_morecore(long int size)
{
	return sbrk(size);
}

G2M_EXPORT void *__default_morecore(long int size)
{
	return g2m_morecore(size);
}

/*
 * Unlike the hooks above, __morecore has always been initialized to the
 * default sbrk-based implementation; callers invoke it through this pointer.
 * Keeping it callable is more faithful than a NULL pointer, even though musl
 * does not use it.
 */
G2M_WEAK G2M_EXPORT void *(*__morecore)(long int) = g2m_morecore;
