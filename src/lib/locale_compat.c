/*
 * glibc locale_t ABI bridge.
 *
 * A glibc-compiled program treats locale_t as `struct __locale_struct *`
 * and may read the ctype pointers embedded in it: glibc's <ctype.h>
 * expands isdigit_l(c, l) to l->__ctype_b[c].  glibc 2.41's structure is
 * __locales[13], __ctype_b, __ctype_tolower, __ctype_toupper, __names[13]
 * (232 bytes on x86-64 with __ctype_b at 0x68; 116 bytes on i386 with
 * __ctype_b at 52), while musl's is a
 * 48-byte struct __locale_struct holding only cat[LC_ALL] (LC_ALL == 6).
 * Reading glibc's field from a musl handle therefore walks past the
 * object, and dereferencing the resulting garbage crashes.
 *
 * This file interposes the four locale-object entry points and keeps a
 * glibc-shaped wrapper for every musl handle:
 *
 *   - The wrapper's first six __locales[] entries mirror musl's cat[]
 *     pointers, so musl functions that accept a locale_t (strftime_l,
 *     strcoll_l, ...) keep working when handed the wrapper.
 *   - __ctype_b/__ctype_tolower/__ctype_toupper point at private
 *     384-entry, +128-biased tables copied from musl's __ctype_*_loc()
 *     tables.  Negative indices are zero, matching musl, and the tables
 *     stay valid for EOF and for negative signed char values.
 *
 * The real functions are resolved with dlsym(RTLD_NEXT) and a mutex
 * protects the wrapper registry.  Handles returned by newlocale and
 * duplocale own their musl locale; wrappers made on demand for uselocale
 * borrow it.  newlocale consumes an owning base like glibc does, but
 * duplicates a borrowed base (for example one returned by uselocale)
 * so it can never hand musl a handle that another part of the process
 * still owns.  Errors from musl are propagated; no wrapper is returned
 * when the real call failed.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <errno.h>
#include <locale.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* glibc 2.41: locale/bits/types/__locale_t.h.  The fields after
 * __locales are exposed deliberately so ctype macros can be efficient. */
struct g2m_glibc_locale {
	void *__locales[13];
	const unsigned short int *__ctype_b;
	const int *__ctype_tolower;
	const int *__ctype_toupper;
	const char *__names[13];
};

#if G2M_WORDSIZE == 64
_Static_assert(offsetof(struct g2m_glibc_locale, __ctype_b) == 0x68,
	       "glibc x86-64 __locale_struct.__ctype_b offset changed");
_Static_assert(offsetof(struct g2m_glibc_locale, __ctype_tolower) == 0x70,
	       "glibc x86-64 __locale_struct.__ctype_tolower offset changed");
_Static_assert(offsetof(struct g2m_glibc_locale, __ctype_toupper) == 0x78,
	       "glibc x86-64 __locale_struct.__ctype_toupper offset changed");
_Static_assert(offsetof(struct g2m_glibc_locale, __names) == 0x80,
	       "glibc x86-64 __locale_struct.__names offset changed");
_Static_assert(sizeof(struct g2m_glibc_locale) == 232,
	       "glibc x86-64 __locale_struct size changed");
#else
/*
 * i386 (locale/bits/types/__locale_t.h): __locales[13] is 52 bytes of
 * pointers, then the three ctype pointers (52/56/60) and __names[13] at
 * 64, for 116 bytes total.
 */
_Static_assert(offsetof(struct g2m_glibc_locale, __ctype_b) == 52,
	       "glibc i386 __locale_struct.__ctype_b offset changed");
_Static_assert(offsetof(struct g2m_glibc_locale, __ctype_tolower) == 56,
	       "glibc i386 __locale_struct.__ctype_tolower offset changed");
_Static_assert(offsetof(struct g2m_glibc_locale, __ctype_toupper) == 60,
	       "glibc i386 __locale_struct.__ctype_toupper offset changed");
_Static_assert(offsetof(struct g2m_glibc_locale, __names) == 64,
	       "glibc i386 __locale_struct.__names offset changed");
_Static_assert(sizeof(struct g2m_glibc_locale) == 116,
	       "glibc i386 __locale_struct size changed");
#endif

/* musl 1.2.6: src/internal/libc.h, struct __locale_struct { cat[6]; }. */
struct g2m_musl_locale {
	const void *cat[6];
};

struct g2m_locale {
	struct g2m_glibc_locale pub; /* must be first: this is the handle */
	struct g2m_locale *next;
	locale_t real;
	int owns_real;
};

/* Self-sufficient ctype tables: 384 entries, indexed by value + 128.
 * musl's tables are fixed for the life of the process, so one copy is
 * shared by every wrapper. */
#define G2M_CTYPE_ENTRIES 384
#define G2M_CTYPE_BIAS 128

static unsigned short int g2m_ctype_b[G2M_CTYPE_ENTRIES];
static int g2m_ctype_tolower[G2M_CTYPE_ENTRIES];
static int g2m_ctype_toupper[G2M_CTYPE_ENTRIES];
static int g2m_ctype_ready;

extern const unsigned short **__ctype_b_loc(void);
extern const int **__ctype_tolower_loc(void);
extern const int **__ctype_toupper_loc(void);

static pthread_mutex_t g2m_locale_lock = PTHREAD_MUTEX_INITIALIZER;
static struct g2m_locale *g2m_locales;

/*
 * The handle the calling thread last installed with uselocale(), and the
 * musl locale it stands for.  A real musl locale can be shared by many
 * handles (newlocale("C") always returns the same static object), so
 * looking a handle up by its real pointer can return a wrapper that
 * another thread owns and is about to free.  Remembering the handle the
 * thread itself installed preserves glibc's handle identity and keeps
 * uselocale(0) from handing out another thread's wrapper.  A zero handle
 * means the thread is on the global locale.
 */
static _Thread_local locale_t g2m_thread_handle;
static _Thread_local locale_t g2m_thread_real;

/*
 * After fork() only the calling thread survives, so a registry lock held
 * by another thread at that moment would stay locked forever in the child.
 * Reset it in the child; the parent's copy is untouched.  The registry is
 * published with a release store and unlinks are single pointer stores, so
 * a child forked in the middle of a mutation still sees a consistent list.
 */
static void g2m_build_ctype(void);

static void g2m_locale_atfork_child(void)
{
	g2m_locale_lock = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
	/* The fork may have interrupted g2m_build_ctype(), leaving the
	 * shared tables half copied in this child.  Rebuild them; the child
	 * is single-threaded, so no lock is needed. */
	g2m_ctype_ready = 0;
	g2m_build_ctype();
}

__attribute__((constructor))
static void g2m_locale_atfork_init(void)
{
	pthread_atfork(NULL, NULL, g2m_locale_atfork_child);
}

/* ---- real musl entry points ---------------------------------------- */

static void *g2m_newlocale_sym;
static void *g2m_duplocale_sym;
static void *g2m_freelocale_sym;
static void *g2m_uselocale_sym;

static void *g2m_next_sym(void *volatile *slot, const char *name)
{
	void *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);

	if (!p) {
		p = dlsym(RTLD_NEXT, name);
		if (p)
			__atomic_store_n(slot, p, __ATOMIC_RELEASE);
	}
	return p;
}

static locale_t g2m_real_newlocale(int mask, const char *name, locale_t base)
{
	union {
		void *obj;
		locale_t (*fn)(int, const char *, locale_t);
	} u;

	u.obj = g2m_next_sym(&g2m_newlocale_sym, "newlocale");
	if (!u.obj) {
		errno = ENOSYS;
		return 0;
	}
	return u.fn(mask, name, base);
}

static locale_t g2m_real_duplocale(locale_t loc)
{
	union {
		void *obj;
		locale_t (*fn)(locale_t);
	} u;

	u.obj = g2m_next_sym(&g2m_duplocale_sym, "duplocale");
	if (!u.obj) {
		errno = ENOSYS;
		return 0;
	}
	return u.fn(loc);
}

static void g2m_real_freelocale(locale_t loc)
{
	union {
		void *obj;
		void (*fn)(locale_t);
	} u;

	if (!loc || loc == LC_GLOBAL_LOCALE)
		return;
	u.obj = g2m_next_sym(&g2m_freelocale_sym, "freelocale");
	if (u.obj)
		u.fn(loc);
}

static locale_t g2m_real_uselocale(locale_t loc)
{
	union {
		void *obj;
		locale_t (*fn)(locale_t);
	} u;

	u.obj = g2m_next_sym(&g2m_uselocale_sym, "uselocale");
	if (!u.obj) {
		errno = ENOSYS;
		return 0;
	}
	return u.fn(loc);
}

/* ---- wrapper registry ---------------------------------------------- */

/* Called with g2m_locale_lock held. */
static void g2m_build_ctype(void)
{
	const unsigned short int *b;
	const int *lower, *upper;
	int i;

	if (g2m_ctype_ready)
		return;

	/* musl's setlocale is not thread-safe by design; a concurrent switch
	 * can mix tables from two locales, but every table read stays in
	 * bounds and the result is copied once for all wrappers. */
	b = *__ctype_b_loc();
	lower = *__ctype_tolower_loc();
	upper = *__ctype_toupper_loc();
	for (i = 0; i < G2M_CTYPE_ENTRIES; i++) {
		int c = i - G2M_CTYPE_BIAS;

		/* musl's tables are already +128 biased, but the
		 * negative half is specified here explicitly. */
		g2m_ctype_b[i] = c < 0 ? 0 : b[c];
		g2m_ctype_tolower[i] = c < 0 ? 0 : lower[c];
		g2m_ctype_toupper[i] = c < 0 ? 0 : upper[c];
	}
	g2m_ctype_ready = 1;
}

/* Called with g2m_locale_lock held. */
static struct g2m_locale *g2m_wrap(locale_t real, int owns_real)
{
	struct g2m_locale *w = calloc(1, sizeof *w);

	if (!w)
		return 0;
	w->real = real;
	w->owns_real = owns_real;

	g2m_build_ctype();
	w->pub.__ctype_b = g2m_ctype_b + G2M_CTYPE_BIAS;
	w->pub.__ctype_tolower = g2m_ctype_tolower + G2M_CTYPE_BIAS;
	w->pub.__ctype_toupper = g2m_ctype_toupper + G2M_CTYPE_BIAS;

	if (real && real != LC_GLOBAL_LOCALE) {
		const struct g2m_musl_locale *m =
			(const struct g2m_musl_locale *)(const void *)real;
		int i;

		for (i = 0; i < 6; i++)
			/* The glibc locale ABI stores these as void *;
			 * musl's locale data is read-only.  */
			w->pub.__locales[i] = (void *)(uintptr_t)m->cat[i];
	}

	w->next = g2m_locales;
	/* Publish only the fully initialized node.  A fork child copies the
	 * registry without taking the lock (the atfork child handler resets
	 * it), so the head must never become visible before w->next: at -O2
	 * GCC otherwise reorders these two stores and the child can see a
	 * one-element list that hides every older wrapper. */
	__atomic_store_n(&g2m_locales, w, __ATOMIC_RELEASE);
	return w;
}

/* Produce a glibc-shaped locale handle.  locale_t is a pointer to an
 * incomplete struct, so a direct cast of &w->pub is type punning that GCC
 * cannot validate; copying the address keeps the intended aliasing (pub is
 * the first member) without the punning cast. */
static locale_t g2m_handle(struct g2m_locale *w)
{
	locale_t h;
	void *p = &w->pub;

	memcpy(&h, &p, sizeof h);
	return h;
}

/* Called with g2m_locale_lock held. */
static struct g2m_locale *g2m_find_wrapper(locale_t handle)
{
	struct g2m_locale *w;

	for (w = g2m_locales; w; w = w->next)
		if (g2m_handle(w) == handle)
			return w;
	return 0;
}

/* Called with g2m_locale_lock held.  Only wrappers that borrow REAL: an
 * owning wrapper may belong to another thread, which is free to release it
 * while this thread still uses the handle. */
static struct g2m_locale *g2m_find_borrowed(locale_t real)
{
	struct g2m_locale *w;

	for (w = g2m_locales; w; w = w->next)
		if (w->real == real && !w->owns_real)
			return w;
	return 0;
}

/* Called with g2m_locale_lock held. */
static void g2m_unlink(struct g2m_locale *target)
{
	struct g2m_locale **pp;

	for (pp = &g2m_locales; *pp; pp = &(*pp)->next) {
		if (*pp == target) {
			*pp = target->next;
			return;
		}
	}
}

/* ---- mask translation ---------------------------------------------- */

/* glibc 2.41 numbers __LC_ALL as 6, so LC_ALL_MASK is every category bit
 * except bit 6 (0x1fbf) and `1 << LC_ALL` is 0x40.  musl has six
 * categories (LC_CTYPE..LC_MESSAGES), the same first six glibc numbers,
 * and defines LC_ALL_MASK as every bit.  The glibc categories musl does
 * not have (paper, name, address, telephone, measurement, identification)
 * carry only display data, so they are dropped rather than making
 * LC_ALL_MASK fail. */
#define G2M_GLIBC_LC_ALL_MASK 0x1fbf
#define G2M_GLIBC_LC_ALL_BIT 0x40
#define G2M_MUSL_LC_ALL_MASK 0x7fffffff
#define G2M_MUSL_SUPPORTED 0x3f

static int g2m_translate_mask(int mask)
{
	if (mask == G2M_MUSL_LC_ALL_MASK)
		return G2M_MUSL_SUPPORTED;
	if (mask == G2M_GLIBC_LC_ALL_BIT)
		mask = G2M_GLIBC_LC_ALL_MASK;
	else if (mask & ~G2M_GLIBC_LC_ALL_MASK) {
		errno = EINVAL;
		return -1;
	}
	return mask & G2M_MUSL_SUPPORTED;
}

/* ---- public entry points ------------------------------------------- */

G2M_EXPORT locale_t newlocale(int mask, const char *name, locale_t base)
{
	struct g2m_locale *base_w = 0;
	locale_t real_base = 0, real;
	struct g2m_locale *w;
	int owns_real_base = 0;
	int musl_mask;

	musl_mask = g2m_translate_mask(mask);
	if (musl_mask < 0)
		return 0;
	if (!name) {
		errno = EINVAL;
		return 0;
	}

	if (base == LC_GLOBAL_LOCALE) {
		/* musl's newlocale does not accept the sentinel, so start
		 * from a private copy of the current global locale. */
		real_base = g2m_real_duplocale(LC_GLOBAL_LOCALE);
		if (!real_base) {
			errno = ENOMEM;
			return 0;
		}
		owns_real_base = 1;
	} else if (base) {
		int valid_base;

		pthread_mutex_lock(&g2m_locale_lock);
		base_w = g2m_find_wrapper(base);
		valid_base = base_w && base_w->real;
		if (valid_base) {
			if (base_w->owns_real) {
				/* glibc consumes base; transfer it. */
				real_base = base_w->real;
			} else {
				/* Borrowed (uselocale): leave the owner's
				 * handle alone and work on a copy. */
				owns_real_base = 1;
				real_base = g2m_real_duplocale(base_w->real);
			}
		}
		pthread_mutex_unlock(&g2m_locale_lock);
		if (!valid_base) {
			errno = EINVAL;
			return 0;
		}
		if (!real_base) {
			errno = ENOMEM;
			return 0;
		}
	}

	real = g2m_real_newlocale(musl_mask, name, real_base);
	if (!real) {
		int saved = errno;

		/* musl leaves base untouched when it fails. */
		if (owns_real_base)
			g2m_real_freelocale(real_base);
		errno = saved;
		return 0;
	}

	pthread_mutex_lock(&g2m_locale_lock);
	if (base_w) {
		/* The base handle is consumed on success, as in glibc. */
		g2m_unlink(base_w);
		if (real != real_base)
			g2m_real_freelocale(real_base);
		free(base_w);
	} else if (owns_real_base && real != real_base) {
		g2m_real_freelocale(real_base);
	}
	w = g2m_wrap(real, 1);
	pthread_mutex_unlock(&g2m_locale_lock);

	if (!w) {
		g2m_real_freelocale(real);
		errno = ENOMEM;
		return 0;
	}
	return g2m_handle(w);
}

G2M_EXPORT locale_t duplocale(locale_t loc)
{
	struct g2m_locale *w;
	locale_t real;
	int valid = 1;

	if (!loc) {
		errno = EINVAL;
		return 0;
	}
	if (loc == LC_GLOBAL_LOCALE) {
		real = g2m_real_duplocale(LC_GLOBAL_LOCALE);
	} else {
		pthread_mutex_lock(&g2m_locale_lock);
		w = g2m_find_wrapper(loc);
		real = (w && w->real) ? g2m_real_duplocale(w->real) : 0;
		valid = w && w->real;
		pthread_mutex_unlock(&g2m_locale_lock);
		if (!valid) {
			errno = EINVAL;
			return 0;
		}
	}
	if (!real) {
		errno = ENOMEM;
		return 0;
	}

	pthread_mutex_lock(&g2m_locale_lock);
	w = g2m_wrap(real, 1);
	pthread_mutex_unlock(&g2m_locale_lock);
	if (!w) {
		g2m_real_freelocale(real);
		errno = ENOMEM;
		return 0;
	}
	return g2m_handle(w);
}

G2M_EXPORT void freelocale(locale_t loc)
{
	struct g2m_locale *w;
	int free_real;

	/* glibc's LC_GLOBAL_LOCALE is not a heap object; be tolerant
	 * instead of crashing like a raw glibc/musl freelocale would. */
	if (!loc || loc == LC_GLOBAL_LOCALE)
		return;

	pthread_mutex_lock(&g2m_locale_lock);
	w = g2m_find_wrapper(loc);
	if (!w) {
		pthread_mutex_unlock(&g2m_locale_lock);
		return;
	}
	g2m_unlink(w);

	free_real = w->owns_real && w->real &&
		    w->real != LC_GLOBAL_LOCALE;
	if (free_real) {
		struct g2m_locale *p;

		/* Built-in musl locales can be shared by several wrappers.
		 * Freeing them is a no-op, but skip it while another
		 * wrapper still references the handle. */
		for (p = g2m_locales; p; p = p->next)
			if (p->real == w->real) {
				free_real = 0;
				break;
			}
	}
	pthread_mutex_unlock(&g2m_locale_lock);

	if (free_real)
		g2m_real_freelocale(w->real);
	free(w);
}

G2M_EXPORT locale_t uselocale(locale_t loc)
{
	struct g2m_locale *w;
	locale_t real_new = 0, prev;
	locale_t prev_handle = g2m_thread_handle;
	locale_t prev_real = g2m_thread_real;

	if (loc == LC_GLOBAL_LOCALE) {
		real_new = LC_GLOBAL_LOCALE;
	} else if (loc) {
		pthread_mutex_lock(&g2m_locale_lock);
		w = g2m_find_wrapper(loc);
		if (w && w->real)
			real_new = w->real;
		pthread_mutex_unlock(&g2m_locale_lock);
		if (!real_new) {
			errno = EINVAL;
			return 0;
		}
	}

	prev = g2m_real_uselocale(real_new);
	if (!prev)
		return 0;

	if (loc) {
		g2m_thread_handle = loc == LC_GLOBAL_LOCALE ? 0 : loc;
		g2m_thread_real = loc == LC_GLOBAL_LOCALE ?
				  LC_GLOBAL_LOCALE : real_new;
	}

	/* glibc represents the global locale with this sentinel; callers
	 * compare against it, so it is returned unchanged. */
	if (prev == LC_GLOBAL_LOCALE)
		return LC_GLOBAL_LOCALE;

	/* Prefer the handle this thread installed.  It is revalidated in
	 * the registry because the caller may already have freed it (which
	 * glibc also treats as using a locale that is no longer valid). */
	if (prev_handle && prev_real == prev) {
		pthread_mutex_lock(&g2m_locale_lock);
		w = g2m_find_wrapper(prev_handle);
		if (w && w->real == prev) {
			pthread_mutex_unlock(&g2m_locale_lock);
			return prev_handle;
		}
		pthread_mutex_unlock(&g2m_locale_lock);
	}

	pthread_mutex_lock(&g2m_locale_lock);
	w = g2m_find_borrowed(prev);
	if (!w)
		w = g2m_wrap(prev, 0); /* created on demand; borrows prev */
	pthread_mutex_unlock(&g2m_locale_lock);

	if (!w) {
		/* Undo the switch rather than claim success. */
		g2m_real_uselocale(prev);
		errno = ENOMEM;
		return 0;
	}
	if (!loc) {
		/* The thread-local record was stale; cache the proxy so the
		 * next query does not have to search or allocate again. */
		g2m_thread_handle = g2m_handle(w);
		g2m_thread_real = prev;
	}
	return g2m_handle(w);
}
