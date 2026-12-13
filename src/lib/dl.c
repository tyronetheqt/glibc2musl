/*
 * glibc loader / dlfcn internals that cannot be expressed through musl's
 * public dl API.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"
#include "irelative.h"

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <link.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * glibc's <dlfcn.h> request values for dlinfo() and dlmopen().  musl only
 * declares RTLD_DI_LINKMAP, so fill in the rest with glibc's numbers.
 */
#ifndef RTLD_DI_LMID
#define RTLD_DI_LMID 1
#endif
#ifndef RTLD_DI_LINKMAP
#define RTLD_DI_LINKMAP 2
#endif
#ifndef RTLD_DI_SERINFO
#define RTLD_DI_SERINFO 4
#endif
#ifndef RTLD_DI_SERINFOSIZE
#define RTLD_DI_SERINFOSIZE 5
#endif
#ifndef RTLD_DI_ORIGIN
#define RTLD_DI_ORIGIN 6
#endif
#ifndef RTLD_DI_TLS_MODID
#define RTLD_DI_TLS_MODID 9
#endif
#ifndef RTLD_DI_TLS_DATA
#define RTLD_DI_TLS_DATA 10
#endif
#ifndef RTLD_DI_PHDR
#define RTLD_DI_PHDR 11
#endif
#ifndef LM_ID_BASE
#define LM_ID_BASE 0
#endif
#ifndef LM_ID_NEWLM
#define LM_ID_NEWLM -1
#endif

/* glibc's Dl_serpath/Dl_serinfo, mirrored because musl's headers omit
 * them.  The layout is the x86-64 glibc one. */
struct g2m_dl_serpath {
	char *dls_name;
	unsigned int dls_flags;
};

struct g2m_dl_serinfo {
	size_t dls_size;
	unsigned int dls_cnt;
	struct g2m_dl_serpath dls_serpath[1];
};

/* Mirror of glibc's public struct dl_find_object (x86-64 layout:
 * DLFO_STRUCT_HAS_EH_DBASE and DLFO_STRUCT_HAS_EH_COUNT are both 0). */
struct g2m_dl_find_object {
	unsigned long long dlfo_flags;
	void *dlfo_map_start;
	void *dlfo_map_end;
	struct link_map *dlfo_link_map;
	void *dlfo_eh_frame;
	unsigned long long reserved[7];
};

struct g2m_link_map {
	ElfW(Addr) l_addr;
	char *l_name;
	ElfW(Dyn) *l_ld;
	struct g2m_link_map *l_next;
	struct g2m_link_map *l_prev;
};

struct g2m_find_ctx {
	uintptr_t address;
	uintptr_t hit_start;
	uintptr_t hit_end;
	struct g2m_dl_find_object *result;
	struct g2m_link_map *link_map;
	char *name;
	size_t name_size;
	int found;
};

static int g2m_find_object(struct dl_phdr_info *info, size_t size, void *data)
{
	struct g2m_find_ctx *ctx = data;
	uintptr_t lo = UINTPTR_MAX, hi = 0;
	void *eh_frame = NULL;
	int in_object = 0;
	(void)size;

	for (int i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start, end;

		if (ph->p_type != PT_LOAD) continue;
		start = info->dlpi_addr + ph->p_vaddr;
		end = start + ph->p_memsz;
		if (start < lo) lo = start;
		if (end > hi) hi = end;
		if (ctx->address >= start && ctx->address < end) {
			in_object = 1;
			ctx->hit_start = start;
			ctx->hit_end = end;
		}
	}
	if (!in_object) return 0;

	for (int i = 0; i < info->dlpi_phnum; i++)
		if (info->dlpi_phdr[i].p_type == PT_GNU_EH_FRAME) {
			eh_frame = (void *)(info->dlpi_addr
					    + info->dlpi_phdr[i].p_vaddr);
			break;
		}
	ctx->result->dlfo_flags = 0;
	ctx->result->dlfo_map_start = (void *)lo;
	ctx->result->dlfo_map_end = (void *)hi;
	ctx->link_map->l_addr = info->dlpi_addr;
	{
		const char *src = g2m_irel_original_path(
			info->dlpi_name ? info->dlpi_name : "");
		size_t len = strnlen(src, ctx->name_size - 1);

		memcpy(ctx->name, src, len);
		ctx->name[len] = 0;
	}
	ctx->link_map->l_name = ctx->name;
	ctx->link_map->l_ld = NULL;
	ctx->link_map->l_next = NULL;
	ctx->link_map->l_prev = NULL;
	ctx->result->dlfo_link_map = (struct link_map *)ctx->link_map;
	ctx->result->dlfo_eh_frame = eh_frame;
	memset(ctx->result->reserved, 0, sizeof ctx->result->reserved);
	ctx->found = 1;
	return 1;
}

/*
 * Unwinders call this repeatedly for addresses inside the same object.  The
 * per-object answer is immutable (the musl loader never unmaps objects), so
 * answers are kept per thread, keyed by the exact PT_LOAD segment they were
 * derived from: an address in a gap between segments must still miss.
 * Cache entries are heap objects that are published once and never
 * overwritten, because a caller may keep the returned link map while making
 * the next call; only the thread-local array of pointers changes.
 *
 * A single entry thrashed whenever unwinding alternated between objects
 * (for example libc and the main program), re-walking dl_iterate_phdr and
 * allocating on every call.  A small set with an MRU-first probe keeps the
 * common repeated-address case at one comparison while letting a working
 * set of objects stay resident.
 */
#define G2M_FIND_CACHE_SLOTS 8

struct g2m_find_entry {
	struct g2m_dl_find_object result;
	struct g2m_link_map map;
	uintptr_t start;
	uintptr_t end;
	struct g2m_find_entry *all_next;
	char name[];
};

static _Thread_local struct g2m_find_entry
	*g2m_find_cache[G2M_FIND_CACHE_SLOTS];
/*
 * Every entry ever published, newest first: entries are immutable and a
 * caller may keep the link map it got back, so they are never freed.  The
 * small array above is only the hot set; without the full list an address
 * whose entry was evicted would be allocated again on its next call,
 * leaking one entry per call once the working set exceeds the hot set.
 */
static _Thread_local struct g2m_find_entry *g2m_find_all;
static _Thread_local unsigned long g2m_find_allocations;
static _Thread_local unsigned g2m_find_cache_mru;
static _Thread_local unsigned g2m_find_cache_next;

G2M_EXPORT int _dl_find_object(void *address, void *result)
{
	struct g2m_dl_find_object *r = result;
	/* dl_iterate_phdr runs the callback under the loader lock, so these
	 * are only read back by the same thread; thread-local keeps a
	 * concurrent caller of this function from overwriting them while
	 * the answer is copied out. */
	static _Thread_local struct g2m_link_map map;
	static _Thread_local char name[4096];
	struct g2m_find_ctx ctx = {
		.address = (uintptr_t)address,
		.result = r,
		.link_map = &map,
		.name = name,
		.name_size = sizeof name,
		.found = 0,
	};
	struct g2m_find_entry *e;
	unsigned i;

	if (!address || !result) return -1;
	if (!r) return -1;
	e = g2m_find_cache[g2m_find_cache_mru];
	if (e && ctx.address >= e->start && ctx.address < e->end)
		goto hit;
	for (i = 0; i < G2M_FIND_CACHE_SLOTS; i++) {
		e = g2m_find_cache[i];
		if (!e || ctx.address < e->start || ctx.address >= e->end)
			continue;
		g2m_find_cache_mru = i;
		goto hit;
	}
	for (e = g2m_find_all; e; e = e->all_next) {
		if (ctx.address < e->start || ctx.address >= e->end)
			continue;
		/* Promote it back into the hot set. */
		i = g2m_find_cache_next;
		g2m_find_cache[i] = e;
		g2m_find_cache_mru = i;
		g2m_find_cache_next = (i + 1) % G2M_FIND_CACHE_SLOTS;
		goto hit;
	}
	dl_iterate_phdr(g2m_find_object, &ctx);
	if (!ctx.found)
		return -1;
	{
		size_t len = strnlen(ctx.name, sizeof name);
		struct g2m_find_entry *n = malloc(sizeof *n + len + 1);

		if (!n)
			return 0;
		n->result = *r;
		n->map = *ctx.link_map;
		memcpy(n->name, ctx.name, len);
		n->name[len] = 0;
		n->map.l_name = n->name;
		n->result.dlfo_link_map = (struct link_map *)&n->map;
		n->start = ctx.hit_start;
		n->end = ctx.hit_end;
		n->all_next = g2m_find_all;
		g2m_find_all = n;
		g2m_find_allocations++;
		i = g2m_find_cache_next;
		g2m_find_cache[i] = n;
		g2m_find_cache_mru = i;
		g2m_find_cache_next = (i + 1) % G2M_FIND_CACHE_SLOTS;
		/* The caller gets the published entry, not the thread-local
		 * staging map, which the next call would overwrite. */
		*r = n->result;
	}
	return 0;
hit:
	*r = e->result;
	r->dlfo_link_map = (struct link_map *)&e->map;
	return 0;
}

struct g2m_object {
	uintptr_t base;
	uintptr_t address;
	const char *name;
	const ElfW(Phdr) *phdr;
	ElfW(Half) phnum;
	ElfW(Dyn) *dynamic;
	int first;
	int by_address;
	int found;
};

static struct g2m_link_map g2m_dlinfo_map;
static char g2m_dlinfo_name[4096];

static void g2m_object_fill(struct g2m_object *o,
			    const struct dl_phdr_info *info)
{
	o->base = info->dlpi_addr;
	o->name = g2m_irel_original_path(info->dlpi_name ? info->dlpi_name : "");
	o->phdr = info->dlpi_phdr;
	o->phnum = info->dlpi_phnum;
	o->dynamic = NULL;
	for (int i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		if (ph->p_type == PT_DYNAMIC)
			o->dynamic = (ElfW(Dyn) *)(info->dlpi_addr
						  + ph->p_vaddr);
	}
	o->found = 1;
}

static int g2m_object_cb(struct dl_phdr_info *info, size_t size, void *data)
{
	struct g2m_object *o = data;
	(void)size;

	if (o->first) {
		g2m_object_fill(o, info);
		return 1;
	}
	if (o->by_address) {
		for (int i = 0; i < info->dlpi_phnum; i++) {
			const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
			uintptr_t start;
			if (ph->p_type != PT_LOAD) continue;
			start = info->dlpi_addr + ph->p_vaddr;
			if (o->address >= start
			    && o->address < start + ph->p_memsz) {
				g2m_object_fill(o, info);
				return 1;
			}
		}
		return 0;
	}
	if (info->dlpi_addr == o->base) {
		g2m_object_fill(o, info);
		return 1;
	}
	return 0;
}

static int g2m_lookup_object(struct g2m_object *o)
{
	dl_iterate_phdr(g2m_object_cb, o);
	return o->found ? 0 : -1;
}

static void g2m_map_from_object(struct g2m_object *o)
{
	snprintf(g2m_dlinfo_name, sizeof g2m_dlinfo_name, "%s", o->name);
	g2m_dlinfo_map.l_addr = o->base;
	g2m_dlinfo_map.l_name = g2m_dlinfo_name;
	g2m_dlinfo_map.l_ld = o->dynamic;
	g2m_dlinfo_map.l_next = NULL;
	g2m_dlinfo_map.l_prev = NULL;
}

/*
 * RTLD_DEFAULT always names the first object in the namespace, so its
 * link_map never changes.  Cache an immutable copy: dlinfo(RTLD_DI_LINKMAP)
 * and every request derived from that map (ORIGIN, LMID, ...) then cost a
 * pointer load instead of a dl_iterate_phdr walk.  Entries are published
 * once and never freed (musl never unmaps objects), so a returned map stays
 * valid for the process lifetime.  Compare-exchange publication is safe for
 * the same reason as in misc.c's link-map snapshots: the list only grows.
 */
struct g2m_default_map {
	struct g2m_link_map map;
	char name[];
};

static _Atomic(struct g2m_default_map *) g2m_default_map;

static struct g2m_link_map *g2m_default_link_map(void)
{
	struct g2m_default_map *e, *n, *expected;
	struct g2m_object o;
	size_t len;

	e = atomic_load_explicit(&g2m_default_map, memory_order_acquire);
	if (e)
		return &e->map;

	memset(&o, 0, sizeof o);
	o.first = 1;
	if (g2m_lookup_object(&o))
		return NULL;
	len = strlen(o.name);
	n = malloc(sizeof *n + len + 1);
	if (!n) {
		/* Keep the uncached behaviour when memory is exhausted. */
		g2m_map_from_object(&o);
		return &g2m_dlinfo_map;
	}
	memcpy(n->name, o.name, len + 1);
	n->map.l_addr = o.base;
	n->map.l_name = n->name;
	n->map.l_ld = o.dynamic;
	n->map.l_next = NULL;
	n->map.l_prev = NULL;

	expected = NULL;
	if (atomic_compare_exchange_strong_explicit(&g2m_default_map,
						   &expected, n,
						   memory_order_acq_rel,
						   memory_order_acquire))
		return &n->map;
	/* Another thread published first; its entry is equivalent. */
	free(n);
	return &expected->map;
}

/*
 * RTLD_NEXT skips this shim, so this is the loader's own dlinfo.  Pointer
 * stores are idempotent and a resolved slot is never cleared, so concurrent
 * first calls are safe.
 */
static void *g2m_dlinfo_sym;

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

/*
 * Rewritten objects are dlopen()ed from /proc/self/fd/N by the IRELATIVE
 * rewriter.  Present the path the caller used instead, so dladdr() (which
 * walks dl_iterate_phdr) and every other consumer see the same name glibc
 * would report.  The replacement strings come from the rewriter's
 * lock-free registry and live for the process lifetime, because callbacks
 * may keep the pointer after returning.
 */
struct g2m_phdr_ctx {
	int (*callback)(struct dl_phdr_info *, size_t, void *);
	void *data;
};

static int g2m_phdr_trampoline(struct dl_phdr_info *info, size_t size,
			      void *data)
{
	struct g2m_phdr_ctx *ctx = data;
	struct dl_phdr_info copy = *info;

	if (info->dlpi_name)
		copy.dlpi_name = g2m_irel_original_path(info->dlpi_name);
	return ctx->callback(&copy, size, ctx->data);
}

static void *g2m_phdr_sym;

G2M_EXPORT int dl_iterate_phdr(int (*callback)(struct dl_phdr_info *, size_t,
					      void *), void *data)
{
	typedef int (*g2m_phdr_fn)(int (*)(struct dl_phdr_info *, size_t,
					  void *), void *);
	static _Thread_local int busy;
	struct g2m_phdr_ctx ctx;
	g2m_phdr_fn real;
	int r;

	if (!callback)
		return 0;
	real = (g2m_phdr_fn)g2m_next_sym(&g2m_phdr_sym, "dl_iterate_phdr");
	if (!real)
		return 0;
	if (busy)
		return real(callback, data);
	busy = 1;
	ctx.callback = callback;
	ctx.data = data;
	r = real(g2m_phdr_trampoline, &ctx);
	busy = 0;
	return r;
}

/*
 * Turn a dlinfo handle into a link_map snapshot.  Real dlopen handles are
 * first passed to the loader's own dlinfo(RTLD_DI_LINKMAP) (found through
 * RTLD_NEXT), which also validates them.  RTLD_DEFAULT and RTLD_NEXT have
 * no handle, so they are resolved through dl_iterate_phdr instead.
 */
static int g2m_map_for_handle(void *handle, void *caller,
			     struct g2m_link_map **out)
{
	struct g2m_object o;
	int (*real)(void *, int, void *);

	if (handle == RTLD_DEFAULT) {
		struct g2m_link_map *map = g2m_default_link_map();

		if (!map) {
			errno = EINVAL;
			return -1;
		}
		*out = map;
		return 0;
	}
	if (handle == RTLD_NEXT) {
		memset(&o, 0, sizeof o);
		o.by_address = 1;
		o.address = (uintptr_t)caller;
		if (!caller || g2m_lookup_object(&o)) {
			errno = EINVAL;
			return -1;
		}
		g2m_map_from_object(&o);
		*out = &g2m_dlinfo_map;
		return 0;
	}

	real = (int (*)(void *, int, void *))
		g2m_next_sym(&g2m_dlinfo_sym, "dlinfo");
	if (real && real != dlinfo) {
		struct g2m_link_map *map = NULL;
		if (real(handle, RTLD_DI_LINKMAP, &map) == 0 && map) {
			*out = map;
			return 0;
		}
		errno = EINVAL;
		return -1;
	}
	if (!real) dlerror(); /* drop the failed dlsym message */

	/*
	 * No loader dlinfo: musl's dlopen handle is its struct dso, whose
	 * first fields match the public link_map prefix.  Cross-check the
	 * base address against the objects dl_iterate_phdr reports.
	 */
	{
		struct g2m_link_map *map = handle;

		memset(&o, 0, sizeof o);
		o.base = (uintptr_t)map->l_addr;
		if (g2m_lookup_object(&o)) {
			errno = EINVAL;
			return -1;
		}
		*out = map;
		return 0;
	}
}

static void g2m_origin_of(const char *name, char *buf, size_t size)
{
	const char *slash;
	size_t len;

	name = g2m_irel_original_path(name);
	if (!name) name = "";
	slash = strrchr(name, '/');
	if (!slash) {
		/* A bare soname has no directory component. */
		snprintf(buf, size, ".");
		return;
	}
	len = (size_t)(slash - name);
	if (len == 0) len = 1; /* "/foo" -> "/" */
	if (len >= size) len = size - 1;
	memcpy(buf, name, len);
	buf[len] = 0;
}

static int g2m_object_for_map(struct g2m_link_map *map, struct g2m_object *o)
{
	memset(o, 0, sizeof *o);
	o->base = (uintptr_t)map->l_addr;
	return g2m_lookup_object(o);
}

static int g2m_has_tls(struct g2m_object *o)
{
	for (int i = 0; i < o->phnum; i++)
		if (o->phdr[i].p_type == PT_TLS) return 1;
	return 0;
}

G2M_EXPORT int dlinfo(void *handle, int request, void *arg)
{
	struct g2m_link_map *map;
	struct g2m_object o;
	char origin[PATH_MAX];

	if (!arg) {
		errno = EINVAL;
		return -1;
	}
	if (g2m_map_for_handle(handle, __builtin_return_address(0), &map))
		return -1;

	switch (request) {
	case RTLD_DI_LINKMAP:
		*(struct g2m_link_map **)arg = map;
		return 0;
	case RTLD_DI_LMID:
		/* There is only one (the base) namespace on musl. */
		*(long *)arg = LM_ID_BASE;
		return 0;
	case RTLD_DI_ORIGIN: {
		size_t len;

		g2m_origin_of(map->l_name, origin, sizeof origin);
		/*
		 * The glibc API has no size argument, so the caller is
		 * expected to pass a PATH_MAX buffer; truncate there.
		 */
		len = strlen(origin);
		if (len > PATH_MAX - 1) len = PATH_MAX - 1;
		memcpy(arg, origin, len);
		((char *)arg)[len] = 0;
		return 0;
	}
	case RTLD_DI_SERINFOSIZE: {
		struct g2m_dl_serinfo *si = arg;
		size_t nlen;

		g2m_origin_of(map->l_name, origin, sizeof origin);
		nlen = strlen(origin) + 1;
		if (nlen < 2) nlen = 2; /* glibc uses MAX (2, dirnamelen) */
		si->dls_cnt = 1;
		si->dls_size = sizeof *si + nlen;
		return 0;
	}
	case RTLD_DI_SERINFO: {
		struct g2m_dl_serinfo *si = arg;
		unsigned int slot = si->dls_cnt;
		char *name = (char *)&si->dls_serpath[slot];

		g2m_origin_of(map->l_name, origin, sizeof origin);
		si->dls_cnt = 1;
		si->dls_serpath[0].dls_name = name;
		si->dls_serpath[0].dls_flags = 0;
		memcpy(name, origin, strlen(origin) + 1);
		return 0;
	}
	case RTLD_DI_PHDR:
		if (g2m_object_for_map(map, &o)) {
			errno = EINVAL;
			return -1;
		}
		*(const ElfW(Phdr) **)arg = o.phdr;
		return o.phnum;
	case RTLD_DI_TLS_MODID:
		if (g2m_object_for_map(map, &o)) {
			errno = EINVAL;
			return -1;
		}
		if (g2m_has_tls(&o)) {
			/* The loader does not expose its module IDs. */
			errno = EINVAL;
			return -1;
		}
		*(size_t *)arg = 0;
		return 0;
	case RTLD_DI_TLS_DATA:
		if (g2m_object_for_map(map, &o)) {
			errno = EINVAL;
			return -1;
		}
		if (g2m_has_tls(&o)) {
			/* No public way to reach this thread's TLS block. */
			errno = EINVAL;
			return -1;
		}
		*(void **)arg = NULL;
		return 0;
	default:
		errno = EINVAL;
		return -1;
	}
}

/* ---- dlsym ---------------------------------------------------------- */

/*
 * musl's dlsym(RTLD_NEXT) starts at the caller's next entry in link-map
 * order.  glibc instead searches the caller's local scope, and for a
 * dlopen()ed object that includes the whole global scope, so a libc symbol
 * is still found from the last-loaded DSO.  libcef's localtime wrapper
 * relies on that: a NULL made it call itself through pthread_once until
 * the process deadlocked.
 *
 * Interpose dlsym: every other handle keeps musl's own answer, while
 * RTLD_NEXT searches after the caller's object first and, only when that
 * finds nothing, retries in the default scope.  The caller's object is
 * located by walking musl's link map directly, never through the
 * interposed dl_iterate_phdr() (whose own dlsym call would recurse).
 *
 * The real dlsym cannot be found with dlsym(RTLD_NEXT): a call from this
 * shim would resolve back to the interposer.  musl's debugger interface
 * exposes the head of the link map, whose dynamic symbol tables are
 * searched directly for the next definition of "dlsym".
 */

/* Mirror of musl's private struct debug prefix (ldso/dynlink.c). */
struct g2m_ld_debug {
	int ver;
	void *head;
};

extern struct g2m_ld_debug *g2m_dl_debug_addr __asm__("_dl_debug_addr");

/*
 * dlsym is reachable before musl runs any constructor: __libc_start_main()
 * is interposed and resolves itself with dlsym() first (init_array.c is
 * deliberately uninstrumented for that window).  The ASan runtime lives in
 * its own DSO whose constructor has therefore not run either, and it calls
 * dlsym(RTLD_NEXT) while initializing, so no part of this path may touch
 * ASan shadow memory.  Every function here is a pure pointer walk and
 * carries no instrumentation.
 */
#if defined(__GNUC__) && __has_attribute(no_sanitize_address)
# define G2M_EARLY __attribute__((no_sanitize_address))
#else
# define G2M_EARLY
#endif

struct g2m_dyn {
	const ElfW(Sym) *symtab;
	const char *strtab;
	size_t strsz;
	const uint32_t *hash;
	const uint32_t *gnu;
	const ElfW(Half) *versym;
};

#define G2M_SYM_OK_TYPES (1u << STT_NOTYPE | 1u << STT_OBJECT \
			  | 1u << STT_FUNC | 1u << STT_COMMON \
			  | 1u << STT_TLS)
#define G2M_SYM_OK_BINDS (1u << STB_GLOBAL | 1u << STB_WEAK \
			  | 1u << STB_GNU_UNIQUE)

G2M_EARLY
static int g2m_dyn_parse(struct g2m_dyn *d, uintptr_t base,
			 const ElfW(Dyn) *dyn)
{
	memset(d, 0, sizeof *d);
	if (!dyn)
		return 0;
	for (; dyn->d_tag != DT_NULL; dyn++) {
		switch (dyn->d_tag) {
		case DT_SYMTAB:
			d->symtab = (const ElfW(Sym) *)(base
						       + dyn->d_un.d_ptr);
			break;
		case DT_STRTAB:
			d->strtab = (const char *)(base + dyn->d_un.d_ptr);
			break;
		case DT_STRSZ:
			d->strsz = dyn->d_un.d_val;
			break;
		case DT_HASH:
			d->hash = (const uint32_t *)(base + dyn->d_un.d_ptr);
			break;
		case DT_GNU_HASH:
			d->gnu = (const uint32_t *)(base + dyn->d_un.d_ptr);
			break;
		case DT_VERSYM:
			d->versym = (const ElfW(Half) *)(base
							+ dyn->d_un.d_ptr);
			break;
		}
	}
	return d->symtab && d->strtab;
}

/* Bounded string equality against STRTAB+OFF. */
G2M_EARLY
static int g2m_sym_name_eq(const struct g2m_dyn *d, size_t off,
			   const char *name)
{
	const char *s;

	if (off >= d->strsz)
		return 0;
	s = d->strtab + off;
	for (; off < d->strsz; off++, s++, name++) {
		if (*s != *name)
			return 0;
		if (*s == 0)
			return 1;
	}
	return 0;
}

/* The SysV ELF hash, as used by musl's sysv_hash(). */
G2M_EARLY
static uint32_t g2m_sysv_hash(const char *s)
{
	uint32_t h = 0;

	while (*s) {
		h = 16 * h + (unsigned char)*s++;
		h ^= (h >> 24) & 0xf0;
	}
	return h & 0xfffffff;
}

G2M_EARLY
static uint32_t g2m_gnu_hash(const char *s)
{
	uint32_t h = 5381;

	while (*s)
		h += h * 32 + (unsigned char)*s++;
	return h;
}

G2M_EARLY
static int g2m_versym_ok(const struct g2m_dyn *d, uint32_t i)
{
	return !d->versym || (int16_t)d->versym[i] >= 0;
}

/*
 * First symbol called NAME in one object's dynamic symbol table, using
 * the same GNU-hash or SysV-hash walk as musl's loader.  Tables come from
 * objects musl already loaded and validated, so they are trusted the same
 * way musl trusts them.
 */
G2M_EARLY
static const ElfW(Sym) *g2m_sym_lookup(const struct g2m_dyn *d,
				       const char *name)
{
	const ElfW(Sym) *s;
	uint32_t h, i;

	if (d->gnu) {
		const size_t bits = 8 * sizeof(size_t);
		const uint32_t *g = d->gnu;
		const size_t *bloom = (const size_t *)(g + 4);
		uint32_t nbuckets = g[0], symoffset = g[1];
		uint32_t bloom_size = g[2], bloom_shift = g[3];
		const uint32_t *buckets, *chain;
		size_t word, mask;

		/* The ABI requires a power-of-two bloom size. */
		if (!nbuckets || !bloom_size
		    || (bloom_size & (bloom_size - 1)))
			return NULL;
		buckets = (const uint32_t *)(bloom + bloom_size);
		chain = buckets + nbuckets;
		h = g2m_gnu_hash(name);
		word = bloom[(h / bits) & (bloom_size - 1)];
		mask = (size_t)1 << (h % bits);
		mask |= (size_t)1 << ((h >> bloom_shift) % bits);
		if ((word & mask) != mask)
			return NULL;
		i = buckets[h % nbuckets];
		if (i < symoffset)
			return NULL;
		for (;;) {
			uint32_t ch = chain[i - symoffset];

			s = &d->symtab[i];
			if ((ch | 1) == (h | 1)
			    && g2m_versym_ok(d, i)
			    && g2m_sym_name_eq(d, s->st_name, name))
				return s;
			if (ch & 1)
				return NULL;
			i++;
		}
	}
	if (d->hash) {
		uint32_t nbucket = d->hash[0], nchain = d->hash[1];
		const uint32_t *buckets = d->hash + 2;
		const uint32_t *chain = buckets + nbucket;

		/* A malformed hash table must not divide by zero. */
		if (nbucket == 0)
			return NULL;
		h = g2m_sysv_hash(name);
		for (i = buckets[h % nbucket]; i && i < nchain;
		     i = chain[i]) {
			s = &d->symtab[i];
			if (g2m_versym_ok(d, i)
			    && g2m_sym_name_eq(d, s->st_name, name))
				return s;
		}
	}
	return NULL;
}

/* The symbol filters of musl's find_sym2() for dlsym (need_def == 0). */
G2M_EARLY
static int g2m_sym_usable(const ElfW(Sym) *s)
{
	unsigned type = s->st_info & 0xf;
	unsigned bind = s->st_info >> 4;

	if (!s->st_shndx)
		return 0;
	if (!s->st_value && type != STT_TLS)
		return 0;
	if (!((1u << type) & G2M_SYM_OK_TYPES))
		return 0;
	if (!((1u << bind) & G2M_SYM_OK_BINDS))
		return 0;
	return 1;
}

static void *g2m_dlsym_sym;

/* PT_LOAD range of MAP, read from its own ELF header.  The main
 * executable's link_map has l_addr 0 on non-PIE builds, so a zero base is
 * never dereferenced; such a caller is treated like musl's addr2dso()
 * failure, which starts the search after the first object anyway. */
G2M_EARLY
static int g2m_map_bounds(struct g2m_link_map *map, uintptr_t *lo,
			  uintptr_t *hi)
{
	const ElfW(Ehdr) *eh;
	const ElfW(Phdr) *ph;
	uintptr_t start, end, l = UINTPTR_MAX, h = 0;

	if (!map->l_addr)
		return 0;
	eh = (const void *)(uintptr_t)map->l_addr;
	if (eh->e_ident[EI_MAG0] != ELFMAG0
	    || eh->e_ident[EI_MAG1] != ELFMAG1
	    || eh->e_ident[EI_MAG2] != ELFMAG2
	    || eh->e_ident[EI_MAG3] != ELFMAG3
	    || eh->e_phentsize != sizeof(ElfW(Phdr)))
		return 0;
	ph = (const void *)((uintptr_t)eh + eh->e_phoff);
	for (int i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_LOAD)
			continue;
		start = map->l_addr + ph[i].p_vaddr;
		end = start + ph[i].p_memsz;
		if (start < l)
			l = start;
		if (end > h)
			h = end;
	}
	if (l >= h)
		return 0;
	*lo = l;
	*hi = h;
	return 1;
}

G2M_EARLY
static struct g2m_link_map *g2m_caller_map(uintptr_t caller)
{
	struct g2m_ld_debug *dbg = g2m_dl_debug_addr;
	struct g2m_link_map *map;
	uintptr_t lo, hi;

	if (!dbg)
		return NULL;
	for (map = dbg->head; map; map = map->l_next)
		if (g2m_map_bounds(map, &lo, &hi)
		    && caller >= lo && caller < hi)
			return map;
	return NULL;
}

static struct g2m_link_map *g2m_shim_map;

G2M_EARLY
static void *g2m_find_dlsym(void)
{
	struct g2m_ld_debug *dbg = g2m_dl_debug_addr;
	struct g2m_link_map *map;

	if (!dbg)
		return NULL;
	for (map = dbg->head; map; map = map->l_next) {
		struct g2m_dyn d;
		const ElfW(Sym) *s;
		void *p;

		if (!g2m_dyn_parse(&d, map->l_addr, map->l_ld))
			continue;
		s = g2m_sym_lookup(&d, "dlsym");
		if (!s || !g2m_sym_usable(s))
			continue;
		p = (void *)(map->l_addr + s->st_value);
		if (p == (void *)(uintptr_t)&dlsym) {
			/* This shim; remember it so its own callers can be
			 * told apart below. */
			g2m_shim_map = map;
			continue;
		}
		return p;
	}
	return NULL;
}

/* Pointer stores are idempotent and a resolved slot is never cleared, so
 * concurrent first calls are safe. */
G2M_EARLY
static void *g2m_real_dlsym(void)
{
	void *p = __atomic_load_n(&g2m_dlsym_sym, __ATOMIC_ACQUIRE);

	if (!p) {
		p = g2m_find_dlsym();
		if (p)
			__atomic_store_n(&g2m_dlsym_sym, p,
					 __ATOMIC_RELEASE);
	}
	return p;
}

/*
 * What musl's RTLD_NEXT lookup would find for CALLER: the first acceptable
 * definition after the object containing CALLER.  When CALLER is in no
 * object musl starts at the head object and searches from the second one.
 * A TLS definition is reported through TLS instead of being materialized;
 * the default-scope fallback in dlsym() resolves it.
 */
G2M_EARLY
static void *g2m_next_lookup(uintptr_t caller, const char *name, int *tls,
			     int *caller_is_shim)
{
	struct g2m_ld_debug *dbg = g2m_dl_debug_addr;
	struct g2m_link_map *map;

	*tls = 0;
	*caller_is_shim = 0;
	if (!dbg || !dbg->head)
		return NULL;
	map = g2m_caller_map(caller);
	if (map) {
		*caller_is_shim = map == g2m_shim_map;
		map = map->l_next;
	} else {
		map = ((struct g2m_link_map *)dbg->head)->l_next;
	}
	for (; map; map = map->l_next) {
		struct g2m_dyn d;
		const ElfW(Sym) *s;

		if (!g2m_dyn_parse(&d, map->l_addr, map->l_ld))
			continue;
		s = g2m_sym_lookup(&d, name);
		if (!s)
			continue;
		if ((s->st_info & 0xf) == STT_TLS) {
			*tls = 1;
			return NULL;
		}
		if (!g2m_sym_usable(s))
			continue;
		return (void *)(map->l_addr + s->st_value);
	}
	return NULL;
}

G2M_EARLY
G2M_EXPORT void *dlsym(void *handle, const char *name)
{
	typedef void *(*g2m_dlsym_fn)(void *, const char *);
	g2m_dlsym_fn real = (g2m_dlsym_fn)g2m_real_dlsym();
	void *r;
	int tls, caller_is_shim;

	if (!real)
		return NULL;
	if (handle != RTLD_NEXT)
		return real(handle, name);
	r = g2m_next_lookup((uintptr_t)__builtin_return_address(0), name,
			    &tls, &caller_is_shim);
	if (r)
		return r;
	/*
	 * Nothing usable after the caller: glibc still searches the
	 * caller's local scope, so retry in the default scope.  Calls made
	 * by the shim itself must not do that for code symbols: the
	 * default scope contains this shim, so the retry could hand an
	 * interposed function its own address and recurse (execveat()
	 * does exactly that).  musl's next-object answer is the right one
	 * for those calls.  TLS data cannot recurse, so it still falls
	 * through.
	 */
	if (caller_is_shim && !tls)
		return NULL;
	r = real(RTLD_DEFAULT, name);
	if (r)
		dlerror();
	return r;
}

/*
 * Test hook (tests/dl.c): entries ever allocated by this thread's
 * _dl_find_object cache.  Entries are never freed (callers may keep the
 * returned link map), so the count must stay bounded by the number of
 * distinct PT_LOAD ranges looked up, not by the number of calls.
 */
G2M_EXPORT unsigned long g2m_test_find_cache_allocations(void)
{
	return g2m_find_allocations;
}
