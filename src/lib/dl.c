/*
 * glibc loader / dlfcn internals that cannot be expressed through musl's
 * public dl API.
 */
#include "g2m.h"

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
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
		if (ph->p_type == PT_GNU_EH_FRAME)
			eh_frame = (void *)(info->dlpi_addr + ph->p_vaddr);
		if (ph->p_type != PT_LOAD) continue;
		uintptr_t start = info->dlpi_addr + ph->p_vaddr;
		uintptr_t end = start + ph->p_memsz;
		if (start < lo) lo = start;
		if (end > hi) hi = end;
		if (ctx->address >= start && ctx->address < end)
			in_object = 1;
	}
	if (!in_object) return 0;

	ctx->result->dlfo_flags = 0;
	ctx->result->dlfo_map_start = (void *)lo;
	ctx->result->dlfo_map_end = (void *)hi;
	ctx->link_map->l_addr = info->dlpi_addr;
	snprintf(ctx->name, ctx->name_size, "%s",
		 info->dlpi_name ? info->dlpi_name : "");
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

G2M_EXPORT int _dl_find_object(void *address, void *result)
{
	struct g2m_dl_find_object *r = result;
	static struct g2m_link_map map;
	static char name[4096];
	struct g2m_find_ctx ctx = {
		.address = (uintptr_t)address,
		.result = r,
		.link_map = &map,
		.name = name,
		.name_size = sizeof name,
		.found = 0,
	};

	if (!address || !result) return -1;
	if (!r) return -1;
	dl_iterate_phdr(g2m_find_object, &ctx);
	return ctx.found ? 0 : -1;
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
	o->name = info->dlpi_name ? info->dlpi_name : "";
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
		memset(&o, 0, sizeof o);
		o.first = 1;
		if (g2m_lookup_object(&o)) {
			errno = EINVAL;
			return -1;
		}
		g2m_map_from_object(&o);
		*out = &g2m_dlinfo_map;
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
	case RTLD_DI_ORIGIN:
		g2m_origin_of(map->l_name, origin, sizeof origin);
		/*
		 * The glibc API has no size argument, so the caller is
		 * expected to pass a PATH_MAX buffer; truncate there.
		 */
		strncpy((char *)arg, origin, PATH_MAX - 1);
		((char *)arg)[PATH_MAX - 1] = 0;
		return 0;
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
