/*
 * Misc glibc ABI compatibility.
 *
 * The important one here is strerror_r: glibc's strerror_r is the GNU
 * variant (returns char *), while musl's is the POSIX variant (returns int).
 * glibc binaries built with _GNU_SOURCE call strerror_r expecting a pointer,
 * so a preloaded shim has to restore the glibc ABI.  The POSIX variant is
 * exported by glibc as __xpg_strerror_r.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <malloc.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>

#ifndef RTLD_DL_SYMENT
#define RTLD_DL_SYMENT 1
#endif
#ifndef RTLD_DL_LINKMAP
#define RTLD_DL_LINKMAP 2
#endif
#ifndef LM_ID_BASE
#define LM_ID_BASE 0
#endif
#ifndef LM_ID_NEWLM
#define LM_ID_NEWLM -1
#endif

/* ---- process-wide globals glibc exports ------------------------------ */

G2M_EXPORT void *__libc_stack_end;
G2M_EXPORT char **__libc_argv;
G2M_EXPORT int __libc_argc;
G2M_EXPORT int __libc_enable_secure;
G2M_EXPORT char __libc_single_threaded = 0; /* pessimistic: assume threads */
G2M_EXPORT char **_dl_argv;

/* Minimal debugger interface.  We cannot keep it updated without a real
 * loader, but the symbol must exist for debuggers/profilers to link. */
struct r_debug_g2m {
	int r_version;
	struct link_map *r_map;
	ElfW(Addr) r_brk;
	int r_state;
	ElfW(Addr) r_ldbase;
};
G2M_EXPORT struct r_debug_g2m _r_debug = { 1, 0, 0, 0, 0 };

/*
 * The initial process stack is laid out as
 *
 *   argc, argv[0..argc-1], NULL, envp[0..], NULL, auxv pairs, AT_NULL, strings
 *
 * When a glibc program is started through the loader stub, the loader
 * rewrites argc/argv in place so that they describe the application (its own
 * options are dropped), but it exports no pointer to them.  /proc/self/cmdline
 * still contains the loader invocation, so it cannot be used.
 *
 * AT_RANDOM points into the string area above the auxiliary vector.  Walk
 * down to the vector, then down past the environment block to argv's NULL
 * terminator, and finally locate argc by its self-describing value.  Every
 * word read lies in the initial stack mapping, which is alive for the whole
 * process (also when the shim is dlopen()ed later).
 *
 * Returns 1 and fills ARGCP, ARGVP and ARGCP_ADDR on success.
 */
static int g2m_initial_argc_argv(int *argcp, char ***argvp, void **argcp_addr)
{
	uintptr_t random = (uintptr_t)getauxval(AT_RANDOM);
	uintptr_t q, auxv, limit;
	size_t *p;
	int argc;

	if (random == 0)
		return 0;

	/* The search is bounded to 1 MiB below the string area.  */
	limit = random > (1u << 20) ? random - (1u << 20) : 0;

	/* Locate the AT_RANDOM pair.  Stack words are pointer-aligned.  */
	for (q = random & ~(uintptr_t)(sizeof(uintptr_t) - 1);
	     q > limit + 2 * sizeof(uintptr_t);
	     q -= sizeof(uintptr_t))
		if (((size_t *)q)[0] == AT_RANDOM
		    && ((size_t *)q)[1] == random)
			break;
	if (q <= limit + 2 * sizeof(uintptr_t))
		return 0;

	/* Walk up (in address order) to the first auxiliary vector pair.
	   The word before it is the environment block's NULL terminator.  */
	for (auxv = q; auxv >= limit + 2 * sizeof(uintptr_t);
	     auxv -= 2 * sizeof(uintptr_t)) {
		size_t type = ((size_t *)auxv)[-2];

		if (type == AT_NULL || type > 63)
			break;
	}
	if (auxv <= limit + 2 * sizeof(uintptr_t))
		return 0;

	/* Skip the environment pointers to argv's NULL terminator.  Each
	   non-NULL entry names a string above the vector, like argv.  */
	p = (size_t *)auxv - 2;
	while (p > (size_t *)limit && *p != 0) {
		if ((uintptr_t)*p <= auxv
		    || (uintptr_t)*p >= random + (1u << 20))
			return 0;
		p--;
	}
	if (*p != 0)
		return 0;

	/* argc is the small word just below argv[0], and equals the number
	   of argv entries above it.  Validate the candidate's argv[0] as a
	   pointer into the string area to reject stray stack values.  */
	for (argc = 1; argc < 4096; argc++) {
		char *arg0;

		if (p[-(argc + 1)] != (size_t)argc)
			continue;
		arg0 = (char *)((char **)p)[-argc];
		if ((uintptr_t)arg0 <= auxv
		    || (uintptr_t)arg0 >= random + (1u << 20))
			continue;
		*argcp = argc;
		*argvp = (char **)(p - argc);
		*argcp_addr = (void *)(p - argc - 1);
		return 1;
	}
	return 0;
}

static void g2m_init(void) __attribute__((constructor(101)));

static void g2m_init(void)
{
	char buf[4096];
	ssize_t n;
	char *p, *end;
	int argc = 0;
	char **argv;
	void *argc_addr = NULL;

	/*
	 * Match musl's libc.secure rule (see __libc_start_main.c): the
	 * process is secure when the kernel marked it AT_SECURE (setuid,
	 * setgid, file capabilities) or the ids disagree.  musl's
	 * getauxval(AT_SECURE) already folds the id check in, but compare
	 * them explicitly as well so the answer does not depend on that.
	 */
	__libc_enable_secure = getauxval(AT_SECURE) != 0
		|| getuid() != geteuid() || getgid() != getegid();

	/* Reconstruct argc/argv for the few libraries that read them.  The
	   initial stack is authoritative; /proc/self/cmdline is only a last
	   resort for environments without an auxiliary vector.  */
	if (!g2m_initial_argc_argv(&argc, &argv, &argc_addr)) {
		n = 0;
		{
			int fd = open("/proc/self/cmdline", O_RDONLY);

			if (fd >= 0) {
				n = read(fd, buf, sizeof buf - 1);
				close(fd);
			}
		}
		if (n > 0) {
			buf[n] = 0;
			for (p = buf, end = buf + n; p < end;
			     p += strlen(p) + 1)
				argc++;
			argv = calloc((size_t)argc + 1, sizeof(char *));
			if (argv) {
				int i = 0;

				for (p = buf; p < end; p += strlen(p) + 1) {
					argv[i] = strdup(p);
					if (!argv[i])
						break;
					i++;
				}
				argv[i] = 0;
				argc = i;
			}
		} else {
			argc = 0;
			argv = calloc(1, sizeof(char *));
		}
	}
	__libc_argc = argc;
	__libc_argv = argv;
	_dl_argv = argv;
	/* glibc's __libc_stack_end is the initial stack pointer, i.e. the
	   address of argc.  For the fallback there is no better bound than
	   the environment block.  */
	if (argc_addr)
		__libc_stack_end = argc_addr;
	else
		__libc_stack_end = (void *)environ;
	if (!__libc_stack_end)
		__libc_stack_end = __builtin_frame_address(0);
}

/* ---- strerror_r ABI -------------------------------------------------- */

/* musl's headers declare the POSIX variant; use an asm label so both the
 * GNU and POSIX ABIs can be exported from the same translation unit. */
G2M_EXPORT char *g2m_strerror_r(int errnum, char *buf, size_t buflen)
	__asm__("strerror_r");

G2M_EXPORT char *g2m_strerror_r(int errnum, char *buf, size_t buflen)
{
	const char *msg = strerror(errnum);
	size_t len;

	if (!buf || !buflen) return (char *)(uintptr_t)msg;
	len = strlen(msg);
	if (len < buflen) {
		memcpy(buf, msg, len + 1);
		return buf;
	}
	memcpy(buf, msg, buflen - 1);
	buf[buflen - 1] = 0;
	errno = ERANGE;
	return buf;
}

G2M_EXPORT int g2m_xpg_strerror_r(int errnum, char *buf, size_t buflen)
	__asm__("__xpg_strerror_r");

G2M_EXPORT int g2m_xpg_strerror_r(int errnum, char *buf, size_t buflen)
{
	const char *msg;
	size_t len;
	int known;

	/*
	 * musl's strerror indexes its table by code, so negative values
	 * must not reach it.  It also returns the same catch-all text for
	 * every unknown code as for 0; glibc's __strerror_r formats those
	 * into buf and reports EINVAL.
	 */
	if (errnum == 0) {
		msg = strerror(0);
		known = 1;
	} else if (errnum > 0) {
		msg = strerror(errnum);
		known = strcmp(msg, strerror(0)) != 0;
	} else {
		msg = NULL;
		known = 0;
	}
	if (!known) {
		if (buf != NULL && buflen > 0)
			snprintf(buf, buflen, "Unknown error %d", errnum);
		return EINVAL;
	}
	/* glibc returns ERANGE for a known code with no room at all. */
	if (buf == NULL || buflen == 0)
		return ERANGE;
	len = strlen(msg);
	if (len >= buflen) {
		memcpy(buf, msg, buflen - 1);
		buf[buflen - 1] = 0;
		return ERANGE;
	}
	memcpy(buf, msg, len + 1);
	return 0;
}

/* ---- dl* extensions -------------------------------------------------- */

G2M_EXPORT void *__libc_dlopen_mode(const char *name, int mode)
{
	return dlopen(name, mode);
}

G2M_EXPORT void *__libc_dlsym(void *handle, const char *name)
{
	return dlsym(handle, name);
}

G2M_EXPORT int __libc_dlclose(void *handle)
{
	return dlclose(handle);
}

G2M_EXPORT void *dlvsym(void *handle, const char *symbol, const char *version)
{
	(void)version; /* musl has no symbol versions */
	return dlsym(handle, symbol);
}

G2M_EXPORT void *dlmopen(long nsid, const char *file, int mode)
{
	if (nsid == LM_ID_BASE)
		return dlopen(file, mode);

	/*
	 * musl has a single global namespace.  Do not pretend that a
	 * private namespace exists: loading the object into the base
	 * namespace and returning its handle would not isolate it.
	 * musl exposes no supported way to set its dlerror state, so the
	 * rejection is reported through errno (the return value is NULL).
	 */
	errno = (nsid == LM_ID_NEWLM) ? ENOSYS : EINVAL;
	return NULL;
}

/*
 * dladdr1(RTLD_DL_LINKMAP) support.
 *
 * The loader does not expose a link_map for an arbitrary loaded object.
 * dlopen() is not an address query: even with RTLD_NOLOAD it can process
 * dependencies, queue constructors for an existing but unconstructed DSO,
 * redo lazy relocations and touch the filesystem.  Instead, keep an
 * immutable snapshot of the public link_map prefix per object, keyed by
 * the object's program headers.  musl never unmaps objects after
 * dlclose(), so a published entry, its key and its copied name stay valid
 * for the life of the process.  Entries are never freed or reused.
 *
 * dladdr() reports dli_fbase as the object's mapping start (p->map),
 * which can differ from link_map.l_addr (the load bias), so objects are
 * matched by address range and l_addr comes from dl_iterate_phdr's
 * dlpi_addr.  l_next/l_prev stay NULL: these snapshots are not a
 * traversal of musl's loader list.
 */
struct g2m_object {
	uintptr_t address;
	uintptr_t base;
	uintptr_t lo;
	uintptr_t hi;
	const ElfW(Phdr) *phdr;
	ElfW(Half) phnum;
	const char *name;
	ElfW(Dyn) *dynamic;
	int found;
};

static int g2m_find_object(struct dl_phdr_info *info, size_t size, void *data)
{
	struct g2m_object *o = data;
	ElfW(Dyn) *dynamic = NULL;
	int in_object = 0;
	uintptr_t lo = UINTPTR_MAX, hi = 0;
	(void)size;

	for (int i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start, end;

		if (ph->p_vaddr > UINTPTR_MAX - info->dlpi_addr)
			continue;
		if (ph->p_type == PT_DYNAMIC)
			dynamic = (ElfW(Dyn) *)(info->dlpi_addr + ph->p_vaddr);
		if (ph->p_type != PT_LOAD) continue;
		start = info->dlpi_addr + ph->p_vaddr;
		if (ph->p_memsz > UINTPTR_MAX - start) continue;
		end = start + ph->p_memsz;
		if (start < lo) lo = start;
		if (end > hi) hi = end;
		if (o->address >= start && o->address < end)
			in_object = 1;
	}
	if (!in_object) return 0;

	o->base = info->dlpi_addr;
	o->lo = lo;
	o->hi = hi;
	o->phdr = info->dlpi_phdr;
	o->phnum = info->dlpi_phnum;
	o->name = info->dlpi_name ? info->dlpi_name : "";
	o->dynamic = dynamic;
	o->found = 1;
	return 1;
}

struct g2m_map_entry {
	struct link_map map;
	struct g2m_map_entry *next;
	const ElfW(Phdr) *key;
	char name[];
};

/*
 * Published entries are immutable and live for the process lifetime
 * (musl never unmaps objects), so the head only ever grows into a longer
 * list.  That makes compare-exchange publication safe: there is no ABA,
 * no reclamation and no lock to inherit across fork.
 */
static _Atomic(struct g2m_map_entry *) g2m_map_entries;

static struct g2m_map_entry *g2m_find_map(struct g2m_map_entry *head,
					 const ElfW(Phdr) *key)
{
	for (; head; head = head->next)
		if (head->key == key) return head;
	return NULL;
}

static struct link_map *g2m_snapshot_link_map(const struct g2m_object *o)
{
	struct g2m_map_entry *head, *e, *found;
	size_t len;

	head = atomic_load_explicit(&g2m_map_entries, memory_order_acquire);
	found = g2m_find_map(head, o->phdr);
	if (found) return &found->map;

	/* Build the candidate privately, outside any synchronization. */
	len = strlen(o->name);
	if (len > SIZE_MAX - sizeof *e - 1)
		return NULL;
	e = malloc(sizeof *e + len + 1);
	if (!e) return NULL;
	e->key = o->phdr;
	e->map.l_addr = o->base;
	e->map.l_name = e->name;
	e->map.l_ld = o->dynamic;
	e->map.l_next = NULL;
	e->map.l_prev = NULL;
	memcpy(e->name, o->name, len + 1);

	for (;;) {
		e->next = head;
		if (atomic_compare_exchange_weak_explicit(
			    &g2m_map_entries, &head, e,
			    memory_order_acq_rel, memory_order_acquire))
			return &e->map;
		found = g2m_find_map(head, o->phdr);
		if (found) {
			/* Another thread published the same key; ours is
			 * still private and was never visible. */
			free(e);
			return &found->map;
		}
	}
}

struct g2m_sym_ctx {
	uintptr_t address;
	const char *name;
	const ElfW(Sym) *result;
};

/* Bounded string equality: the string at STRTAB+OFF must be NUL-terminated
 * inside LIMIT and equal NAME.  Compares byte by byte so it never reads past
 * either the string table bound or NAME's terminator. */
static int g2m_string_eq(const char *strtab, size_t limit, size_t off,
			 const char *name)
{
	const char *s;
	size_t i;

	if (off >= limit)
		return 0;
	s = strtab + off;
	for (i = 0; off + i < limit; i++) {
		if (s[i] != name[i])
			return 0;
		if (s[i] == 0)
			return 1;
	}
	return 0;
}

/* The GNU hash function, as used by both glibc and musl. */
static uint32_t g2m_gnu_hash(const char *s)
{
	uint32_t h = 5381;

	while (*s)
		h = h * 33 + (unsigned char)*s++;
	return h;
}

/*
 * The dynamic symbol tables of one object, bounded by its PT_LOAD
 * segments.  Zeroed fields mean "not present"; malformed tables simply fail
 * the bounds checks.
 */
struct g2m_dynsym {
	const ElfW(Sym) *symtab;
	const char *strtab;
	size_t strsz;
	uintptr_t symtab_end;
	uintptr_t strtab_end;
	uintptr_t gnu_addr;
	uintptr_t gnu_end;
	uintptr_t hash_addr;
	uintptr_t hash_end;
};

static int g2m_dynsym_of(uintptr_t base, const ElfW(Phdr) *phdr,
			ElfW(Half) phnum, struct g2m_dynsym *ds)
{
	const ElfW(Dyn) *dyn = NULL;
	uintptr_t dyn_end = 0;
	size_t i;

	memset(ds, 0, sizeof *ds);
	for (i = 0; i < phnum; i++) {
		const ElfW(Phdr) *ph = &phdr[i];

		if (ph->p_type != PT_DYNAMIC || ph->p_vaddr > UINTPTR_MAX - base)
			continue;
		dyn = (const ElfW(Dyn) *)(base + ph->p_vaddr);
		if (ph->p_memsz > UINTPTR_MAX - (uintptr_t)dyn) {
			dyn = NULL;
			continue;
		}
		dyn_end = (uintptr_t)dyn + ph->p_memsz;
		break;
	}
	if (!dyn)
		return 0;
	for (; dyn_end >= (uintptr_t)dyn
		     && dyn_end - (uintptr_t)dyn >= sizeof *dyn
		     && dyn->d_tag != DT_NULL; dyn++) {
		switch (dyn->d_tag) {
		case DT_SYMTAB:
			if (dyn->d_un.d_ptr <= UINTPTR_MAX - base)
				ds->symtab = (const ElfW(Sym) *)(base
						+ dyn->d_un.d_ptr);
			break;
		case DT_STRTAB:
			if (dyn->d_un.d_ptr <= UINTPTR_MAX - base)
				ds->strtab = (const char *)(base
						+ dyn->d_un.d_ptr);
			break;
		case DT_STRSZ:
			ds->strsz = dyn->d_un.d_val;
			break;
		case DT_GNU_HASH:
			if (dyn->d_un.d_ptr <= UINTPTR_MAX - base)
				ds->gnu_addr = base + dyn->d_un.d_ptr;
			break;
		case DT_HASH:
			if (dyn->d_un.d_ptr <= UINTPTR_MAX - base)
				ds->hash_addr = base + dyn->d_un.d_ptr;
			break;
		}
	}
	if (!ds->symtab || !ds->strtab)
		return 0;
	for (i = 0; i < phnum; i++) {
		const ElfW(Phdr) *ph = &phdr[i];
		uintptr_t start, end;

		if (ph->p_type != PT_LOAD) continue;
		if (ph->p_vaddr > UINTPTR_MAX - base) continue;
		start = base + ph->p_vaddr;
		if (ph->p_memsz > UINTPTR_MAX - start) continue;
		end = start + ph->p_memsz;
		if ((uintptr_t)ds->symtab >= start && (uintptr_t)ds->symtab < end)
			ds->symtab_end = end;
		if ((uintptr_t)ds->strtab >= start && (uintptr_t)ds->strtab < end)
			ds->strtab_end = end;
		if (ds->gnu_addr >= start && ds->gnu_addr < end)
			ds->gnu_end = end;
		if (ds->hash_addr >= start && ds->hash_addr < end)
			ds->hash_end = end;
	}
	if (!ds->symtab_end || !ds->strtab_end)
		return 0;
	if (ds->strsz > ds->strtab_end - (uintptr_t)ds->strtab)
		ds->strsz = ds->strtab_end - (uintptr_t)ds->strtab;
	return 1;
}

/*
 * dladdr/dladdr1 are called repeatedly for addresses inside the same few
 * objects (backtraces, logging).  dl_iterate_phdr walks every loaded object
 * and g2m_dynsym_of re-reads the dynamic section on each call; both answers
 * are immutable for the life of the process (musl never unmaps objects), so
 * keep the last few objects per thread keyed by their PT_LOAD range.  A
 * single entry thrashed as soon as two objects alternated, which is exactly
 * the backtrace pattern.
 */
#define G2M_OBJ_CACHE 4

struct g2m_obj_cache_entry {
	int valid;
	int ds_valid;
	uintptr_t lo, hi;
	struct g2m_object o;
	struct g2m_dynsym ds;
};

static _Thread_local struct g2m_obj_cache_entry g2m_obj_cache[G2M_OBJ_CACHE];
static _Thread_local unsigned g2m_obj_cache_next;

static int g2m_object_for_address(uintptr_t address, struct g2m_object *o,
				  struct g2m_dynsym *ds, int *ds_valid)
{
	struct g2m_obj_cache_entry *e;
	unsigned i;

	for (i = 0; i < G2M_OBJ_CACHE; i++) {
		e = &g2m_obj_cache[i];
		if (!e->valid || address < e->lo || address >= e->hi)
			continue;
		*o = e->o;
		o->address = address;
		if (ds)
			*ds = e->ds;
		if (ds_valid)
			*ds_valid = e->ds_valid;
		return 1;
	}
	memset(o, 0, sizeof *o);
	o->address = address;
	dl_iterate_phdr(g2m_find_object, o);
	if (!o->found)
		return 0;
	e = &g2m_obj_cache[g2m_obj_cache_next];
	e->valid = 0;
	e->lo = o->lo;
	e->hi = o->hi;
	e->o = *o;
	e->o.address = 0;
	e->ds_valid = g2m_dynsym_of(o->base, o->phdr, o->phnum, &e->ds);
	e->valid = 1;
	g2m_obj_cache_next = (g2m_obj_cache_next + 1) % G2M_OBJ_CACHE;
	if (ds)
		*ds = e->ds;
	if (ds_valid)
		*ds_valid = e->ds_valid;
	return 1;
}

/* Validated layout of a DT_GNU_HASH table. */
struct g2m_gnu {
	const ElfW(Addr) *bloom;
	const uint32_t *buckets;
	const uint32_t *chain;
	uint32_t nbuckets;
	uint32_t symoffset;
	uint32_t bloom_size;
	uint32_t bloom_shift;
};

static int g2m_gnu_parse(uintptr_t gnu_addr, uintptr_t gnu_end,
			struct g2m_gnu *g)
{
	const uint32_t *gnu = (const uint32_t *)gnu_addr;
	uintptr_t p;

	if (gnu_end < gnu_addr || gnu_end - gnu_addr < 4 * sizeof *gnu)
		return 0;
	g->nbuckets = gnu[0];
	g->symoffset = gnu[1];
	g->bloom_size = gnu[2];
	g->bloom_shift = gnu[3];
	/* The ABI requires a power-of-two bloom size; reject anything else
	 * instead of masking incorrectly. */
	if (!g->nbuckets || !g->bloom_size
	    || (g->bloom_size & (g->bloom_size - 1)))
		return 0;
	p = gnu_addr + 4 * sizeof *gnu;
	if (g->bloom_size > (gnu_end - p) / sizeof(ElfW(Addr)))
		return 0;
	g->bloom = (const ElfW(Addr) *)p;
	p += g->bloom_size * sizeof(ElfW(Addr));
	if (g->nbuckets > (gnu_end - p) / sizeof(uint32_t))
		return 0;
	g->buckets = (const uint32_t *)p;
	p += g->nbuckets * sizeof(uint32_t);
	g->chain = (const uint32_t *)p;
	return 1;
}

/*
 * Number of dynamic symbols, from the same sources musl's loader uses:
 * DT_HASH's nchain, else the highest GNU-hash chain index, else the space up
 * to the end of the containing segment.  Bounding by the symbol table's
 * segment keeps every derived index inside mapped memory.
 */
static size_t g2m_dynsym_count(const struct g2m_dynsym *ds)
{
	size_t cap = (ds->symtab_end - (uintptr_t)ds->symtab) / sizeof(ElfW(Sym));

	if (ds->hash_addr && ds->hash_end >= ds->hash_addr
	    && ds->hash_end - ds->hash_addr >= 2 * sizeof(uint32_t)) {
		uint32_t nchain = ((const uint32_t *)ds->hash_addr)[1];

		return nchain < cap ? nchain : cap;
	}
	if (ds->gnu_addr && ds->gnu_end) {
		struct g2m_gnu g;

		if (g2m_gnu_parse(ds->gnu_addr, ds->gnu_end, &g)) {
			const uintptr_t chain_end = (uintptr_t)g.chain
				+ ((ds->gnu_end - (uintptr_t)g.chain)
				   / sizeof *g.chain);
			const uint32_t *ch;
			uint32_t nsym = 0, b;

			for (b = 0; b < g.nbuckets; b++)
				if (g.buckets[b] > nsym)
					nsym = g.buckets[b];
			if (!nsym)
				return 0;
			if (nsym < g.symoffset)
				return cap;
			ch = g.chain + (nsym - g.symoffset);
			if ((uintptr_t)ch >= chain_end)
				return cap;
			do {
				nsym++;
				if (*ch++ & 1)
					break;
			} while ((uintptr_t)ch < chain_end);
			return nsym < cap ? nsym : cap;
		}
	}
	return cap;
}

/*
 * Look NAME up in the GNU hash table and return the first symbol with the
 * given ST_VALUE.  The hash references only dynamic symbols from SYMOFFSET
 * on, so local entries such as STT_SECTION are never candidates; undefined
 * and absolute symbols are filtered like glibc does.  Every table access is
 * bounded by the PT_LOAD holding the hash table and by the symbol table end,
 * and malformed tables simply miss.
 */
static const ElfW(Sym) *g2m_gnu_lookup(uint32_t h, const char *name,
				       uintptr_t target,
				       const struct g2m_dynsym *ds)
{
	struct g2m_gnu g;
	const size_t bits = 8 * sizeof(ElfW(Addr));
	ElfW(Addr) word, mask;
	uint32_t idx;

	if (!g2m_gnu_parse(ds->gnu_addr, ds->gnu_end, &g))
		return NULL;
	word = g.bloom[(h / bits) & (g.bloom_size - 1)];
	mask = (ElfW(Addr))1 << (h % bits);
	mask |= (ElfW(Addr))1 << ((g.bloom_shift < 32 ? h >> g.bloom_shift : 0)
				 % bits);
	if ((word & mask) != mask)
		return NULL;

	idx = g.buckets[h % g.nbuckets];
	if (idx < g.symoffset)
		return NULL;
	for (;;) {
		size_t coff = idx - g.symoffset;
		uint32_t ch;

		if ((uintptr_t)g.chain > ds->gnu_end
		    || coff >= (ds->gnu_end - (uintptr_t)g.chain)
			       / sizeof *g.chain)
			return NULL;
		ch = g.chain[coff];
		if ((ch | 1) == (h | 1)
		    && idx < (ds->symtab_end - (uintptr_t)ds->symtab)
			     / sizeof(ElfW(Sym))) {
			const ElfW(Sym) *s = &ds->symtab[idx];

			if (s->st_value == target
			    && s->st_shndx != SHN_ABS
			    && !(s->st_shndx == SHN_UNDEF && s->st_value == 0)
			    && (s->st_info & 0xf) != STT_TLS
			    && g2m_string_eq(ds->strtab, ds->strsz,
					     s->st_name, name))
				return s;
		}
		if (ch & 1)
			return NULL;
		if (idx == UINT32_MAX)
			return NULL;
		idx++;
	}
}

/*
 * Recover the dynamic symbol table entry matching what musl's dladdr()
 * reported.  musl derives dli_saddr directly from st_value, so an exact
 * (st_value, name) match identifies the entry.  The GNU hash table, when
 * present, narrows the search to the chain for the name; otherwise (or when
 * it does not carry the entry) the table is scanned linearly.  All table
 * accesses are bounded by the PT_LOAD segment that contains them.
 */
static int g2m_find_symbol(struct dl_phdr_info *info, size_t size, void *data)
{
	struct g2m_sym_ctx *ctx = data;
	struct g2m_dynsym ds;
	uintptr_t base = info->dlpi_addr;
	uintptr_t target;
	int in_object = 0;
	size_t i, nsyms;
	(void)size;

	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start;

		if (ph->p_type != PT_LOAD) continue;
		if (ph->p_vaddr > UINTPTR_MAX - base) continue;
		start = base + ph->p_vaddr;
		if (ph->p_memsz > UINTPTR_MAX - start) continue;
		if (ctx->address >= start && ctx->address < start + ph->p_memsz)
			in_object = 1;
	}
	if (!in_object) return 0;
	if (!g2m_dynsym_of(base, info->dlpi_phdr, info->dlpi_phnum, &ds))
		return 0;

	target = ctx->address - base;
	if (ds.gnu_addr && ds.gnu_end) {
		const ElfW(Sym) *s = g2m_gnu_lookup(
			g2m_gnu_hash(ctx->name), ctx->name, target, &ds);
		if (s) {
			ctx->result = s;
			return 1;
		}
	}
	nsyms = g2m_dynsym_count(&ds);
	for (i = 0; i < nsyms; i++) {
		const ElfW(Sym) *s = &ds.symtab[i];

		if (s->st_value != target) continue;
		if (!g2m_string_eq(ds.strtab, ds.strsz, s->st_name, ctx->name))
			continue;
		ctx->result = s;
		return 1;
	}
	return 0;
}

/* ---- dladdr ---------------------------------------------------------- */

/*
 * musl's dladdr() walks the whole dynamic symbol table on every call and
 * keeps the best symbol with st_value <= address (the first one on ties)
 * among symbols with a known type and a global/weak/unique binding.  That
 * scan dominates dladdr on a large DSO.  An object's symbol table is
 * immutable for the life of the process (musl never unmaps objects), so
 * build a sorted index of distinct st_values once per object and binary
 * search it afterwards.  The index is filled from the GNU hash chains when
 * the object has them and from a linear scan otherwise.
 */
#define G2M_OK_TYPES (1u << STT_NOTYPE | 1u << STT_OBJECT | 1u << STT_FUNC \
		      | 1u << STT_COMMON | 1u << STT_TLS)
#define G2M_OK_BINDS (1u << STB_GLOBAL | 1u << STB_WEAK \
		      | 1u << STB_GNU_UNIQUE)

/* Exactly the symbols musl's dladdr() considers. */
static int g2m_sym_candidate(const ElfW(Sym) *s)
{
	return s->st_value != 0
		&& ((1u << (s->st_info & 0xf)) & G2M_OK_TYPES) != 0
		&& ((1u << (s->st_info >> 4)) & G2M_OK_BINDS) != 0;
}

/* A distinct st_value and the lowest symtab index carrying it, which is the
 * entry musl's scan selects. */
struct g2m_addr_ent {
	uintptr_t value;
	uint32_t index;
};

struct g2m_addr_index {
	struct g2m_addr_index *next;
	const ElfW(Phdr) *key;
	struct g2m_addr_ent *ents;
	size_t count;
};

static _Atomic(struct g2m_addr_index *) g2m_addr_indexes;

static int g2m_addr_ent_cmp(const void *a, const void *b)
{
	const struct g2m_addr_ent *x = a, *y = b;

	if (x->value != y->value)
		return x->value < y->value ? -1 : 1;
	if (x->index != y->index)
		return x->index < y->index ? -1 : 1;
	return 0;
}

static size_t g2m_collect_syms(const struct g2m_dynsym *ds,
			       struct g2m_addr_ent *ents, size_t cap)
{
	struct g2m_gnu g;
	size_t n = 0, i, nsyms;
	uint32_t b;

	nsyms = g2m_dynsym_count(ds);
	if (!nsyms)
		return 0;
	if (ds->gnu_addr && ds->gnu_end
	    && g2m_gnu_parse(ds->gnu_addr, ds->gnu_end, &g)) {
		/* Symbols below SYMOFFSET are local per the ABI, but a
		 * malformed table could understate it; cover the prefix
		 * linearly so the candidate set cannot shrink. */
		for (i = 0; i < g.symoffset && i < nsyms; i++) {
			if (!g2m_sym_candidate(&ds->symtab[i]))
				continue;
			if (n == cap)
				return n;
			ents[n].value = ds->symtab[i].st_value;
			ents[n].index = i;
			n++;
		}
		for (b = 0; b < g.nbuckets; b++) {
			uint32_t idx = g.buckets[b];

			if (idx < g.symoffset)
				continue;
			for (;;) {
				size_t coff = idx - g.symoffset;
				uint32_t ch;

				if ((uintptr_t)g.chain > ds->gnu_end
				    || coff >= (ds->gnu_end
						- (uintptr_t)g.chain)
					       / sizeof *g.chain)
					break;
				ch = g.chain[coff];
				if (idx < nsyms
				    && g2m_sym_candidate(&ds->symtab[idx])) {
					if (n == cap)
						return n;
					ents[n].value = ds->symtab[idx].st_value;
					ents[n].index = idx;
					n++;
				}
				if (ch & 1)
					break;
				if (idx == UINT32_MAX)
					break;
				idx++;
			}
		}
		return n;
	}
	for (i = 0; i < nsyms && n < cap; i++) {
		if (!g2m_sym_candidate(&ds->symtab[i]))
			continue;
		ents[n].value = ds->symtab[i].st_value;
		ents[n].index = i;
		n++;
	}
	return n;
}

static struct g2m_addr_index *g2m_find_index(struct g2m_addr_index *head,
					     const ElfW(Phdr) *key)
{
	for (; head; head = head->next)
		if (head->key == key)
			return head;
	return NULL;
}

static struct g2m_addr_index *g2m_addr_index_for(const ElfW(Phdr) *key,
						const struct g2m_dynsym *ds)
{
	struct g2m_addr_index *head, *n, *found;
	struct g2m_addr_ent *ents;
	size_t cap, count, i, m;

	head = atomic_load_explicit(&g2m_addr_indexes, memory_order_acquire);
	found = g2m_find_index(head, key);
	if (found)
		return found;

	cap = g2m_dynsym_count(ds);
	if (!cap)
		return NULL;
	ents = malloc(cap * sizeof *ents);
	if (!ents)
		return NULL;
	n = malloc(sizeof *n);
	if (!n) {
		free(ents);
		return NULL;
	}
	count = g2m_collect_syms(ds, ents, cap);
	qsort(ents, count, sizeof *ents, g2m_addr_ent_cmp);
	/* Keep distinct values only: the first entry of each value has the
	 * lowest index, exactly the one musl's scan keeps. */
	m = 0;
	for (i = 0; i < count; i++)
		if (m == 0 || ents[i].value != ents[m - 1].value)
			ents[m++] = ents[i];
	n->key = key;
	n->ents = ents;
	n->count = m;

	for (;;) {
		n->next = head;
		if (atomic_compare_exchange_weak_explicit(
			    &g2m_addr_indexes, &head, n,
			    memory_order_acq_rel, memory_order_acquire))
			return n;
		found = g2m_find_index(head, key);
		if (found) {
			/* Another thread published the same key; ours was
			 * never visible and is still private. */
			free(ents);
			free(n);
			return found;
		}
	}
}

/* The symbol musl's dladdr() would pick for TARGET, via the cached index. */
static const ElfW(Sym) *g2m_addr_symbol(const ElfW(Phdr) *key,
					const struct g2m_dynsym *ds,
					uintptr_t target)
{
	struct g2m_addr_index *e = g2m_addr_index_for(key, ds);
	const ElfW(Sym) *s;
	size_t lo, hi;

	if (!e || !e->count)
		return NULL;
	lo = 0;
	hi = e->count;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;

		if (e->ents[mid].value <= target)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo == 0)
		return NULL;
	s = &ds->symtab[e->ents[lo - 1].index];
	/* musl rejects a match that reaches past st_size. */
	if (target - e->ents[lo - 1].value > s->st_size - 1)
		return NULL;
	return s;
}

/* The mapping start musl reports as dli_fbase: p->map is the load bias plus
 * the page-aligned lowest PT_LOAD address.  The shim targets x86-64, where
 * the page size is 4096. */
static uintptr_t g2m_map_offset(uintptr_t base, const ElfW(Phdr) *phdr,
				ElfW(Half) phnum)
{
	uintptr_t min = UINTPTR_MAX;

	for (ElfW(Half) i = 0; i < phnum; i++)
		if (phdr[i].p_type == PT_LOAD && phdr[i].p_vaddr < min)
			min = phdr[i].p_vaddr;
	if (min == UINTPTR_MAX)
		return base;
	min &= ~(uintptr_t)4095;
	if (min > UINTPTR_MAX - base)
		return base;
	return base + min;
}

G2M_EXPORT int dladdr(const void *addr, Dl_info *info)
{
	struct g2m_object o;
	struct g2m_dynsym ds;
	const ElfW(Sym) *s;
	int ds_valid;

	if (!info || !addr)
		return 0;
	if (!g2m_object_for_address((uintptr_t)addr, &o, &ds, &ds_valid))
		return 0;

	info->dli_fname = o.name;
	info->dli_fbase = (void *)g2m_map_offset(o.base, o.phdr, o.phnum);
	info->dli_sname = NULL;
	info->dli_saddr = NULL;

	if (!ds_valid)
		return 1;
	s = g2m_addr_symbol(o.phdr, &ds, (uintptr_t)addr - o.base);
	if (s) {
		info->dli_sname = ds.strtab + s->st_name;
		info->dli_saddr = (void *)(o.base + s->st_value);
	}
	return 1;
}

G2M_EXPORT int dladdr1(const void *addr, Dl_info *info, void **extra, int flags)
{
	int r = dladdr(addr, info);
	if (!r || !extra) return r;

	switch (flags) {
	case RTLD_DL_LINKMAP: {
		struct g2m_object o;

		if (!addr || !g2m_object_for_address((uintptr_t)addr, &o,
						     NULL, NULL)) {
			*extra = NULL;
			break;
		}
		*extra = g2m_snapshot_link_map(&o);
		break;
	}
	case RTLD_DL_SYMENT: {
		struct g2m_sym_ctx ctx = { (uintptr_t)addr, info->dli_sname,
					   NULL };
		if (ctx.name)
			dl_iterate_phdr(g2m_find_symbol, &ctx);
		*extra = (void *)(uintptr_t)ctx.result;
		break;
	}
	default:
		/* glibc leaves EXTRA untouched for flags 0 or unknown. */
		break;
	}
	return r;
}

/* ---- getauxval alias ------------------------------------------------- */

G2M_EXPORT unsigned long __getauxval(unsigned long type)
{
	return getauxval(type);
}

/* ---- atfork registration --------------------------------------------- */

G2M_EXPORT int __register_atfork(void (*prepare)(void), void (*parent)(void),
				 void (*child)(void), void *dso_handle)
{
	(void)dso_handle;
	return pthread_atfork(prepare, parent, child);
}

/* ---- thread-local destructors (__cxa_thread_atexit_impl) -------------- */

struct g2m_tls_dtor {
	struct g2m_tls_dtor *next;
	void (*fn)(void *);
	void *obj;
};

static pthread_key_t g2m_tls_key;
static pthread_once_t g2m_tls_once = PTHREAD_ONCE_INIT;

static void g2m_run_tls_dtors(void *p)
{
	struct g2m_tls_dtor *d = p;
	while (d) {
		struct g2m_tls_dtor *next = d->next;
		d->fn(d->obj);
		free(d);
		d = next;
	}
}

static void g2m_make_tls_key(void)
{
	if (pthread_key_create(&g2m_tls_key, g2m_run_tls_dtors) != 0)
		abort();
}

G2M_EXPORT int __cxa_thread_atexit_impl(void (*dtor)(void *), void *obj,
				       void *dso_symbol)
{
	struct g2m_tls_dtor *d;
	(void)dso_symbol;
	pthread_once(&g2m_tls_once, g2m_make_tls_key);
	d = malloc(sizeof *d);
	if (!d) return -1;
	d->fn = dtor;
	d->obj = obj;
	d->next = pthread_getspecific(g2m_tls_key);
	if (pthread_setspecific(g2m_tls_key, d) != 0) {
		int save = errno;

		free(d);
		errno = save;
		return -1;
	}
	/* On success D is owned by the thread's TLS slot and released by
	   g2m_run_tls_dtors(); -fanalyzer does not model that ownership. */
	return 0;
}

G2M_EXPORT int __cxa_thread_atexit(void (*dtor)(void *), void *obj,
				   void *dso_symbol)
{
	return __cxa_thread_atexit_impl(dtor, obj, dso_symbol);
}

/* ---- misc libc internals --------------------------------------------- */

G2M_EXPORT void __libc_freeres(void)
{
}

G2M_EXPORT __attribute__((noreturn)) void __libc_fatal(const char *message)
{
	if (message) {
		write(2, message, strlen(message));
		if (message[0] && message[strlen(message) - 1] != '\n')
			write(2, "\n", 1);
	}
	abort();
}

G2M_EXPORT __attribute__((noreturn)) void __libc_message(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fflush(stderr);
	abort();
}

G2M_EXPORT __attribute__((noreturn)) void
__assert_perror_fail(int errnum, const char *file,
		     unsigned int line, const char *func)
{
	fprintf(stderr, "%s:%u: %s: Assertion failed: %s\n",
		file ? file : "?", line, func ? func : "?",
		strerror(errnum));
	abort();
}

G2M_EXPORT char *__xpg_basename(char *path)
{
	char *p;
	if (!path || !*path) return (char *)(uintptr_t)".";
	p = path + strlen(path) - 1;
	while (p > path && *p == '/') *p-- = 0;
	while (p > path && p[-1] != '/') p--;
	return p;
}

G2M_EXPORT char *canonicalize_file_name(const char *path)
{
	return realpath(path, NULL);
}

G2M_EXPORT char *get_current_dir_name(void)
{
	return getcwd(NULL, 0);
}

G2M_EXPORT long __sysconf(int name)
{
	return sysconf(name);
}

G2M_EXPORT int __getpagesize(void)
{
	return getpagesize();
}

G2M_EXPORT char *__secure_getenv(const char *name)
{
	return secure_getenv(name);
}

G2M_EXPORT int __libc_system(const char *cmd)
{
	return system(cmd);
}

/* ---- i386 time and resource ABI bridge -------------------------------- */
/*
 * glibc's i386 time_t is 32-bit (G2M_TIME_BITS == 32 by default) while
 * musl's is 64-bit.  Every public entry point that passes a timeval,
 * timespec, itimerval, rusage or rlimit converts between the caller's
 * layout and musl's; the caller's pointer is never handed to musl
 * directly.  Calls to the same function names inside these bodies are
 * redirected by musl's headers to the native *time64 symbols, so the
 * wrappers cannot recurse.
 */
#if G2M_WORDSIZE == 32

/* Hidden conversion helpers from largefile.c. */
extern int g2m_ts_to_caller(const struct timespec *, void *)
	__attribute__((visibility("hidden")));
extern void g2m_ts_from_caller(const void *, struct timespec *)
	__attribute__((visibility("hidden")));
extern int g2m_tv_to_caller(const struct timeval *, void *)
	__attribute__((visibility("hidden")));
extern void g2m_ts_pair_from_caller(const void *, struct timespec[2])
	__attribute__((visibility("hidden")));
extern void g2m_tv_from_caller(const void *, struct timeval *)
	__attribute__((visibility("hidden")));
extern void g2m_tv_pair_from_caller(const void *, struct timeval[2])
	__attribute__((visibility("hidden")));
extern int g2m_rusage_to_caller(const struct rusage *, void *)
	__attribute__((visibility("hidden")));
extern int g2m_itimer_to_caller(const struct itimerval *, void *)
	__attribute__((visibility("hidden")));
extern void g2m_itimer_from_caller(const void *, struct itimerval *)
	__attribute__((visibility("hidden")));
extern int g2m_rlimit_to_caller(const struct rlimit *, void *)
	__attribute__((visibility("hidden")));
extern void g2m_rlimit_from_caller(const void *, struct rlimit *)
	__attribute__((visibility("hidden")));
extern int g2m_getrlimit_native(int, struct rlimit *)
	__attribute__((visibility("hidden")));
extern int g2m_setrlimit_native(int, const struct rlimit *)
	__attribute__((visibility("hidden")));
extern int g2m_prlimit_native(pid_t, int, const struct rlimit *,
			      struct rlimit *)
	__attribute__((visibility("hidden")));
extern int g2m_caller_is_glibc_at(uintptr_t address)
	__attribute__((visibility("hidden")));
#define G2M_CALLER_IS_GLIBC() \
	(g2m_caller_is_glibc_at((uintptr_t)__builtin_return_address(0)) != 0)

#define G2M_ERR(e) \
	do { int __g2m_e = (e); if (__g2m_e != 0) { errno = __g2m_e; return -1; } } while (0)

G2M_EXPORT int g2m_gettimeofday(void *tv, void *tz) __asm__("gettimeofday");
G2M_EXPORT int g2m_gettimeofday(void *tv, void *tz)
{
	struct timeval native;

	if (gettimeofday(&native, tz) != 0)
		return -1;
	if (tv == NULL)
		return 0;
	G2M_ERR(g2m_tv_to_caller(&native, tv));
	return 0;
}

G2M_EXPORT int g2m_settimeofday(const void *tv, const void *tz)
	__asm__("settimeofday");
G2M_EXPORT int g2m_settimeofday(const void *tv, const void *tz)
{
	struct timeval native;

	if (tv != NULL)
		g2m_tv_from_caller(tv, &native);
	return settimeofday(tv != NULL ? &native : NULL, tz);
}

G2M_EXPORT int g2m_clock_gettime(clockid_t clk, void *tp)
	__asm__("clock_gettime");
G2M_EXPORT int g2m_clock_gettime(clockid_t clk, void *tp)
{
	struct timespec native;

	if (clock_gettime(clk, &native) != 0)
		return -1;
	G2M_ERR(g2m_ts_to_caller(&native, tp));
	return 0;
}

G2M_EXPORT int g2m_clock_getres(clockid_t clk, void *tp)
	__asm__("clock_getres");
G2M_EXPORT int g2m_clock_getres(clockid_t clk, void *tp)
{
	struct timespec native;

	if (clock_getres(clk, &native) != 0)
		return -1;
	if (tp == NULL)
		return 0;
	G2M_ERR(g2m_ts_to_caller(&native, tp));
	return 0;
}

G2M_EXPORT int g2m_clock_settime(clockid_t clk, const void *tp)
	__asm__("clock_settime");
G2M_EXPORT int g2m_clock_settime(clockid_t clk, const void *tp)
{
	struct timespec native;

	g2m_ts_from_caller(tp, &native);
	return clock_settime(clk, &native);
}

G2M_EXPORT int32_t g2m_time(int32_t *tp) __asm__("time");
G2M_EXPORT int32_t g2m_time(int32_t *tp)
{
	time_t t = time(NULL);
	int32_t v = (int32_t)t;

	if (tp != NULL)
		*tp = v;
	return v;
}

G2M_EXPORT int g2m_getrusage(int who, void *usage) __asm__("getrusage");
G2M_EXPORT int g2m_getrusage(int who, void *usage)
{
	struct rusage native;

	if (getrusage(who, &native) != 0)
		return -1;
	G2M_ERR(g2m_rusage_to_caller(&native, usage));
	return 0;
}

/*
 * time_t-valued time functions.  The caller's time_t is 32-bit, so a
 * pointer argument must be read as 4 bytes and sign-extended, and 64-bit
 * results must be range-checked before they are narrowed.
 */
G2M_EXPORT struct tm *g2m_localtime(const int32_t *tp) __asm__("localtime");
G2M_EXPORT struct tm *g2m_localtime(const int32_t *tp)
{
	time_t t = (time_t)*tp;

	return localtime(&t);
}

G2M_EXPORT struct tm *g2m_gmtime(const int32_t *tp) __asm__("gmtime");
G2M_EXPORT struct tm *g2m_gmtime(const int32_t *tp)
{
	time_t t = (time_t)*tp;

	return gmtime(&t);
}

G2M_EXPORT char *g2m_ctime(const int32_t *tp) __asm__("ctime");
G2M_EXPORT char *g2m_ctime(const int32_t *tp)
{
	time_t t = (time_t)*tp;

	return ctime(&t);
}

G2M_EXPORT struct tm *g2m_localtime_r(const int32_t *tp, struct tm *out)
	__asm__("localtime_r");
G2M_EXPORT struct tm *g2m_localtime_r(const int32_t *tp, struct tm *out)
{
	time_t t = (time_t)*tp;

	return localtime_r(&t, out);
}

G2M_EXPORT struct tm *g2m_gmtime_r(const int32_t *tp, struct tm *out)
	__asm__("gmtime_r");
G2M_EXPORT struct tm *g2m_gmtime_r(const int32_t *tp, struct tm *out)
{
	time_t t = (time_t)*tp;

	return gmtime_r(&t, out);
}

G2M_EXPORT char *g2m_ctime_r(const int32_t *tp, char *buf) __asm__("ctime_r");
G2M_EXPORT char *g2m_ctime_r(const int32_t *tp, char *buf)
{
	time_t t = (time_t)*tp;

	return ctime_r(&t, buf);
}

G2M_EXPORT int32_t g2m_mktime(struct tm *tm) __asm__("mktime");
G2M_EXPORT int32_t g2m_mktime(struct tm *tm)
{
	time_t t = mktime(tm);
	int32_t v = (int32_t)t;

	if (t != (time_t)v) {
		errno = EOVERFLOW;
		return -1;
	}
	return v;
}

G2M_EXPORT int32_t g2m_timegm(struct tm *tm) __asm__("timegm");
G2M_EXPORT int32_t g2m_timegm(struct tm *tm)
{
	time_t t = timegm(tm);
	int32_t v = (int32_t)t;

	if (t != (time_t)v) {
		errno = EOVERFLOW;
		return -1;
	}
	return v;
}

G2M_EXPORT int g2m_stime(const int32_t *tp) __asm__("stime");
G2M_EXPORT int g2m_stime(const int32_t *tp)
{
	time_t t = (time_t)*tp;

	return stime(&t);
}

G2M_EXPORT double g2m_difftime(int32_t a, int32_t b) __asm__("difftime");
G2M_EXPORT double g2m_difftime(int32_t a, int32_t b)
{
	return difftime((time_t)a, (time_t)b);
}

G2M_EXPORT pid_t g2m_wait3(int *status, int options, void *usage)
	__asm__("wait3");
G2M_EXPORT pid_t g2m_wait3(int *status, int options, void *usage)
{
	struct rusage native;
	pid_t r = wait3(status, options,
			usage != NULL ? &native : NULL);

	if (r > 0 && usage != NULL)
		G2M_ERR(g2m_rusage_to_caller(&native, usage));
	return r;
}

G2M_EXPORT pid_t g2m_wait4(pid_t pid, int *status, int options, void *usage)
	__asm__("wait4");
G2M_EXPORT pid_t g2m_wait4(pid_t pid, int *status, int options, void *usage)
{
	struct rusage native;
	pid_t r = wait4(pid, status, options,
			usage != NULL ? &native : NULL);

	if (r > 0 && usage != NULL)
		G2M_ERR(g2m_rusage_to_caller(&native, usage));
	return r;
}

G2M_EXPORT int g2m_getitimer(int which, void *val) __asm__("getitimer");
G2M_EXPORT int g2m_getitimer(int which, void *val)
{
	struct itimerval native;

	if (getitimer(which, &native) != 0)
		return -1;
	G2M_ERR(g2m_itimer_to_caller(&native, val));
	return 0;
}

G2M_EXPORT int g2m_setitimer(int which, const void *val, void *old)
	__asm__("setitimer");
G2M_EXPORT int g2m_setitimer(int which, const void *val, void *old)
{
	struct itimerval native, previous;

	g2m_itimer_from_caller(val, &native);
	if (setitimer(which, &native, old != NULL ? &previous : NULL) != 0)
		return -1;
	if (old != NULL)
		G2M_ERR(g2m_itimer_to_caller(&previous, old));
	return 0;
}

G2M_EXPORT int g2m_select(int nfds, void *rfds, void *wfds, void *efds,
			  void *timeout) __asm__("select");
G2M_EXPORT int g2m_select(int nfds, void *rfds, void *wfds, void *efds,
			  void *timeout)
{
	struct timeval tv, *tvp = NULL;

	if (timeout != NULL) {
		g2m_tv_from_caller(timeout, &tv);
		tvp = &tv;
	}
	return select(nfds, rfds, wfds, efds, tvp);
}

G2M_EXPORT int g2m_pselect(int nfds, void *rfds, void *wfds, void *efds,
			  const void *timeout, const sigset_t *mask)
	__asm__("pselect");
G2M_EXPORT int g2m_pselect(int nfds, void *rfds, void *wfds, void *efds,
			  const void *timeout, const sigset_t *mask)
{
	struct timespec ts;
	const struct timespec *tsp = NULL;

	if (timeout != NULL) {
		g2m_ts_from_caller(timeout, &ts);
		tsp = &ts;
	}
	return pselect(nfds, rfds, wfds, efds, tsp, mask);
}

G2M_EXPORT int g2m_ppoll(struct pollfd *fds, nfds_t nfds, const void *timeout,
			const sigset_t *mask) __asm__("ppoll");
G2M_EXPORT int g2m_ppoll(struct pollfd *fds, nfds_t nfds, const void *timeout,
			const sigset_t *mask)
{
	struct timespec ts;
	const struct timespec *tsp = NULL;

	if (timeout != NULL) {
		g2m_ts_from_caller(timeout, &ts);
		tsp = &ts;
	}
	return ppoll(fds, nfds, tsp, mask);
}

G2M_EXPORT int g2m_utimes(const char *path, const void *times)
	__asm__("utimes");
G2M_EXPORT int g2m_utimes(const char *path, const void *times)
{
	struct timeval tv[2];

	if (times != NULL)
		g2m_tv_pair_from_caller(times, tv);
	return utimes(path, times != NULL ? tv : NULL);
}

G2M_EXPORT int g2m_futimes(int fd, const void *times) __asm__("futimes");
G2M_EXPORT int g2m_futimes(int fd, const void *times)
{
	struct timeval tv[2];

	if (times != NULL)
		g2m_tv_pair_from_caller(times, tv);
	return futimes(fd, times != NULL ? tv : NULL);
}

G2M_EXPORT int g2m_lutimes(const char *path, const void *times)
	__asm__("lutimes");
G2M_EXPORT int g2m_lutimes(const char *path, const void *times)
{
	struct timeval tv[2];

	if (times != NULL)
		g2m_tv_pair_from_caller(times, tv);
	return lutimes(path, times != NULL ? tv : NULL);
}

G2M_EXPORT int g2m_futimesat(int dirfd, const char *path, const void *times)
	__asm__("futimesat");
G2M_EXPORT int g2m_futimesat(int dirfd, const char *path, const void *times)
{
	struct timeval tv[2];

	if (times != NULL)
		g2m_tv_pair_from_caller(times, tv);
	return futimesat(dirfd, path, times != NULL ? tv : NULL);
}

G2M_EXPORT int g2m_nanosleep(const void *req, void *rem)
	__asm__("nanosleep");
G2M_EXPORT int g2m_nanosleep(const void *req, void *rem)
{
	struct timespec native_req, native_rem;
	int r;

	memset(&native_rem, 0, sizeof native_rem);
	if (req != NULL)
		g2m_ts_from_caller(req, &native_req);
	r = nanosleep(req != NULL ? &native_req : NULL,
		      rem != NULL ? &native_rem : NULL);
	if (rem != NULL && (r == 0 || errno == EINTR))
		G2M_ERR(g2m_ts_to_caller(&native_rem, rem));
	return r;
}

G2M_EXPORT int g2m_clock_nanosleep(clockid_t clk, int flags, const void *req,
				  void *rem) __asm__("clock_nanosleep");
G2M_EXPORT int g2m_clock_nanosleep(clockid_t clk, int flags, const void *req,
				  void *rem)
{
	struct timespec native_req, native_rem;
	int r;

	memset(&native_rem, 0, sizeof native_rem);
	if (req != NULL)
		g2m_ts_from_caller(req, &native_req);
	r = clock_nanosleep(clk, flags, req != NULL ? &native_req : NULL,
			    rem != NULL ? &native_rem : NULL);
	if (rem != NULL && (r == 0 || r == EINTR))
		G2M_ERR(g2m_ts_to_caller(&native_rem, rem));
	return r;
}

G2M_EXPORT int g2m_adjtime(const void *delta, void *olddelta)
	__asm__("adjtime");
G2M_EXPORT int g2m_adjtime(const void *delta, void *olddelta)
{
	struct timeval native_delta, native_old;
	int r;

	if (delta != NULL)
		g2m_tv_from_caller(delta, &native_delta);
	r = adjtime(delta != NULL ? &native_delta : NULL,
		    olddelta != NULL ? &native_old : NULL);
	if (r != 0)
		return r;
	if (olddelta != NULL)
		G2M_ERR(g2m_tv_to_caller(&native_old, olddelta));
	return 0;
}

G2M_EXPORT int g2m_futimens(int fd, const void *times) __asm__("futimens");
G2M_EXPORT int g2m_futimens(int fd, const void *times)
{
	struct timespec native[2];

	if (times != NULL)
		g2m_ts_pair_from_caller(times, native);
	return futimens(fd, times != NULL ? native : NULL);
}

G2M_EXPORT int g2m_utimensat(int dirfd, const char *path, const void *times,
			    int flags) __asm__("utimensat");
G2M_EXPORT int g2m_utimensat(int dirfd, const char *path, const void *times,
			    int flags)
{
	struct timespec native[2];

	if (times != NULL)
		g2m_ts_pair_from_caller(times, native);
	return utimensat(dirfd, path, times != NULL ? native : NULL, flags);
}

G2M_EXPORT int g2m_timespec_get(void *ts, int base) __asm__("timespec_get");
G2M_EXPORT int g2m_timespec_get(void *ts, int base)
{
	struct timespec native;
	int r = timespec_get(&native, base);

	if (r == base)
		G2M_ERR(g2m_ts_to_caller(&native, ts));
	return r;
}

G2M_EXPORT int g2m_getrlimit(int resource, void *lim) __asm__("getrlimit");
G2M_EXPORT int g2m_getrlimit(int resource, void *lim)
{
	struct rlimit native;

	if (!G2M_CALLER_IS_GLIBC())
		return g2m_getrlimit_native(resource, lim);
	if (g2m_getrlimit_native(resource, &native) != 0)
		return -1;
	G2M_ERR(g2m_rlimit_to_caller(&native, lim));
	return 0;
}

G2M_EXPORT int g2m_setrlimit(int resource, const void *lim)
	__asm__("setrlimit");
G2M_EXPORT int g2m_setrlimit(int resource, const void *lim)
{
	struct rlimit native;

	if (!G2M_CALLER_IS_GLIBC())
		return g2m_setrlimit_native(resource, lim);
	g2m_rlimit_from_caller(lim, &native);
	return g2m_setrlimit_native(resource, &native);
}

G2M_EXPORT int g2m_prlimit(pid_t pid, int resource, const void *newlim,
			  void *oldlim) __asm__("prlimit");
G2M_EXPORT int g2m_prlimit(pid_t pid, int resource, const void *newlim,
			  void *oldlim)
{
	struct rlimit native_new, native_old;
	struct rlimit *oldp = oldlim != NULL ? &native_old : NULL;
	int r;

	if (!G2M_CALLER_IS_GLIBC())
		return g2m_prlimit_native(pid, resource, newlim, oldlim);
	if (newlim != NULL)
		g2m_rlimit_from_caller(newlim, &native_new);
	r = g2m_prlimit_native(pid, resource,
			      newlim != NULL ? &native_new : NULL, oldp);
	if (r != 0)
		return r;
	if (oldp != NULL)
		G2M_ERR(g2m_rlimit_to_caller(&native_old, oldlim));
	return 0;
}

#endif /* G2M_WORDSIZE == 32 */

/* ---- time64 entry points -------------------------------------------- */
/*
 * glibc's __*64 names are the _TIME_BITS=64 ABI.  They only exist as
 * separate symbols on i386: x86-64 glibc has 64-bit time_t already and
 * #defines each of these names to its plain entry point.  The caller
 * always passes struct __timespec64 / struct __timeval64, whose layout
 * is identical to musl's 64-bit-time_t timespec/timeval on both targets,
 * so nothing is narrowed here: unlike the time32 bridge above, the
 * caller's pointer is handed to musl unchanged.  On i386 musl's headers
 * redirect the plain names to its native *time64 symbols, so these
 * wrappers cannot re-enter the shim's interposed time32 functions.
 */
G2M_EXPORT int __clock_getres64(clockid_t clk, void *tp)
{
	return clock_getres(clk, tp);
}

G2M_EXPORT int __gettimeofday64(void *tv, void *tz)
{
	return gettimeofday(tv, tz);
}

G2M_EXPORT int __futimens64(int fd, const void *times)
{
	return futimens(fd, times);
}

G2M_EXPORT int __utimensat64(int dirfd, const char *path, const void *times,
			    int flags)
{
	return utimensat(dirfd, path, times, flags);
}

/*
 * ioctl's arguments carry no time_t, but glibc's <sys/ioctl.h> still
 * uses the _TIME_BITS=64 redirect because some ioctl payloads embed a
 * timeval/timespec.  __ioctl_time64 is a plain alias of __ioctl: read
 * the one optional argument exactly like glibc and forward it.  musl's
 * i386 ioctl performs the kernel's 32-bit-time payload conversion, which
 * is what a time64 caller wants.
 */
G2M_EXPORT int __ioctl_time64(int fd, unsigned long request, ...)
{
	va_list ap;
	void *arg;

	va_start(ap, request);
	arg = va_arg(ap, void *);
	va_end(ap);
	return ioctl(fd, (int)request, arg);
}
