/*
 * Scoped glibc-layout pthread mutex interpreter.
 *
 * glibc and musl disagree about pthread_mutex_t: glibc keeps the semantic
 * kind in __data.__kind at byte offset 16 (PTHREAD_MUTEX_RECURSIVE_NP = 1,
 * robust = 16, pshared = 128, PI = 32, PP = 64), while musl keeps its type
 * in _m_type at offset 0.  A glibc-compiled library that statically
 * initializes PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP therefore gets a musl
 * "normal" mutex and self-deadlocks on the second lock (observed in
 * libLLVM-14's ManagedStatic mutex, hanging clang and rustc).
 *
 * This bridge only interprets objects used by glibc callers.  Like
 * regex_compat.c, the caller ABI is identified from the return address: the
 * containing ELF object counts as glibc when its DT_NEEDED lists libc.so.6.
 * For those callers a shadow musl mutex is kept per glibc object address;
 * musl callers are forwarded unchanged to RTLD_NEXT.
 *
 * The module lookup reads /proc/self/maps and the mapped ELF headers instead
 * of calling dl_iterate_phdr: the latter takes the loader rwlock, which the
 * loader itself holds while calling pthread_mutex_lock during dlopen.  The
 * per-call-site result is cached.
 *
 * Limits, deliberately not papered over:
 *   - process-shared mutexes cannot be emulated by a per-process shadow:
 *     pthread_mutex_init returns ENOTSUP when the attribute asks for them;
 *   - priority inheritance/protection is rejected with ENOTSUP;
 *   - an object already locked in glibc layout when first seen is refused
 *     with EINVAL instead of adopted;
 *   - mixing one object between glibc and musl callers is out of scope
 *     (the shadow is only used by glibc callers, as the ABI rule requires);
 *   - the registry lock is not async-signal-safe, and shadows held across
 *     fork stay locked in the child like any other pthread mutex.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define G2M_FUTEX_WAIT 0
#define G2M_FUTEX_WAKE 1

/*
 * ELF class of the running ABI: Elf64 headers on x86-64 (LP64), Elf32
 * headers on i386 (ILP32).  ElfW() below selects the matching structs.
 */
#if defined(__LP64__)
#define G2M_ELFCLASS ELFCLASS64
#else
#define G2M_ELFCLASS ELFCLASS32
#endif

/* glibc's PTHREAD_MUTEX_ADAPTIVE_NP; musl headers do not name it. */
#ifndef PTHREAD_MUTEX_ADAPTIVE_NP
#define PTHREAD_MUTEX_ADAPTIVE_NP 3
#endif

/* glibc's rwlock preference values; musl headers do not name them. */
#ifndef PTHREAD_RWLOCK_PREFER_READER_NP
#define PTHREAD_RWLOCK_PREFER_READER_NP 0
#endif
#ifndef PTHREAD_RWLOCK_PREFER_WRITER_NP
#define PTHREAD_RWLOCK_PREFER_WRITER_NP 1
#endif
#ifndef PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP
#define PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP 2
#endif

/* ---- G2M_DEBUG-gated tracing (diagnostic; off by default) ------------ */

#define G2M_DEBUG_BUDGET 2000

static int g2m_debug_state;   /* 0 unknown, 1 off, 2 on */
static int g2m_debug_lines;

static int g2m_debug_enabled(void)
{
	int s = __atomic_load_n(&g2m_debug_state, __ATOMIC_ACQUIRE);

	if (!s) {
		s = getenv("G2M_DEBUG") ? 2 : 1;
		__atomic_store_n(&g2m_debug_state, s, __ATOMIC_RELEASE);
	}
	return s == 2;
}

static int g2m_debug_take(void)
{
	int left;

	left = __atomic_fetch_add(&g2m_debug_lines, 1, __ATOMIC_RELAXED);
	if (left >= G2M_DEBUG_BUDGET)
		return 0;
	if (left == G2M_DEBUG_BUDGET - 1)
		(void)!write(2, "PO trace budget exhausted\n", 26);
	return 1;
}

static void g2m_dbg_s(const char *s)
{
	size_t n = strlen(s);

	while (n) {
		ssize_t w = write(2, s, n);

		if (w <= 0)
			return;
		s += w;
		n -= (size_t)w;
	}
}

static void g2m_dbg_x(uintptr_t v)
{
	static const char digits[] = "0123456789abcdef";
	char buf[2 + 2 * sizeof v];
	char *p = buf + sizeof buf;

	do {
		*--p = digits[v & 0xf];
		v >>= 4;
	} while (v);
	*--p = 'x';
	*--p = '0';
	write(2, p, (size_t)(buf + sizeof buf - p));
}

static void g2m_dbg_d(long v)
{
	char buf[24];
	char *p = buf + sizeof buf;
	unsigned long u = v < 0 ? -(unsigned long)v : (unsigned long)v;

	do {
		*--p = (char)('0' + u % 10);
		u /= 10;
	} while (u);
	if (v < 0)
		*--p = '-';
	write(2, p, (size_t)(buf + sizeof buf - p));
}

static long g2m_raw_openat(const char *path, int flags);
static long g2m_raw_read(int fd, void *buf, size_t n);
static long g2m_raw_close(int fd);
static long g2m_raw_futex(void *addr, int op, int val);
static int g2m_kernel_gettid(void);

/* ---- caller ABI identification --------------------------------------- */

/*
 * Find the file mapping containing ADDR and its ELF load base by reading
 * /proc/self/maps.  Returns 0 for anonymous mappings (stacks, JIT, vdso) or
 * when /proc is unavailable; those callers are treated as musl.
 */
#define G2M_MAPS_LINE 512
#define G2M_MAPS_PATH 192

static int g2m_parse_hex(const char **pp, uintptr_t *out)
{
	const char *p = *pp;
	uintptr_t v = 0;
	int any = 0;

	for (;;) {
		unsigned d;

		if (*p >= '0' && *p <= '9')
			d = (unsigned)(*p - '0');
		else if (*p >= 'a' && *p <= 'f')
			d = (unsigned)(*p - 'a' + 10);
		else if (*p >= 'A' && *p <= 'F')
			d = (unsigned)(*p - 'A' + 10);
		else
			break;
		v = (v << 4) | d;
		p++;
		any = 1;
	}
	*pp = p;
	*out = v;
	return any;
}

/* Parse one maps line.  Returns 1 when it has a start/end/offset/path. */
static int g2m_parse_maps_line(const char *line, uintptr_t *start,
			      uintptr_t *end, uintptr_t *offset,
			      char *path, size_t pathsz)
{
	const char *p = line;
	int fields;
	char *out = path;

	if (!g2m_parse_hex(&p, start) || *p != '-')
		return 0;
	p++;
	if (!g2m_parse_hex(&p, end))
		return 0;
	while (*p == ' ')
		p++;
	for (fields = 0; fields < 4; fields++) {
		if (!*p || *p == '\n')
			return 0;
		p++;
	}
	while (*p == ' ')
		p++;
	if (!g2m_parse_hex(&p, offset))
		return 0;
	for (fields = 0; fields < 2; fields++) {
		while (*p == ' ')
			p++;
		while (*p && *p != ' ' && *p != '\n')
			p++;
	}
	while (*p == ' ')
		p++;
	while (*p && *p != '\n' && (size_t)(out - path) + 1 < pathsz)
		*out++ = *p++;
	*out = 0;
	return 1;
}

static int g2m_mapping_for(uintptr_t addr, uintptr_t *base_out)
{
	char buf[4096];
	char line[G2M_MAPS_LINE];
	size_t linelen = 0;
	uintptr_t cstart = 0, coff = 0, fallback = 0;
	char cpath[G2M_MAPS_PATH] = "";
	int have = 0, have_fallback = 0, pass;

	for (pass = 0; pass < 2; pass++) {
		long fd, n;

		fd = g2m_raw_openat("/proc/self/maps", O_RDONLY);
		if (fd < 0)
			return 0;
		linelen = 0;
		while ((n = g2m_raw_read((int)fd, buf, sizeof buf)) > 0) {
			long i;

			for (i = 0; i < n; i++) {
				char c = buf[i];
				uintptr_t start, end, off;
				char path[G2M_MAPS_PATH];

				if (c != '\n') {
					if (linelen + 1 < sizeof line)
						line[linelen++] = c;
					continue;
				}
				line[linelen] = 0;
				linelen = 0;
				if (!g2m_parse_maps_line(line, &start, &end,
							&off, path,
							sizeof path))
					continue;
				if (pass == 0) {
					if (addr >= start && addr < end) {
						size_t plen;

						cstart = start;
						coff = off;
						plen = strlen(path);
						if (plen >= sizeof cpath)
							plen = sizeof cpath - 1;
						memcpy(cpath, path, plen);
						cpath[plen] = 0;
						have = 1;
					}
				} else if (have) {
					if (off == 0 && strcmp(path, cpath) == 0
					    && end - start
					       >= sizeof(ElfW(Ehdr))) {
						*base_out = start;
						g2m_raw_close((int)fd);
						return 1;
					}
					/* The offset-0 mapping may be absent;
					 * only accept start - offset when
					 * that address is itself mapped and
					 * holds a full ELF header. */
					if (fallback >= start && fallback < end
					    && end - fallback
					       >= sizeof(ElfW(Ehdr)))
						have_fallback = 1;
				}
			}
		}
		g2m_raw_close((int)fd);
		if (pass == 0) {
			if (!have)
				break;
			if (coff > cstart)
				return 0;
			fallback = cstart - coff;
		}
	}
	if (have_fallback) {
		*base_out = fallback;
		return 1;
	}
	return 0;
}

/* Does DYNAMIC, mapped at BIAS, list libc.so.6 in DT_NEEDED? */
static int g2m_dyn_needs_glibc(uintptr_t bias, const ElfW(Dyn) *dyn,
			      uintptr_t lo, uintptr_t hi)
{
	const ElfW(Dyn) *d;
	ElfW(Addr) strtab = 0;
	ElfW(Xword) strsz = 0;
	uintptr_t st;

	if (!dyn)
		return 0;
	for (d = dyn; d->d_tag != DT_NULL; d++) {
		if (d->d_tag == DT_STRTAB)
			strtab = d->d_un.d_ptr;
		else if (d->d_tag == DT_STRSZ)
			strsz = d->d_un.d_val;
	}
	if (!strtab)
		return 0;
	st = (uintptr_t)strtab;
	if (st < lo || st >= hi) {
		if (st > UINTPTR_MAX - bias)
			return 0;
		st += bias;
		if (st < lo || st >= hi)
			return 0;
	}
	for (d = dyn; d->d_tag != DT_NULL; d++) {
		uintptr_t at;
		size_t avail;

		if (d->d_tag != DT_NEEDED)
			continue;
		if (strsz && d->d_un.d_val >= strsz)
			continue;
		if (d->d_un.d_val > hi - st)
			continue;
		at = st + (uintptr_t)d->d_un.d_val;
		/* The string must be NUL-terminated inside the object's
		 * own load range before strcmp may read it. */
		avail = (size_t)(hi - at);
		if (memchr((const void *)at, 0, avail) == NULL)
			continue;
		if (strcmp((const char *)at, "libc.so.6") == 0)
			return 1;
	}
	return 0;
}

/* Does the ELF object whose header is at BASE list libc.so.6 in DT_NEEDED? */
static int g2m_object_needs_glibc(uintptr_t base)
{
	const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *)base;
	const ElfW(Phdr) *ph;
	const ElfW(Dyn) *dyn = NULL;
	uintptr_t lo = UINTPTR_MAX, hi = 0;
	uintptr_t bias;
	int i;

	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0
	    || eh->e_ident[EI_CLASS] != G2M_ELFCLASS
	    || eh->e_phentsize != sizeof(ElfW(Phdr)) || !eh->e_phnum
	    || eh->e_phnum > 128)
		return 0;
	/* The header address is the load bias only for ET_DYN; ET_EXEC
	 * segments are already absolute. */
	bias = eh->e_type == ET_EXEC ? 0 : base;
	ph = (const ElfW(Phdr) *)(base + eh->e_phoff);
	for (i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type == PT_LOAD) {
			uintptr_t start = bias + ph[i].p_vaddr;
			uintptr_t end = start + ph[i].p_memsz;

			if (end < start)
				end = UINTPTR_MAX;
			if (start < lo)
				lo = start;
			if (end > hi)
				hi = end;
		} else if (ph[i].p_type == PT_DYNAMIC) {
			dyn = (const ElfW(Dyn) *)(bias + ph[i].p_vaddr);
		}
	}
	return g2m_dyn_needs_glibc(bias, dyn, lo, hi);
}

/*
 * Startup snapshot of module ranges.  In a raw-clone child (Chromium's
 * zygote after CLONE_NEWPID) /proc/self/maps returns ESRCH, so the maps
 * lookup fails and every caller would be mistaken for musl.  The snapshot is
 * taken once in a constructor (loader lock not held there) and inherited
 * across fork/clone; modules dlopen'ed later are simply absent and fall back
 * to the safe "musl" answer when /proc is unavailable.
 */
#define G2M_SNAPSHOT_RANGES 256

struct g2m_snapshot_range {
	uintptr_t start;
	uintptr_t end;
	unsigned char glibc;
};

static struct g2m_snapshot_range g2m_snapshot[G2M_SNAPSHOT_RANGES];
static int g2m_snapshot_count;

static int g2m_snapshot_cb(struct dl_phdr_info *info, size_t size, void *data)
{
	const ElfW(Phdr) *dynph = NULL;
	uintptr_t lo = UINTPTR_MAX, hi = 0;
	int i;
	int count;
	(void)size;
	(void)data;

	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];

		if (ph->p_type == PT_LOAD) {
			uintptr_t start = (uintptr_t)info->dlpi_addr + ph->p_vaddr;
			uintptr_t end = start + ph->p_memsz;

			if (end < start)
				end = UINTPTR_MAX;
			if (start < lo)
				lo = start;
			if (end > hi)
				hi = end;
		} else if (ph->p_type == PT_DYNAMIC) {
			dynph = ph;
		}
	}
	count = __atomic_load_n(&g2m_snapshot_count, __ATOMIC_RELAXED);
	if (lo == UINTPTR_MAX || count >= G2M_SNAPSHOT_RANGES)
		return 0;
	g2m_snapshot[count].start = lo;
	g2m_snapshot[count].end = hi;
	g2m_snapshot[count].glibc =
		g2m_dyn_needs_glibc((uintptr_t)info->dlpi_addr,
				   dynph ? (const ElfW(Dyn) *)((uintptr_t)info->dlpi_addr
							      + dynph->p_vaddr)
					 : NULL,
				   lo, hi);
	/* Publish the fully written range before the count that covers it:
	 * a dlopen after startup can run this constructor while other
	 * threads are already classifying. */
	__atomic_store_n(&g2m_snapshot_count, count + 1, __ATOMIC_RELEASE);
	return 0;
}

static int g2m_snapshot_lookup(uintptr_t address)
{
	int count = __atomic_load_n(&g2m_snapshot_count, __ATOMIC_ACQUIRE);
	int i;

	for (i = 0; i < count; i++)
		if (address >= g2m_snapshot[i].start
		    && address < g2m_snapshot[i].end)
			return g2m_snapshot[i].glibc;
	return 0;
}

static int g2m_caller_is_glibc(uintptr_t address)
{
	uintptr_t base;

	if (!address)
		return 0;
	if (g2m_mapping_for(address, &base))
		return g2m_object_needs_glibc(base);
	/* /proc unavailable (sandboxed clone child): use the inherited
	 * startup snapshot. */
	return g2m_snapshot_lookup(address);
}

/*
 * Call sites repeat; cache the answer by return address.  Address and
 * answer are published under a per-slot seqlock: with two independent
 * atomics a reader could pair one writer's key with another writer's
 * answer (both threads classify different addresses hashing to the same
 * slot), and a wrong glibc/musl answer changes mutex dispatch.  Writers
 * that lose the seqlock simply skip caching; the answer is still returned.
 *
 * The cache is set-associative: lock and unlock call sites sit close
 * together, and a direct-mapped slot made exactly those two evict each
 * other on every call, turning every mutex operation into a full
 * /proc/self/maps scan.
 */
#define G2M_CLASS_SETS 64
#define G2M_CLASS_WAYS 4

struct g2m_class_cache {
	unsigned version;	/* even: stable, odd: writer active */
	uintptr_t address;
	int glibc;
};

static struct g2m_class_cache g2m_class_cache[G2M_CLASS_SETS][G2M_CLASS_WAYS];
static unsigned g2m_class_next[G2M_CLASS_SETS];

static inline unsigned g2m_class_set(uintptr_t address)
{
	return (unsigned)((address >> 4) & (G2M_CLASS_SETS - 1));
}

/* A stable entry for ADDRESS, without modifying anything. */
static inline int g2m_class_lookup(uintptr_t address, int *glibcp)
{
	struct g2m_class_cache *set = g2m_class_cache[g2m_class_set(address)];
	int way;

	for (way = 0; way < G2M_CLASS_WAYS; way++) {
		struct g2m_class_cache *e = &set[way];
		unsigned v1 = __atomic_load_n(&e->version, __ATOMIC_RELAXED);
		uintptr_t cached_address;
		int glibc;

		if (v1 & 1)
			continue;
		cached_address = __atomic_load_n(&e->address,
						 __ATOMIC_RELAXED);
		if (cached_address != address)
			continue;
		glibc = __atomic_load_n(&e->glibc, __ATOMIC_RELAXED);
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		if (v1 != __atomic_load_n(&e->version, __ATOMIC_RELAXED))
			continue;
		*glibcp = glibc;
		return 1;
	}
	return 0;
}

/*
 * Slow path kept out of line so the repeated lookup above compiles to a
 * few loads without a stack canary.  It re-checks the set, classifies on
 * a miss, and opportunistically fills a free or round-robin way.
 */
static __attribute__((noinline)) int g2m_classify_caller(uintptr_t address)
{
	unsigned index = g2m_class_set(address);
	struct g2m_class_cache *set = g2m_class_cache[index];
	unsigned hint = __atomic_load_n(&g2m_class_next[index],
					__ATOMIC_RELAXED);
	int glibc;
	int way;

	if (g2m_class_lookup(address, &glibc))
		return glibc;
	glibc = g2m_caller_is_glibc(address);
	{
		int victim = -1;

		for (way = 0; way < G2M_CLASS_WAYS; way++) {
			struct g2m_class_cache *e =
				&set[(hint + (unsigned)way)
				     & (G2M_CLASS_WAYS - 1)];
			unsigned v = __atomic_load_n(&e->version,
						     __ATOMIC_RELAXED);

			if (v & 1)
				continue;
			/* Another thread cached ADDRESS meanwhile. */
			if (__atomic_load_n(&e->address, __ATOMIC_RELAXED)
			    == address)
				return glibc;
			/* Prefer an empty way, else round-robin replace. */
			if (__atomic_load_n(&e->address, __ATOMIC_RELAXED)
			    == 0) {
				victim = (int)((hint + (unsigned)way)
					       & (G2M_CLASS_WAYS - 1));
				break;
			}
		}
		if (victim < 0)
			victim = (int)hint;
		{
			struct g2m_class_cache *e = &set[victim];
			unsigned v = __atomic_load_n(&e->version,
						     __ATOMIC_RELAXED);

			if (!(v & 1)
			    && __atomic_compare_exchange_n(
				       &e->version, &v, v + 1, 0,
				       __ATOMIC_ACQUIRE,
				       __ATOMIC_RELAXED)) {
				__atomic_store_n(&e->address, address,
						 __ATOMIC_RELAXED);
				__atomic_store_n(&e->glibc, glibc,
						 __ATOMIC_RELAXED);
				__atomic_store_n(&e->version, v + 2,
						 __ATOMIC_RELEASE);
				__atomic_store_n(&g2m_class_next[index],
						 ((unsigned)victim + 1)
						 & (G2M_CLASS_WAYS - 1),
						 __ATOMIC_RELAXED);
			}
		}
	}
	return glibc;
}

static inline int g2m_caller_is_glibc_cached(uintptr_t address)
{
	int glibc;

	if (g2m_class_lookup(address, &glibc))
		return glibc;
	return g2m_classify_caller(address);
}

#define G2M_CALLER_IS_GLIBC() \
	g2m_caller_is_glibc_cached((uintptr_t)__builtin_return_address(0))

/* ---- real pthread entry points --------------------------------------- */

struct g2m_real_pthread {
	int (*mutex_init)(pthread_mutex_t *, const pthread_mutexattr_t *);
	int (*mutex_lock)(pthread_mutex_t *);
	int (*mutex_trylock)(pthread_mutex_t *);
	int (*mutex_timedlock)(pthread_mutex_t *, const struct timespec *);
	int (*mutex_unlock)(pthread_mutex_t *);
	int (*mutex_destroy)(pthread_mutex_t *);
	int (*mutex_consistent)(pthread_mutex_t *);
	int (*mutex_getprioceiling)(const pthread_mutex_t *, int *);
	int (*mutex_setprioceiling)(pthread_mutex_t *, int, int *);
	int (*attr_init)(pthread_mutexattr_t *);
	int (*attr_destroy)(pthread_mutexattr_t *);
	int (*attr_settype)(pthread_mutexattr_t *, int);
	int (*attr_gettype)(const pthread_mutexattr_t *, int *);
	int (*attr_setrobust)(pthread_mutexattr_t *, int);
	int (*attr_getrobust)(const pthread_mutexattr_t *, int *);
	int (*attr_setpshared)(pthread_mutexattr_t *, int);
	int (*attr_getpshared)(const pthread_mutexattr_t *, int *);
	int (*attr_setprotocol)(pthread_mutexattr_t *, int);
	int (*attr_getprotocol)(const pthread_mutexattr_t *, int *);
	int (*cond_wait)(pthread_cond_t *, pthread_mutex_t *);
	int (*cond_timedwait)(pthread_cond_t *, pthread_mutex_t *,
			      const struct timespec *);
	int (*once)(pthread_once_t *, void (*)(void));
	int (*key_create)(pthread_key_t *, void (*)(void *));
	void *(*getspecific)(pthread_key_t);
	int (*setspecific)(pthread_key_t, const void *);
	int (*rwlock_init)(pthread_rwlock_t *, const pthread_rwlockattr_t *);
	int (*rwlock_destroy)(pthread_rwlock_t *);
	int (*rwlock_rdlock)(pthread_rwlock_t *);
	int (*rwlock_wrlock)(pthread_rwlock_t *);
	int (*rwlock_tryrdlock)(pthread_rwlock_t *);
	int (*rwlock_trywrlock)(pthread_rwlock_t *);
	int (*rwlock_unlock)(pthread_rwlock_t *);
	int (*rwlockattr_setpshared)(pthread_rwlockattr_t *, int);
	int (*rwlockattr_getpshared)(const pthread_rwlockattr_t *, int *);
	int (*create)(pthread_t *, const pthread_attr_t *,
		      void *(*)(void *), void *);
	int (*thread_attr_init)(pthread_attr_t *);
	int (*thread_attr_destroy)(pthread_attr_t *);
	int (*thread_attr_getdetachstate)(const pthread_attr_t *, int *);
	int (*thread_attr_setdetachstate)(pthread_attr_t *, int);
	int (*thread_attr_getguardsize)(const pthread_attr_t *, size_t *);
	int (*thread_attr_setguardsize)(pthread_attr_t *, size_t);
	int (*thread_attr_getschedparam)(const pthread_attr_t *,
					struct sched_param *);
	int (*thread_attr_setschedparam)(pthread_attr_t *,
					 const struct sched_param *);
	int (*thread_attr_getschedpolicy)(const pthread_attr_t *, int *);
	int (*thread_attr_setschedpolicy)(pthread_attr_t *, int);
	int (*thread_attr_getinheritsched)(const pthread_attr_t *, int *);
	int (*thread_attr_setinheritsched)(pthread_attr_t *, int);
	int (*thread_attr_getscope)(const pthread_attr_t *, int *);
	int (*thread_attr_setscope)(pthread_attr_t *, int);
	int (*thread_attr_getstack)(const pthread_attr_t *, void **, size_t *);
	int (*thread_attr_setstack)(pthread_attr_t *, void *, size_t);
	int (*thread_attr_getstacksize)(const pthread_attr_t *, size_t *);
	int (*thread_attr_setstacksize)(pthread_attr_t *, size_t);
	int (*getattr_np)(pthread_t, pthread_attr_t *);
	int (*getattr_default_np)(pthread_attr_t *);
	int (*setattr_default_np)(const pthread_attr_t *);
};

static struct g2m_real_pthread g2m_real_fns;
/*
 * 0 uninitialized, 2 ready, or (initializing thread's kernel tid << 32) | 1.
 * The tid lets the atfork child discard an initialization that belonged to
 * a thread which no longer exists: otherwise the child would spin forever
 * waiting for state 2.
 */
static uint64_t g2m_real_state;

static struct g2m_real_pthread *g2m_real(void)
{
	uint64_t state;

retry:
	state = __atomic_load_n(&g2m_real_state, __ATOMIC_ACQUIRE);
	if (state == 2)
		return &g2m_real_fns;
	if ((state & 0xffffffffu) == 0
	    && __atomic_compare_exchange_n(
		   &g2m_real_state, &state,
		   ((uint64_t)(uint32_t)g2m_kernel_gettid() << 32) | 1, 0,
		   __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
		struct g2m_real_pthread *r = &g2m_real_fns;

#define G2M_RESOLVE(field, name) \
		r->field = (void *)dlsym(RTLD_NEXT, name); \
		if (!r->field) abort()
		G2M_RESOLVE(mutex_init, "pthread_mutex_init");
		G2M_RESOLVE(mutex_lock, "pthread_mutex_lock");
		G2M_RESOLVE(mutex_trylock, "pthread_mutex_trylock");
		G2M_RESOLVE(mutex_timedlock, "pthread_mutex_timedlock");
		G2M_RESOLVE(mutex_unlock, "pthread_mutex_unlock");
		G2M_RESOLVE(mutex_destroy, "pthread_mutex_destroy");
		G2M_RESOLVE(mutex_consistent, "pthread_mutex_consistent");
		G2M_RESOLVE(mutex_getprioceiling, "pthread_mutex_getprioceiling");
		G2M_RESOLVE(mutex_setprioceiling, "pthread_mutex_setprioceiling");
		G2M_RESOLVE(attr_init, "pthread_mutexattr_init");
		G2M_RESOLVE(attr_destroy, "pthread_mutexattr_destroy");
		G2M_RESOLVE(attr_settype, "pthread_mutexattr_settype");
		G2M_RESOLVE(attr_gettype, "pthread_mutexattr_gettype");
		G2M_RESOLVE(attr_setrobust, "pthread_mutexattr_setrobust");
		G2M_RESOLVE(attr_getrobust, "pthread_mutexattr_getrobust");
		G2M_RESOLVE(attr_setpshared, "pthread_mutexattr_setpshared");
		G2M_RESOLVE(attr_getpshared, "pthread_mutexattr_getpshared");
		G2M_RESOLVE(attr_setprotocol, "pthread_mutexattr_setprotocol");
		G2M_RESOLVE(attr_getprotocol, "pthread_mutexattr_getprotocol");
		G2M_RESOLVE(cond_wait, "pthread_cond_wait");
		G2M_RESOLVE(cond_timedwait, "pthread_cond_timedwait");
		G2M_RESOLVE(once, "pthread_once");
		G2M_RESOLVE(key_create, "pthread_key_create");
		G2M_RESOLVE(getspecific, "pthread_getspecific");
		G2M_RESOLVE(setspecific, "pthread_setspecific");
		G2M_RESOLVE(rwlock_init, "pthread_rwlock_init");
		G2M_RESOLVE(rwlock_destroy, "pthread_rwlock_destroy");
		G2M_RESOLVE(rwlock_rdlock, "pthread_rwlock_rdlock");
		G2M_RESOLVE(rwlock_wrlock, "pthread_rwlock_wrlock");
		G2M_RESOLVE(rwlock_tryrdlock, "pthread_rwlock_tryrdlock");
		G2M_RESOLVE(rwlock_trywrlock, "pthread_rwlock_trywrlock");
		G2M_RESOLVE(rwlock_unlock, "pthread_rwlock_unlock");
		G2M_RESOLVE(rwlockattr_setpshared,
			    "pthread_rwlockattr_setpshared");
		G2M_RESOLVE(rwlockattr_getpshared,
			    "pthread_rwlockattr_getpshared");
		G2M_RESOLVE(create, "pthread_create");
		G2M_RESOLVE(thread_attr_init, "pthread_attr_init");
		G2M_RESOLVE(thread_attr_destroy, "pthread_attr_destroy");
		G2M_RESOLVE(thread_attr_getdetachstate,
			    "pthread_attr_getdetachstate");
		G2M_RESOLVE(thread_attr_setdetachstate,
			    "pthread_attr_setdetachstate");
		G2M_RESOLVE(thread_attr_getguardsize,
			    "pthread_attr_getguardsize");
		G2M_RESOLVE(thread_attr_setguardsize,
			    "pthread_attr_setguardsize");
		G2M_RESOLVE(thread_attr_getschedparam,
			    "pthread_attr_getschedparam");
		G2M_RESOLVE(thread_attr_setschedparam,
			    "pthread_attr_setschedparam");
		G2M_RESOLVE(thread_attr_getschedpolicy,
			    "pthread_attr_getschedpolicy");
		G2M_RESOLVE(thread_attr_setschedpolicy,
			    "pthread_attr_setschedpolicy");
		G2M_RESOLVE(thread_attr_getinheritsched,
			    "pthread_attr_getinheritsched");
		G2M_RESOLVE(thread_attr_setinheritsched,
			    "pthread_attr_setinheritsched");
		G2M_RESOLVE(thread_attr_getscope, "pthread_attr_getscope");
		G2M_RESOLVE(thread_attr_setscope, "pthread_attr_setscope");
		G2M_RESOLVE(thread_attr_getstack, "pthread_attr_getstack");
		G2M_RESOLVE(thread_attr_setstack, "pthread_attr_setstack");
		G2M_RESOLVE(thread_attr_getstacksize,
			    "pthread_attr_getstacksize");
		G2M_RESOLVE(thread_attr_setstacksize,
			    "pthread_attr_setstacksize");
		G2M_RESOLVE(getattr_np, "pthread_getattr_np");
		G2M_RESOLVE(getattr_default_np, "pthread_getattr_default_np");
		G2M_RESOLVE(setattr_default_np, "pthread_setattr_default_np");
#undef G2M_RESOLVE
		__atomic_store_n(&g2m_real_state, 2, __ATOMIC_RELEASE);
		return &g2m_real_fns;
	}
	/*
	 * Wait for the initializer.  A state of 0 means our wait was
	 * discarded (the atfork child drops an initialization owned by a
	 * vanished thread), so retry instead of spinning on it forever.
	 */
	for (;;) {
		state = __atomic_load_n(&g2m_real_state, __ATOMIC_ACQUIRE);
		if (state == 2)
			return &g2m_real_fns;
		if ((state & 0xffffffffu) == 0)
			goto retry;
	}
}

/* ---- registry -------------------------------------------------------- */

#define G2M_MUTEX_SLOTS 1024
#define G2M_MUTEX_TOMBSTONE ((uintptr_t)1)

struct g2m_mutex_slot {
	uintptr_t address;
	pthread_mutex_t shadow;
	unsigned char kind;
	unsigned char robust;
};

static struct g2m_mutex_slot g2m_mutex_slots[G2M_MUTEX_SLOTS];
static int g2m_registry_lock_word;

static void g2m_registry_lock(void)
{
	int *lock = &g2m_registry_lock_word;

	if (__atomic_exchange_n(lock, 1, __ATOMIC_ACQUIRE) == 0)
		return;
	for (;;) {
		while (__atomic_load_n(lock, __ATOMIC_RELAXED))
			g2m_raw_futex(lock, G2M_FUTEX_WAIT, 1);
		if (__atomic_exchange_n(lock, 1, __ATOMIC_ACQUIRE) == 0)
			return;
	}
}

static void g2m_registry_unlock(void)
{
	__atomic_store_n(&g2m_registry_lock_word, 0, __ATOMIC_RELEASE);
	g2m_raw_futex(&g2m_registry_lock_word, G2M_FUTEX_WAKE, 1);
}

static size_t g2m_slot_hash(uintptr_t address)
{
	return (address >> 4) & (G2M_MUTEX_SLOTS - 1);
}

static struct g2m_mutex_slot *g2m_slot_find(uintptr_t address)
{
	size_t i = g2m_slot_hash(address);
	size_t n;

	for (n = 0; n < G2M_MUTEX_SLOTS; n++) {
		uintptr_t a = __atomic_load_n(&g2m_mutex_slots[i].address,
					      __ATOMIC_ACQUIRE);

		if (a == address)
			return &g2m_mutex_slots[i];
		if (a == 0)
			return NULL;
		i = (i + 1) & (G2M_MUTEX_SLOTS - 1);
	}
	return NULL;
}

/* Must be called with the registry lock held and no existing entry. */
static struct g2m_mutex_slot *g2m_slot_insert(struct g2m_real_pthread *r,
					     uintptr_t address, int kind,
					     int robust, int *errp)
{
	struct g2m_mutex_slot *slot = NULL;
	size_t i = g2m_slot_hash(address);
	size_t tombstone = SIZE_MAX;
	size_t n;

	for (n = 0; n < G2M_MUTEX_SLOTS; n++) {
		uintptr_t a = __atomic_load_n(&g2m_mutex_slots[i].address,
					      __ATOMIC_RELAXED);

		if (a == address)
			return &g2m_mutex_slots[i];
		if (a == G2M_MUTEX_TOMBSTONE) {
			if (tombstone == SIZE_MAX)
				tombstone = i;
		} else if (a == 0) {
			break;
		}
		i = (i + 1) & (G2M_MUTEX_SLOTS - 1);
	}
	if (n == G2M_MUTEX_SLOTS
	    || __atomic_load_n(&g2m_mutex_slots[i].address,
			       __ATOMIC_RELAXED) != 0) {
		if (tombstone == SIZE_MAX) {
			if (g2m_debug_enabled() && g2m_debug_take()) {
				g2m_dbg_s("PO registry FULL addr=");
				g2m_dbg_x(address);
				g2m_dbg_s(" slots=");
				g2m_dbg_d(G2M_MUTEX_SLOTS);
				g2m_dbg_s("\n");
			}
			*errp = ENOMEM;
			return NULL;
		}
		i = tombstone;
	} else if (tombstone != SIZE_MAX) {
		i = tombstone;
	}
	slot = &g2m_mutex_slots[i];

	{
		pthread_mutexattr_t attr;
		int e = r->attr_init(&attr);

		if (!e)
			e = r->attr_settype(&attr, kind);
		if (!e && robust)
			e = r->attr_setrobust(&attr, PTHREAD_MUTEX_ROBUST);
		if (!e)
			e = r->mutex_init(&slot->shadow, &attr);
		r->attr_destroy(&attr);
		if (e) {
			*errp = e;
			return NULL;
		}
	}
	slot->kind = (unsigned char)kind;
	slot->robust = (unsigned char)robust;
	__atomic_store_n(&slot->address, address, __ATOMIC_RELEASE);
	if (g2m_debug_enabled() && g2m_debug_take()) {
		g2m_dbg_s("PO insert addr=");
		g2m_dbg_x(address);
		g2m_dbg_s(" kind=");
		g2m_dbg_d(kind);
		g2m_dbg_s(" robust=");
		g2m_dbg_d(robust);
		g2m_dbg_s("\n");
	}
	return slot;
}

/*
 * glibc's struct __pthread_mutex_s, as far as the kind bits go.  The
 * field order differs by architecture (sysdeps/x86/nptl/bits/struct_mutex.h
 * puts __nusers before __kind only under __x86_64__):
 *
 *   x86-64: __lock(0) __count(4) __owner(8) __nusers(12) __kind(16) ...
 *   i386:   __lock(0) __count(4) __owner(8) __kind(12) __nusers(16) ...
 *
 * glibc's own comment on __kind says it "must stay at this position in
 * the structure to maintain binary compatibility with static
 * initializers", so both offsets are load-bearing: a glibc-compiled
 * PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP writes kind at 16 on x86-64 and
 * at 12 on i386.
 */
struct g2m_glibc_mutex {
	int lock;		/* 0 */
	unsigned int count;	/* 4 */
	int owner;		/* 8 */
#if G2M_WORDSIZE == 64
	unsigned int nusers;	/* 12 */
	int kind;		/* 16 */
#else
	int kind;		/* 12 */
	unsigned int nusers;	/* 16 */
#endif
};

_Static_assert(offsetof(struct g2m_glibc_mutex, lock) == 0,
	       "glibc mutex __lock offset");
_Static_assert(offsetof(struct g2m_glibc_mutex, count) == 4,
	       "glibc mutex __count offset");
_Static_assert(offsetof(struct g2m_glibc_mutex, owner) == 8,
	       "glibc mutex __owner offset");
#if G2M_WORDSIZE == 64
_Static_assert(offsetof(struct g2m_glibc_mutex, nusers) == 12,
	       "glibc x86-64 mutex __nusers offset");
_Static_assert(offsetof(struct g2m_glibc_mutex, kind) == 16,
	       "glibc x86-64 mutex __kind offset");
_Static_assert(sizeof(pthread_mutex_t) == 40,
	       "glibc/musl x86-64 pthread_mutex_t size");
#else
_Static_assert(offsetof(struct g2m_glibc_mutex, kind) == 12,
	       "glibc i386 mutex __kind offset");
_Static_assert(offsetof(struct g2m_glibc_mutex, nusers) == 16,
	       "glibc i386 mutex __nusers offset");
_Static_assert(sizeof(pthread_mutex_t) == 24,
	       "glibc/musl i386 pthread_mutex_t size");
#endif
_Static_assert(sizeof(struct g2m_glibc_mutex) <= sizeof(pthread_mutex_t),
	       "the mutex mirror is only a prefix of pthread_mutex_t");

#define G2M_GLIBC_KIND_MASK 3
#define G2M_GLIBC_ROBUST 16
#define G2M_GLIBC_PI 32
#define G2M_GLIBC_PP 64
#define G2M_GLIBC_PSHARED 128

static int g2m_glibc_mutex_kind(const pthread_mutex_t *m, int *kind,
			       int *robust)
{
	struct g2m_glibc_mutex gm;

	memcpy(&gm, m, sizeof gm);
	if (gm.kind & G2M_GLIBC_PSHARED)
		return ENOTSUP;
	if (gm.kind & (G2M_GLIBC_PI | G2M_GLIBC_PP))
		return ENOTSUP;
	*kind = gm.kind & G2M_GLIBC_KIND_MASK;
	if (*kind == PTHREAD_MUTEX_ADAPTIVE_NP)
		*kind = PTHREAD_MUTEX_NORMAL; /* spinning not emulated */
	*robust = (gm.kind & G2M_GLIBC_ROBUST) != 0;
	return 0;
}

/*
 * A plain normal non-robust mutex needs no interpretation: glibc and musl
 * agree on its all-zero initializer and on the lock/unlock semantics, and a
 * live one can never have a shadow (see g2m_slot_for).  Read only the glibc
 * kind word and forward, without classifying the caller or probing the
 * registry.  G2M_DEBUG logging is preserved by taking the slow path until
 * the debug state is known to be off.
 */
static inline int g2m_mutex_plain(const pthread_mutex_t *m)
{
	int kind;

	memcpy(&kind, (const char *)m + offsetof(struct g2m_glibc_mutex, kind),
	       sizeof kind);
	return (kind & (G2M_GLIBC_KIND_MASK | G2M_GLIBC_ROBUST | G2M_GLIBC_PI
			| G2M_GLIBC_PP | G2M_GLIBC_PSHARED)) == 0;
}

static inline int g2m_mutex_fast(const pthread_mutex_t *m)
{
	return g2m_mutex_plain(m)
		&& __atomic_load_n(&g2m_debug_state, __ATOMIC_RELAXED) == 1;
}

/* Is the object still in its initializer state, in either layout?  A lock
 * taken by musl lives at offset 4/8, a glibc one at 0/8. */
static int g2m_mutex_adoptable(const pthread_mutex_t *m)
{
	struct g2m_glibc_mutex gm;
	int musl_lock, musl_waiters;

	memcpy(&gm, m, sizeof gm);
	memcpy(&musl_lock, (const char *)m + 4, sizeof musl_lock);
	memcpy(&musl_waiters, (const char *)m + 8, sizeof musl_waiters);
	return !gm.lock && !gm.owner && !musl_lock && !musl_waiters;
}

/*
 * Find the shadow, creating it from the glibc object if needed.  When the
 * object is a plain normal non-robust mutex, *FORWARDP is set: glibc and
 * musl use identical all-zero initializers for those, and forwarding keeps
 * musl condvars/rwlocks (which operate on the original object) working.
 *
 * The kind check comes before the registry probe.  A live normal non-robust
 * mutex can never have a shadow: shadows are only inserted for non-normal or
 * robust objects, an object's kind only changes through init/destroy, and
 * both of those drop any old shadow first (destroy tombstones it, init
 * destroys it or fails EBUSY).  Address reuse after a missing destroy could
 * leave a stale slot behind, but that is already an API violation; the
 * probe-first order would then silently reuse the stale shadow instead.
 */
static struct g2m_mutex_slot *g2m_slot_for(pthread_mutex_t *m, int *errp,
					   int *forwardp)
{
	uintptr_t address = (uintptr_t)m;
	struct g2m_mutex_slot *slot;
	int kind, robust, e;

	*errp = 0;
	*forwardp = 0;
	e = g2m_glibc_mutex_kind(m, &kind, &robust);
	if (e) {
		*errp = e;
		return NULL;
	}
	if (kind == PTHREAD_MUTEX_NORMAL && !robust) {
		*forwardp = 1;
		return NULL;
	}
	slot = g2m_slot_find(address);
	if (slot)
		return slot;
	if (!g2m_mutex_adoptable(m)) {
		*errp = EINVAL;
		return NULL;
	}
	g2m_registry_lock();
	slot = g2m_slot_find(address);
	if (!slot)
		slot = g2m_slot_insert(g2m_real(), address, kind, robust,
				       errp);
	g2m_registry_unlock();
	return slot;
}

static void g2m_slot_remove_locked(struct g2m_mutex_slot *slot)
{
	__atomic_store_n(&slot->address, G2M_MUTEX_TOMBSTONE,
			 __ATOMIC_RELEASE);
}

/* musl's pthread_mutex_destroy never reports a locked mutex; glibc's does
 * return EBUSY, so check the shadow's own lock word first. */
static int g2m_shadow_busy(const pthread_mutex_t *m)
{
	int lock, waiters;

	memcpy(&lock, (const char *)m + 4, sizeof lock);
	memcpy(&waiters, (const char *)m + 8, sizeof waiters);
	return lock != 0 || waiters != 0;
}

/*
 * glibc keeps the owning tid at byte 8 of pthread_mutex_t (__data.__owner).
 * glibc-layout introspectors read it: Chromium's MaybeUpdateGlibcTidCache()
 * locks a local PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP and reads __owner to
 * learn glibc's cached tid; a zero there sends it into glibc's pthread_self
 * layout, which does not exist under musl.  Mirror the shadow's owner into
 * that field.  __kind is never touched, so lazy kind detection stays valid.
 */

/*
 * The kernel tid via a bare syscall instruction.  This must not go through
 * musl's syscall()/__pthread_self(): a zygote child created by raw clone
 * with CLONE_SETTLS runs on a caller-supplied (glibc) thread pointer, so
 * musl's cached self->tid is stale or garbage even though the kernel tid is
 * well defined.  glibc's __owner must record the kernel tid.
 */
static int g2m_kernel_gettid(void)
{
	long r;

#if G2M_WORDSIZE == 64
	__asm__ __volatile__("syscall"
			     : "=a"(r)
			     : "a"((long)SYS_gettid)
			     : "rcx", "r11", "memory");
#else
	/* i386: int $0x80, number in eax, result in eax.  gettid has no
	 * arguments, so no argument register is touched. */
	__asm__ __volatile__("int $0x80"
			     : "=a"(r)
			     : "a"((long)SYS_gettid)
			     : "memory");
#endif
	return (int)r;
}

/*
 * Cached kernel tid for the owner mirror.  The raw syscall above costs about
 * a hundred nanoseconds per mutex operation, so it is made once per thread.
 * The cache is keyed by the current stack page in addition to being
 * thread-local: a raw clone child (Chromium's zygote) can share the parent's
 * TLS through CLONE_SETTLS, and then a plain __thread cache would both read
 * the parent's tid and overwrite it in the shared TLS block.  Live threads
 * never share a stack page, so a page mismatch means "recompute".  The
 * atfork child handler also clears the cache for the ordinary fork case.
 */
static __thread int g2m_tid_cache;
static __thread uintptr_t g2m_tid_cache_page;

static int g2m_thread_gettid(void)
{
	uintptr_t page = (uintptr_t)__builtin_frame_address(0) >> 12;
	int tid = g2m_tid_cache;

	if (tid && page == g2m_tid_cache_page)
		return tid;
	tid = g2m_kernel_gettid();
	g2m_tid_cache = tid;
	g2m_tid_cache_page = page;
	return tid;
}

/*
 * Raw syscalls for the classification path and the registry lock.  In a
 * raw-clone child with a foreign thread pointer, musl's syscall wrappers
 * may write errno through that foreign TP; these helpers touch no TLS.
 *
 * x86-64 uses the syscall instruction (arguments rdi/rsi/rdx/r10, rcx and
 * r11 clobbered).  i386 uses int $0x80 with the arguments in
 * ebx/ecx/edx/esi/edi/ebp.  ebx holds the PIC GOT pointer in this DSO, so
 * the first argument is exchanged through edi around the trap and swapped
 * back afterwards (the same trick musl's arch/i386/syscall_arch.h uses
 * for -fPIC builds); the kernel preserves every register but eax.
 */
static long g2m_raw_openat(const char *path, int flags)
{
	long r;

#if G2M_WORDSIZE == 64
	__asm__ __volatile__("syscall"
			     : "=a"(r)
			     : "a"((long)SYS_openat), "D"((long)-100),
			       "S"(path), "d"((long)flags)
			     : "rcx", "r11", "memory");
#else
	__asm__ __volatile__("xchg %%ebx,%%edi; int $0x80; xchg %%ebx,%%edi"
			     : "=a"(r)
			     : "a"((long)SYS_openat), "D"((long)-100),
			       "c"(path), "d"((long)flags)
			     : "memory");
#endif
	return r;
}

static long g2m_raw_read(int fd, void *buf, size_t n)
{
	long r;

#if G2M_WORDSIZE == 64
	__asm__ __volatile__("syscall"
			     : "=a"(r)
			     : "a"((long)SYS_read), "D"((long)fd),
			       "S"(buf), "d"((long)n)
			     : "rcx", "r11", "memory");
#else
	__asm__ __volatile__("xchg %%ebx,%%edi; int $0x80; xchg %%ebx,%%edi"
			     : "=a"(r)
			     : "a"((long)SYS_read), "D"((long)fd),
			       "c"(buf), "d"((long)n)
			     : "memory");
#endif
	return r;
}

static long g2m_raw_close(int fd)
{
	long r;

#if G2M_WORDSIZE == 64
	__asm__ __volatile__("syscall"
			     : "=a"(r)
			     : "a"((long)SYS_close), "D"((long)fd)
			     : "rcx", "r11", "memory");
#else
	__asm__ __volatile__("xchg %%ebx,%%edi; int $0x80; xchg %%ebx,%%edi"
			     : "=a"(r)
			     : "a"((long)SYS_close), "D"((long)fd)
			     : "memory");
#endif
	return r;
}

static long g2m_raw_futex(void *addr, int op, int val)
{
	long r;

#if G2M_WORDSIZE == 64
	register long r10 __asm__("r10") = 0;

	__asm__ __volatile__("syscall"
			     : "=a"(r)
			     : "a"((long)SYS_futex), "D"(addr), "S"((long)op),
			       "d"((long)val), "r"(r10)
			     : "rcx", "r11", "memory");
#else
	/* futex(uaddr, op, val, timeout): timeout is NULL (0) in esi. */
	__asm__ __volatile__("xchg %%ebx,%%edi; int $0x80; xchg %%ebx,%%edi"
			     : "=a"(r)
			     : "a"((long)SYS_futex), "D"(addr), "c"((long)op),
			       "d"((long)val), "S"(0L)
			     : "memory");
#endif
	return r;
}

static void g2m_mirror_owner(pthread_mutex_t *m, int owned)
{
	int tid = owned ? g2m_thread_gettid() : 0;

	/* __owner is at offset 8 on both x86 ABIs. */
	memcpy((char *)m + offsetof(struct g2m_glibc_mutex, owner), &tid,
	       sizeof tid);
}

/* Has the shadow's lock word been fully released?  (For a recursive mutex a
 * partial unlock keeps the owner in place.) */
static int g2m_shadow_released(const pthread_mutex_t *shadow)
{
	int lock;

	memcpy(&lock, (const char *)shadow + 4, sizeof lock);
	return lock == 0;
}

/* ---- glibc-shaped robust list ---------------------------------------- */

/*
 * The kernel robust list is per thread and shared by every robust mutex
 * implementation in the process.  glibc consumers (Chromium) call
 * get_robust_list(0, ...) and require glibc's shape: a three-word
 * robust_list_head whose futex_offset is
 * offsetof(pthread_mutex_t, __data.__lock) -
 * offsetof(pthread_mutex_t, __data.__list.__next)
 * (-0x20 on x86-64, -0x14 on i386), with entries at
 * &mutex->__data.__list.__next.
 *
 * musl registers a different head: its entries live at &mutex->_m_next and
 * its offset is &_m_lock - &_m_next (-0x1c on x86-64).  Shadow mutexes are
 * musl objects, and when musl's head is the registered one those entries
 * become visible to the kernel and to glibc's introspectors with the wrong
 * layout.
 *
 * The shim therefore registers its own glibc-shaped head for each thread
 * and keeps glibc-shaped entries for shadow-backed robust mutexes.  The
 * kernel marks the glibc __lock word when an owner dies; the shim transfers
 * that state to the shadow's lock word so musl's EOWNERDEAD/consistent
 * recovery still applies.  musl's private robust bookkeeping is userspace
 * only and keeps working; a musl caller's process-shared robust mutex would
 * register musl's head over this one, which no single per-thread list can
 * combine with a glibc-shaped one.
 */
#if G2M_WORDSIZE == 64
#define G2M_GLIBC_LIST_OFFSET 32
#define G2M_GLIBC_FUTEX_OFFSET (-32L)
#else
#define G2M_GLIBC_LIST_OFFSET 20
#define G2M_GLIBC_FUTEX_OFFSET (-20L)
#endif

#define G2M_FUTEX_OWNER_DIED 0x40000000
#define G2M_FUTEX_TID_MASK 0x3fffffff

/* glibc's magic __owner values while a robust mutex is not usable.  */
#define G2M_MUTEX_INCONSISTENT INT_MAX
#define G2M_MUTEX_NOTRECOVERABLE (INT_MAX - 1)

/* musl mutex fields by byte offset: _m_type, _m_lock, _m_count.  */
#define G2M_MUSL_MUTEX_LOCK 4
#define G2M_MUSL_MUTEX_COUNT 20

_Static_assert(offsetof(struct g2m_glibc_mutex, owner) + sizeof(int)
	       <= G2M_GLIBC_LIST_OFFSET,
	       "glibc mutex __owner precedes __list");

/*
 * The kernel-visible head.  glibc's circular list uses the __prev field of a
 * sentinel element immediately before the head, so keep that layout: the
 * address passed to set_robust_list is &list, and sentinel_prev is at
 * &list - sizeof(void *).
 */
struct g2m_robust_head {
	void *sentinel_prev;
	void *list;
	long futex_offset;
	void *list_op_pending;
};

struct g2m_kernel_robust_head {
	void *list;
	long futex_offset;
	void *list_op_pending;
};

static __thread struct g2m_robust_head g2m_robust_head;
static __thread int g2m_robust_installed;

static int g2m_word_load(const void *p)
{
	int v;

	memcpy(&v, p, sizeof v);
	return v;
}

static void g2m_word_store(void *p, int v)
{
	memcpy(p, &v, sizeof v);
}

static void g2m_robust_reset(void)
{
	g2m_robust_head.sentinel_prev = &g2m_robust_head.list;
	g2m_robust_head.list = &g2m_robust_head.list;
	g2m_robust_head.futex_offset = G2M_GLIBC_FUTEX_OFFSET;
	g2m_robust_head.list_op_pending = NULL;
}

static void g2m_robust_install(void)
{
	if (g2m_robust_installed)
		return;
	g2m_robust_reset();
	if (syscall(SYS_set_robust_list, &g2m_robust_head.list,
		    sizeof(struct g2m_kernel_robust_head)) == 0)
		g2m_robust_installed = 1;
}

/* Is NODE already linked into this thread's glibc-shaped list?  */
static int g2m_robust_listed(const void *node)
{
	void *p = g2m_robust_head.list;

	while (p != &g2m_robust_head.list) {
		if (p == node)
			return 1;
		p = *(void **)p;
	}
	return 0;
}

/* Enqueue M as a glibc-layout robust entry.  M's __lock word must already
 * hold the owning tid. */
static void g2m_robust_enqueue(pthread_mutex_t *m)
{
	char *node = (char *)m + G2M_GLIBC_LIST_OFFSET;
	void **head = &g2m_robust_head.list;
	void *old = *head;

	*(void **)((char *)old - sizeof(void *)) = node;
	((void **)node)[-1] = head;
	((void **)node)[0] = old;
	__asm__ __volatile__("" ::: "memory");
	*head = node;
}

/* Remove M's entry from this thread's list.  Handles any position, not
 * just the most recent entry. */
static void g2m_robust_dequeue(pthread_mutex_t *m)
{
	char *node = (char *)m + G2M_GLIBC_LIST_OFFSET;
	void *next = ((void **)node)[0];
	void *prev = ((void **)node)[-1];

	if (!next || !prev || !g2m_robust_listed(node))
		return;
	*(void **)((char *)next - sizeof(void *)) = prev;
	*(void **)prev = next;
	((void **)node)[0] = NULL;
	((void **)node)[-1] = NULL;
}

/*
 * The kernel marked the glibc __lock word, because that is where the
 * glibc-shaped entry points.  Transfer the owner-died state to the shadow's
 * musl lock word so musl's own recovery path returns EOWNERDEAD and makes
 * pthread_mutex_consistent work.
 */
static void g2m_robust_help_shadow(pthread_mutex_t *m, pthread_mutex_t *shadow)
{
	int glibc_lock = g2m_word_load((char *)m);
	int shadow_lock;

	if (!(glibc_lock & G2M_FUTEX_OWNER_DIED))
		return;
	shadow_lock = g2m_word_load((char *)shadow + G2M_MUSL_MUTEX_LOCK);
	if ((shadow_lock & G2M_FUTEX_TID_MASK)
	    && !(shadow_lock & G2M_FUTEX_OWNER_DIED))
		__atomic_compare_exchange_n(
			(int *)((char *)shadow + G2M_MUSL_MUTEX_LOCK),
			&shadow_lock, shadow_lock | G2M_FUTEX_OWNER_DIED,
			0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

/* Record ownership of a shadow-backed robust mutex in the glibc-shaped
 * list.  A recursive re-lock already has its entry; FORCE covers a lock
 * that recovered from EOWNERDEAD, where the old tid may even be reused. */
static void g2m_robust_record(pthread_mutex_t *m, int force)
{
	int tid = g2m_thread_gettid();

	if (!force && (g2m_word_load((char *)m) & G2M_FUTEX_TID_MASK) == tid)
		return;
	/* Publish the pending entry first so the kernel handles the lock
	 * even if this thread dies between taking it and linking it. */
	g2m_robust_head.list_op_pending =
		(char *)m + G2M_GLIBC_LIST_OFFSET;
	__asm__ __volatile__("" ::: "memory");
	g2m_word_store((char *)m, tid);
	if (!g2m_robust_listed((char *)m + G2M_GLIBC_LIST_OFFSET))
		g2m_robust_enqueue(m);
	__asm__ __volatile__("" ::: "memory");
	g2m_robust_head.list_op_pending = NULL;
}

static int g2m_robust_lock(struct g2m_mutex_slot *slot, pthread_mutex_t *m)
{
	struct g2m_real_pthread *r = g2m_real();
	int ret;

	g2m_robust_install();
	g2m_robust_help_shadow(m, &slot->shadow);
	ret = r->mutex_lock(&slot->shadow);
	if (ret == 0 || ret == EOWNERDEAD) {
		if (ret == EOWNERDEAD)
			g2m_word_store((char *)m
				       + offsetof(struct g2m_glibc_mutex, owner),
				       G2M_MUTEX_INCONSISTENT);
		else
			g2m_mirror_owner(m, 1);
		g2m_robust_record(m, ret == EOWNERDEAD);
	}
	return ret;
}

static int g2m_robust_trylock(struct g2m_mutex_slot *slot, pthread_mutex_t *m)
{
	struct g2m_real_pthread *r = g2m_real();
	int ret;

	g2m_robust_install();
	g2m_robust_help_shadow(m, &slot->shadow);
	ret = r->mutex_trylock(&slot->shadow);
	if (ret == 0 || ret == EOWNERDEAD) {
		if (ret == EOWNERDEAD)
			g2m_word_store((char *)m
				       + offsetof(struct g2m_glibc_mutex, owner),
				       G2M_MUTEX_INCONSISTENT);
		else
			g2m_mirror_owner(m, 1);
		g2m_robust_record(m, ret == EOWNERDEAD);
	}
	return ret;
}

static int g2m_robust_timedlock(struct g2m_mutex_slot *slot,
			       pthread_mutex_t *m,
			       const struct timespec *abstime)
{
	struct g2m_real_pthread *r = g2m_real();
	int ret;

	g2m_robust_install();
	g2m_robust_help_shadow(m, &slot->shadow);
	ret = r->mutex_timedlock(&slot->shadow, abstime);
	if (ret == 0 || ret == EOWNERDEAD) {
		if (ret == EOWNERDEAD)
			g2m_word_store((char *)m
				       + offsetof(struct g2m_glibc_mutex, owner),
				       G2M_MUTEX_INCONSISTENT);
		else
			g2m_mirror_owner(m, 1);
		g2m_robust_record(m, ret == EOWNERDEAD);
	}
	return ret;
}

static int g2m_robust_unlock(struct g2m_mutex_slot *slot, pthread_mutex_t *m)
{
	struct g2m_real_pthread *r = g2m_real();
	int tid = g2m_thread_gettid();
	int lock = g2m_word_load((char *)m);
	int shadow_lock =
		g2m_word_load((char *)&slot->shadow + G2M_MUSL_MUTEX_LOCK);
	int type = g2m_word_load(&slot->shadow);
	int count = g2m_word_load((char *)&slot->shadow + G2M_MUSL_MUTEX_COUNT);
	int partial = (type & 3) == PTHREAD_MUTEX_RECURSIVE && count != 0;

	if ((lock & G2M_FUTEX_TID_MASK) == tid) {
		if (partial) {
			/* glibc reports a recursive mutex that is still
			   inconsistent after the count drops as
			   unrecoverable. */
			int ret = r->mutex_unlock(&slot->shadow);

			if (ret == 0 && (shadow_lock & G2M_FUTEX_OWNER_DIED))
				return ENOTRECOVERABLE;
			return ret;
		}
		{
			int inconsistent =
				(shadow_lock & G2M_FUTEX_OWNER_DIED) != 0;

			g2m_robust_dequeue(m);
			g2m_word_store((char *)m, 0);
			if (inconsistent)
				g2m_word_store(
					(char *)m
					+ offsetof(struct g2m_glibc_mutex,
						   owner),
					G2M_MUTEX_NOTRECOVERABLE);
			else
				g2m_mirror_owner(m, 0);
		}
	}
	return r->mutex_unlock(&slot->shadow);
}

/* A condition wait releases the backing mutex without going through the
 * mutex entry points, so take the glibc-shaped entry out first and put it
 * back after musl re-locks the shadow. */
static void g2m_robust_cond_depart(pthread_mutex_t *m)
{
	if ((g2m_word_load((char *)m) & G2M_FUTEX_TID_MASK)
	    == g2m_thread_gettid()) {
		g2m_robust_dequeue(m);
		g2m_word_store((char *)m, 0);
	}
}

static void g2m_robust_cond_return(struct g2m_mutex_slot *slot,
				  pthread_mutex_t *m)
{
	int shadow_lock =
		g2m_word_load((char *)&slot->shadow + G2M_MUSL_MUTEX_LOCK);

	if ((shadow_lock & G2M_FUTEX_TID_MASK) == g2m_thread_gettid()) {
		g2m_mirror_owner(m, 1);
		g2m_robust_record(m, 0);
	}
}

/*
 * Helpers shared with pthread_clock.c (same DSO, hidden symbols).  The
 * caller passes the classification of *its own* return address, because a
 * helper's return address would point into the shim.
 */
__attribute__((visibility("hidden")))
int g2m_caller_is_glibc_at(uintptr_t address)
{
	return g2m_caller_is_glibc_cached(address);
}

__attribute__((visibility("hidden")))
pthread_mutex_t *g2m_mutex_backing(pthread_mutex_t *m, int caller_glibc,
				  int *errp)
{
	struct g2m_mutex_slot *slot;
	int forward;

	*errp = 0;
	if (!caller_glibc)
		return m;
	slot = g2m_slot_for(m, errp, &forward);
	if (slot)
		return &slot->shadow;
	if (forward)
		return m;
	return NULL;
}

/*
 * musl 1.2.6 field indices (src/internal/pthread_impl.h).  __SU is
 * sizeof(size_t)/sizeof(int): 2 on x86-64, 1 on i386.  The indices the shim
 * reads directly are word-based and land in the same bytes on both:
 *
 *   _m_type __i[0] (0)   _m_lock __vi[1] (4)   _m_waiters __vi[2] (8)
 *   _c_shared __p[0] (0) _c_clock __i[4] (16)  _c_lock __vi[8] (32)
 *   _rw_lock __vi[0] (0) _rw_waiters __vi[1] (4) _rw_shared __i[2] (8)
 *
 * The i386 attribute indices (__SU == 1) are _a_stacksize __s[0],
 * _a_guardsize __s[1], _a_stackaddr __s[2], _a_detach __i[3], _a_sched
 * __i[4], _a_policy __i[5], _a_prio __i[6]; the shim only touches attributes
 * through musl's public accessors, never by field index, so they matter only
 * as documentation.
 */
_Static_assert(offsetof(pthread_mutex_t, __u) + 2 * sizeof(int) == 8,
	       "musl mutex _m_waiters offset");
_Static_assert(offsetof(pthread_cond_t, __u) + 4 * sizeof(int) == 16,
	       "musl cond _c_clock offset");
_Static_assert(offsetof(pthread_rwlock_t, __u) + 2 * sizeof(int) == 8,
	       "musl rwlock _rw_shared offset");

/* musl's pthread_cond_t: _c_shared at 0, _c_clock at 16. */
__attribute__((visibility("hidden")))
int g2m_cond_shared(const pthread_cond_t *c)
{
	void *shared;

	memcpy(&shared, c, sizeof shared);
	return shared != NULL;
}

__attribute__((visibility("hidden")))
int g2m_cond_clock(const pthread_cond_t *c)
{
	int clock;

	memcpy(&clock, (const char *)c + 16, sizeof clock);
	return clock;
}

__attribute__((visibility("hidden")))
int g2m_musl_cond_wait(pthread_cond_t *c, pthread_mutex_t *m)
{
	return g2m_real()->cond_wait(c, m);
}

__attribute__((visibility("hidden")))
int g2m_musl_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m,
			   const struct timespec *ts)
{
	return g2m_real()->cond_timedwait(c, m, ts);
}

/*
 * Widen a caller's absolute deadline into musl's struct timespec.
 *
 * x86-64 and i386-time64 agree with musl.  On i386 with glibc's historic
 * 32-bit time_t (G2M_TIME_BITS == 32) the glibc object is 8 bytes:
 * 32-bit tv_sec followed by long tv_nsec.  musl i386 always has 64-bit
 * time_t, so tv_nsec happens to sit at the same offset 4 but tv_sec must
 * be sign-extended.  CALLER_GLIBC says which ABI the pointer came from;
 * the entry points classify their own return address first, because a
 * shared helper's return address points into the shim.
 *
 * Mixed time32/time64 callers in one process cannot be told apart by
 * this test; the build's G2M_TIME_BITS selects the assumed glibc ABI.
 */
__attribute__((visibility("hidden")))
void g2m_timespec_from_caller(const struct timespec *in, struct timespec *out,
			     int caller_glibc)
{
#if G2M_WORDSIZE == 32 && G2M_TIME_BITS == 32
	if (caller_glibc) {
		struct {
			int32_t tv_sec;
			int32_t tv_nsec;
		} g;

		memcpy(&g, in, sizeof g);
		out->tv_sec = (time_t)g.tv_sec;
		out->tv_nsec = (long)g.tv_nsec;
		return;
	}
#else
	(void)caller_glibc;
#endif
	*out = *in;
}

static int g2m_drop_shadow(pthread_mutex_t *m)
{
	struct g2m_mutex_slot *slot = g2m_slot_find((uintptr_t)m);
	int e = 0;

	if (!slot)
		return 0;
	g2m_registry_lock();
	if (g2m_shadow_busy(&slot->shadow)) {
		e = EBUSY;
	} else {
		g2m_real()->mutex_destroy(&slot->shadow);
		g2m_slot_remove_locked(slot);
	}
	g2m_registry_unlock();
	return e;
}

static void g2m_debug_recursive_lock(pthread_mutex_t *m,
				    struct g2m_mutex_slot *slot, int rc)
{
	int kind, owner;

	if (!g2m_debug_enabled() || !g2m_debug_take())
		return;
	memcpy(&kind, (char *)m + offsetof(struct g2m_glibc_mutex, kind),
	       sizeof kind);
	if ((kind & 3) != PTHREAD_MUTEX_RECURSIVE)
		return;
	memcpy(&owner, (char *)m + offsetof(struct g2m_glibc_mutex, owner),
	       sizeof owner);
	g2m_dbg_s("PO recursive lock m=");
	g2m_dbg_x((uintptr_t)m);
	g2m_dbg_s(" shadow=");
	g2m_dbg_s(slot ? "yes" : "no");
	g2m_dbg_s(" owner=");
	g2m_dbg_d(owner);
	g2m_dbg_s(" gettid=");
	g2m_dbg_d(g2m_kernel_gettid());
	g2m_dbg_s(" rc=");
	g2m_dbg_d(rc);
	g2m_dbg_s(" kind=");
	g2m_dbg_d(kind);
	g2m_dbg_s("\n");
}

/* ---- mutex entry points ---------------------------------------------- */

static int g2m_mutex_init_impl(pthread_mutex_t *m,
			      const pthread_mutexattr_t *attr,
			      int caller_glibc)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_mutex_slot *slot;
	int kind = PTHREAD_MUTEX_NORMAL, robust = 0, err = 0;

	if (!caller_glibc)
		return r->mutex_init(m, attr);

	if (attr) {
		int ak;

		memcpy(&ak, attr, sizeof ak);
		if (((ak >> 28) & 3) != 0)
			return ENOTSUP;
		/* Read both encodings: a glibc caller sets bit 31/30, a
		 * shim alias chain may have gone through musl's 7/2. */
		if ((ak & (int)0x80000000u) || (ak & 128))
			return ENOTSUP;
		kind = ak & G2M_GLIBC_KIND_MASK;
		if (kind == PTHREAD_MUTEX_ADAPTIVE_NP)
			kind = PTHREAD_MUTEX_NORMAL; /* spinning not emulated */
		robust = (ak & 0x40000000) || (ak & 4);
	}

	if (kind == PTHREAD_MUTEX_NORMAL && !robust) {
		int e = g2m_drop_shadow(m);

		if (e)
			return e;
		return r->mutex_init(m, NULL);
	}

	{
		int e = g2m_drop_shadow(m);

		if (e)
			return e;
	}

	g2m_registry_lock();
	slot = g2m_slot_find((uintptr_t)m);
	if (!slot)
		slot = g2m_slot_insert(r, (uintptr_t)m, kind, robust, &err);
	g2m_registry_unlock();
	if (!slot)
		return err;

	/* Mirror glibc's own initializer so a later lazy adoption sees the
	 * same kind even after this object is destroyed and reused. */
	{
		struct g2m_glibc_mutex gm;

		memset(&gm, 0, sizeof gm);
		gm.kind = kind | (robust ? G2M_GLIBC_ROBUST : 0);
		memcpy(m, &gm, sizeof gm);
	}
	return 0;
}

G2M_EXPORT int pthread_mutex_init(pthread_mutex_t *m,
				  const pthread_mutexattr_t *attr)
{
	return g2m_mutex_init_impl(m, attr, G2M_CALLER_IS_GLIBC());
}

G2M_EXPORT int __pthread_mutex_init(pthread_mutex_t *m,
				   const pthread_mutexattr_t *attr)
{
	return g2m_mutex_init_impl(m, attr, G2M_CALLER_IS_GLIBC());
}

/*
 * Only objects on the main stack are logged.  On x86-64 the stack lives
 * above 0x7ff000000000.  On i386 user space ends at 0xc0000000 and the
 * initial stack sits just below it, so the same "high address" filter is
 * 0xbf000000 (the top 16 MiB).  This is diagnostic only.
 */
#if G2M_WORDSIZE == 64
#define G2M_STACK_MUTEX_MIN ((uintptr_t)0x7ff000000000ULL)
#else
#define G2M_STACK_MUTEX_MIN ((uintptr_t)0xbf000000UL)
#endif

/* Log routing for main-stack mutexes (the Chromium tid-cache mutex). */
static void g2m_debug_stack_mutex(pthread_mutex_t *m, int caller_glibc,
				 struct g2m_mutex_slot *slot, uintptr_t ra)
{
	int owner, kind, lockw;
	uintptr_t base = 0;
	int mapped, needs = -1;

	if (!g2m_debug_enabled() || (uintptr_t)m < G2M_STACK_MUTEX_MIN)
		return;
	mapped = g2m_mapping_for(ra, &base);
	if (mapped)
		needs = g2m_object_needs_glibc(base);
	{
		long mfd = g2m_raw_openat("/proc/self/maps", O_RDONLY);
		long mn, mlines = 0, mvesk = 0;
		char mbuf[4096];
		size_t carry = 0;

		g2m_dbg_s(" mapsfd=");
		g2m_dbg_d(mfd);
		if (mfd >= 0) {
			while ((mn = g2m_raw_read((int)mfd, mbuf + carry,
						  sizeof mbuf - carry)) > 0) {
				size_t total = carry + (size_t)mn, k;

				for (k = 0; k < total; k++)
					if (mbuf[k] == '\n')
						mlines++;
				for (k = 0; k + 7 < total; k++)
					if (!memcmp(mbuf + k, "vesktop", 7))
						mvesk++;
				carry = total < 8 ? total : 7;
				memmove(mbuf, mbuf + total - carry, carry);
			}
			g2m_raw_close((int)mfd);
		}
		g2m_dbg_s(" maplines=");
		g2m_dbg_d(mlines);
		g2m_dbg_s(" veskhits=");
		g2m_dbg_d(mvesk);
	}
	memcpy(&owner, (char *)m + offsetof(struct g2m_glibc_mutex, owner),
	       sizeof owner);
	memcpy(&kind, (char *)m + offsetof(struct g2m_glibc_mutex, kind),
	       sizeof kind);
	memcpy(&lockw, (char *)m + 4, sizeof lockw);
	g2m_dbg_s("PO stackmutex m=");
	g2m_dbg_x((uintptr_t)m);
	g2m_dbg_s(" glibc=");
	g2m_dbg_d(caller_glibc);
	g2m_dbg_s(" shadow=");
	g2m_dbg_d(slot != NULL);
	g2m_dbg_s(" ra=");
	g2m_dbg_x(ra);
	g2m_dbg_s(" base=");
	g2m_dbg_x(base);
	g2m_dbg_s(" mapped=");
	g2m_dbg_d(mapped);
	g2m_dbg_s(" needs=");
	g2m_dbg_d(needs);
	g2m_dbg_s(" owner=");
	g2m_dbg_d(owner);
	g2m_dbg_s(" kind=");
	g2m_dbg_d(kind);
	g2m_dbg_s(" lock=");
	g2m_dbg_d(lockw);
	g2m_dbg_s(" gettid=");
	g2m_dbg_d(g2m_kernel_gettid());
	g2m_dbg_s("\n");
}

static int g2m_mutex_lock_impl(pthread_mutex_t *m, int caller_glibc,
			      uintptr_t ra)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_mutex_slot *slot;
	int err, forward;
	int dbg = g2m_debug_enabled();

	if (!caller_glibc) {
		if (dbg)
			g2m_debug_stack_mutex(m, 0, NULL, ra);
		return r->mutex_lock(m);
	}
	slot = g2m_slot_for(m, &err, &forward);
	if (!slot) {
		int ret = forward ? r->mutex_lock(m) : err;

		if (dbg)
			g2m_debug_stack_mutex(m, 1, NULL, ra);
		if (dbg)
			g2m_debug_recursive_lock(m, NULL, ret);
		return ret;
	}
	if (dbg)
		g2m_debug_stack_mutex(m, 1, slot, ra);
	{
		int ret = slot->robust ? g2m_robust_lock(slot, m)
				       : r->mutex_lock(&slot->shadow);

		if (ret == 0 && !slot->robust)
			g2m_mirror_owner(m, 1);
		if (dbg)
			g2m_debug_recursive_lock(m, slot, ret);
		return ret;
	}
}

G2M_EXPORT int pthread_mutex_lock(pthread_mutex_t *m)
{
	if (g2m_mutex_fast(m))
		return g2m_real()->mutex_lock(m);
	return g2m_mutex_lock_impl(m, G2M_CALLER_IS_GLIBC(),
				  (uintptr_t)__builtin_return_address(0));
}

G2M_EXPORT int __pthread_mutex_lock(pthread_mutex_t *m)
{
	if (g2m_mutex_fast(m))
		return g2m_real()->mutex_lock(m);
	return g2m_mutex_lock_impl(m, G2M_CALLER_IS_GLIBC(),
				  (uintptr_t)__builtin_return_address(0));
}

static int g2m_mutex_trylock_impl(pthread_mutex_t *m, int caller_glibc)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_mutex_slot *slot;
	int err, forward;

	if (!caller_glibc)
		return r->mutex_trylock(m);
	slot = g2m_slot_for(m, &err, &forward);
	if (!slot)
		return forward ? r->mutex_trylock(m) : err;
	{
		int ret = slot->robust ? g2m_robust_trylock(slot, m)
				       : r->mutex_trylock(&slot->shadow);

		if (ret == 0 && !slot->robust)
			g2m_mirror_owner(m, 1);
		return ret;
	}
}

G2M_EXPORT int pthread_mutex_trylock(pthread_mutex_t *m)
{
	if (g2m_mutex_fast(m))
		return g2m_real()->mutex_trylock(m);
	return g2m_mutex_trylock_impl(m, G2M_CALLER_IS_GLIBC());
}

G2M_EXPORT int __pthread_mutex_trylock(pthread_mutex_t *m)
{
	if (g2m_mutex_fast(m))
		return g2m_real()->mutex_trylock(m);
	return g2m_mutex_trylock_impl(m, G2M_CALLER_IS_GLIBC());
}

static int g2m_mutex_timedlock_impl(pthread_mutex_t *m,
				   const struct timespec *abstime,
				   int caller_glibc)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_mutex_slot *slot;
	int err, forward;

	if (!caller_glibc)
		return r->mutex_timedlock(m, abstime);
	slot = g2m_slot_for(m, &err, &forward);
	if (!slot)
		return forward ? r->mutex_timedlock(m, abstime) : err;
	{
		int ret = slot->robust ? g2m_robust_timedlock(slot, m, abstime)
				       : r->mutex_timedlock(&slot->shadow,
							    abstime);

		if (ret == 0 && !slot->robust)
			g2m_mirror_owner(m, 1);
		return ret;
	}
}

G2M_EXPORT int pthread_mutex_timedlock(pthread_mutex_t *m,
				       const struct timespec *abstime)
{
	struct timespec ts;
	int caller_glibc;

#if G2M_WORDSIZE == 64 || G2M_TIME_BITS == 64
	if (g2m_mutex_fast(m))
		return g2m_real()->mutex_timedlock(m, abstime);
#endif
	/* On i386-time32 the caller's deadline needs the ABI check even for
	 * a plain mutex, so the classification cannot be skipped there. */
	caller_glibc = G2M_CALLER_IS_GLIBC();
	g2m_timespec_from_caller(abstime, &ts, caller_glibc);
	return g2m_mutex_timedlock_impl(m, &ts, caller_glibc);
}

static int g2m_mutex_unlock_impl(pthread_mutex_t *m, int caller_glibc)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_mutex_slot *slot;
	int err, forward;

	if (!caller_glibc)
		return r->mutex_unlock(m);
	slot = g2m_slot_for(m, &err, &forward);
	if (!slot)
		return forward ? r->mutex_unlock(m) : err;
	{
		int ret = slot->robust ? g2m_robust_unlock(slot, m)
				       : r->mutex_unlock(&slot->shadow);

		if (ret == 0 && !slot->robust
		    && g2m_shadow_released(&slot->shadow))
			g2m_mirror_owner(m, 0);
		return ret;
	}
}

G2M_EXPORT int pthread_mutex_unlock(pthread_mutex_t *m)
{
	if (g2m_mutex_fast(m))
		return g2m_real()->mutex_unlock(m);
	return g2m_mutex_unlock_impl(m, G2M_CALLER_IS_GLIBC());
}

G2M_EXPORT int __pthread_mutex_unlock(pthread_mutex_t *m)
{
	if (g2m_mutex_fast(m))
		return g2m_real()->mutex_unlock(m);
	return g2m_mutex_unlock_impl(m, G2M_CALLER_IS_GLIBC());
}

static int g2m_mutex_destroy_impl(pthread_mutex_t *m, int caller_glibc)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_mutex_slot *slot;
	int e;

	if (!caller_glibc)
		return r->mutex_destroy(m);
	slot = g2m_slot_find((uintptr_t)m);
	if (!slot)
		return g2m_shadow_busy(m) ? EBUSY : r->mutex_destroy(m);
	g2m_registry_lock();
	if (g2m_shadow_busy(&slot->shadow)) {
		g2m_registry_unlock();
		return EBUSY;
	}
	e = r->mutex_destroy(&slot->shadow);
	if (!e)
		g2m_slot_remove_locked(slot);
	g2m_registry_unlock();
	return e;
}

G2M_EXPORT int pthread_mutex_destroy(pthread_mutex_t *m)
{
	return g2m_mutex_destroy_impl(m, G2M_CALLER_IS_GLIBC());
}

G2M_EXPORT int __pthread_mutex_destroy(pthread_mutex_t *m)
{
	return g2m_mutex_destroy_impl(m, G2M_CALLER_IS_GLIBC());
}

G2M_EXPORT int pthread_mutex_consistent(pthread_mutex_t *m)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_mutex_slot *slot;
	int lock;

	if (!G2M_CALLER_IS_GLIBC())
		return r->mutex_consistent(m);
	slot = g2m_slot_find((uintptr_t)m);
	if (!slot || !slot->robust)
		return EINVAL;
	/*
	 * After an inconsistent unlock musl poisons the shadow with
	 * OWNER_DIED | TID_MASK; glibc reports EINVAL for that state because
	 * __owner is NOTRECOVERABLE, not INCONSISTENT.  musl's own check
	 * would return EPERM, since the poisoned owner is not our tid.
	 */
	lock = g2m_word_load((char *)&slot->shadow + G2M_MUSL_MUTEX_LOCK);
	if ((lock & G2M_FUTEX_TID_MASK) == G2M_FUTEX_TID_MASK)
		return EINVAL;
	{
		int ret = r->mutex_consistent(&slot->shadow);

		if (ret == 0)
			g2m_mirror_owner(m, 1);
		return ret;
	}
}

G2M_EXPORT int pthread_mutex_getprioceiling(const pthread_mutex_t *m,
					    int *ceiling)
{
	struct g2m_real_pthread *r = g2m_real();

	(void)ceiling;
	if (!G2M_CALLER_IS_GLIBC())
		return r->mutex_getprioceiling(m, ceiling);
	return ENOTSUP;
}

G2M_EXPORT int pthread_mutex_setprioceiling(pthread_mutex_t *m, int ceiling,
					    int *old)
{
	struct g2m_real_pthread *r = g2m_real();

	(void)ceiling;
	(void)old;
	if (!G2M_CALLER_IS_GLIBC())
		return r->mutex_setprioceiling(m, ceiling, old);
	return ENOTSUP;
}

/* ---- condition-variable waits --------------------------------------- */

/*
 * musl's cond wait unlocks and relocks the mutex it is given directly, so
 * with a shadowed mutex it must be given the shadow (the glibc-layout
 * original is never live state).  The cond itself stays musl's.
 */
static pthread_mutex_t *g2m_cond_backing_at(pthread_mutex_t *m, uintptr_t ra,
					    int *errp)
{
	return g2m_mutex_backing(m, g2m_caller_is_glibc_cached(ra), errp);
}

G2M_EXPORT int pthread_cond_wait(pthread_cond_t *cond,
				pthread_mutex_t *mutex)
{
	pthread_mutex_t *backing;
	struct g2m_mutex_slot *slot = NULL;
	int err, ret;

	backing = g2m_cond_backing_at(mutex,
				      (uintptr_t)__builtin_return_address(0),
				      &err);
	if (!backing)
		return err;
	/* A process-shared cond cannot be paired with a per-process shadow. */
	if (g2m_cond_shared(cond) && backing != mutex)
		return ENOTSUP;
	if (backing != mutex)
		slot = g2m_slot_find((uintptr_t)mutex);
	if (slot && slot->robust)
		g2m_robust_cond_depart(mutex);
	ret = g2m_musl_cond_wait(cond, backing);
	if (slot && slot->robust)
		g2m_robust_cond_return(slot, mutex);
	return ret;
}

G2M_EXPORT int pthread_cond_timedwait(pthread_cond_t *cond,
				     pthread_mutex_t *mutex,
				     const struct timespec *abstime)
{
	pthread_mutex_t *backing;
	struct g2m_mutex_slot *slot = NULL;
	struct timespec ts;
	uintptr_t ra = (uintptr_t)__builtin_return_address(0);
	int err, ret;

	backing = g2m_cond_backing_at(mutex, ra, &err);
	if (!backing)
		return err;
	if (g2m_cond_shared(cond) && backing != mutex)
		return ENOTSUP;
	g2m_timespec_from_caller(abstime, &ts, g2m_caller_is_glibc_cached(ra));
	if (backing != mutex)
		slot = g2m_slot_find((uintptr_t)mutex);
	if (slot && slot->robust)
		g2m_robust_cond_depart(mutex);
	ret = g2m_musl_cond_timedwait(cond, backing, &ts);
	if (slot && slot->robust)
		g2m_robust_cond_return(slot, mutex);
	return ret;
}

/*
 * _TIME_BITS=64 variant.  The caller's struct __timespec64 is already
 * 64-bit on every target, so it is copied, never narrowed: musl's
 * timespec has tv_sec at 0 and tv_nsec at 8 on both x86-64 and i386
 * (the i386 form pads the long to a 16-byte total).  The condition
 * variable and mutex still use glibc's layouts, so the same backing
 * translation as pthread_cond_timedwait applies.
 */
G2M_EXPORT int __pthread_cond_timedwait64(pthread_cond_t *cond,
					 pthread_mutex_t *mutex,
					 const void *abstime)
{
	pthread_mutex_t *backing;
	struct g2m_mutex_slot *slot = NULL;
	struct timespec ts;
	uintptr_t ra = (uintptr_t)__builtin_return_address(0);
	int err, ret;

	backing = g2m_cond_backing_at(mutex, ra, &err);
	if (!backing)
		return err;
	if (g2m_cond_shared(cond) && backing != mutex)
		return ENOTSUP;
	memcpy(&ts, abstime, sizeof ts);
	if (backing != mutex)
		slot = g2m_slot_find((uintptr_t)mutex);
	if (slot && slot->robust)
		g2m_robust_cond_depart(mutex);
	ret = g2m_musl_cond_timedwait(cond, backing, &ts);
	if (slot && slot->robust)
		g2m_robust_cond_return(slot, mutex);
	return ret;
}

/* ---- mutex attribute entry points ------------------------------------ */

#define G2M_ATTR_GET(var, attr) memcpy(&(var), (attr), sizeof(var))
#define G2M_ATTR_SET(attr, var) memcpy((attr), &(var), sizeof(var))

static int g2m_mutexattr_init_impl(pthread_mutexattr_t *a, int caller_glibc)
{
	struct g2m_real_pthread *r = g2m_real();
	int v = 0;

	if (!caller_glibc)
		return r->attr_init(a);
	G2M_ATTR_SET(a, v);
	return 0;
}

G2M_EXPORT int pthread_mutexattr_init(pthread_mutexattr_t *a)
{
	return g2m_mutexattr_init_impl(a, G2M_CALLER_IS_GLIBC());
}

G2M_EXPORT int __pthread_mutexattr_init(pthread_mutexattr_t *a)
{
	return g2m_mutexattr_init_impl(a, G2M_CALLER_IS_GLIBC());
}

static int g2m_mutexattr_destroy_impl(pthread_mutexattr_t *a,
				     int caller_glibc)
{
	struct g2m_real_pthread *r = g2m_real();

	if (!caller_glibc)
		return r->attr_destroy(a);
	return 0;
}

G2M_EXPORT int pthread_mutexattr_destroy(pthread_mutexattr_t *a)
{
	return g2m_mutexattr_destroy_impl(a, G2M_CALLER_IS_GLIBC());
}

G2M_EXPORT int __pthread_mutexattr_destroy(pthread_mutexattr_t *a)
{
	return g2m_mutexattr_destroy_impl(a, G2M_CALLER_IS_GLIBC());
}

static int g2m_mutexattr_settype_impl(pthread_mutexattr_t *a, int type,
				     int caller_glibc)
{
	struct g2m_real_pthread *r = g2m_real();
	int v;

	if (!caller_glibc)
		return r->attr_settype(a, type);
	if (type < PTHREAD_MUTEX_NORMAL || type > PTHREAD_MUTEX_ADAPTIVE_NP)
		return EINVAL;
	/* Adaptive is accepted for glibc callers and kept in the attribute
	 * so gettype round-trips.  The shadow is a plain normal mutex:
	 * glibc's only semantic difference is optimistic spinning, which a
	 * shim cannot provide (and which does not change correctness). */
	G2M_ATTR_GET(v, a);
	v = (int)(((unsigned)v & ~3u) | (unsigned)type);
	G2M_ATTR_SET(a, v);
	return 0;
}

G2M_EXPORT int pthread_mutexattr_settype(pthread_mutexattr_t *a, int type)
{
	return g2m_mutexattr_settype_impl(a, type, G2M_CALLER_IS_GLIBC());
}

G2M_EXPORT int __pthread_mutexattr_settype(pthread_mutexattr_t *a, int type)
{
	return g2m_mutexattr_settype_impl(a, type, G2M_CALLER_IS_GLIBC());
}

G2M_EXPORT int pthread_mutexattr_gettype(const pthread_mutexattr_t *a, int *type)
{
	struct g2m_real_pthread *r = g2m_real();
	int v;

	if (!G2M_CALLER_IS_GLIBC())
		return r->attr_gettype(a, type);
	G2M_ATTR_GET(v, a);
	*type = v & 3;
	return 0;
}

G2M_EXPORT int pthread_mutexattr_setrobust(pthread_mutexattr_t *a, int robust)
{
	struct g2m_real_pthread *r = g2m_real();
	int v;

	if (!G2M_CALLER_IS_GLIBC())
		return r->attr_setrobust(a, robust);
	if (robust != PTHREAD_MUTEX_STALLED && robust != PTHREAD_MUTEX_ROBUST)
		return EINVAL;
	G2M_ATTR_GET(v, a);
	if (robust == PTHREAD_MUTEX_ROBUST)
		v |= 0x40000000 | 4; /* glibc bit 30, musl bit 2 */
	else
		v = (int)((unsigned)v & ~(0x40000000u | 4u));
	G2M_ATTR_SET(a, v);
	return 0;
}

G2M_EXPORT int pthread_mutexattr_getrobust(const pthread_mutexattr_t *a,
					   int *robust)
{
	struct g2m_real_pthread *r = g2m_real();
	int v;

	if (!G2M_CALLER_IS_GLIBC())
		return r->attr_getrobust(a, robust);
	G2M_ATTR_GET(v, a);
	*robust = (v & (0x40000000 | 4)) ? PTHREAD_MUTEX_ROBUST
					: PTHREAD_MUTEX_STALLED;
	return 0;
}

G2M_EXPORT int pthread_mutexattr_setpshared(pthread_mutexattr_t *a, int shared)
{
	struct g2m_real_pthread *r = g2m_real();
	int v;

	if (!G2M_CALLER_IS_GLIBC())
		return r->attr_setpshared(a, shared);
	if (shared != PTHREAD_PROCESS_PRIVATE && shared != PTHREAD_PROCESS_SHARED)
		return EINVAL;
	G2M_ATTR_GET(v, a);
	if (shared == PTHREAD_PROCESS_SHARED)
		v |= (int)0x80000000u | 128; /* glibc bit 31, musl bit 7 */
	else
		v = (int)((unsigned)v & ~(0x80000000u | 128u));
	G2M_ATTR_SET(a, v);
	return 0;
}

G2M_EXPORT int pthread_mutexattr_getpshared(const pthread_mutexattr_t *a,
					    int *shared)
{
	struct g2m_real_pthread *r = g2m_real();
	int v;

	if (!G2M_CALLER_IS_GLIBC())
		return r->attr_getpshared(a, shared);
	G2M_ATTR_GET(v, a);
	*shared = (v & ((int)0x80000000u | 128)) ? PTHREAD_PROCESS_SHARED
						: PTHREAD_PROCESS_PRIVATE;
	return 0;
}

G2M_EXPORT int pthread_mutexattr_setprotocol(pthread_mutexattr_t *a, int proto)
{
	struct g2m_real_pthread *r = g2m_real();
	int v;

	if (!G2M_CALLER_IS_GLIBC())
		return r->attr_setprotocol(a, proto);
	if (proto < PTHREAD_PRIO_NONE || proto > PTHREAD_PRIO_PROTECT)
		return EINVAL;
	G2M_ATTR_GET(v, a);
	v = (int)(((unsigned)v & ~0x30000000u) | ((unsigned)proto << 28));
	G2M_ATTR_SET(a, v);
	return 0;
}

G2M_EXPORT int pthread_mutexattr_getprotocol(const pthread_mutexattr_t *a,
					     int *proto)
{
	struct g2m_real_pthread *r = g2m_real();
	int v;

	if (!G2M_CALLER_IS_GLIBC())
		return r->attr_getprotocol(a, proto);
	G2M_ATTR_GET(v, a);
	*proto = (v >> 28) & 3;
	return 0;
}

G2M_EXPORT int pthread_mutexattr_setprioceiling(pthread_mutexattr_t *a,
						int ceiling)
{
	int v;

	if (!G2M_CALLER_IS_GLIBC())
		return ENOTSUP;
	if (ceiling < 0 || ceiling > 0xfff)
		return EINVAL;
	G2M_ATTR_GET(v, a);
	v = (int)(((unsigned)v & ~0x00fff000u)
		  | ((unsigned)ceiling << 12));
	G2M_ATTR_SET(a, v);
	return 0;
}

G2M_EXPORT int pthread_mutexattr_getprioceiling(const pthread_mutexattr_t *a,
						int *ceiling)
{
	int v;

	if (!G2M_CALLER_IS_GLIBC())
		return ENOTSUP;
	G2M_ATTR_GET(v, a);
	*ceiling = (v >> 12) & 0xfff;
	return 0;
}

/* ---- read-write locks ------------------------------------------------ */

/*
 * glibc's pthread_rwlock_t and musl's are both 56 bytes but share no field
 * meanings.  As with mutexes, a glibc caller's object is represented by a
 * shadow musl rwlock in this registry; a musl caller is forwarded.  The
 * glibc object itself stays in its initializer state, which is what the
 * lazy adoption check below expects.
 */
#define G2M_RWLOCK_SLOTS 256
#define G2M_RWLOCK_TOMBSTONE ((uintptr_t)1)

struct g2m_rwlock_slot {
	uintptr_t address;
	pthread_rwlock_t shadow;
};

static struct g2m_rwlock_slot g2m_rwlock_slots[G2M_RWLOCK_SLOTS];

/*
 * glibc's struct __pthread_rwlock_arch_t (sysdeps/x86/nptl/bits/
 * struct_rwlock.h).  The first six futex words are the same on both
 * x86 ABIs; after them the fields are reordered:
 *
 *   x86-64 (56 bytes): readers(0) writers(4) wrphase_futex(8)
 *                      writers_futex(12) pad3(16) pad4(20) cur_writer(24)
 *                      shared(28) rwelision(29) pad1[7](30) pad2(40)
 *                      flags(48)  [union tail padding 52..55]
 *   i386   (32 bytes): readers(0) writers(4) wrphase_futex(8)
 *                      writers_futex(12) pad3(16) pad4(20) flags(24)
 *                      shared(25) rwelision(26) pad2(27) cur_writer(28)
 *
 * glibc's own __PTHREAD_RWLOCK_FLAGS_OFFSET is 48 on x86-64 and 24 on
 * i386 (sysdeps/i386/nptl/pthread-offsets.h), which pins the two layouts.
 */
struct g2m_glibc_rwlock {
	unsigned int readers;		/* 0 */
	unsigned int writers;		/* 4 */
	unsigned int wrphase_futex;	/* 8 */
	unsigned int writers_futex;	/* 12 */
	unsigned int pad3;		/* 16 */
	unsigned int pad4;		/* 20 */
#if G2M_WORDSIZE == 64
	int cur_writer;			/* 24 */
	int shared;			/* 28 */
	signed char rwelision;		/* 29 */
	unsigned char pad1[7];		/* 30 */
	unsigned long pad2;		/* 40 */
	unsigned int flags;		/* 48 */
	unsigned int tail_pad;		/* 52 (implicit padding in glibc) */
#else
	unsigned char flags;		/* 24 */
	unsigned char shared;		/* 25 */
	signed char rwelision;		/* 26 */
	unsigned char pad2;		/* 27 */
	int cur_writer;			/* 28 */
#endif
};

_Static_assert(offsetof(struct g2m_glibc_rwlock, readers) == 0,
	       "glibc rwlock __readers offset");
_Static_assert(offsetof(struct g2m_glibc_rwlock, writers) == 4,
	       "glibc rwlock __writers offset");
_Static_assert(offsetof(struct g2m_glibc_rwlock, wrphase_futex) == 8,
	       "glibc rwlock __wrphase_futex offset");
_Static_assert(offsetof(struct g2m_glibc_rwlock, writers_futex) == 12,
	       "glibc rwlock __writers_futex offset");
_Static_assert(offsetof(struct g2m_glibc_rwlock, pad3) == 16,
	       "glibc rwlock __pad3 offset");
_Static_assert(offsetof(struct g2m_glibc_rwlock, pad4) == 20,
	       "glibc rwlock __pad4 offset");
#if G2M_WORDSIZE == 64
_Static_assert(offsetof(struct g2m_glibc_rwlock, cur_writer) == 24,
	       "glibc x86-64 rwlock __cur_writer offset");
_Static_assert(offsetof(struct g2m_glibc_rwlock, shared) == 28,
	       "glibc x86-64 rwlock __shared offset");
_Static_assert(offsetof(struct g2m_glibc_rwlock, flags) == 48,
	       "glibc x86-64 rwlock __flags offset (pthread-offsets.h)");
_Static_assert(sizeof(struct g2m_glibc_rwlock) == 56
	       && sizeof(pthread_rwlock_t) == 56,
	       "x86-64 pthread_rwlock_t is 56 bytes");
#else
_Static_assert(offsetof(struct g2m_glibc_rwlock, flags) == 24,
	       "glibc i386 rwlock __flags offset (pthread-offsets.h)");
_Static_assert(offsetof(struct g2m_glibc_rwlock, shared) == 25,
	       "glibc i386 rwlock __shared offset");
_Static_assert(offsetof(struct g2m_glibc_rwlock, cur_writer) == 28,
	       "glibc i386 rwlock __cur_writer offset");
_Static_assert(sizeof(struct g2m_glibc_rwlock) == 32
	       && sizeof(pthread_rwlock_t) == 32,
	       "i386 pthread_rwlock_t is 32 bytes");
#endif

/*
 * Process-shared rwlocks cannot be represented by the registry: it is
 * per-process storage, so two processes would each get their own shadow and
 * not exclude each other.  For PTHREAD_PROCESS_SHARED the caller's object is
 * used directly as a musl rwlock instead.  glibc and musl agree on the size
 * (56 bytes on x86-64, 32 on i386) and musl keeps all of its state in the
 * first three words, so the object is a valid musl rwlock; musl's shared
 * futexes then work across the mapping.
 *
 * A marker in glibc's __pad3 (unused by glibc and by musl, see below)
 * identifies such an object without the registry.  That is required after
 * fork or in another process: the lock is no longer all-zero while live, so
 * it cannot be recognized by the adoption check, and a registry lookup
 * would miss.
 */
/*
 * The marker lives in glibc's __pad3 and __pad4, which are unused by every
 * implementation that can share the object:
 *
 *   - musl 1.2.6 uses only the first three words of pthread_rwlock_t on
 *     both ABIs (_rw_lock, _rw_waiters, _rw_shared; pthread_impl.h), i.e.
 *     bytes 0..11;
 *   - glibc 2.41 names __pad3/__pad4 as padding and no source file ever
 *     references them (only the struct definition does); the live i386
 *     fields after them are flags(24), shared(25), rwelision(26),
 *     pad2(27) and cur_writer(28), and on x86-64 cur_writer(24),
 *     shared(28), rwelision(29), pad2(40) and flags(48);
 *   - the static initializers leave __pad3/__pad4 zero.
 *
 * A 64-bit magic (two 32-bit words, so no alignment assumption) therefore
 * cannot collide with glibc's fields on either ABI, nor with musl's, and
 * it fits in the 32-byte i386 object.  The old x86-64-only marker at offset
 * 48 overlapped __flags (glibc's lock kind), which this scheme also avoids.
 */
#define G2M_RW_DIRECT_OFFSET 16
#define G2M_RW_DIRECT_MAGIC0 UINT32_C(0x67324d52) /* "g2MR" */
#define G2M_RW_DIRECT_MAGIC1 UINT32_C(0x574c4b31) /* "WLK1" */

_Static_assert(offsetof(struct g2m_glibc_rwlock, pad3)
	       == G2M_RW_DIRECT_OFFSET,
	       "direct marker must start in glibc's __pad3");
_Static_assert(offsetof(struct g2m_glibc_rwlock, pad4)
	       == G2M_RW_DIRECT_OFFSET + 4,
	       "direct marker must end in glibc's __pad4");
_Static_assert(sizeof(pthread_rwlock_t) >= G2M_RW_DIRECT_OFFSET + 8,
	       "pthread_rwlock_t is too small for the direct marker");
_Static_assert(offsetof(pthread_rwlock_t, __u) + 2 * sizeof(int) + sizeof(int)
	       <= G2M_RW_DIRECT_OFFSET,
	       "direct marker must not overlap musl's _rw_* words");

static int g2m_rwlock_direct(const pthread_rwlock_t *rw)
{
	uint32_t magic[2];

	memcpy(magic, (const char *)rw + G2M_RW_DIRECT_OFFSET, sizeof magic);
	return magic[0] == G2M_RW_DIRECT_MAGIC0
		&& magic[1] == G2M_RW_DIRECT_MAGIC1;
}

static void g2m_rwlock_mark_direct(pthread_rwlock_t *rw, int direct)
{
	uint32_t magic[2];

	magic[0] = direct ? G2M_RW_DIRECT_MAGIC0 : 0;
	magic[1] = direct ? G2M_RW_DIRECT_MAGIC1 : 0;
	memcpy((char *)rw + G2M_RW_DIRECT_OFFSET, magic, sizeof magic);
}

static size_t g2m_rw_slot_hash(uintptr_t address)
{
	return (address >> 4) & (G2M_RWLOCK_SLOTS - 1);
}

static struct g2m_rwlock_slot *g2m_rw_slot_find(uintptr_t address)
{
	size_t i = g2m_rw_slot_hash(address);
	size_t n;

	for (n = 0; n < G2M_RWLOCK_SLOTS; n++) {
		uintptr_t a = __atomic_load_n(&g2m_rwlock_slots[i].address,
					      __ATOMIC_ACQUIRE);

		if (a == address)
			return &g2m_rwlock_slots[i];
		if (a == 0)
			return NULL;
		i = (i + 1) & (G2M_RWLOCK_SLOTS - 1);
	}
	return NULL;
}

static int g2m_rwlock_adoptable(const pthread_rwlock_t *rw)
{
	struct g2m_glibc_rwlock gr;

	memcpy(&gr, rw, sizeof gr);
	return !gr.readers && !gr.writers && !gr.wrphase_futex
		&& !gr.writers_futex && !gr.cur_writer && !gr.shared;
}

static int g2m_rw_shadow_busy(const pthread_rwlock_t *rw)
{
	int lock, waiters;

	memcpy(&lock, (const char *)rw, sizeof lock);
	memcpy(&waiters, (const char *)rw + sizeof lock, sizeof waiters);
	return lock != 0 || waiters != 0;
}

static struct g2m_rwlock_slot *g2m_rw_slot_insert(struct g2m_real_pthread *r,
						 uintptr_t address,
						 int *errp)
{
	struct g2m_rwlock_slot *slot = NULL;
	size_t i = g2m_rw_slot_hash(address);
	size_t tombstone = SIZE_MAX;
	size_t n;
	int e;

	for (n = 0; n < G2M_RWLOCK_SLOTS; n++) {
		uintptr_t a = __atomic_load_n(&g2m_rwlock_slots[i].address,
					      __ATOMIC_RELAXED);

		if (a == address)
			return &g2m_rwlock_slots[i];
		if (a == G2M_RWLOCK_TOMBSTONE) {
			if (tombstone == SIZE_MAX)
				tombstone = i;
		} else if (a == 0) {
			break;
		}
		i = (i + 1) & (G2M_RWLOCK_SLOTS - 1);
	}
	if (n == G2M_RWLOCK_SLOTS
	    || __atomic_load_n(&g2m_rwlock_slots[i].address,
			       __ATOMIC_RELAXED) != 0) {
		if (tombstone == SIZE_MAX) {
			*errp = ENOMEM;
			return NULL;
		}
		i = tombstone;
	} else if (tombstone != SIZE_MAX) {
		i = tombstone;
	}
	slot = &g2m_rwlock_slots[i];
	e = r->rwlock_init(&slot->shadow, NULL);
	if (e) {
		*errp = e;
		return NULL;
	}
	__atomic_store_n(&slot->address, address, __ATOMIC_RELEASE);
	return slot;
}

static struct g2m_rwlock_slot *g2m_rw_slot_for(pthread_rwlock_t *rw, int *errp)
{
	uintptr_t address = (uintptr_t)rw;
	struct g2m_rwlock_slot *slot = g2m_rw_slot_find(address);

	*errp = 0;
	if (slot)
		return slot;
	if (!g2m_rwlock_adoptable(rw)) {
		*errp = EINVAL;
		return NULL;
	}
	g2m_registry_lock();
	slot = g2m_rw_slot_find(address);
	if (!slot)
		slot = g2m_rw_slot_insert(g2m_real(), address, errp);
	g2m_registry_unlock();
	return slot;
}

static int g2m_rwlock_init_direct(pthread_rwlock_t *rw)
{
	struct g2m_real_pthread *r = g2m_real();
	pthread_rwlockattr_t ma;
	int e;

	memset(&ma, 0, sizeof ma);
	ma.__attr[0] = PTHREAD_PROCESS_SHARED;
	e = r->rwlock_init(rw, &ma);
	if (e == 0)
		g2m_rwlock_mark_direct(rw, 1);
	return e;
}

static int g2m_rwlock_init_impl(pthread_rwlock_t *rw,
			       const pthread_rwlockattr_t *attr,
			       int caller_glibc)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_rwlock_slot *slot;
	int pshared = PTHREAD_PROCESS_PRIVATE;
	int err = 0;

	if (!caller_glibc)
		return r->rwlock_init(rw, attr);
	if (attr) {
		int words[2];

		/* glibc layout: word 0 is lockkind, word 1 is pshared. */
		memcpy(words, attr, sizeof words);
		if (words[1] != PTHREAD_PROCESS_PRIVATE
		    && words[1] != PTHREAD_PROCESS_SHARED)
			return EINVAL;
		if (words[0] < PTHREAD_RWLOCK_PREFER_READER_NP
		    || words[0] > PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP)
			return EINVAL;
		pshared = words[1];
	}
	if (pshared == PTHREAD_PROCESS_SHARED) {
		g2m_registry_lock();
		slot = g2m_rw_slot_find((uintptr_t)rw);
		if (slot) {
			if (g2m_rw_shadow_busy(&slot->shadow)) {
				g2m_registry_unlock();
				return EBUSY;
			}
			r->rwlock_destroy(&slot->shadow);
			__atomic_store_n(&slot->address, G2M_RWLOCK_TOMBSTONE,
					 __ATOMIC_RELEASE);
		}
		g2m_registry_unlock();
		if (g2m_rwlock_direct(rw)) {
			if (g2m_rw_shadow_busy(rw))
				return EBUSY;
			r->rwlock_destroy(rw);
			g2m_rwlock_mark_direct(rw, 0);
		}
		return g2m_rwlock_init_direct(rw);
	}
	if (g2m_rwlock_direct(rw)) {
		if (g2m_rw_shadow_busy(rw))
			return EBUSY;
		r->rwlock_destroy(rw);
		g2m_rwlock_mark_direct(rw, 0);
	}
	g2m_registry_lock();
	slot = g2m_rw_slot_find((uintptr_t)rw);
	if (slot) {
		if (g2m_rw_shadow_busy(&slot->shadow)) {
			g2m_registry_unlock();
			return EBUSY;
		}
		r->rwlock_destroy(&slot->shadow);
		__atomic_store_n(&slot->address, G2M_RWLOCK_TOMBSTONE,
				 __ATOMIC_RELEASE);
	}
	slot = g2m_rw_slot_insert(r, (uintptr_t)rw, &err);
	g2m_registry_unlock();
	if (!slot)
		return err;
	/* Leave the glibc object in its all-zero initializer shape. */
	memset(rw, 0, sizeof *rw);
	return 0;
}

G2M_EXPORT int __pthread_rwlock_init(pthread_rwlock_t *rw,
				    const pthread_rwlockattr_t *attr)
{
	return g2m_rwlock_init_impl(rw, attr, G2M_CALLER_IS_GLIBC());
}

/*
 * The public entry point is musl's object model (the caller's object is the
 * musl rwlock), but a glibc caller hands us a glibc-layout attribute.  Only
 * the pshared word needs translating; musl ignores the lock kind, just as
 * the shim's shadow does.  A shared object is marked so __pthread_rwlock_*
 * calls can keep using the same lock words directly.
 */
G2M_EXPORT int pthread_rwlock_init(pthread_rwlock_t *rw,
				   const pthread_rwlockattr_t *attr)
{
	struct g2m_real_pthread *r = g2m_real();
	pthread_rwlockattr_t ma;
	int words[2];
	int e;

	if (!G2M_CALLER_IS_GLIBC() || attr == NULL)
		return r->rwlock_init(rw, attr);
	memcpy(words, attr, sizeof words);
	if (words[1] != PTHREAD_PROCESS_PRIVATE
	    && words[1] != PTHREAD_PROCESS_SHARED)
		return EINVAL;
	memset(&ma, 0, sizeof ma);
	ma.__attr[0] = (unsigned)words[1];
	e = r->rwlock_init(rw, &ma);
	if (e == 0 && words[1] == PTHREAD_PROCESS_SHARED)
		g2m_rwlock_mark_direct(rw, 1);
	return e;
}

/* glibc layout: word 1 is pshared (the kind accessors live in pthread_ext.c). */
G2M_EXPORT int pthread_rwlockattr_setpshared(pthread_rwlockattr_t *a,
					     int shared)
{
	struct g2m_real_pthread *r = g2m_real();
	int v = shared;

	if (!G2M_CALLER_IS_GLIBC())
		return r->rwlockattr_setpshared(a, shared);
	if (shared != PTHREAD_PROCESS_PRIVATE && shared != PTHREAD_PROCESS_SHARED)
		return EINVAL;
	memcpy((char *)a + sizeof(int), &v, sizeof v);
	return 0;
}

G2M_EXPORT int pthread_rwlockattr_getpshared(const pthread_rwlockattr_t *a,
					     int *shared)
{
	struct g2m_real_pthread *r = g2m_real();
	int v;

	if (!G2M_CALLER_IS_GLIBC())
		return r->rwlockattr_getpshared(a, shared);
	memcpy(&v, (const char *)a + sizeof(int), sizeof v);
	*shared = v;
	return 0;
}

static int g2m_rwlock_destroy_impl(pthread_rwlock_t *rw, int caller_glibc)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_rwlock_slot *slot;
	int e;

	if (!caller_glibc)
		return r->rwlock_destroy(rw);
	if (g2m_rwlock_direct(rw)) {
		if (g2m_rw_shadow_busy(rw))
			return EBUSY;
		e = r->rwlock_destroy(rw);
		g2m_rwlock_mark_direct(rw, 0);
		return e;
	}
	g2m_registry_lock();
	slot = g2m_rw_slot_find((uintptr_t)rw);
	if (!slot) {
		int busy = !g2m_rwlock_adoptable(rw);

		g2m_registry_unlock();
		return busy ? EBUSY : 0;
	}
	if (g2m_rw_shadow_busy(&slot->shadow)) {
		g2m_registry_unlock();
		return EBUSY;
	}
	r->rwlock_destroy(&slot->shadow);
	__atomic_store_n(&slot->address, G2M_RWLOCK_TOMBSTONE,
			 __ATOMIC_RELEASE);
	g2m_registry_unlock();
	return 0;
}

G2M_EXPORT int __pthread_rwlock_destroy(pthread_rwlock_t *rw)
{
	return g2m_rwlock_destroy_impl(rw, G2M_CALLER_IS_GLIBC());
}

enum g2m_rwlock_op {
	G2M_RW_RDLOCK,
	G2M_RW_WRLOCK,
	G2M_RW_TRYRDLOCK,
	G2M_RW_TRYWRLOCK,
	G2M_RW_UNLOCK
};

static int g2m_rwlock_op_impl(pthread_rwlock_t *rw, int caller_glibc,
			     enum g2m_rwlock_op op)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_rwlock_slot *slot;
	int err;

	if (!caller_glibc) {
		switch (op) {
		case G2M_RW_RDLOCK: return r->rwlock_rdlock(rw);
		case G2M_RW_WRLOCK: return r->rwlock_wrlock(rw);
		case G2M_RW_TRYRDLOCK: return r->rwlock_tryrdlock(rw);
		case G2M_RW_TRYWRLOCK: return r->rwlock_trywrlock(rw);
		case G2M_RW_UNLOCK: return r->rwlock_unlock(rw);
		}
		return EINVAL;
	}
	if (g2m_rwlock_direct(rw)) {
		switch (op) {
		case G2M_RW_RDLOCK: return r->rwlock_rdlock(rw);
		case G2M_RW_WRLOCK: return r->rwlock_wrlock(rw);
		case G2M_RW_TRYRDLOCK: return r->rwlock_tryrdlock(rw);
		case G2M_RW_TRYWRLOCK: return r->rwlock_trywrlock(rw);
		case G2M_RW_UNLOCK: return r->rwlock_unlock(rw);
		}
		return EINVAL;
	}
	slot = g2m_rw_slot_for(rw, &err);
	if (!slot)
		return err;
	switch (op) {
	case G2M_RW_RDLOCK: return r->rwlock_rdlock(&slot->shadow);
	case G2M_RW_WRLOCK: return r->rwlock_wrlock(&slot->shadow);
	case G2M_RW_TRYRDLOCK: return r->rwlock_tryrdlock(&slot->shadow);
	case G2M_RW_TRYWRLOCK: return r->rwlock_trywrlock(&slot->shadow);
	case G2M_RW_UNLOCK: return r->rwlock_unlock(&slot->shadow);
	}
	return EINVAL;
}

G2M_EXPORT int __pthread_rwlock_rdlock(pthread_rwlock_t *rw)
{
	return g2m_rwlock_op_impl(rw, G2M_CALLER_IS_GLIBC(), G2M_RW_RDLOCK);
}

G2M_EXPORT int __pthread_rwlock_wrlock(pthread_rwlock_t *rw)
{
	return g2m_rwlock_op_impl(rw, G2M_CALLER_IS_GLIBC(), G2M_RW_WRLOCK);
}

G2M_EXPORT int __pthread_rwlock_tryrdlock(pthread_rwlock_t *rw)
{
	return g2m_rwlock_op_impl(rw, G2M_CALLER_IS_GLIBC(), G2M_RW_TRYRDLOCK);
}

G2M_EXPORT int __pthread_rwlock_trywrlock(pthread_rwlock_t *rw)
{
	return g2m_rwlock_op_impl(rw, G2M_CALLER_IS_GLIBC(), G2M_RW_TRYWRLOCK);
}

G2M_EXPORT int __pthread_rwlock_unlock(pthread_rwlock_t *rw)
{
	return g2m_rwlock_op_impl(rw, G2M_CALLER_IS_GLIBC(), G2M_RW_UNLOCK);
}

/* ---- thread attributes ---------------------------------------------- */

/*
 * glibc sizes a default thread stack from RLIMIT_STACK (pthread_early_init:
 * the soft limit, at least PTHREAD_STACK_MIN, page-aligned; the
 * architecture default when unlimited).  musl always defaults to
 * DEFAULT_STACK_SIZE (128 KiB) or whatever __default_stacksize grew to for
 * static TLS, so a glibc program that relies on the normal 8 MiB limit
 * overflows on its first deep thread.
 *
 * Only glibc-classified callers are changed; musl callers keep musl's
 * default.  Sizes are applied to a copy of the attribute through musl's own
 * pthread_attr_setstacksize, never by writing musl's attribute fields.
 */
#define G2M_GLIBC_STACK_MIN (128 * 1024)
#define G2M_GLIBC_STACK_MAX (32 * 1024 * 1024)
#define G2M_GLIBC_STACK_UNLIMITED (8 * 1024 * 1024)

static size_t g2m_glibc_stacksize(void)
{
	struct rlimit rl;
	size_t size;

	if (getrlimit(RLIMIT_STACK, &rl) != 0
	    || rl.rlim_cur == RLIM_INFINITY)
		size = G2M_GLIBC_STACK_UNLIMITED;
	else
		size = (size_t)rl.rlim_cur;
	if (size < G2M_GLIBC_STACK_MIN)
		size = G2M_GLIBC_STACK_MIN;
	if (size > G2M_GLIBC_STACK_MAX)
		size = G2M_GLIBC_STACK_MAX;
	return size;
}

/*
 * glibc's struct pthread_attr (sysdeps/nptl/internaltypes.h), as stored in
 * the public pthread_attr_t.  The struct is a prefix of the public union,
 * so its size and offsets follow the target's size_t/pointer width:
 *
 *   x86-64 (struct 56, public pthread_attr_t 56):
 *      0  struct sched_param schedparam   (int sched_priority)
 *      4  int schedpolicy
 *      8  int flags
 *     16  size_t guardsize
 *     24  void *stackaddr                 (top of the stack, grows down)
 *     32  size_t stacksize
 *     40  struct pthread_attr_extension *extension
 *     48  void *unused
 *
 *   i386 (struct 32, public pthread_attr_t 36):
 *      0  int sched_priority
 *      4  int schedpolicy
 *      8  int flags
 *     12  size_t guardsize
 *     16  void *stackaddr
 *     20  size_t stacksize
 *     24  struct pthread_attr_extension *extension
 *     28  void *unused
 *
 * The affinity map, its size and the signal mask live in the heap
 * extension.  This shim never allocates one and refuses those requests
 * (ENOTSUP), so a non-NULL extension is neither trusted nor freed.
 *
 * musl's pthread_attr_t has unrelated meanings for the same bytes (36 bytes
 * on i386, 56 on x86-64), so for a glibc-classified caller the object stays
 * in glibc layout and is translated to musl only inside
 * pthread_create/pthread_getattr_np.  musl-classified callers are forwarded
 * to musl unchanged.
 */
struct g2m_glibc_attr {
	int sched_priority;	/* 0 */
	int schedpolicy;	/* 4 */
	int flags;		/* 8 */
#if G2M_WORDSIZE == 64
	int pad;		/* 12 */
	size_t guardsize;	/* 16 */
	void *stackaddr;	/* 24 */
	size_t stacksize;	/* 32 */
	void *extension;	/* 40 */
	void *unused;		/* 48 */
#else
	size_t guardsize;	/* 12 */
	void *stackaddr;	/* 16 */
	size_t stacksize;	/* 20 */
	void *extension;	/* 24 */
	void *unused;		/* 28 */
#endif
};

_Static_assert(offsetof(struct g2m_glibc_attr, sched_priority) == 0,
	       "glibc pthread_attr schedparam offset");
_Static_assert(offsetof(struct g2m_glibc_attr, schedpolicy) == 4,
	       "glibc pthread_attr schedpolicy offset");
_Static_assert(offsetof(struct g2m_glibc_attr, flags) == 8,
	       "glibc pthread_attr flags offset");
#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct g2m_glibc_attr) == 56,
	       "glibc x86-64 struct pthread_attr is 56 bytes");
_Static_assert(sizeof(pthread_attr_t) == 56,
	       "musl x86-64 pthread_attr_t is 56 bytes");
_Static_assert(offsetof(struct g2m_glibc_attr, guardsize) == 16,
	       "glibc x86-64 pthread_attr guardsize offset");
_Static_assert(offsetof(struct g2m_glibc_attr, stackaddr) == 24,
	       "glibc x86-64 pthread_attr stackaddr offset");
_Static_assert(offsetof(struct g2m_glibc_attr, stacksize) == 32,
	       "glibc x86-64 pthread_attr stacksize offset");
_Static_assert(offsetof(struct g2m_glibc_attr, extension) == 40,
	       "glibc x86-64 pthread_attr extension offset");
#else
_Static_assert(sizeof(struct g2m_glibc_attr) == 32,
	       "glibc i386 struct pthread_attr is 32 bytes");
_Static_assert(sizeof(pthread_attr_t) == 36,
	       "glibc/musl i386 pthread_attr_t is 36 bytes");
_Static_assert(offsetof(struct g2m_glibc_attr, guardsize) == 12,
	       "glibc i386 pthread_attr guardsize offset");
_Static_assert(offsetof(struct g2m_glibc_attr, stackaddr) == 16,
	       "glibc i386 pthread_attr stackaddr offset");
_Static_assert(offsetof(struct g2m_glibc_attr, stacksize) == 20,
	       "glibc i386 pthread_attr stacksize offset");
_Static_assert(offsetof(struct g2m_glibc_attr, extension) == 24,
	       "glibc i386 pthread_attr extension offset");
#endif

/* ATTR_FLAG_* from glibc's sysdeps/nptl/internaltypes.h. */
#define G2M_GA_DETACHSTATE 0x0001
#define G2M_GA_NOTINHERITSCHED 0x0002
#define G2M_GA_SCOPEPROCESS 0x0004
#define G2M_GA_STACKADDR 0x0008
#define G2M_GA_OLDATTR 0x0010
#define G2M_GA_SCHED_SET 0x0020
#define G2M_GA_POLICY_SET 0x0040
#define G2M_GA_DO_RSEQ 0x0080

/* glibc's PTHREAD_STACK_MIN on x86-64. */
#define G2M_GLIBC_PTHREAD_STACK_MIN 16384

static void g2m_ga_get(struct g2m_glibc_attr *g, const pthread_attr_t *a)
{
	memcpy(g, a, sizeof *g);
}

static void g2m_ga_put(pthread_attr_t *a, const struct g2m_glibc_attr *g)
{
	memcpy(a, g, sizeof *g);
}

static size_t g2m_attr_page_size(void)
{
	long p = sysconf(_SC_PAGESIZE);

	return p > 0 ? (size_t)p : 4096;
}

G2M_EXPORT int pthread_attr_init(pthread_attr_t *a)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_init(a);
	memset(&g, 0, sizeof g);
	g.guardsize = g2m_attr_page_size();
	g2m_ga_put(a, &g);
	return 0;
}

G2M_EXPORT int pthread_attr_destroy(pthread_attr_t *a)
{
	struct g2m_real_pthread *r = g2m_real();

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_destroy(a);
	/* No extension is ever allocated here; like glibc, leave the rest of
	 * the object alone. */
	return 0;
}

G2M_EXPORT int pthread_attr_getdetachstate(const pthread_attr_t *a, int *state)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_getdetachstate(a, state);
	g2m_ga_get(&g, a);
	*state = (g.flags & G2M_GA_DETACHSTATE) ? PTHREAD_CREATE_DETACHED
					       : PTHREAD_CREATE_JOINABLE;
	return 0;
}

G2M_EXPORT int pthread_attr_setdetachstate(pthread_attr_t *a, int state)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_setdetachstate(a, state);
	if (state != PTHREAD_CREATE_DETACHED && state != PTHREAD_CREATE_JOINABLE)
		return EINVAL;
	g2m_ga_get(&g, a);
	if (state == PTHREAD_CREATE_DETACHED)
		g.flags |= G2M_GA_DETACHSTATE;
	else
		g.flags &= ~G2M_GA_DETACHSTATE;
	g2m_ga_put(a, &g);
	return 0;
}

G2M_EXPORT int pthread_attr_getguardsize(const pthread_attr_t *a, size_t *size)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_getguardsize(a, size);
	g2m_ga_get(&g, a);
	*size = g.guardsize;
	return 0;
}

G2M_EXPORT int pthread_attr_setguardsize(pthread_attr_t *a, size_t size)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_setguardsize(a, size);
	/* glibc stores the value unrounded and unvalidated; musl rejects an
	 * unrepresentable guard when the attribute is consumed. */
	g2m_ga_get(&g, a);
	g.guardsize = size;
	g2m_ga_put(a, &g);
	return 0;
}

G2M_EXPORT int pthread_attr_getschedparam(const pthread_attr_t *a,
					 struct sched_param *param)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_getschedparam(a, param);
	g2m_ga_get(&g, a);
	/* glibc's struct sched_param is a 4-byte int; musl's is larger and
	 * 8-byte aligned.  Never dereference the caller's object as musl's. */
	memcpy(param, &g.sched_priority, sizeof g.sched_priority);
	return 0;
}

G2M_EXPORT int pthread_attr_setschedparam(pthread_attr_t *a,
					 const struct sched_param *param)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;
	int priority;
	int lo, hi;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_setschedparam(a, param);
	memcpy(&priority, param, sizeof priority);
	g2m_ga_get(&g, a);
	lo = sched_get_priority_min(g.schedpolicy);
	hi = sched_get_priority_max(g.schedpolicy);
	if (lo < 0 || hi < 0 || priority < lo || priority > hi)
		return EINVAL;
	g.sched_priority = priority;
	g.flags |= G2M_GA_SCHED_SET;
	g2m_ga_put(a, &g);
	return 0;
}

G2M_EXPORT int pthread_attr_getschedpolicy(const pthread_attr_t *a, int *policy)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_getschedpolicy(a, policy);
	g2m_ga_get(&g, a);
	*policy = g.schedpolicy;
	return 0;
}

G2M_EXPORT int pthread_attr_setschedpolicy(pthread_attr_t *a, int policy)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_setschedpolicy(a, policy);
	if (policy != SCHED_OTHER && policy != SCHED_FIFO && policy != SCHED_RR)
		return EINVAL;
	g2m_ga_get(&g, a);
	g.schedpolicy = policy;
	g.flags |= G2M_GA_POLICY_SET;
	g2m_ga_put(a, &g);
	return 0;
}

G2M_EXPORT int pthread_attr_getinheritsched(const pthread_attr_t *a,
					   int *inherit)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_getinheritsched(a, inherit);
	g2m_ga_get(&g, a);
	*inherit = (g.flags & G2M_GA_NOTINHERITSCHED) ? PTHREAD_EXPLICIT_SCHED
						      : PTHREAD_INHERIT_SCHED;
	return 0;
}

G2M_EXPORT int pthread_attr_setinheritsched(pthread_attr_t *a, int inherit)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_setinheritsched(a, inherit);
	if (inherit != PTHREAD_INHERIT_SCHED && inherit != PTHREAD_EXPLICIT_SCHED)
		return EINVAL;
	g2m_ga_get(&g, a);
	if (inherit == PTHREAD_EXPLICIT_SCHED)
		g.flags |= G2M_GA_NOTINHERITSCHED;
	else
		g.flags &= ~G2M_GA_NOTINHERITSCHED;
	g2m_ga_put(a, &g);
	return 0;
}

G2M_EXPORT int pthread_attr_getscope(const pthread_attr_t *a, int *scope)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_getscope(a, scope);
	g2m_ga_get(&g, a);
	*scope = (g.flags & G2M_GA_SCOPEPROCESS) ? PTHREAD_SCOPE_PROCESS
						: PTHREAD_SCOPE_SYSTEM;
	return 0;
}

G2M_EXPORT int pthread_attr_setscope(pthread_attr_t *a, int scope)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_setscope(a, scope);
	switch (scope) {
	case PTHREAD_SCOPE_SYSTEM:
		g2m_ga_get(&g, a);
		g.flags &= ~G2M_GA_SCOPEPROCESS;
		g2m_ga_put(a, &g);
		return 0;
	case PTHREAD_SCOPE_PROCESS:
		return ENOTSUP; /* as glibc itself on Linux */
	default:
		return EINVAL;
	}
}

G2M_EXPORT int pthread_attr_getstacksize(const pthread_attr_t *a, size_t *size)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_getstacksize(a, size);
	g2m_ga_get(&g, a);
	*size = g.stacksize ? g.stacksize : g2m_glibc_stacksize();
	return 0;
}

G2M_EXPORT int pthread_attr_setstacksize(pthread_attr_t *a, size_t size)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_setstacksize(a, size);
	if (size < G2M_GLIBC_PTHREAD_STACK_MIN)
		return EINVAL;
	g2m_ga_get(&g, a);
	g.stacksize = size;
	g2m_ga_put(a, &g);
	return 0;
}

G2M_EXPORT int pthread_attr_getstack(const pthread_attr_t *a, void **addr,
				    size_t *size)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_getstack(a, addr, size);
	g2m_ga_get(&g, a);
	*addr = (void *)((uintptr_t)g.stackaddr - g.stacksize);
	*size = g.stacksize;
	return 0;
}

G2M_EXPORT int pthread_attr_setstack(pthread_attr_t *a, void *addr,
				    size_t size)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC())
		return r->thread_attr_setstack(a, addr, size);
	if (size < G2M_GLIBC_PTHREAD_STACK_MIN)
		return EINVAL;
	g2m_ga_get(&g, a);
	g.stacksize = size;
	g.stackaddr = (char *)addr + size;
	g.flags |= G2M_GA_STACKADDR;
	g2m_ga_put(a, &g);
	return 0;
}

/*
 * Deprecated pair.  glibc stores the stack top in stackaddr, but its
 * documented interface talks about the stack base; this bridge stores
 * top = base + stacksize and reports base again, so it round-trips with
 * pthread_attr_getstack instead of handing back a pointer above the stack.
 */
G2M_EXPORT int pthread_attr_getstackaddr(const pthread_attr_t *a, void **addr)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC()) {
		size_t size;
		int e = r->thread_attr_getstack(a, addr, &size);

		if (e == EINVAL && r->thread_attr_getstacksize(a, &size) == 0) {
			*addr = NULL;
			return 0;
		}
		return e;
	}
	g2m_ga_get(&g, a);
	*addr = g.stackaddr ? (char *)g.stackaddr - g.stacksize : NULL;
	return 0;
}

G2M_EXPORT int pthread_attr_setstackaddr(pthread_attr_t *a, void *addr)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;

	if (!G2M_CALLER_IS_GLIBC()) {
		size_t size;
		int e = r->thread_attr_getstacksize(a, &size);

		if (e)
			return e;
		return r->thread_attr_setstack(a, addr, size);
	}
	g2m_ga_get(&g, a);
	g.stackaddr = addr ? (char *)addr + g.stacksize : NULL;
	g.flags |= G2M_GA_STACKADDR;
	g2m_ga_put(a, &g);
	return 0;
}

/*
 * Translate a musl attribute into glibc layout.  THREAD_OUTPUT mirrors
 * pthread_getattr_np, which always marks the result as carrying a stack
 * address; the default-attribute getter has no stack address.
 */
static void g2m_musl_attr_to_glibc(const pthread_attr_t *m, pthread_attr_t *a,
				  int thread_output)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;
	struct sched_param sp;
	void *addr = NULL;
	size_t size = 0;
	int v;

	memset(&g, 0, sizeof g);
	if (r->thread_attr_getguardsize(m, &g.guardsize) != 0)
		g.guardsize = 0;
	if (r->thread_attr_getstack(m, &addr, &size) == 0) {
		g.stackaddr = (char *)addr + size;
		g.stacksize = size;
		if (thread_output)
			g.flags |= G2M_GA_STACKADDR;
	} else {
		r->thread_attr_getstacksize(m, &g.stacksize);
		if (thread_output)
			g.flags |= G2M_GA_STACKADDR;
	}
	if (r->thread_attr_getdetachstate(m, &v) == 0 && v)
		g.flags |= G2M_GA_DETACHSTATE;
	if (r->thread_attr_getinheritsched(m, &v) == 0 && v)
		g.flags |= G2M_GA_NOTINHERITSCHED;
	if (r->thread_attr_getschedpolicy(m, &g.schedpolicy) != 0)
		g.schedpolicy = 0;
	sp.sched_priority = 0;
	if (r->thread_attr_getschedparam(m, &sp) == 0)
		g.sched_priority = sp.sched_priority;
	if (r->thread_attr_getscope(m, &v) == 0 && v == PTHREAD_SCOPE_PROCESS)
		g.flags |= G2M_GA_SCOPEPROCESS;
	g2m_ga_put(a, &g);
}

G2M_EXPORT int pthread_getattr_np(pthread_t t, pthread_attr_t *a)
{
	struct g2m_real_pthread *r = g2m_real();
	pthread_attr_t tmp;
	int e;

	if (!G2M_CALLER_IS_GLIBC())
		return r->getattr_np(t, a);
	e = r->thread_attr_init(&tmp);
	if (e)
		return e;
	e = r->getattr_np(t, &tmp);
	if (!e) {
		g2m_musl_attr_to_glibc(&tmp, a, 1);
		/* musl keeps no scheduling policy in the attribute; ask the
		 * thread itself so glibc-layout readers see the truth. */
		{
			struct g2m_glibc_attr g;
			struct sched_param sp;
			int policy;

			if (pthread_getschedparam(t, &policy, &sp) == 0) {
				g2m_ga_get(&g, a);
				g.schedpolicy = policy;
				g.sched_priority = sp.sched_priority;
				g2m_ga_put(a, &g);
			}
		}
	}
	r->thread_attr_destroy(&tmp);
	return e;
}

G2M_EXPORT int pthread_getattr_default_np(pthread_attr_t *a)
{
	struct g2m_real_pthread *r = g2m_real();
	pthread_attr_t tmp;
	int e;

	if (!G2M_CALLER_IS_GLIBC())
		return r->getattr_default_np(a);
	e = r->thread_attr_init(&tmp);
	if (e)
		return e;
	e = r->getattr_default_np(&tmp);
	if (!e) {
		struct g2m_glibc_attr g;

		g2m_musl_attr_to_glibc(&tmp, a, 0);
		/* Report the size pthread_create(NULL attr) will use. */
		g2m_ga_get(&g, a);
		g.stacksize = g2m_glibc_stacksize();
		g2m_ga_put(a, &g);
	}
	r->thread_attr_destroy(&tmp);
	return e;
}

G2M_EXPORT int pthread_setattr_default_np(const pthread_attr_t *a)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;
	pthread_attr_t tmp;
	int e;

	if (!G2M_CALLER_IS_GLIBC())
		return r->setattr_default_np(a);
	g2m_ga_get(&g, a);
	if (g.extension || (g.flags & (G2M_GA_STACKADDR | G2M_GA_NOTINHERITSCHED
				      | G2M_GA_SCOPEPROCESS))
	    || g.schedpolicy != SCHED_OTHER || g.sched_priority != 0)
		return ENOTSUP;
	e = r->thread_attr_init(&tmp);
	if (e)
		return e;
	if (g.stacksize)
		e = r->thread_attr_setstacksize(&tmp, g.stacksize);
	if (!e)
		e = r->thread_attr_setguardsize(&tmp, g.guardsize);
	if (!e)
		e = r->setattr_default_np(&tmp);
	r->thread_attr_destroy(&tmp);
	return e;
}

/* Build a musl attribute from a glibc-layout one for pthread_create. */
static int g2m_glibc_attr_to_musl(const pthread_attr_t *a, pthread_attr_t *m)
{
	struct g2m_real_pthread *r = g2m_real();
	struct g2m_glibc_attr g;
	struct sched_param sp;
	size_t size;
	int e;

	g2m_ga_get(&g, a);
	e = r->thread_attr_init(m);
	if (e)
		return e;
	if (g.extension) {
		/* CPU-set or signal-mask data we cannot apply. */
		e = ENOTSUP;
		goto fail;
	}
	if (g.flags & G2M_GA_STACKADDR) {
		size = g.stacksize ? g.stacksize : g2m_glibc_stacksize();
		if (!g.stackaddr) {
			e = EINVAL;
			goto fail;
		}
		e = r->thread_attr_setstack(m, (char *)g.stackaddr - size, size);
		if (e)
			goto fail;
	} else {
		e = r->thread_attr_setguardsize(m, g.guardsize);
		if (e)
			goto fail;
		e = r->thread_attr_setstacksize(m, g.stacksize
					       ? g.stacksize
					       : g2m_glibc_stacksize());
		if (e)
			goto fail;
	}
	e = r->thread_attr_setdetachstate(m,
		(g.flags & G2M_GA_DETACHSTATE) ? PTHREAD_CREATE_DETACHED
					      : PTHREAD_CREATE_JOINABLE);
	if (e)
		goto fail;
	if (g.flags & G2M_GA_NOTINHERITSCHED) {
		sp.sched_priority = g.sched_priority;
		e = r->thread_attr_setinheritsched(m, PTHREAD_EXPLICIT_SCHED);
		if (!e)
			e = r->thread_attr_setschedpolicy(m, g.schedpolicy);
		if (!e)
			e = r->thread_attr_setschedparam(m, &sp);
		if (e)
			goto fail;
	}
	return 0;
fail:
	r->thread_attr_destroy(m);
	return e;
}

struct g2m_thread_start {
	void *(*entry)(void *);
	void *arg;
};

static void *g2m_thread_trampoline(void *p)
{
	struct g2m_thread_start *s = p;
	void *(*entry)(void *) = s->entry;
	void *arg = s->arg;

	free(s);
	/* Install the glibc-shaped robust head before any application code
	 * can inspect it through get_robust_list. */
	g2m_robust_install();
	return entry(arg);
}

static int g2m_create_wrapped(struct g2m_real_pthread *r, pthread_t *t,
			      const pthread_attr_t *attr,
			      void *(*entry)(void *), void *arg)
{
	struct g2m_thread_start *s = malloc(sizeof *s);
	int e;

	if (!s)
		return ENOMEM;
	s->entry = entry;
	s->arg = arg;
	e = r->create(t, attr, g2m_thread_trampoline, s);
	if (e)
		free(s);
	return e;
}

static int g2m_create_impl(pthread_t *t, const pthread_attr_t *attr,
			   void *(*entry)(void *), void *arg,
			   int caller_glibc)
{
	struct g2m_real_pthread *r = g2m_real();
	pthread_attr_t local;
	int e;

	if (!caller_glibc)
		return r->create(t, attr, entry, arg);
	if (attr) {
		e = g2m_glibc_attr_to_musl(attr, &local);
		if (e)
			return e;
		e = g2m_create_wrapped(r, t, &local, entry, arg);
		r->thread_attr_destroy(&local);
		return e;
	}
	e = r->thread_attr_init(&local);
	if (!e)
		e = r->thread_attr_setstacksize(&local, g2m_glibc_stacksize());
	if (!e)
		e = g2m_create_wrapped(r, t, &local, entry, arg);
	r->thread_attr_destroy(&local);
	return e;
}

G2M_EXPORT int pthread_create(pthread_t *t, const pthread_attr_t *attr,
			      void *(*entry)(void *), void *arg)
{
	return g2m_create_impl(t, attr, entry, arg, G2M_CALLER_IS_GLIBC());
}

/* ---- once and thread-specific data ---------------------------------- */

/*
 * glibc's pthread_once_t and pthread_key_t are the same types musl uses
 * (int and unsigned int), and the once/TLS key namespace is process-global,
 * so these forward to musl's single live implementation.  __pthread_keys,
 * glibc's private key-table data object, is deliberately not exported: its
 * layout is glibc-internal and no ABI can be provided safely.
 */
G2M_EXPORT int __pthread_once(pthread_once_t *once, void (*init)(void))
{
	return g2m_real()->once(once, init);
}

G2M_EXPORT int __pthread_key_create(pthread_key_t *key,
				    void (*dtor)(void *))
{
	return g2m_real()->key_create(key, dtor);
}

G2M_EXPORT void *__pthread_getspecific(pthread_key_t key)
{
	return g2m_real()->getspecific(key);
}

G2M_EXPORT int __pthread_setspecific(pthread_key_t key, const void *value)
{
	return g2m_real()->setspecific(key, value);
}

/* ---- glibc cleanup buffers ------------------------------------------ */

/*
 * glibc's struct _pthread_cleanup_buffer: routine, arg, saved cancel type,
 * previous buffer.  musl's cleanup stack node (struct __ptcb) is a different
 * shape and cannot live inside that buffer, so a small heap node bridges
 * them: musl's stack owns the node, and the glibc buffer points at it
 * through __prev (a field only this bridge reads).
 */
struct g2m_cleanup_buffer {
	void (*routine)(void *);
	void *arg;
	int canceltype;
	struct g2m_cleanup_buffer *prev;
};

struct g2m_cleanup_node {
	struct __ptcb cb;
	void (*routine)(void *);
	void *arg;
};

static void g2m_cleanup_trampoline(void *arg)
{
	struct g2m_cleanup_node *node = arg;
	void (*routine)(void *) = node->routine;
	void *routine_arg = node->arg;

	free(node);
	if (routine)
		routine(routine_arg);
}

G2M_EXPORT void _pthread_cleanup_push_defer(struct g2m_cleanup_buffer *buf,
					   void (*routine)(void *),
					   void *arg)
{
	struct g2m_cleanup_node *node = malloc(sizeof *node);

	if (!node)
		abort();
	buf->routine = routine;
	buf->arg = arg;
	pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, &buf->canceltype);
	buf->prev = (struct g2m_cleanup_buffer *)node;
	node->routine = routine;
	node->arg = arg;
	_pthread_cleanup_push(&node->cb, g2m_cleanup_trampoline, node);
}

G2M_EXPORT void _pthread_cleanup_pop_restore(struct g2m_cleanup_buffer *buf,
					    int execute)
{
	struct g2m_cleanup_node *node =
		(struct g2m_cleanup_node *)buf->prev;

	_pthread_cleanup_pop(&node->cb, 0);
	pthread_setcanceltype(buf->canceltype, NULL);
	if (execute)
		buf->routine(buf->arg);
	free(node);
}

/* glibc's struct __pthread_cleanup_frame, used by the C cleanup attribute. */
struct g2m_cleanup_frame {
	void (*routine)(void *);
	void *arg;
	int do_it;
	int canceltype;
};

G2M_EXPORT void __pthread_cleanup_routine(struct g2m_cleanup_frame *frame)
{
	if (frame->do_it)
		frame->routine(frame->arg);
}

/* ---- glibc low-level futex locks ------------------------------------- */

#define G2M_FUTEX_PRIVATE_FLAG 128

/*
 * glibc's private low-level lock protocol on an int futex word: 0 free,
 * 1 locked without waiters, 2 locked with possible waiters.  The caller
 * acquires with a 0->1 CAS and calls __lll_lock_wait_private when that
 * fails; the exchange below establishes value 2 before waiting, and
 * __lll_lock_wake_private wakes one waiter after the word is released.
 * These are kernel futex operations on the caller's word, not pthread
 * objects, so no caller classification or shadow is involved.
 */
G2M_EXPORT void __lll_lock_wait_private(int *futex)
{
	if (__atomic_load_n(futex, __ATOMIC_RELAXED) == 2)
		goto wait;
	while (__atomic_exchange_n(futex, 2, __ATOMIC_ACQUIRE) != 0) {
wait:
		g2m_raw_futex(futex,
			      G2M_FUTEX_WAIT | G2M_FUTEX_PRIVATE_FLAG, 2);
	}
}

G2M_EXPORT void __lll_lock_wake_private(int *futex)
{
	g2m_raw_futex(futex, G2M_FUTEX_WAKE | G2M_FUTEX_PRIVATE_FLAG, 1);
}


/* ---- fork ------------------------------------------------------------------ */

static void g2m_atfork_prepare(void)
{
	g2m_registry_lock();
}

static void g2m_atfork_parent(void)
{
	g2m_registry_unlock();
}

static void g2m_atfork_child(void)
{
	uint64_t state;

	__atomic_store_n(&g2m_registry_lock_word, 0, __ATOMIC_RELEASE);
	/*
	 * A thread that was resolving the real entry points at fork time is
	 * gone in the child; leaving the state busy would spin forever.
	 * Keep it only when this thread is the initializer (it will finish).
	 */
	state = __atomic_load_n(&g2m_real_state, __ATOMIC_ACQUIRE);
	if (state != 0 && state != 2
	    && (int)(uint32_t)(state >> 32) != g2m_kernel_gettid())
		__atomic_store_n(&g2m_real_state, 0, __ATOMIC_RELEASE);
	g2m_tid_cache = 0;
	g2m_tid_cache_page = 0;
	/* The child inherits no ownership of robust mutexes.  The kernel
	 * resets the registered list across fork, so rebuild the
	 * glibc-shaped head and register it again. */
	if (g2m_robust_installed) {
		g2m_robust_reset();
		syscall(SYS_set_robust_list, &g2m_robust_head.list,
			sizeof(struct g2m_kernel_robust_head));
	}
}

__attribute__((constructor))
static void g2m_pthread_object_init(void)
{
	dl_iterate_phdr(g2m_snapshot_cb, 0);
	pthread_atfork(g2m_atfork_prepare, g2m_atfork_parent,
		       g2m_atfork_child);
	g2m_robust_install();
}
