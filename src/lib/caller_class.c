/*
 * Caller ABI classification for glibc-vs-musl dispatch.
 *
 * The ELF object containing a return address counts as glibc when its
 * DT_NEEDED list names libc.so.6, the rule shared by regex_compat.c,
 * pthread_object.c, clone_compat.c and exec_path.c.  The object is found
 * through /proc/self/maps and its mapped headers, never through
 * dl_iterate_phdr: musl's loader holds its rwlock while calling an
 * interposed function during dlopen, so taking that lock again would
 * deadlock.
 *
 * Unlike the per-module copies this primitive reports "unknown" (-1)
 * separately from "musl/other" (0): an address outside any file mapping,
 * an object whose headers cannot be validated, or an unavailable /proc
 * are not silently treated as musl.
 *
 * Limits, deliberately not papered over:
 *   - a statically linked glibc program has no DT_NEEDED and classifies
 *     as musl/other; the heuristic only sees dynamic dependencies;
 *   - a call made from inside glibc's own libc.so.6 classifies as
 *     musl/other because libc.so.6 does not list itself in DT_NEEDED
 *     (such calls normally use hidden symbols and do not reach shims);
 *   - /proc/self/maps is a snapshot: a concurrent dlclose/munmap can
 *     invalidate a mapping between the scan and the header read.  The
 *     address is validated against the snapshot first, but this is not a
 *     substitute for holding the loader lock;
 *   - a mapping whose file was deleted still works while it is mapped
 *     (the path comparison includes the kernel's " (deleted)" suffix);
 *   - cached answers are per call site.  If a DSO is unloaded and another
 *     is loaded at the same address, call g2m_caller_class_reset().
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"
#include "caller_class.h"

#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>


#define G2M_MAPS_LINE 512
#define G2M_MAPS_PATH 192

struct g2m_maps_entry {
	uintptr_t start;
	uintptr_t end;
	uintptr_t offset;
	int readable;
	char path[G2M_MAPS_PATH];
};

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

/* Parse one /proc/self/maps line: START-END PERMS OFFSET DEV INODE PATH. */
static int g2m_parse_maps_line(const char *line, struct g2m_maps_entry *e)
{
	const char *p = line;
	char *out = e->path;
	int fields;

	if (!g2m_parse_hex(&p, &e->start) || *p != '-')
		return 0;
	p++;
	if (!g2m_parse_hex(&p, &e->end) || e->end <= e->start)
		return 0;
	/* perms */
	while (*p == ' ')
		p++;
	e->readable = p[0] == 'r';
	for (fields = 0; fields < 4; fields++) {
		if (!*p || *p == '\n')
			return 0;
		p++;
	}
	/* offset */
	while (*p == ' ')
		p++;
	if (!g2m_parse_hex(&p, &e->offset))
		return 0;
	/* dev and inode */
	for (fields = 0; fields < 2; fields++) {
		while (*p == ' ')
			p++;
		while (*p && *p != ' ' && *p != '\n')
			p++;
	}
	while (*p == ' ')
		p++;
	while (*p && *p != '\n' && (size_t)(out - e->path) + 1 < sizeof e->path)
		*out++ = *p++;
	*out = 0;
	return 1;
}

typedef int (*g2m_maps_fn)(const struct g2m_maps_entry *e, void *arg);

/*
 * One /proc/self/maps read, held for the whole classification.  A miss
 * needs the containing mapping, the ELF base, and bounds for the dynamic
 * section and the string table; re-reading the file for each of those
 * repeats the kernel's seq_file walk, which dominates the cost.  Read it
 * once and answer every query from this copy instead.
 */
struct g2m_maps_snapshot {
	char *data;
	size_t len;
};

/* Returns 0 only when /proc/self/maps cannot be opened or buffered. */
static int g2m_maps_snapshot_read(struct g2m_maps_snapshot *s)
{
	int fd;
	size_t cap = 8192;
	char *data;

	s->data = NULL;
	s->len = 0;
	fd = open("/proc/self/maps", O_RDONLY);
	if (fd < 0)
		return 0;
	data = malloc(cap);
	if (!data) {
		close(fd);
		return 0;
	}
	for (;;) {
		ssize_t n;

		/* Keep one byte for the terminating NUL. */
		if (s->len + 1 >= cap) {
			char *grown;

			if (cap > SIZE_MAX / 2)
				break;
			grown = realloc(data, cap * 2);
			if (!grown)
				break;
			data = grown;
			cap *= 2;
		}
		n = read(fd, data + s->len, cap - 1 - s->len);
		if (n <= 0)
			break;
		s->len += (size_t)n;
	}
	close(fd);
	data[s->len] = 0;
	s->data = data;
	return 1;
}

/*
 * Call FN for every parsed line of the snapshot until FN returns nonzero.
 * The snapshot stays intact: one classification scans it several times.
 */
static void g2m_maps_snapshot_scan(const struct g2m_maps_snapshot *s,
				  g2m_maps_fn fn, void *arg)
{
	const char *p = s->data;
	const char *end = s->data + s->len;

	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		size_t len = nl ? (size_t)(nl - p) : (size_t)(end - p);
		struct g2m_maps_entry e;
		char line[G2M_MAPS_LINE];

		if (len >= sizeof line)
			len = sizeof line - 1;
		memcpy(line, p, len);
		line[len] = 0;
		if (g2m_parse_maps_line(line, &e) && fn(&e, arg))
			return;
		if (!nl)
			return;
		p = nl + 1;
	}
}


struct g2m_mapping_query {
	uintptr_t address;
	uintptr_t fallback;
	int pass;
	int have_hit;
	struct g2m_maps_entry hit;
	int have_base;
	struct g2m_maps_entry base;
	int have_fallback;
	struct g2m_maps_entry fallback_mapping;
};

static int g2m_mapping_scan(const struct g2m_maps_entry *e, void *arg)
{
	struct g2m_mapping_query *q = arg;

	if (q->pass == 0) {
		if (q->address >= e->start && q->address < e->end) {
			q->hit = *e;
			q->have_hit = 1;
		}
		return 0;
	}
	if (q->have_hit && !q->have_base && e->offset == 0
	    && strcmp(e->path, q->hit.path) == 0) {
		q->base = *e;
		q->have_base = 1;
		if (e->readable)
			return 1;
	}
	if (q->have_hit && q->fallback >= e->start && q->fallback < e->end) {
		q->fallback_mapping = *e;
		q->have_fallback = 1;
	}
	return 0;
}

/*
 * Find the ELF load base for ADDR.  The containing mapping names the
 * file; a mapping of the same file at file offset 0 gives the load base
 * directly (ET_DYN) or the ELF header address (ET_EXEC).  If no offset-0
 * mapping is present, fall back to start - offset, but only when that
 * address is itself inside a readable mapping from the snapshot: the
 * header is dereferenced next.  Returns 1 and the readable mapping that
 * contains the base on success.
 */
static int g2m_mapping_for(const struct g2m_maps_snapshot *snap,
			   uintptr_t address, uintptr_t *base_out,
			   uintptr_t *end_out)
{
	struct g2m_mapping_query q;

	memset(&q, 0, sizeof q);
	q.address = address;
	g2m_maps_snapshot_scan(snap, g2m_mapping_scan, &q);
	if (!q.have_hit || q.hit.path[0] != '/')
		return 0;
	if (q.hit.offset > q.hit.start)
		return 0;
	q.fallback = q.hit.start - q.hit.offset;
	q.pass = 1;
	g2m_maps_snapshot_scan(snap, g2m_mapping_scan, &q);
	if (q.have_base && q.base.readable) {
		*base_out = q.base.start;
		*end_out = q.base.end;
		return 1;
	}
	if (q.have_fallback && q.fallback_mapping.readable) {
		*base_out = q.fallback;
		*end_out = q.fallback_mapping.end;
		return 1;
	}
	return 0;
}


struct g2m_range_query {
	uintptr_t address;
	size_t length;
	uintptr_t end;
	int found;
};

static int g2m_range_scan(const struct g2m_maps_entry *e, void *arg)
{
	struct g2m_range_query *q = arg;
	uintptr_t want;

	if (!e->readable || q->address < e->start || q->address >= e->end)
		return 0;
	want = q->address + q->length;
	if (want < q->address || want > e->end)
		return 0;
	q->end = e->end;
	q->found = 1;
	return 1;
}

/* True when [ADDRESS, ADDRESS+LENGTH) is inside one readable mapping. */
static int g2m_range_readable(const struct g2m_maps_snapshot *snap,
			     uintptr_t address, size_t length,
			     uintptr_t *end_out)
{
	struct g2m_range_query q;

	if (address + length < address)
		return 0;
	memset(&q, 0, sizeof q);
	q.address = address;
	q.length = length;
	g2m_maps_snapshot_scan(snap, g2m_range_scan, &q);
	if (!q.found)
		return 0;
	if (end_out)
		*end_out = q.end;
	return 1;
}


#define G2M_MAX_PHDR 128
#define G2M_MAX_DYN 1024
#define G2M_MAX_NEEDED 64

/*
 * ELF class of the running ABI: a process only ever maps objects of its
 * own class, so the reader accepts Elf64 headers on x86-64 (LP64) and
 * Elf32 headers on i386 (ILP32).  ElfW() selects the matching structs.
 */
#if defined(__LP64__)
#define G2M_ELFCLASS ELFCLASS64
#else
#define G2M_ELFCLASS ELFCLASS32
#endif

/*
 * Does the NUL-terminated string at P equal "libc.so.6"?  LIMIT is the
 * end of the readable region holding P, so a malformed string cannot
 * walk past its mapping.
 */
static int g2m_name_is_libc(const char *p, uintptr_t limit)
{
	static const char want[] = "libc.so.6";
	size_t i = 0;

	while (want[i]) {
		if ((uintptr_t)(p + i) >= limit || p[i] != want[i])
			return 0;
		i++;
	}
	return (uintptr_t)(p + i) < limit && p[i] == '\0';
}

/*
 * Does the ELF object whose header is at BASE list libc.so.6 in
 * DT_NEEDED?  BASE_END is the end of the readable mapping containing
 * BASE.  Returns G2M_CALLER_GLIBC, G2M_CALLER_MUSL or G2M_CALLER_UNKNOWN
 * when the headers cannot be trusted.
 */
static int g2m_object_is_glibc(const struct g2m_maps_snapshot *snap,
			      uintptr_t base, uintptr_t base_end)
{
	const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *)base;
	const ElfW(Phdr) *ph;
	ElfW(Addr) strtab = 0;
	ElfW(Xword) strsz = 0;
	ElfW(Addr) needed[G2M_MAX_NEEDED];
	unsigned nneeded = 0;
	int needed_overflow = 0;
	uintptr_t bias;
	uintptr_t dyn_addr = 0;
	uintptr_t dyn_end;
	uintptr_t str_base;
	uintptr_t str_end;
	uintptr_t limit;
	unsigned i, n;

	if (base_end - base < sizeof *eh)
		return G2M_CALLER_UNKNOWN;
	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0
	    || eh->e_ident[EI_CLASS] != G2M_ELFCLASS
	    || eh->e_ident[EI_DATA] != ELFDATA2LSB)
		return G2M_CALLER_UNKNOWN;
	if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN)
		return G2M_CALLER_UNKNOWN;
	if (eh->e_phentsize != sizeof(ElfW(Phdr))
	    || !eh->e_phnum || eh->e_phnum > G2M_MAX_PHDR)
		return G2M_CALLER_UNKNOWN;
	if (eh->e_phoff > base_end - base
	    || eh->e_phoff % _Alignof(ElfW(Phdr)) != 0
	    || (uintmax_t)eh->e_phnum * sizeof(ElfW(Phdr))
	       > base_end - base - eh->e_phoff)
		return G2M_CALLER_UNKNOWN;
	/* The header address is the load bias only for ET_DYN; ET_EXEC
	 * segments are already absolute. */
	bias = eh->e_type == ET_EXEC ? 0 : base;
	ph = (const ElfW(Phdr) *)(base + eh->e_phoff);
	for (i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_DYNAMIC)
			continue;
		if (ph[i].p_memsz < sizeof(ElfW(Dyn)))
			return G2M_CALLER_UNKNOWN;
		dyn_addr = bias + ph[i].p_vaddr;
		if (dyn_addr < bias)
			return G2M_CALLER_UNKNOWN;
	}
	if (!dyn_addr)
		return G2M_CALLER_MUSL;	/* static: no DT_NEEDED to inspect */
	if (!g2m_range_readable(snap, dyn_addr, sizeof(ElfW(Dyn)), &dyn_end))
		return G2M_CALLER_UNKNOWN;
	if (dyn_addr % _Alignof(ElfW(Dyn)) != 0)
		return G2M_CALLER_UNKNOWN;
	for (n = 0; n < G2M_MAX_DYN; n++) {
		const ElfW(Dyn) *d;
		uintptr_t at = dyn_addr + (uintptr_t)n * sizeof(ElfW(Dyn));

		if (at < dyn_addr || at > dyn_end
		    || dyn_end - at < sizeof(ElfW(Dyn)))
			return G2M_CALLER_UNKNOWN;
		d = (const ElfW(Dyn) *)at;
		if (d->d_tag == DT_NULL)
			break;
		if (d->d_tag == DT_STRTAB)
			strtab = d->d_un.d_ptr;
		else if (d->d_tag == DT_STRSZ)
			strsz = d->d_un.d_val;
		else if (d->d_tag == DT_NEEDED) {
			if (nneeded < G2M_MAX_NEEDED)
				needed[nneeded++] = d->d_un.d_val;
			else
				needed_overflow = 1;
		}
	}
	if (n == G2M_MAX_DYN)
		return G2M_CALLER_UNKNOWN;
	if (!nneeded && !needed_overflow)
		return G2M_CALLER_MUSL;
	if (!strtab)
		return G2M_CALLER_UNKNOWN;
	/*
	 * DT_STRTAB is a link-time virtual address.  Some loaders relocate
	 * it in place and some leave it relative, so accept either form.
	 */
	str_base = (uintptr_t)strtab;
	if (!g2m_range_readable(snap, str_base, 1, &str_end)) {
		if (!bias || str_base > UINTPTR_MAX - bias)
			return G2M_CALLER_UNKNOWN;
		str_base += bias;
		if (!g2m_range_readable(snap, str_base, 1, &str_end))
			return G2M_CALLER_UNKNOWN;
	}
	limit = str_end;
	if (strsz) {
		if (str_base > UINTPTR_MAX - strsz)
			return G2M_CALLER_UNKNOWN;
		if (str_base + strsz < limit)
			limit = str_base + strsz;
	}
	for (i = 0; i < nneeded; i++) {
		uintptr_t at;

		if (strsz && needed[i] >= strsz)
			continue;
		if (needed[i] > UINTPTR_MAX - str_base)
			continue;
		at = str_base + needed[i];
		if (at < str_base || at >= limit)
			continue;
		if (g2m_name_is_libc((const char *)at, limit))
			return G2M_CALLER_GLIBC;
	}
	return needed_overflow ? G2M_CALLER_UNKNOWN : G2M_CALLER_MUSL;
}


/*
 * Set-associative cache with a seqlock per entry and a global generation.
 * Indexing by bits 4.. of the return address alone makes every pair of call
 * sites in the same 16-byte bucket evict each other, so each index is an
 * 8-way set instead: the exact address is still the key, only capacity and
 * replacement changed.  A reset only bumps the generation, so it never has
 * to touch (and race with) the entries.  Writers that lose an entry skip
 * caching; readers that see a write in progress retry a bounded number of
 * times and then move on.
 */
#define G2M_CALLER_SETS 128
#define G2M_CALLER_WAYS 8
#define G2M_CALLER_RETRIES 4

struct g2m_caller_cache_entry {
	unsigned version;	/* even: stable, odd: writer active */
	uint64_t epoch;
	uintptr_t address;
	int answer;
};

static struct g2m_caller_cache_entry
	g2m_caller_cache[G2M_CALLER_SETS][G2M_CALLER_WAYS];
static unsigned g2m_caller_cache_next[G2M_CALLER_SETS];
static uint64_t g2m_caller_cache_epoch = 1;

static unsigned g2m_caller_cache_index(uintptr_t address)
{
	return (unsigned)((address >> 4) & (G2M_CALLER_SETS - 1));
}

static int g2m_caller_cache_get(uintptr_t address, int *answer)
{
	struct g2m_caller_cache_entry *set =
		g2m_caller_cache[g2m_caller_cache_index(address)];
	int way;

	for (way = 0; way < G2M_CALLER_WAYS; way++) {
		struct g2m_caller_cache_entry *e = &set[way];
		int tries;

		for (tries = 0; tries < G2M_CALLER_RETRIES; tries++) {
			uintptr_t cached_address;
			uint64_t epoch;
			unsigned v1, v2;
			int cached_answer;

			v1 = __atomic_load_n(&e->version, __ATOMIC_RELAXED);
			if (v1 & 1)
				continue;
			epoch = __atomic_load_n(&e->epoch, __ATOMIC_RELAXED);
			cached_address = __atomic_load_n(&e->address,
							 __ATOMIC_RELAXED);
			cached_answer = __atomic_load_n(&e->answer,
							__ATOMIC_RELAXED);
			__atomic_thread_fence(__ATOMIC_ACQUIRE);
			v2 = __atomic_load_n(&e->version, __ATOMIC_RELAXED);
			if (v1 != v2)
				continue;
			if (epoch != __atomic_load_n(&g2m_caller_cache_epoch,
						     __ATOMIC_RELAXED))
				break;
			if (cached_address != address)
				break;
			*answer = cached_answer;
			return 1;
		}
	}
	return 0;
}

/*
 * EPOCH is the generation observed before the caller classified ADDRESS.
 * Storing that value (rather than the current one) keeps an answer that
 * raced with a reset from becoming visible in the new generation.
 *
 * Prefer an entry from an older generation or the same address; when the
 * set is full round-robin replaces one so a working set larger than the
 * cache degrades to misses instead of permanent ping-pong.
 */
static void g2m_caller_cache_put(uintptr_t address, int answer, uint64_t epoch)
{
	unsigned index = g2m_caller_cache_index(address);
	struct g2m_caller_cache_entry *set = g2m_caller_cache[index];
	unsigned hint = __atomic_load_n(&g2m_caller_cache_next[index],
					__ATOMIC_RELAXED);
	struct g2m_caller_cache_entry *e;
	unsigned way, i, v;
	int victim = -1;

	for (i = 0; i < G2M_CALLER_WAYS; i++) {
		way = (hint + i) & (G2M_CALLER_WAYS - 1);
		e = &set[way];
		v = __atomic_load_n(&e->version, __ATOMIC_RELAXED);
		if (v & 1)
			continue;
		if (__atomic_load_n(&e->epoch, __ATOMIC_RELAXED) != epoch
		    || __atomic_load_n(&e->address, __ATOMIC_RELAXED)
		       == address) {
			victim = (int)way;
			break;
		}
	}
	if (victim < 0)
		victim = (int)(hint & (G2M_CALLER_WAYS - 1));
	__atomic_store_n(&g2m_caller_cache_next[index],
			 ((unsigned)victim + 1) & (G2M_CALLER_WAYS - 1),
			 __ATOMIC_RELAXED);

	e = &set[victim];
	v = __atomic_load_n(&e->version, __ATOMIC_RELAXED);
	if (v & 1)
		return;
	if (!__atomic_compare_exchange_n(&e->version, &v, v + 1, 0,
					__ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
		return;
	__atomic_store_n(&e->epoch, epoch, __ATOMIC_RELAXED);
	__atomic_store_n(&e->address, address, __ATOMIC_RELAXED);
	__atomic_store_n(&e->answer, answer, __ATOMIC_RELAXED);
	__atomic_store_n(&e->version, v + 2, __ATOMIC_RELEASE);
}


G2M_EXPORT int g2m_caller_is_glibc(const void *return_address)
{
	uintptr_t address = (uintptr_t)return_address;
	struct g2m_maps_snapshot snap;
	uintptr_t base, end;
	uint64_t epoch;
	int answer;

	if (!address)
		return G2M_CALLER_UNKNOWN;
	if (g2m_caller_cache_get(address, &answer))
		return answer;
	/*
	 * Pin the cache generation before looking at the address space.  If a
	 * reset (dlopen/dlclose) happens while this lookup is in flight, the
	 * answer may describe the old mappings and must not be republished
	 * under the new generation: storing the pinned epoch makes readers
	 * ignore it.
	 */
	epoch = __atomic_load_n(&g2m_caller_cache_epoch, __ATOMIC_RELAXED);
	if (!g2m_maps_snapshot_read(&snap))
		return G2M_CALLER_UNKNOWN;
	if (!g2m_mapping_for(&snap, address, &base, &end)) {
		free(snap.data);
		return G2M_CALLER_UNKNOWN;
	}
	answer = g2m_object_is_glibc(&snap, base, end);
	free(snap.data);
	if (answer != G2M_CALLER_UNKNOWN)
		g2m_caller_cache_put(address, answer, epoch);
	return answer;
}

G2M_EXPORT void g2m_caller_class_reset(void)
{
	__atomic_add_fetch(&g2m_caller_cache_epoch, 1, __ATOMIC_ACQ_REL);
}
