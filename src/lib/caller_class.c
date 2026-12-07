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
 */
#include "g2m.h"
#include "caller_class.h"

#include <elf.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

/* ---- /proc/self/maps parsing ------------------------------------------ */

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
 * Stream /proc/self/maps and call FN for every parsed line until FN
 * returns nonzero.  The file is never held in memory: callers that need
 * several facts re-scan it, and each scan is a separate snapshot.
 */
static void g2m_maps_scan(g2m_maps_fn fn, void *arg)
{
	int fd;
	char buf[4096];
	char line[G2M_MAPS_LINE];
	size_t linelen = 0;
	ssize_t n;
	int stop = 0;

	fd = open("/proc/self/maps", O_RDONLY);
	if (fd < 0)
		return;
	while (!stop && (n = read(fd, buf, sizeof buf)) > 0) {
		ssize_t i;

		for (i = 0; i < n; i++) {
			char c = buf[i];
			struct g2m_maps_entry e;

			if (c != '\n') {
				if (linelen + 1 < sizeof line)
					line[linelen++] = c;
				continue;
			}
			line[linelen] = 0;
			linelen = 0;
			if (g2m_parse_maps_line(line, &e))
				stop = fn(&e, arg);
			if (stop)
				break;
		}
	}
	close(fd);
}

/* ---- locating the ELF load base --------------------------------------- */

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
static int g2m_mapping_for(uintptr_t address, uintptr_t *base_out,
			   uintptr_t *end_out)
{
	struct g2m_mapping_query q;

	memset(&q, 0, sizeof q);
	q.address = address;
	g2m_maps_scan(g2m_mapping_scan, &q);
	if (!q.have_hit || q.hit.path[0] != '/')
		return 0;
	if (q.hit.offset > q.hit.start)
		return 0;
	q.fallback = q.hit.start - q.hit.offset;
	q.pass = 1;
	g2m_maps_scan(g2m_mapping_scan, &q);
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

/* ---- validating mapped ranges ---------------------------------------- */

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
static int g2m_range_readable(uintptr_t address, size_t length,
			     uintptr_t *end_out)
{
	struct g2m_range_query q;

	if (address + length < address)
		return 0;
	memset(&q, 0, sizeof q);
	q.address = address;
	q.length = length;
	g2m_maps_scan(g2m_range_scan, &q);
	if (!q.found)
		return 0;
	if (end_out)
		*end_out = q.end;
	return 1;
}

/* ---- ELF DT_NEEDED inspection ---------------------------------------- */

#define G2M_MAX_PHDR 128
#define G2M_MAX_DYN 1024
#define G2M_MAX_NEEDED 64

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
static int g2m_object_is_glibc(uintptr_t base, uintptr_t base_end)
{
	const Elf64_Ehdr *eh = (const Elf64_Ehdr *)base;
	const Elf64_Phdr *ph;
	Elf64_Addr strtab = 0;
	Elf64_Xword strsz = 0;
	Elf64_Addr needed[G2M_MAX_NEEDED];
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
	    || eh->e_ident[EI_CLASS] != ELFCLASS64
	    || eh->e_ident[EI_DATA] != ELFDATA2LSB)
		return G2M_CALLER_UNKNOWN;
	if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN)
		return G2M_CALLER_UNKNOWN;
	if (eh->e_phentsize != sizeof(Elf64_Phdr)
	    || !eh->e_phnum || eh->e_phnum > G2M_MAX_PHDR)
		return G2M_CALLER_UNKNOWN;
	if (eh->e_phoff > base_end - base
	    || (uintmax_t)eh->e_phnum * sizeof(Elf64_Phdr)
	       > base_end - base - eh->e_phoff)
		return G2M_CALLER_UNKNOWN;
	/* The header address is the load bias only for ET_DYN; ET_EXEC
	 * segments are already absolute. */
	bias = eh->e_type == ET_EXEC ? 0 : base;
	ph = (const Elf64_Phdr *)(base + eh->e_phoff);
	for (i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_DYNAMIC)
			continue;
		if (ph[i].p_memsz < sizeof(Elf64_Dyn))
			return G2M_CALLER_UNKNOWN;
		dyn_addr = bias + ph[i].p_vaddr;
		if (dyn_addr < bias)
			return G2M_CALLER_UNKNOWN;
	}
	if (!dyn_addr)
		return G2M_CALLER_MUSL;	/* static: no DT_NEEDED to inspect */
	if (!g2m_range_readable(dyn_addr, sizeof(Elf64_Dyn), &dyn_end))
		return G2M_CALLER_UNKNOWN;
	for (n = 0; n < G2M_MAX_DYN; n++) {
		const Elf64_Dyn *d;
		uintptr_t at = dyn_addr + (uintptr_t)n * sizeof(Elf64_Dyn);

		if (at < dyn_addr || at + sizeof(Elf64_Dyn) > dyn_end)
			return G2M_CALLER_UNKNOWN;
		d = (const Elf64_Dyn *)at;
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
	if (!g2m_range_readable(str_base, 1, &str_end)) {
		if (!bias || str_base > UINTPTR_MAX - bias)
			return G2M_CALLER_UNKNOWN;
		str_base += bias;
		if (!g2m_range_readable(str_base, 1, &str_end))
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

/* ---- per-call-site cache --------------------------------------------- */

/*
 * Direct-mapped cache with a seqlock per slot and a global generation.
 * A reset only bumps the generation, so it never has to touch (and race
 * with) the slots.  Writers that lose the slot skip caching; readers that
 * see a write in progress retry a bounded number of times and then
 * classify without the cache.
 */
#define G2M_CALLER_CACHE 256
#define G2M_CALLER_RETRIES 4

struct g2m_caller_cache_entry {
	unsigned version;	/* even: stable, odd: writer active */
	uint64_t epoch;
	uintptr_t address;
	int answer;
};

static struct g2m_caller_cache_entry g2m_caller_cache[G2M_CALLER_CACHE];
static uint64_t g2m_caller_cache_epoch = 1;

static struct g2m_caller_cache_entry *g2m_caller_cache_slot(uintptr_t address)
{
	return &g2m_caller_cache[(address >> 4) & (G2M_CALLER_CACHE - 1)];
}

static int g2m_caller_cache_get(uintptr_t address, int *answer)
{
	struct g2m_caller_cache_entry *e = g2m_caller_cache_slot(address);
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
		cached_address = __atomic_load_n(&e->address, __ATOMIC_RELAXED);
		cached_answer = __atomic_load_n(&e->answer, __ATOMIC_RELAXED);
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		v2 = __atomic_load_n(&e->version, __ATOMIC_RELAXED);
		if (v1 != v2)
			continue;
		if (epoch != __atomic_load_n(&g2m_caller_cache_epoch,
					     __ATOMIC_RELAXED))
			return 0;
		if (cached_address != address)
			return 0;
		*answer = cached_answer;
		return 1;
	}
	return 0;
}

/*
 * EPOCH is the generation observed before the caller classified ADDRESS.
 * Storing that value (rather than the current one) keeps an answer that
 * raced with a reset from becoming visible in the new generation.
 */
static void g2m_caller_cache_put(uintptr_t address, int answer, uint64_t epoch)
{
	struct g2m_caller_cache_entry *e = g2m_caller_cache_slot(address);
	unsigned v = __atomic_load_n(&e->version, __ATOMIC_RELAXED);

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

/* ---- public entry points --------------------------------------------- */

G2M_EXPORT int g2m_caller_is_glibc(const void *return_address)
{
	uintptr_t address = (uintptr_t)return_address;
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
	if (!g2m_mapping_for(address, &base, &end))
		return G2M_CALLER_UNKNOWN;
	answer = g2m_object_is_glibc(base, end);
	if (answer != G2M_CALLER_UNKNOWN)
		g2m_caller_cache_put(address, answer, epoch);
	return answer;
}

G2M_EXPORT void g2m_caller_class_reset(void)
{
	__atomic_add_fetch(&g2m_caller_cache_epoch, 1, __ATOMIC_ACQ_REL);
}
