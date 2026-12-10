/*
 * sysconf() cache-geometry compatibility.
 *
 * musl implements the POSIX sysconf() names but none of glibc's
 * _SC_LEVEL* cache-geometry names, so a glibc-built program asking for
 * (for example) _SC_LEVEL1_DCACHE_SIZE gets -1/EINVAL instead of the real
 * value.  This file interposes sysconf():
 *
 *   - names outside the cache-geometry block are forwarded unchanged to
 *     musl's sysconf(), resolved once with dlsym(RTLD_NEXT) and cached in
 *     an atomic pointer;
 *   - the glibc cache names are answered from CPUID deterministic-cache
 *     leaves (Intel leaf 4, AMD/Hygon leaf 0x8000001D).  When those are
 *     missing, AMD's legacy 0x80000005/0x80000006 leaves or a one-time
 *     best-effort read of /sys/devices/system/cpu/cpu0/cache/index* are
 *     used.  /sys is never required;
 *   - if the hardware reports conflicting geometry for one cache (for
 *     example a hybrid CPU whose P-cores and E-cores have different L2
 *     sizes), the affected names return -1 instead of a made-up value.
 *
 * glibc's cache names are the contiguous enum block starting at
 * _SC_LEVEL1_ICACHE_SIZE == 185 (glibc 2.41 bits/confname.h; glibc keeps
 * enum values stable for the ABI).  musl leaves 185..234 undefined, so
 * intercepting them cannot shadow a musl name.
 *
 * Results are cached for the life of the process: plain data is published
 * by an atomic release store and read after an acquire load, and the
 * one-time probes run under atomic_flag spin locks.  Cache-name queries
 * never change errno; unavailable values return -1 like glibc.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * glibc's cache enum.  The shim is built against musl headers, which do not
 * define these names, so the ABI numbers are spelled out.  The block is
 * size/assoc/linesize for L1-I, L1-D, L2, L3 and L4, in that order.
 */
enum {
	G2M_SC_LEVEL1_ICACHE_SIZE = 185,
	G2M_SC_LEVEL1_ICACHE_ASSOC,
	G2M_SC_LEVEL1_ICACHE_LINESIZE,
	G2M_SC_LEVEL1_DCACHE_SIZE,
	G2M_SC_LEVEL1_DCACHE_ASSOC,
	G2M_SC_LEVEL1_DCACHE_LINESIZE,
	G2M_SC_LEVEL2_CACHE_SIZE,
	G2M_SC_LEVEL2_CACHE_ASSOC,
	G2M_SC_LEVEL2_CACHE_LINESIZE,
	G2M_SC_LEVEL3_CACHE_SIZE,
	G2M_SC_LEVEL3_CACHE_ASSOC,
	G2M_SC_LEVEL3_CACHE_LINESIZE,
	G2M_SC_LEVEL4_CACHE_SIZE,
	G2M_SC_LEVEL4_CACHE_ASSOC,
	G2M_SC_LEVEL4_CACHE_LINESIZE
};

_Static_assert(G2M_SC_LEVEL4_CACHE_LINESIZE == 199,
	       "glibc _SC_LEVEL* ABI block changed");

enum {
	G2M_CACHE_L1I,
	G2M_CACHE_L1D,
	G2M_CACHE_L2,
	G2M_CACHE_L3,
	G2M_CACHE_L4,
	G2M_CACHE_SLOTS
};

enum {
	G2M_FIELD_SIZE,
	G2M_FIELD_ASSOC,
	G2M_FIELD_LINESIZE,
	G2M_FIELDS
};

/* state: 0 = nothing reported, 1 = consistent, 2 = conflicting reports */
struct g2m_cache_entry {
	unsigned long value[G2M_FIELDS];
	unsigned char state;
};

static struct g2m_cache_entry g2m_caches[G2M_CACHE_SLOTS];
static atomic_int g2m_cache_ready;
static atomic_flag g2m_cache_lock = ATOMIC_FLAG_INIT;

static void *g2m_sysconf_sym;

/* ---- real musl entry point ------------------------------------------ */

static long g2m_real_sysconf(int name)
{
	union {
		void *obj;
		long (*fn)(int);
	} u;

	u.obj = __atomic_load_n(&g2m_sysconf_sym, __ATOMIC_ACQUIRE);
	if (!u.obj) {
		u.obj = dlsym(RTLD_NEXT, "sysconf");
		if (u.obj)
			__atomic_store_n(&g2m_sysconf_sym, u.obj,
					 __ATOMIC_RELEASE);
	}
	if (!u.obj) {
		errno = ENOSYS;
		return -1;
	}
	return u.fn(name);
}

/* ---- CPUID ---------------------------------------------------------- */

struct g2m_cpuid {
	unsigned int a, b, c, d;
};

static void g2m_cpuid(unsigned int leaf, unsigned int subleaf,
		      struct g2m_cpuid *r)
{
	__asm__ __volatile__("cpuid"
			     : "=a"(r->a), "=b"(r->b),
			       "=c"(r->c), "=d"(r->d)
			     : "a"(leaf), "c"(subleaf));
}

static void g2m_cpu_relax(void)
{
	__asm__ __volatile__("pause");
}

static void g2m_vendor(char vendor[13])
{
	struct g2m_cpuid r;

	g2m_cpuid(0, 0, &r);
	memcpy(vendor, &r.b, 4);
	memcpy(vendor + 4, &r.d, 4);
	memcpy(vendor + 8, &r.c, 4);
	vendor[12] = 0;
}

/* ---- cache table ---------------------------------------------------- */

static void g2m_mark_inconsistent(int slot)
{
	g2m_caches[slot].state = 2;
}

/*
 * Merge one report into the table.  Zero fields mean "not reported" and
 * are ignored; two different non-zero values for the same field make the
 * whole entry unusable rather than picking one of them.
 */
static void g2m_record(int slot, unsigned long size, unsigned long assoc,
		       unsigned long linesize)
{
	struct g2m_cache_entry *e = &g2m_caches[slot];
	unsigned long report[G2M_FIELDS];
	int i;

	report[G2M_FIELD_SIZE] = size;
	report[G2M_FIELD_ASSOC] = assoc;
	report[G2M_FIELD_LINESIZE] = linesize;

	if (e->state == 2)
		return;
	for (i = 0; i < G2M_FIELDS; i++) {
		if (!report[i])
			continue;
		if (!e->value[i])
			e->value[i] = report[i];
		else if (e->value[i] != report[i])
			e->state = 2;
	}
	if (e->state == 0)
		e->state = 1;
}

static int g2m_slot_for(unsigned int level, unsigned int type)
{
	if (level == 1) {
		if (type == 1)
			return G2M_CACHE_L1D;
		if (type == 2)
			return G2M_CACHE_L1I;
		if (type == 3)
			return -2; /* unified L1: describes both */
		return -1;
	}
	if (level >= 2 && level <= 4 && type == 3)
		return G2M_CACHE_L2 + (int)(level - 2);
	return -1;
}

static void g2m_record_level(unsigned int level, unsigned int type,
			     unsigned long size, unsigned long assoc,
			     unsigned long linesize)
{
	int slot = g2m_slot_for(level, type);

	if (slot == -2) {
		g2m_record(G2M_CACHE_L1I, size, assoc, linesize);
		g2m_record(G2M_CACHE_L1D, size, assoc, linesize);
	} else if (slot >= 0) {
		g2m_record(slot, size, assoc, linesize);
	} else if (level >= 2 && level <= 4) {
		/* A split L2/L3/L4 has no single glibc answer. */
		g2m_mark_inconsistent(G2M_CACHE_L2 + (int)(level - 2));
	}
}

static void g2m_mark_level(unsigned int level, unsigned int type)
{
	int slot = g2m_slot_for(level, type);

	if (slot == -2) {
		g2m_mark_inconsistent(G2M_CACHE_L1I);
		g2m_mark_inconsistent(G2M_CACHE_L1D);
	} else if (slot >= 0) {
		g2m_mark_inconsistent(slot);
	} else if (level >= 2 && level <= 4) {
		g2m_mark_inconsistent(G2M_CACHE_L2 + (int)(level - 2));
	}
}

static int g2m_geometry_valid(unsigned long linesize, unsigned long parts,
			     unsigned long ways, unsigned long sets,
			     unsigned long *size)
{
	unsigned long s;

	if (linesize < 16 || linesize > 4096 ||
	    (linesize & (linesize - 1)) != 0)
		return 0;
	if (!parts || !ways || !sets)
		return 0;
	if (__builtin_mul_overflow(ways, parts, &s) ||
	    __builtin_mul_overflow(s, linesize, &s) ||
	    __builtin_mul_overflow(s, sets, &s))
		return 0;
	if (!s)
		return 0;
	*size = s;
	return 1;
}

/*
 * Walk a deterministic-cache leaf.  Intel leaf 4 and AMD leaf 0x8000001D
 * share the same register layout:
 *   EAX[4:0] type, EAX[7:5] level
 *   EBX[11:0] linesize - 1, EBX[21:12] partitions - 1, EBX[31:22] ways - 1
 *   ECX sets - 1
 * Returns non-zero when the leaf is implemented (any non-null subleaf).
 */
static int g2m_probe_deterministic(unsigned int leaf)
{
	struct g2m_cpuid r;
	unsigned int sub;
	int implemented = 0;

	for (sub = 0; sub < 64; sub++) {
		unsigned int level, type;
		unsigned long linesize, parts, ways, sets, size;

		g2m_cpuid(leaf, sub, &r);
		type = r.a & 0x1f;
		if (!type)
			break;
		implemented = 1;
		level = (r.a >> 5) & 0x7;
		if (level < 1 || level > 4)
			continue;
		linesize = (unsigned long)(r.b & 0xfff) + 1;
		parts = (unsigned long)((r.b >> 12) & 0x3ff) + 1;
		ways = (unsigned long)((r.b >> 22) & 0x3ff) + 1;
		sets = (unsigned long)r.c + 1;
		if (!g2m_geometry_valid(linesize, parts, ways, sets, &size)) {
			g2m_mark_level(level, type);
			continue;
		}
		g2m_record_level(level, type, size, ways, linesize);
	}
	return implemented;
}

/* AMD's legacy associativity encoding used by 0x80000005/0x80000006. */
static unsigned long g2m_amd_assoc(unsigned int code, unsigned long size,
				   unsigned long linesize)
{
	switch (code) {
	case 0:
	case 1:
	case 2:
	case 4:
		return code;
	case 6:
		return 8;
	case 8:
		return 16;
	case 10:
		return 32;
	case 11:
		return 48;
	case 12:
		return 64;
	case 13:
		return 96;
	case 14:
		return 128;
	case 15:
		/* Fully associative. */
		return linesize ? size / linesize : 0;
	default:
		return 0;
	}
}

/*
 * Pre-Bulldozer AMD leaves, also the fail-safe when a hypervisor zeroes
 * 0x8000001D: 0x80000005 has L1D in ECX and L1I in EDX (KB, assoc, line),
 * 0x80000006 has L2 in ECX and L3 in EDX.
 */
static void g2m_probe_amd_legacy(unsigned int maxext)
{
	struct g2m_cpuid r;

	if (maxext >= 0x80000005) {
		unsigned long size, assoc, linesize;

		g2m_cpuid(0x80000005, 0, &r);
		size = (unsigned long)((r.c >> 24) & 0xff) * 1024;
		assoc = (r.c >> 16) & 0xff;
		linesize = r.c & 0xff;
		if (size && linesize) {
			if (assoc == 0xff)
				assoc = size / linesize;
			g2m_record(G2M_CACHE_L1D, size, assoc, linesize);
		}
		size = (unsigned long)((r.d >> 24) & 0xff) * 1024;
		assoc = (r.d >> 16) & 0xff;
		linesize = r.d & 0xff;
		if (size && linesize) {
			if (assoc == 0xff)
				assoc = size / linesize;
			g2m_record(G2M_CACHE_L1I, size, assoc, linesize);
		}
	}

	if (maxext >= 0x80000006) {
		unsigned long size, assoc, linesize;

		g2m_cpuid(0x80000006, 0, &r);
		size = (unsigned long)((r.c >> 16) & 0xffff) * 1024;
		linesize = r.c & 0xff;
		assoc = g2m_amd_assoc((r.c >> 12) & 0xf, size, linesize);
		if (size && linesize)
			g2m_record(G2M_CACHE_L2, size, assoc, linesize);
		size = (unsigned long)((r.d >> 18) & 0x3fff) * 512 * 1024;
		linesize = r.d & 0xff;
		assoc = g2m_amd_assoc((r.d >> 12) & 0xf, size, linesize);
		if (size && linesize)
			g2m_record(G2M_CACHE_L3, size, assoc, linesize);
	}
}

/* ---- /sys fallback -------------------------------------------------- */

/*
 * Test hook: G2M_SYSFS_CACHE_DIR overrides cpu0's cache directory and
 * forces the /sys probe, so the glibc-linked test can drive the reader
 * without depending on the host CPU's CPUID leaves.
 */
static const char *g2m_sysfs_root(void)
{
	const char *root = getenv("G2M_SYSFS_CACHE_DIR");

	return root != NULL && *root != '\0' ? root :
		"/sys/devices/system/cpu/cpu0/cache";
}

static int g2m_sysfs_open(unsigned int index, const char *file)
{
	char path[1024];

	if (snprintf(path, sizeof path, "%s/index%u/%s",
		     g2m_sysfs_root(), index, file) >= (int)sizeof path)
		return -1;
	return open(path, O_RDONLY | O_CLOEXEC);
}

static int g2m_sysfs_read(unsigned int index, const char *file,
			 char *buf, size_t cap)
{
	ssize_t n;
	int fd, saved;

	if (cap == 0)
		return -1;
	fd = g2m_sysfs_open(index, file);
	if (fd < 0)
		return -1;
	do
		n = read(fd, buf, cap - 1);
	while (n < 0 && errno == EINTR);
	saved = errno;
	close(fd);
	errno = saved;
	if (n < 0)
		return -1;
	if (n == 0) {
		/* Empty file: an empty value; callers fall back on 0. */
		buf[0] = 0;
		return 0;
	}
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
			 buf[n - 1] == ' ' || buf[n - 1] == '\t'))
		n--;
	buf[n] = 0;
	return 0;
}

static unsigned long g2m_parse_ul(const char *s)
{
	unsigned long v = 0;

	while (*s >= '0' && *s <= '9')
		v = v * 10 + (unsigned long)(*s++ - '0');
	return v;
}

static unsigned long g2m_parse_size(const char *s)
{
	unsigned long v = 0;

	while (*s >= '0' && *s <= '9')
		v = v * 10 + (unsigned long)(*s++ - '0');
	if (*s == 'K' || *s == 'k')
		v <<= 10;
	else if (*s == 'M' || *s == 'm')
		v <<= 20;
	else if (*s == 'G' || *s == 'g')
		v <<= 30;
	return v;
}

static int g2m_sysfs_type(unsigned int index)
{
	char buf[32];

	if (g2m_sysfs_read(index, "type", buf, sizeof buf) < 0)
		return 0;
	if (!strcmp(buf, "Data"))
		return 1;
	if (!strcmp(buf, "Instruction"))
		return 2;
	if (!strcmp(buf, "Unified"))
		return 3;
	return 0;
}

/*
 * Best-effort geometry from cpu0's cache directories.  Only reached when
 * CPUID has no deterministic cache leaf at all, so it cannot override the
 * CPU we are actually running on.
 */
static void g2m_probe_sysfs(void)
{
	unsigned int index;

	for (index = 0; index < 16; index++) {
		char buf[128];
		unsigned long level, size, linesize, assoc;
		int type, fd;

		fd = g2m_sysfs_open(index, "level");
		if (fd < 0)
			break;
		close(fd);
		if (g2m_sysfs_read(index, "level", buf, sizeof buf) < 0)
			continue;
		level = g2m_parse_ul(buf);
		if (level < 1 || level > 4)
			continue;
		type = g2m_sysfs_type(index);
		if (!type)
			continue;
		size = linesize = assoc = 0;
		if (g2m_sysfs_read(index, "size", buf, sizeof buf) == 0)
			size = g2m_parse_size(buf);
		if (!size)
			continue;
		if (g2m_sysfs_read(index, "coherency_line_size", buf,
				   sizeof buf) == 0)
			linesize = g2m_parse_ul(buf);
		if (g2m_sysfs_read(index, "ways_of_associativity", buf,
				   sizeof buf) == 0)
			assoc = g2m_parse_ul(buf);
		g2m_record_level((unsigned int)level, (unsigned int)type,
				 size, assoc, linesize);
	}
}

/* ---- one-time probes ------------------------------------------------ */

static void g2m_probe(void)
{
	struct g2m_cpuid r;
	char vendor[13];
	unsigned int maxbasic, maxext;
	int got = 0;
	const char *sysfs = getenv("G2M_SYSFS_CACHE_DIR");

	/* Test hook: the overridden tree is the only source. */
	if (sysfs != NULL && *sysfs != '\0') {
		g2m_probe_sysfs();
		return;
	}

	g2m_cpuid(0, 0, &r);
	maxbasic = r.a;
	g2m_cpuid(0x80000000, 0, &r);
	maxext = r.a;
	g2m_vendor(vendor);

	if (!strcmp(vendor, "AuthenticAMD") ||
	    !strcmp(vendor, "HygonGenuine")) {
		if (maxext >= 0x8000001d)
			got = g2m_probe_deterministic(0x8000001d);
		if (!got && maxext >= 0x80000005)
			g2m_probe_amd_legacy(maxext);
	} else if (!strcmp(vendor, "GenuineIntel")) {
		if (maxbasic >= 4)
			got = g2m_probe_deterministic(4);
	} else {
		if (maxbasic >= 4)
			got = g2m_probe_deterministic(4);
		if (!got && maxext >= 0x8000001d)
			got = g2m_probe_deterministic(0x8000001d);
		if (!got && maxext >= 0x80000005)
			g2m_probe_amd_legacy(maxext);
	}

	if (!got)
		g2m_probe_sysfs();
}

static void g2m_cache_init(void)
{
	if (atomic_load_explicit(&g2m_cache_ready, memory_order_acquire))
		return;
	while (atomic_flag_test_and_set_explicit(&g2m_cache_lock,
						memory_order_acquire))
		g2m_cpu_relax();
	if (!atomic_load_explicit(&g2m_cache_ready, memory_order_relaxed)) {
		g2m_probe();
		atomic_store_explicit(&g2m_cache_ready, 1,
				      memory_order_release);
	}
	atomic_flag_clear_explicit(&g2m_cache_lock, memory_order_release);
}

/* ---- name mapping and query ---------------------------------------- */

static int g2m_cache_name(int name, int *slot, int *field)
{
	int index;

	index = name - G2M_SC_LEVEL1_ICACHE_SIZE;
	if (index < 0 ||
	    index > G2M_SC_LEVEL4_CACHE_LINESIZE - G2M_SC_LEVEL1_ICACHE_SIZE)
		return 0;
	*slot = index / 3;
	*field = index % 3;
	return 1;
}

static long g2m_cache_query(int slot, int field)
{
	struct g2m_cache_entry *e = &g2m_caches[slot];
	unsigned long value;

	g2m_cache_init();
	if (e->state != 1)
		return -1;
	value = e->value[field];
	return value ? (long)value : -1;
}

G2M_EXPORT long sysconf(int name)
{
	int slot, field, saved;

	if (!g2m_cache_name(name, &slot, &field))
		return g2m_real_sysconf(name);
	saved = errno;
	{
		long value = g2m_cache_query(slot, field);

		errno = saved;
		return value;
	}
}
