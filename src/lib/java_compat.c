/*
 * libgcc CPU-model bridge for glibc-linked Java.
 *
 * Debian's libgcc_s.so.1 defines __cpu_indicator_init and __cpu_model with a
 * non-default symbol version (@GCC_4.8.0).  glibc's loader matches such a
 * reference by version, but musl's symbol lookup rejects every definition
 * whose .gnu.version entry has the hidden bit set (ldso/dynlink.c:
 * "dso->versym[i] >= 0" in sysv_lookup/gnu_lookup).  A relocation inside
 * libgcc_s against its own __cpu_indicator_init therefore fails with
 * "symbol not found", and the JVM launcher reports a dl failure while
 * loading libjvm.so.
 *
 * The shim exports unversioned definitions of both names so those
 * relocations resolve.  __cpu_indicator_init forwards to the implementation
 * the loaded libgcc provides when there is one: libgcc's own feature tables
 * stay authoritative, including the bits past __cpu_features[0], which live
 * in libgcc's hidden __cpu_features2.  With no libgcc implementation loaded
 * it records only the features the x86-64 baseline guarantees, which is a
 * safe subset.
 *
 * This is a compatibility bridge, not a reimplementation of libgcc.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <cpuid.h>
#include <elf.h>
#include <link.h>
#include <stdint.h>
#include <string.h>

/*
 * libgcc's public CPU model (gcc/common/config/i386/cpuinfo.h).  It is part
 * of the libgcc ABI: __cpu_model is 16 bytes on x86-64.
 */
struct g2m_processor_model {
	unsigned int vendor;
	unsigned int type;
	unsigned int subtype;
	unsigned int features[1];
};

G2M_EXPORT struct g2m_processor_model __cpu_model;

int __cpu_indicator_init(void);

/* Real libgcc implementation and its own model, found once on demand. */
static int (*g2m_libgcc_init)(void);
static struct g2m_processor_model *g2m_libgcc_model;

/* GCC's enum processor_vendor values (gcc/common/config/i386/i386-cpuinfo.h). */
enum {
	G2M_VENDOR_INTEL = 1,
	G2M_VENDOR_AMD,
	G2M_VENDOR_ZHAOXIN,
	G2M_VENDOR_HYGON,
	G2M_VENDOR_OTHER,
	G2M_VENDOR_CENTAUR,
	G2M_VENDOR_CYRIX,
	G2M_VENDOR_NSC
};

/*
 * Number of entries in the dynamic symbol table.  DT_HASH stores it directly;
 * with only DT_GNU_HASH it is the end of the longest bucket chain.
 */
static size_t g2m_dynsym_count(const uint32_t *hash, const uint32_t *gnu_hash)
{
	size_t count;
	uint32_t nbuckets, symoffset, bloom_size, i;
	const uint32_t *buckets, *chain;

	if (hash) return hash[1]; /* nchain */
	if (!gnu_hash) return 0;

	nbuckets = gnu_hash[0];
	symoffset = gnu_hash[1];
	bloom_size = gnu_hash[2];
	buckets = gnu_hash + 4 + (size_t)bloom_size * (sizeof(size_t) / 4);
	chain = buckets + nbuckets;
	count = symoffset;
	for (i = 0; i < nbuckets; i++) {
		uint32_t sym = buckets[i];
		if (!sym) continue;
		while (!(chain[sym - symoffset] & 1)) sym++;
		if ((size_t)sym + 1 > count) count = (size_t)sym + 1;
	}
	return count;
}

/*
 * Look for a real __cpu_indicator_init/__cpu_model pair in one loaded object.
 * The shim's own definitions are skipped by address.  Only the dynamic symbol
 * table is read, so a DSO that keeps the pair local is not a candidate (its
 * own relocations bind within itself and need no bridge).
 */
static int g2m_cpu_scan_object(struct dl_phdr_info *info, size_t size, void *data)
{
	const ElfW(Dyn) *dyn = 0, *d;
	const ElfW(Sym) *symtab = 0;
	const char *strtab = 0;
	const uint32_t *hash = 0, *gnu_hash = 0;
	size_t syment = sizeof(ElfW(Sym)), count, i;
	int (*init)(void) = 0;
	struct g2m_processor_model *model = 0;

	(void)size;
	(void)data;
	for (i = 0; i < info->dlpi_phnum; i++)
		if (info->dlpi_phdr[i].p_type == PT_DYNAMIC)
			dyn = (const ElfW(Dyn) *)(info->dlpi_addr +
						 info->dlpi_phdr[i].p_vaddr);
	if (!dyn) return 0;

	for (d = dyn; d->d_tag != DT_NULL; d++) {
		switch (d->d_tag) {
		case DT_SYMTAB:
			symtab = (const void *)(info->dlpi_addr + d->d_un.d_ptr);
			break;
		case DT_STRTAB:
			strtab = (const void *)(info->dlpi_addr + d->d_un.d_ptr);
			break;
		case DT_SYMENT:
			syment = d->d_un.d_val;
			break;
		case DT_HASH:
			hash = (const void *)(info->dlpi_addr + d->d_un.d_ptr);
			break;
		case DT_GNU_HASH:
			gnu_hash = (const void *)(info->dlpi_addr + d->d_un.d_ptr);
			break;
		}
	}
	if (!symtab || !strtab || syment != sizeof(ElfW(Sym))) return 0;

	count = g2m_dynsym_count(hash, gnu_hash);
	for (i = 0; i < count; i++) {
		const ElfW(Sym) *sym = &symtab[i];
		const char *name;

		if (sym->st_shndx == SHN_UNDEF || !sym->st_value) continue;
		name = strtab + sym->st_name;
		if (!strcmp(name, "__cpu_indicator_init")) {
			int (*fn)(void) =
				(void *)(info->dlpi_addr + sym->st_value);
			if (fn != __cpu_indicator_init) init = fn;
		} else if (!strcmp(name, "__cpu_model")) {
			struct g2m_processor_model *m =
				(void *)(info->dlpi_addr + sym->st_value);
			if (m != &__cpu_model) model = m;
		}
	}
	if (!init || !model) return 0;

	g2m_libgcc_init = init;
	g2m_libgcc_model = model;
	return 1;
}

/*
 * Fallback when no libgcc CPU detection is loaded: classify the vendor and
 * record what every x86-64 CPU has.  Feature indices are GCC's append-only
 * enum processor_features: 0 CMOV, 1 MMX, 3 SSE, 4 SSE2.
 */
static void g2m_baseline_model(void)
{
	unsigned int eax, ebx, ecx, edx;
	char id[13];

	if (!__get_cpuid(0, &eax, &ebx, &ecx, &edx)) return;
	memcpy(id, &ebx, 4);
	memcpy(id + 4, &edx, 4);
	memcpy(id + 8, &ecx, 4);
	id[12] = 0;

	if (!strcmp(id, "GenuineIntel"))
		__cpu_model.vendor = G2M_VENDOR_INTEL;
	else if (!strcmp(id, "AuthenticAMD"))
		__cpu_model.vendor = G2M_VENDOR_AMD;
	else if (!strcmp(id, "HygonGenuine"))
		__cpu_model.vendor = G2M_VENDOR_HYGON;
	else if (!strcmp(id, "CentaurHauls") || !strcmp(id, "  Shanghai  "))
		__cpu_model.vendor = G2M_VENDOR_ZHAOXIN;
	else if (!strcmp(id, "CyrixInstead"))
		__cpu_model.vendor = G2M_VENDOR_CYRIX;
	else
		__cpu_model.vendor = G2M_VENDOR_OTHER;

	__cpu_model.features[0] |= (1u << 0)   /* CMOV */
				 | (1u << 1)   /* MMX */
				 | (1u << 3)   /* SSE */
				 | (1u << 4);  /* SSE2 */
}

/*
 * libgcc calls this from its own init array, so it is also the point where a
 * real libgcc is known to be mapped.  No constructor is used deliberately:
 * running before libgcc is loaded would make its initializer's
 * "__cpu_vendor is already set" guard skip the full detection.
 *
 * musl's i386 do_init_fini calls init-array constructors with the stack only
 * 4-byte aligned, but the x86 psABI lets GCC assume 16.  The 16-byte
 * __cpu_model copies below then use movaps/movdqa on a misaligned stack and
 * take #GP, so dlopen of e.g. libgallium (which pulls in libgcc_s) crashes
 * here.  Realign the stack on entry; this is harmless on x86-64.
 */
G2M_EXPORT __attribute__((force_align_arg_pointer))
int __cpu_indicator_init(void)
{
	if (!g2m_libgcc_init)
		dl_iterate_phdr(g2m_cpu_scan_object, 0);

	if (g2m_libgcc_init) {
		struct g2m_processor_model saved = __cpu_model;

		/* Clear an earlier fallback value so libgcc's guard cannot
		 * suppress its own detection. */
		if (__cpu_model.vendor)
			memset(&__cpu_model, 0, sizeof __cpu_model);
		g2m_libgcc_init();
		if (g2m_libgcc_model && g2m_libgcc_model->vendor)
			/* libgcc bound its symbols locally: take its result. */
			__cpu_model = *g2m_libgcc_model;
		else if (!__cpu_model.vendor)
			/* Nothing was detected; keep what we had. */
			__cpu_model = saved;
		return 0;
	}

	if (!__cpu_model.vendor)
		g2m_baseline_model();
	return 0;
}
