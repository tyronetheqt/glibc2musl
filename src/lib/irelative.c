/*
 * IRELATIVE and IFUNC compatibility for glibc DSOs loaded through musl.
 *
 * musl's do_relocs() has no case for R_X86_64_IRELATIVE / R_386_IRELATIVE
 * and its find_sym() rejects STT_GNU_IFUNC symbols, so a glibc DSO that
 * contains either aborts dlopen().  glibc DSOs get them from local IFUNC
 * address initializers (GOT slots, pointer constants, .data.rel.ro) and
 * from a DT_NEEDED on ld-linux, whose own image has an IRELATIVE.
 *
 * The running musl is not patched.  Instead dlopen() is interposed: a
 * private copy of the DSO (and of every dependency that needs it) is
 * rewritten in memory and handed to musl through an anonymous memfd.
 * Everything new is appended after the original bytes, so every existing
 * offset, symbol, hash table and section stays valid:
 *
 *   [ original ELF ][ pad ][ RX trampolines ][ pad ]
 *   [ RW cells | rebuilt relocation tables | dynamic | strtab | phdrs ]
 *
 * Two PT_LOAD entries are appended (the RX one only when trampolines are
 * needed), e_phoff/e_phnum are updated, and PT_DYNAMIC/PT_PHDR are moved
 * into the new data segment.  musl only records dso->phdr for
 * dl_iterate_phdr() when e_phoff lies inside a load segment, so the new
 * program header table is placed there on purpose.
 *
 * Each IRELATIVE entry becomes an R_*_RELATIVE entry pointing at a
 * generated trampoline, and one RELATIVE entry is appended that fills the
 * trampoline's resolver cell.  The trampoline resolves once, lazily, with
 * an atomic state machine and an RW target cell, so a slot inside
 * PT_GNU_RELRO is never written after the loader made it read-only.
 *
 * IFUNC symbols are handled by rewriting the private copy of the dynamic
 * symbol table in place: STT_GNU_IFUNC becomes STT_FUNC and st_value is
 * replaced with a trampoline that calls the original resolver (embedded as
 * a PC-relative call, so no relocation is needed to find it) and jumps to
 * its result.  musl's find_sym() then accepts the symbol.  dlsym() and
 * dladdr() report the trampoline address, not the resolved implementation.
 *
 * Semantics and limits (all deliberate):
 *
 *  - Resolvers run on the first call through a slot, not during dlopen.
 *    glibc runs them eagerly while relocating.  Resolver side effects
 *    (counters, dlsym) therefore happen later, an IFUNC that is never
 *    called never resolves, and a resolver may use facilities that are
 *    illegal during relocation.  One resolver invocation per slot is
 *    guaranteed; concurrent first callers wait for the winner.
 *  - A resolver that re-enters its own slot is detected through the
 *    thread pointer and calls the resolver directly instead of
 *    deadlocking (its result is used, the outer resolution still wins).
 *  - x86-64 saves the integer argument registers and xmm0..7.  YMM/ZMM
 *    upper halves, opmask registers and x87 state are not preserved; the
 *    trampoline has no unwind information either.
 *  - Only paths containing '/' are considered.  Bare sonames still go
 *    through musl's search path unchanged.
 *  - Each rewritten object keeps one memfd (one file descriptor) open for
 *    the life of the process: musl never unmaps a DSO, so the name must
 *    stay valid for a later dlopen() or RTLD_NOLOAD.  A process that
 *    dlopens thousands of distinct glibc DSOs can exhaust RLIMIT_NOFILE.
 *  - A DSO is rewritten only when its closure actually contains an
 *    IRELATIVE relocation or a defined IFUNC symbol.  Everything else is
 *    passed through untouched (after a per-path negative cache entry).
 *    G2M_IRELATIVE=0 disables the whole feature.
 *  - The rewritten image is normally reached as /proc/self/fd/N.  When
 *    /proc is unavailable (or memfd_create() is not supported) the image
 *    is written to an unlinked-at-exit temporary file instead; the
 *    fallback is documented in g2m_irel_store().
 *
 * Debug knobs: G2M_IRELATIVE_DEBUG=1 traces preparation on stderr,
 * G2M_IRELATIVE_DUMP=PATH writes every generated image, and
 * G2M_IRELATIVE_NO_PROC=1 forces the temporary-file fallback (the
 * regression test uses it to cover the no-/proc path).
 *
 * Hostile input is expected (AppImage/Steam content), so every offset,
 * size and count is range-checked against its containing PT_LOAD and
 * checked for arithmetic overflow, tables have hard caps, overlapping
 * PT_LOADs must agree on permissions, DT_RELR targets that collide with a
 * rewritten slot are refused, and every unsupported case falls back to
 * musl's own dlopen() error instead of a crash.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"
#include "irelative.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__x86_64__)
# define G2M_IREL_IRELATIVE R_X86_64_IRELATIVE
# define G2M_IREL_RELATIVE R_X86_64_RELATIVE
#elif defined(__i386__)
# define G2M_IREL_IRELATIVE R_386_IRELATIVE
# define G2M_IREL_RELATIVE R_386_RELATIVE
#endif

#if G2M_WORDSIZE == 64
# define G2M_IREL_R_TYPE(i) ELF64_R_TYPE(i)
# define G2M_IREL_R_INFO(s, t) ELF64_R_INFO(s, t)
#else
# define G2M_IREL_R_TYPE(i) ELF32_R_TYPE(i)
# define G2M_IREL_R_INFO(s, t) ELF32_R_INFO(s, t)
#endif

/*
 * Layout constants.  The page size is the x86-64/i386 one; both supported
 * targets use 4096, and every appended segment is page aligned so that
 * p_vaddr == p_offset (mod p_align) for any power-of-two p_align.
 */
#define G2M_IREL_PAGE 4096u
#define G2M_IREL_TRAMP_STRIDE 384u

#if G2M_WORDSIZE == 64
# define G2M_IREL_CELL_SIZE 32u
# define G2M_IREL_CELL_RES 0u
# define G2M_IREL_CELL_TGT 8u
# define G2M_IREL_CELL_STATE 16u
# define G2M_IREL_CELL_OWNER 24u
# define G2M_IREL_MAX_FILE ((size_t)512 << 20)
# define G2M_IREL_MAX_IMAGE ((size_t)768 << 20)
#else
# define G2M_IREL_CELL_SIZE 16u
# define G2M_IREL_CELL_RES 0u
# define G2M_IREL_CELL_TGT 4u
# define G2M_IREL_CELL_STATE 8u
# define G2M_IREL_CELL_OWNER 12u
# define G2M_IREL_MAX_FILE ((size_t)128 << 20)
# define G2M_IREL_MAX_IMAGE ((size_t)256 << 20)
#endif

#define G2M_IREL_MAX_SLOTS 65536u
#define G2M_IREL_MAX_RELOCS (1u << 20)
#define G2M_IREL_MAX_SYMS (1u << 20)
#define G2M_IREL_MAX_PHDR 256
#define G2M_IREL_MAX_DYN 4096
#define G2M_IREL_MAX_NEEDED 256
#define G2M_IREL_MAX_DEPTH 32
#define G2M_IREL_MAX_OBJECTS 1024
#define G2M_IREL_MAX_RANGES 3

static int g2m_irel_debug_enabled(void)
{
	const char *s = secure_getenv("G2M_IRELATIVE_DEBUG");

	return s && *s && strcmp(s, "0") != 0;
}

#define G2M_IREL_DBG(...)						\
	do {								\
		if (g2m_irel_debug_enabled())				\
			fprintf(stderr, "irelative: " __VA_ARGS__);	\
	} while (0)

/* ------------------------------------------------------------------ */
/* checked arithmetic                                                 */
/* ------------------------------------------------------------------ */

static int g2m_irel_add_u64(uint64_t a, uint64_t b, uint64_t *out)
{
	if (a > UINT64_MAX - b)
		return -1;
	*out = a + b;
	return 0;
}

static int g2m_irel_mul_u64(uint64_t a, uint64_t b, uint64_t *out)
{
	if (a != 0 && b > UINT64_MAX / a)
		return -1;
	*out = a * b;
	return 0;
}

/* A is a power of two. */
static int g2m_irel_align_u64(uint64_t v, uint64_t a, uint64_t *out)
{
	if (v > UINT64_MAX - (a - 1))
		return -1;
	*out = (v + a - 1) & ~(a - 1);
	return 0;
}

static int g2m_irel_to_size(uint64_t v, size_t *out)
{
#if G2M_WORDSIZE == 32
	if (v > SIZE_MAX)
		return -1;
#endif
	*out = (size_t)v;
	return 0;
}

/* Narrow a value for a comparison; SIZE_MAX when it does not fit. */
static size_t g2m_irel_clamp_size(uint64_t v)
{
	size_t s;

	if (g2m_irel_to_size(v, &s))
		return SIZE_MAX;
	return s;
}

static int g2m_irel_pow2(uint64_t v)
{
	return v != 0 && (v & (v - 1)) == 0;
}

/* ------------------------------------------------------------------ */
/* file helpers                                                       */
/* ------------------------------------------------------------------ */

static int g2m_irel_read_fd(int fd, unsigned char **out, size_t *out_size,
			   struct stat *st)
{
	unsigned char *buf;
	size_t size, done = 0;

	if (fstat(fd, st) < 0)
		return -1;
	if (!S_ISREG(st->st_mode) || st->st_size <= 0)
		return -1;
	if ((uintmax_t)st->st_size > G2M_IREL_MAX_FILE ||
	    (uintmax_t)st->st_size > SIZE_MAX)
		return -1;
	size = (size_t)st->st_size;
	buf = malloc(size);
	if (!buf)
		return -1;
	while (done < size) {
		ssize_t n = read(fd, buf + done, size - done);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			return -1;
		}
		if (n == 0)
			break;
		done += (size_t)n;
	}
	if (done != size) {
		free(buf);
		errno = EIO;
		return -1;
	}
	*out = buf;
	*out_size = size;
	return 0;
}

static int g2m_irel_write_all(int fd, const unsigned char *buf, size_t len)
{
	size_t done = 0;

	while (done < len) {
		ssize_t n = pwrite(fd, buf + done, len - done, (off_t)done);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0) {
			errno = EIO;
			return -1;
		}
		done += (size_t)n;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* ELF view                                                           */
/* ------------------------------------------------------------------ */

struct g2m_irel_elf {
	unsigned char *data;
	size_t size;
	ElfW(Ehdr) *eh;
	ElfW(Phdr) *ph;
	size_t phnum;
	ElfW(Dyn) *dyn;
	size_t dyn_off;
	size_t dynnum;
};

/*
 * Validate the pieces of the file the rewriter depends on.  Only the load
 * view (Ehdr, Phdr, PT_DYNAMIC) is used; section headers are never read.
 */
static int g2m_irel_elf_parse(struct g2m_irel_elf *v, unsigned char *data,
			     size_t size)
{
	uint64_t phbytes;
	size_t i, nload = 0, ndyn = 0;
	int have_null = 0;

	memset(v, 0, sizeof *v);
	v->data = data;
	v->size = size;
	if (size < sizeof(ElfW(Ehdr)))
		goto bad;
	v->eh = (ElfW(Ehdr) *)data;
	if (memcmp(v->eh->e_ident, ELFMAG, SELFMAG) != 0 ||
	    v->eh->e_ident[EI_CLASS] !=
#if G2M_WORDSIZE == 64
		ELFCLASS64 ||
#else
		ELFCLASS32 ||
#endif
	    v->eh->e_ident[EI_DATA] != ELFDATA2LSB ||
	    v->eh->e_ident[EI_VERSION] != EV_CURRENT ||
	    v->eh->e_version != EV_CURRENT)
		goto bad;
	if (v->eh->e_type != ET_DYN)
		goto bad;
#if defined(__x86_64__)
	if (v->eh->e_machine != EM_X86_64)
		goto bad;
#else
	if (v->eh->e_machine != EM_386)
		goto bad;
#endif
	if (v->eh->e_ehsize != sizeof(ElfW(Ehdr)) ||
	    v->eh->e_phentsize != sizeof(ElfW(Phdr)))
		goto bad;
	if (v->eh->e_phnum == 0 || v->eh->e_phnum > G2M_IREL_MAX_PHDR)
		goto bad;
	if (g2m_irel_mul_u64(v->eh->e_phnum, sizeof(ElfW(Phdr)),
			    &phbytes))
		goto bad;
	if (v->eh->e_phoff > size || phbytes > size - v->eh->e_phoff)
		goto bad;
	if (v->eh->e_phoff % _Alignof(ElfW(Phdr)) != 0)
		goto bad;
	v->ph = (ElfW(Phdr) *)(data + v->eh->e_phoff);
	v->phnum = v->eh->e_phnum;

	for (i = 0; i < v->phnum; i++) {
		const ElfW(Phdr) *p = &v->ph[i];

		if (p->p_type == PT_LOAD) {
			if (p->p_filesz > p->p_memsz)
				goto bad;
			if (p->p_offset > size ||
			    p->p_filesz > size - p->p_offset)
				goto bad;
			if (p->p_vaddr + p->p_memsz < p->p_vaddr)
				goto bad;
			if (p->p_align && !g2m_irel_pow2(p->p_align))
				goto bad;
			nload++;
		} else if (p->p_type == PT_DYNAMIC) {
			if (ndyn++)
				goto bad;
			if (p->p_offset > size ||
			    p->p_filesz > size - p->p_offset)
				goto bad;
			if (p->p_filesz < sizeof(ElfW(Dyn)) ||
			    p->p_filesz % sizeof(ElfW(Dyn)) ||
			    p->p_offset % _Alignof(ElfW(Dyn)))
				goto bad;
			v->dyn = (ElfW(Dyn) *)(data + p->p_offset);
			v->dyn_off = (size_t)p->p_offset;
			v->dynnum = (size_t)(p->p_filesz /
					    sizeof(ElfW(Dyn)));
			if (v->dynnum > G2M_IREL_MAX_DYN)
				goto bad;
		}
	}
	if (!nload || !v->dyn)
		goto bad;
	for (i = 0; i < v->dynnum; i++)
		if (v->dyn[i].d_tag == DT_NULL) {
			have_null = 1;
			break;
		}
	if (!have_null)
		goto bad;
	return 0;
bad:
	errno = ENOEXEC;
	return -1;
}

/*
 * Translate a link-time virtual address range into a file offset.  The
 * whole range must lie inside one PT_LOAD's file-backed part.
 */
static int g2m_irel_vaddr_to_off(const struct g2m_irel_elf *v, uint64_t addr,
				 uint64_t len, size_t *off)
{
	size_t i;

	for (i = 0; i < v->phnum; i++) {
		const ElfW(Phdr) *p = &v->ph[i];
		uint64_t delta, o;

		if (p->p_type != PT_LOAD || addr < p->p_vaddr)
			continue;
		delta = addr - p->p_vaddr;
		if (delta > p->p_filesz || len > p->p_filesz - delta)
			continue;
		o = (uint64_t)p->p_offset + delta;
		if (g2m_irel_to_size(o, off))
			continue;
		return 0;
	}
	errno = ENOEXEC;
	return -1;
}

/*
 * Like g2m_irel_vaddr_to_off() but reports how many file-backed bytes are
 * available from ADDR to the end of its PT_LOAD.  Used to bound string and
 * symbol table walks.
 */
static int g2m_irel_vaddr_avail(const struct g2m_irel_elf *v, uint64_t addr,
			       size_t *off, uint64_t *avail)
{
	size_t i;

	for (i = 0; i < v->phnum; i++) {
		const ElfW(Phdr) *p = &v->ph[i];
		uint64_t delta, o;

		if (p->p_type != PT_LOAD || addr < p->p_vaddr)
			continue;
		delta = addr - p->p_vaddr;
		if (delta > p->p_filesz)
			continue;
		o = (uint64_t)p->p_offset + delta;
		if (g2m_irel_to_size(o, off))
			continue;
		*avail = p->p_filesz - delta;
		return 0;
	}
	errno = ENOEXEC;
	return -1;
}

/*
 * Is [ADDR, ADDR+LEN) inside PT_LOADs that all have WANT permission bits?
 *
 * Overlapping PT_LOADs are mapped in program header order, so the last one
 * covering an address wins at run time.  Requiring every covering segment
 * to grant the permission is conservative: a disagreement means the
 * loader's final protection is not obvious from the headers, and the image
 * is refused instead of writing to (or jumping into) a page that may not
 * allow it.
 */
static int g2m_irel_vaddr_perm(const struct g2m_irel_elf *v, uint64_t addr,
			      uint64_t len, uint32_t want)
{
	size_t i;
	int found = 0;

	for (i = 0; i < v->phnum; i++) {
		const ElfW(Phdr) *p = &v->ph[i];
		uint64_t delta;

		if (p->p_type != PT_LOAD || addr < p->p_vaddr)
			continue;
		delta = addr - p->p_vaddr;
		if (delta > p->p_memsz || len > p->p_memsz - delta)
			continue;
		if (((uint32_t)p->p_flags & want) != want)
			return 0;
		found = 1;
	}
	return found;
}

/*
 * Highest virtual address the rewritten image must stay above.  Besides the
 * PT_LOAD segments this includes PT_GNU_RELRO: musl mprotects the RELRO
 * range (rounded down at both ends) to PROT_READ after relocating, so
 * placing the appended RX trampolines inside it would make them
 * non-executable.
 */
static int g2m_irel_max_vaddr(const struct g2m_irel_elf *v, uint64_t *out)
{
	uint64_t max = 0;
	size_t i;

	for (i = 0; i < v->phnum; i++) {
		const ElfW(Phdr) *p = &v->ph[i];
		uint64_t end;

		if (p->p_type != PT_LOAD && p->p_type != PT_GNU_RELRO)
			continue;
		if (g2m_irel_add_u64(p->p_vaddr, p->p_memsz, &end))
			return -1;
		if (end > max)
			max = end;
	}
	*out = max;
	return 0;
}

/*
 * Dynamic entry -> index in the table, or -1.  musl's decode_vec() keeps
 * the last occurrence of a duplicated tag, so the same one is used here;
 * anything else would let the rewriter and the loader disagree about what a
 * dynamic table says.
 */
static int g2m_irel_dyn_find(const struct g2m_irel_elf *v, int tag)
{
	int found = -1;
	size_t i;

	for (i = 0; i < v->dynnum; i++) {
		if (v->dyn[i].d_tag == DT_NULL)
			break;
		if (v->dyn[i].d_tag == tag)
			found = (int)i;
	}
	return found;
}

/*
 * NUL-terminated string at OFFSET in the dynamic string table, bounded by
 * both DT_STRSZ and the containing load segment.  NULL when malformed.
 */
static const char *g2m_irel_dyn_string(const struct g2m_irel_elf *v,
				       uint64_t offset)
{
	int ti = g2m_irel_dyn_find(v, DT_STRTAB);
	int zi = g2m_irel_dyn_find(v, DT_STRSZ);
	uint64_t strtab, strsz, at, avail64;
	size_t off, avail;
	const void *nul;

	if (ti < 0 || zi < 0)
		return NULL;
	strtab = (uint64_t)v->dyn[ti].d_un.d_ptr;
	strsz = (uint64_t)v->dyn[zi].d_un.d_val;
	if (offset >= strsz || g2m_irel_add_u64(strtab, offset, &at))
		return NULL;
	if (g2m_irel_vaddr_avail(v, at, &off, &avail64))
		return NULL;
	avail = g2m_irel_clamp_size(avail64);
	if ((uint64_t)avail > strsz - offset)
		avail = (size_t)(strsz - offset);
	nul = memchr(v->data + off, 0, avail);
	if (!nul)
		return NULL;
	return (const char *)(v->data + off);
}

/* ------------------------------------------------------------------ */
/* relocation planning                                                */
/* ------------------------------------------------------------------ */

struct g2m_irel_range {
	uint64_t vaddr;
	size_t size;
	int rela;
	int is_plt;
	int tag_ptr, tag_sz;
	size_t nirel;		/* IRELATIVE entries in this range */
	uint64_t new_vaddr;
	size_t new_size;
	size_t data_off;	/* inside the appended data segment */
};

struct g2m_irel_slot {
	uint64_t got;
	uint64_t resolver;
	int rel;		/* came from a REL (implicit addend) range */
};

struct g2m_irel_ifunc {
	size_t sym_index;
	uint64_t resolver;
};

struct g2m_irel_plan {
	struct g2m_irel_range ranges[G2M_IREL_MAX_RANGES];
	int nranges;
	struct g2m_irel_slot *slots;
	size_t nslots, slot_cap;
	struct g2m_irel_ifunc *ifuncs;
	size_t nifuncs, ifunc_cap;
	/* dynamic symbol table (only needed when IFUNC symbols exist) */
	size_t symtab_off;
	size_t nsyms;
};

static void g2m_irel_plan_free(struct g2m_irel_plan *p)
{
	free(p->slots);
	free(p->ifuncs);
	memset(p, 0, sizeof *p);
}

static int g2m_irel_slot_push(struct g2m_irel_plan *p, uint64_t got,
			     uint64_t resolver, int rel)
{
	if (p->nslots == G2M_IREL_MAX_RELOCS) {
		errno = ENOEXEC;
		return -1;
	}
	if (p->nslots == p->slot_cap) {
		size_t cap = p->slot_cap ? p->slot_cap * 2 : 32;
		struct g2m_irel_slot *n;

		if (cap > G2M_IREL_MAX_RELOCS)
			cap = G2M_IREL_MAX_RELOCS;
		n = realloc(p->slots, cap * sizeof *n);
		if (!n)
			return -1;
		p->slots = n;
		p->slot_cap = cap;
	}
	p->slots[p->nslots].got = got;
	p->slots[p->nslots].resolver = resolver;
	p->slots[p->nslots].rel = rel;
	p->nslots++;
	return 0;
}

static int g2m_irel_ifunc_push(struct g2m_irel_plan *p, size_t sym_index,
			       uint64_t resolver)
{
	if (p->nifuncs == G2M_IREL_MAX_SLOTS) {
		errno = ENOEXEC;
		return -1;
	}
	if (p->nifuncs == p->ifunc_cap) {
		size_t cap = p->ifunc_cap ? p->ifunc_cap * 2 : 16;
		struct g2m_irel_ifunc *n;

		if (cap > G2M_IREL_MAX_SLOTS)
			cap = G2M_IREL_MAX_SLOTS;
		n = realloc(p->ifuncs, cap * sizeof *n);
		if (!n)
			return -1;
		p->ifuncs = n;
		p->ifunc_cap = cap;
	}
	p->ifuncs[p->nifuncs].sym_index = sym_index;
	p->ifuncs[p->nifuncs].resolver = resolver;
	p->nifuncs++;
	return 0;
}

static int g2m_irel_slot_cmp(const void *a, const void *b)
{
	const struct g2m_irel_slot *x = a, *y = b;

	if (x->got != y->got)
		return x->got < y->got ? -1 : 1;
	if (x->resolver != y->resolver)
		return x->resolver < y->resolver ? -1 : 1;
	return 0;
}

/*
 * Sort by slot address and collapse duplicates.  The same slot can be
 * named by overlapping relocation ranges (DT_RELA and DT_JMPREL pointing
 * at one table); two entries for one slot must agree on the resolver, or
 * the file is malformed and is refused.  For REL (implicit addend) tables
 * even an identical duplicate is refused: musl adds the load base to the
 * slot for every REL_RELATIVE entry, so applying it twice would corrupt
 * the trampoline pointer and the resolver cell.
 */
static int g2m_irel_dedupe_slots(struct g2m_irel_plan *p)
{
	size_t i, n = 0;

	if (p->nslots > 1)
		qsort(p->slots, p->nslots, sizeof *p->slots,
		      g2m_irel_slot_cmp);
	for (i = 0; i < p->nslots; i++) {
		if (n && p->slots[n - 1].got == p->slots[i].got) {
			if (p->slots[n - 1].resolver != p->slots[i].resolver)
				return -1;
			if (p->slots[n - 1].rel || p->slots[i].rel)
				return -1;
			continue;
		}
		p->slots[n++] = p->slots[i];
	}
	p->nslots = n;
	return 0;
}

/* Binary search in the sorted slot array, -1 when absent. */
static long g2m_irel_slot_find(const struct g2m_irel_plan *p, uint64_t got)
{
	size_t lo = 0, hi = p->nslots;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;

		if (p->slots[mid].got == got)
			return (long)mid;
		if (p->slots[mid].got < got)
			lo = mid + 1;
		else
			hi = mid;
	}
	return -1;
}

/* First slot index whose address is >= ADDR (slots are sorted). */
static size_t g2m_irel_slot_lower(const struct g2m_irel_plan *p, uint64_t addr)
{
	size_t lo = 0, hi = p->nslots;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;

		if (p->slots[mid].got < addr)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/*
 * musl applies DT_RELR after REL/RELA, as `*addr += load_base`.  A RELR
 * target that names a slot we rewrote (or a byte of the appended data
 * segment) would corrupt a trampoline pointer or resolver cell, so such an
 * image is refused.  In a well-formed DSO every RELR target lies inside a
 * PT_LOAD, below CODE_START, and never overlaps an IRELATIVE slot.
 */
static int g2m_irel_relr_check(const struct g2m_irel_elf *v,
			      const struct g2m_irel_plan *p,
			      uint64_t code_start)
{
	int ri = g2m_irel_dyn_find(v, DT_RELR);
	int si = g2m_irel_dyn_find(v, DT_RELRSZ);
	const uint64_t w = sizeof(ElfW(Addr));
	const uint64_t span = 8 * w - 1;
	uint64_t relr, size, next = 0;
	size_t off, n, k;
	int have_next = 0;

	if (ri < 0 || si < 0 || !v->dyn[si].d_un.d_val)
		return 0;
	relr = (uint64_t)v->dyn[ri].d_un.d_ptr;
	size = (uint64_t)v->dyn[si].d_un.d_val;
	if (size % w || g2m_irel_vaddr_to_off(v, relr, size, &off))
		return -1;
	n = (size_t)(size / w);
	if (n > G2M_IREL_MAX_RELOCS)
		return -1;
	for (k = 0; k < n; k++) {
		ElfW(Addr) word;

		memcpy(&word, v->data + off + k * w, (size_t)w);
		if (!(word & 1)) {
			uint64_t at = (uint64_t)word;
			size_t i;

			if (g2m_irel_add_u64(at, w, &next))
				return -1;
			have_next = 1;
			if (at >= code_start || w > code_start - at)
				return -1;
			i = g2m_irel_slot_lower(p, at);
			if (i > 0 && p->slots[i - 1].got + w > at)
				return -1;
			if (i < p->nslots && p->slots[i].got < at + w)
				return -1;
			continue;
		}
		if (!have_next)
			return -1;
		{
			unsigned h = (unsigned)(8 * w - 1 -
				(unsigned)__builtin_clzl((unsigned long)word));

			if (h >= 1) {
				uint64_t last;

				if (g2m_irel_mul_u64((uint64_t)(h - 1), w, &last) ||
				    g2m_irel_add_u64(next, last, &last) ||
				    last >= code_start ||
				    w > code_start - last)
					return -1;
			}
		}
		{
			size_t i = g2m_irel_slot_lower(p, next);
			uint64_t lim;

			if (g2m_irel_add_u64(next, span * w, &lim))
				return -1;
			if (i > 0 && p->slots[i - 1].got + w > next)
				return -1;
			for (; i < p->nslots && p->slots[i].got < lim; i++) {
				uint64_t idx = (p->slots[i].got - next) / w;

				if (idx < span &&
				    ((word >> (idx + 1)) & 1))
					return -1;
				if (idx + 1 < span &&
				    ((word >> (idx + 2)) & 1) &&
				    next + (idx + 1) * w <
				    p->slots[i].got + w)
					return -1;
			}
		}
		if (g2m_irel_add_u64(next, span * w, &next))
			return -1;
	}
	return 0;
}

/*
 * Number of dynamic symbols.  The hash tables are the loader's own source
 * of truth (musl's count_syms uses DT_HASH's nchain or the GNU hash
 * chains), so using them keeps the rewriter's view identical to the
 * loader's.  Without any hash table the string table is used when it
 * follows the symbol table; anything else is refused.
 */
static int g2m_irel_sym_count(const struct g2m_irel_elf *v,
			      uint64_t sym_off, uint64_t sym_avail,
			      size_t *nsyms_out)
{
	int hi = g2m_irel_dyn_find(v, DT_HASH);
	int gi = g2m_irel_dyn_find(v, DT_GNU_HASH);

	if (hi >= 0) {
		size_t hoff;
		uint64_t havail, need;
		uint32_t nbucket, nchain;

		if (g2m_irel_vaddr_avail(v, v->dyn[hi].d_un.d_ptr, &hoff,
					&havail) || havail < 8)
			return -1;
		memcpy(&nbucket, v->data + hoff, 4);
		memcpy(&nchain, v->data + hoff + 4, 4);
		if (g2m_irel_add_u64(nbucket, nchain, &need) ||
		    g2m_irel_mul_u64(need, 4, &need) ||
		    g2m_irel_add_u64(need, 8, &need) || need > havail)
			return -1;
		if (nchain > G2M_IREL_MAX_SYMS)
			return -1;
		*nsyms_out = nchain;
		return 0;
	}
	if (gi >= 0) {
		size_t hoff;
		uint64_t havail, bloombytes, buckets_at, chains_at, steps = 0;
		uint32_t hdr[4];
		size_t max_sym, i;

		if (g2m_irel_vaddr_avail(v, v->dyn[gi].d_un.d_ptr, &hoff,
					&havail) || havail < 16)
			return -1;
		memcpy(hdr, v->data + hoff, 16);
		if (hdr[2] > (1u << 24))
			return -1;
		/* Bound the bucket walk below; a real table has roughly one
		 * bucket per symbol and the symbol count is capped too. */
		if (hdr[0] > G2M_IREL_MAX_SYMS)
			return -1;
		if (g2m_irel_mul_u64(hdr[2], sizeof(ElfW(Addr)),
				    &bloombytes) ||
		    g2m_irel_add_u64(16, bloombytes, &buckets_at) ||
		    g2m_irel_mul_u64(hdr[0], 4, &chains_at) ||
		    g2m_irel_add_u64(buckets_at, chains_at, &chains_at))
			return -1;
		if (chains_at > havail)
			return -1;
		max_sym = hdr[1];
		if (max_sym > G2M_IREL_MAX_SYMS)
			return -1;
		for (i = 0; i < hdr[0]; i++) {
			uint32_t idx;

			memcpy(&idx, v->data + hoff + buckets_at + i * 4, 4);
			if (!idx)
				continue;
			if (idx < hdr[1])
				return -1;
			for (;;) {
				uint32_t ch;
				uint64_t at = chains_at +
					(uint64_t)(idx - hdr[1]) * 4;

				if (++steps > G2M_IREL_MAX_SYMS ||
				    at > havail || havail - at < 4 ||
				    idx > G2M_IREL_MAX_SYMS)
					return -1;
				memcpy(&ch, v->data + hoff + at, 4);
				if (idx + 1 > max_sym)
					max_sym = idx + 1;
				if (ch & 1)
					break;
				idx++;
			}
		}
		*nsyms_out = max_sym;
		return 0;
	}
	{
		int ti = g2m_irel_dyn_find(v, DT_STRTAB);
		size_t soff;
		uint64_t savail;

		if (ti < 0 ||
		    g2m_irel_vaddr_avail(v, v->dyn[ti].d_un.d_ptr, &soff,
					 &savail))
			return -1;
		if (soff <= sym_off ||
		    (soff - sym_off) % sizeof(ElfW(Sym)) != 0)
			return -1;
		*nsyms_out = (soff - (size_t)sym_off) / sizeof(ElfW(Sym));
		if (!*nsyms_out || *nsyms_out > G2M_IREL_MAX_SYMS ||
		    (uint64_t)*nsyms_out * sizeof(ElfW(Sym)) > sym_avail)
			return -1;
		return 0;
	}
}

/*
 * Locate the dynamic symbol table and count its entries.  Returns 1 when
 * there is no symbol table at all, 0 on success and -1 when it exists but
 * cannot be bounded safely (the IFUNC pass is then skipped).
 */
static int g2m_irel_symtab_bounds(const struct g2m_irel_elf *v,
				  size_t *off_out, size_t *nsyms_out)
{
	int si = g2m_irel_dyn_find(v, DT_SYMTAB);
	int ei = g2m_irel_dyn_find(v, DT_SYMENT);
	uint64_t avail, bytes;
	size_t off, nsyms;

	if (si < 0)
		return 1;
	if (ei >= 0 && v->dyn[ei].d_un.d_val != sizeof(ElfW(Sym)))
		return -1;
	if (g2m_irel_vaddr_avail(v, v->dyn[si].d_un.d_ptr, &off, &avail))
		return -1;
	if (g2m_irel_sym_count(v, off, avail, &nsyms))
		return -1;
	if (g2m_irel_mul_u64(nsyms, sizeof(ElfW(Sym)), &bytes) ||
	    bytes > avail)
		return -1;
	*off_out = off;
	*nsyms_out = nsyms;
	return 0;
}

/*
 * Defined STT_GNU_IFUNC symbols.  Imported ones (SHN_UNDEF) are fixed in
 * the DSO that defines them; zero-valued ones are ignored by musl as
 * well.  A defined IFUNC whose resolver is not executable code in this
 * image is refused: generating a trampoline for it would manufacture a
 * jump to arbitrary data.
 */
static int g2m_irel_scan_ifuncs(struct g2m_irel_plan *p,
			       const struct g2m_irel_elf *v)
{
	size_t off, nsyms, i;
	int r = g2m_irel_symtab_bounds(v, &off, &nsyms);

	if (r == 1) {
		G2M_IREL_DBG("no DT_SYMTAB, skipping IFUNC scan\n");
		return 0;
	}
	if (r) {
		G2M_IREL_DBG("symbol table cannot be bounded, skipping IFUNC scan\n");
		return 0;
	}
	for (i = 0; i < nsyms; i++) {
		ElfW(Sym) s;

		memcpy(&s, v->data + off + i * sizeof s, sizeof s);
		if ((s.st_info & 0xf) != STT_GNU_IFUNC)
			continue;
		if (s.st_shndx == SHN_UNDEF || s.st_value == 0)
			continue;
		if (!g2m_irel_vaddr_perm(v, s.st_value, 1, PF_X)) {
			G2M_IREL_DBG("IFUNC symbol %zu has a non-executable resolver\n",
			    i);
			return -1;
		}
		if (g2m_irel_ifunc_push(p, i, s.st_value))
			return -1;
	}
	p->symtab_off = off;
	p->nsyms = nsyms;
	return 0;
}

/*
 * Collect the relocation ranges and everything that needs rewriting.
 * Returns 0 on success; the caller decides whether there is work to do
 * from nslots/nifuncs.
 */
static int g2m_irel_plan_scan(struct g2m_irel_plan *p,
			     const struct g2m_irel_elf *v)
{
	uint64_t seen = 0;
	size_t i, r;

	memset(p, 0, sizeof *p);

#define G2M_IREL_ADD_RANGE(ptr_tag, sz_tag, rela_flag, plt_flag)		\
	do {								\
		int _pi = g2m_irel_dyn_find(v, (ptr_tag));		\
		int _si = g2m_irel_dyn_find(v, (sz_tag));		\
		if (_pi >= 0 && _si >= 0 && v->dyn[_si].d_un.d_val) {	\
			struct g2m_irel_range *_r =			\
				&p->ranges[p->nranges];			\
			uint64_t _sz = v->dyn[_si].d_un.d_val;		\
			_r->vaddr = (uint64_t)v->dyn[_pi].d_un.d_ptr;	\
			if (g2m_irel_to_size(_sz, &_r->size))		\
				goto bad;				\
			_r->rela = (rela_flag);				\
			_r->is_plt = (plt_flag);				\
			_r->tag_ptr = (ptr_tag);				\
			_r->tag_sz = (sz_tag);				\
			p->nranges++;					\
		}							\
	} while (0)

	G2M_IREL_ADD_RANGE(DT_RELA, DT_RELASZ, 1, 0);
	G2M_IREL_ADD_RANGE(DT_REL, DT_RELSZ, 0, 0);
	if (g2m_irel_dyn_find(v, DT_JMPREL) >= 0 &&
	    g2m_irel_dyn_find(v, DT_PLTRELSZ) >= 0 &&
	    v->dyn[g2m_irel_dyn_find(v, DT_PLTRELSZ)].d_un.d_val) {
		int pi = g2m_irel_dyn_find(v, DT_JMPREL);
		int si = g2m_irel_dyn_find(v, DT_PLTRELSZ);
		int ti = g2m_irel_dyn_find(v, DT_PLTREL);
		/*
		 * musl's do_relocs() uses stride 2+(DT_PLTREL==DT_RELA);
		 * a missing DT_PLTREL decodes to (size_t)-1, so it is REL on
		 * every architecture.  A 64-bit default of RELA here would
		 * make us rewrite the table with a different entry size
		 * than the loader uses.
		 */
		int rela = ti >= 0 && v->dyn[ti].d_un.d_val == DT_RELA;
		uint64_t sz = v->dyn[si].d_un.d_val;

		p->ranges[p->nranges].vaddr =
			(uint64_t)v->dyn[pi].d_un.d_ptr;
		if (g2m_irel_to_size(sz, &p->ranges[p->nranges].size))
			goto bad;
		p->ranges[p->nranges].rela = rela;
		p->ranges[p->nranges].is_plt = 1;
		p->ranges[p->nranges].tag_ptr = DT_JMPREL;
		p->ranges[p->nranges].tag_sz = DT_PLTRELSZ;
		p->nranges++;
	}
#undef G2M_IREL_ADD_RANGE

	for (r = 0; r < (size_t)p->nranges; r++) {
		struct g2m_irel_range *rr = &p->ranges[r];
		size_t esz = rr->rela ? sizeof(ElfW(Rela)) :
			sizeof(ElfW(Rel));
		uint64_t nent;
		size_t roff, k;

		if (rr->size % esz)
			goto bad;
		nent = rr->size / esz;
		if (nent > G2M_IREL_MAX_RELOCS - seen)
			goto bad;
		seen += nent;
		if (g2m_irel_vaddr_to_off(v, rr->vaddr, rr->size, &roff))
			goto bad;
		for (k = 0; k < (size_t)nent; k++) {
			uint64_t info, got, resolver;

			if (rr->rela) {
				ElfW(Rela) e;

				memcpy(&e, v->data + roff +
				       k * sizeof e, sizeof e);
				got = e.r_offset;
				info = e.r_info;
				resolver = e.r_addend;
			} else {
				ElfW(Rel) e;

				memcpy(&e, v->data + roff +
				       k * sizeof e, sizeof e);
				got = e.r_offset;
				info = e.r_info;
				resolver = 0;
			}
			if (G2M_IREL_R_TYPE(info) != G2M_IREL_IRELATIVE)
				continue;
			rr->nirel++;
			if (!g2m_irel_vaddr_perm(v, got, sizeof(uintptr_t),
						 PF_W))
				goto bad;
			if (!rr->rela) {
				size_t woff;

				if (g2m_irel_vaddr_to_off(v, got,
							  sizeof(uintptr_t),
							  &woff))
					goto bad;
				memcpy(&resolver, v->data + woff,
				       sizeof(uintptr_t));
			}
			if (!resolver ||
			    !g2m_irel_vaddr_perm(v, resolver, 1, PF_X))
				goto bad;
			if (g2m_irel_slot_push(p, got, resolver, !rr->rela))
				goto bad;
		}
	}
	/*
	 * Overlapping ranges are only safe when both are RELA: RELA entries
	 * are absolute and processing them twice is idempotent, while a REL
	 * entry takes its addend from the slot it writes, so a second pass
	 * would corrupt it.  Overlap with mixed formats is likewise broken.
	 * Reject those instead of handing musl an image that would crash.
	 */
	for (i = 0; i < (size_t)p->nranges; i++) {
		for (r = i + 1; r < (size_t)p->nranges; r++) {
			const struct g2m_irel_range *a = &p->ranges[i];
			const struct g2m_irel_range *b = &p->ranges[r];
			uint64_t ae = a->vaddr + a->size;
			uint64_t be = b->vaddr + b->size;

			if (ae <= b->vaddr || be <= a->vaddr)
				continue;
			if (!a->rela || !b->rela)
				goto bad;
		}
	}
	if (g2m_irel_dedupe_slots(p))
		goto bad;
	if (p->nslots > G2M_IREL_MAX_SLOTS)
		goto bad;
	{
		uint64_t maxv, code_start;

		if (g2m_irel_max_vaddr(v, &maxv) ||
		    g2m_irel_align_u64(maxv, G2M_IREL_PAGE, &code_start) ||
		    g2m_irel_relr_check(v, p, code_start))
			goto bad;
	}
	if (g2m_irel_scan_ifuncs(p, v))
		goto bad;
	if (p->nslots + p->nifuncs > G2M_IREL_MAX_SLOTS)
		goto bad;
	G2M_IREL_DBG("plan: %d ranges, %zu slots, %zu IFUNC symbols\n",
	    p->nranges, p->nslots, p->nifuncs);
	return 0;
bad:
	errno = ENOEXEC;
	return -1;
}

/* ------------------------------------------------------------------ */
/* trampoline code generation                                         */
/* ------------------------------------------------------------------ */

struct g2m_irel_codebuf {
	unsigned char b[G2M_IREL_TRAMP_STRIDE];
	size_t n;
	int overflow;
};

static void g2m_irel_emit(struct g2m_irel_codebuf *c, const void *p, size_t n)
{
	if (c->overflow || n > sizeof c->b - c->n) {
		c->overflow = 1;
		return;
	}
	memcpy(c->b + c->n, p, n);
	c->n += n;
}

static void g2m_irel_emit1(struct g2m_irel_codebuf *c, unsigned char v)
{
	g2m_irel_emit(c, &v, 1);
}

static void g2m_irel_emit4(struct g2m_irel_codebuf *c, uint32_t v)
{
	unsigned char b[4] = { v, v >> 8, v >> 16, v >> 24 };

	g2m_irel_emit(c, b, 4);
}

#if G2M_WORDSIZE == 64
static size_t g2m_irel_disp32(struct g2m_irel_codebuf *c)
{
	size_t at = c->n;

	g2m_irel_emit4(c, 0);
	return at;
}
#endif

/*
 * Patch a 32-bit PC-relative field at AT.  CODE_VADDR is the link-time
 * address of the trampoline; the instruction ends at code_vaddr + c->n
 * (evaluated here, after the field was emitted).
 */
static void g2m_irel_patch32(struct g2m_irel_codebuf *c, size_t at,
			    uint64_t target, uint64_t code_vaddr)
{
	int64_t disp;
	int32_t d;

	if (c->overflow)
		return;
	if (at > sizeof c->b - 4) {
		c->overflow = 1;
		return;
	}
	disp = (int64_t)(target - (code_vaddr + c->n));
	d = (int32_t)disp;
	if ((int64_t)d != disp) {
		c->overflow = 1;
		return;
	}
	memcpy(c->b + at, &d, 4);
}

static void g2m_irel_patch8(struct g2m_irel_codebuf *c, size_t at,
			    size_t target)
{
	int64_t rel;

	if (c->overflow)
		return;
	if (at >= sizeof c->b) {
		c->overflow = 1;
		return;
	}
	rel = (int64_t)target - (int64_t)(at + 1);
	if (rel < -128 || rel > 127) {
		c->overflow = 1;
		return;
	}
	c->b[at] = (unsigned char)(int8_t)rel;
}

#if G2M_WORDSIZE == 64
/*
 * x86-64 trampoline.  Saves the flags, the integer argument registers and
 * xmm0..7, resolves once through an atomic state machine and jumps to the
 * target without touching the caller's return address.
 *
 *   state 0: winner sets 1, records its thread pointer, calls the
 *            resolver, stores the result, sets 2;
 *   state 1: wait for 2, unless the owner is this thread (the resolver
 *            re-entered its own slot), in which case the resolver is
 *            called directly instead of deadlocking;
 *   state 2: done.
 */
static void g2m_irel_gen64(struct g2m_irel_codebuf *c, uint64_t code_vaddr,
			  uint64_t res_cell, uint64_t tgt_cell,
			  uint64_t state_cell, uint64_t owner_cell,
			  uint64_t resolver, int via_cell)
{
	static const unsigned char endbr[] = { 0xf3, 0x0f, 0x1e, 0xfa };
	static const unsigned char pushfq[] = { 0x9c };
	static const unsigned char push_rax[] = { 0x50 };
	static const unsigned char push_rcx[] = { 0x51 };
	static const unsigned char push_rdx[] = { 0x52 };
	static const unsigned char push_rsi[] = { 0x56 };
	static const unsigned char push_rdi[] = { 0x57 };
	static const unsigned char push_r8[] = { 0x41, 0x50 };
	static const unsigned char push_r9[] = { 0x41, 0x51 };
	static const unsigned char push_r10[] = { 0x41, 0x52 };
	static const unsigned char push_r11[] = { 0x41, 0x53 };
	static const unsigned char sub8[] = { 0x48, 0x83, 0xec, 0x08 };
	static const unsigned char sub128[] =
		{ 0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00 };
	static const unsigned char add128[] =
		{ 0x48, 0x81, 0xc4, 0x80, 0x00, 0x00, 0x00 };
	static const unsigned char add8[] = { 0x48, 0x83, 0xc4, 0x08 };
	static const unsigned char pause_[] = { 0xf3, 0x90 };
	static const unsigned char popfq[] = { 0x9d };
	static const unsigned char jmp_r11[] = { 0x41, 0xff, 0xe3 };
	static const unsigned char tp[] =
		{ 0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0 };
	size_t jz_res, je_wait, jmp_done1, jne_wait1, jmp_done2;
	size_t wait_at, je_done, jne_owner, jmp_done3;
	int i;

	memset(c, 0, sizeof *c);
	g2m_irel_emit(c, endbr, sizeof endbr);
	g2m_irel_emit(c, pushfq, sizeof pushfq);
	g2m_irel_emit(c, push_rax, 1);
	g2m_irel_emit(c, push_rcx, 1);
	g2m_irel_emit(c, push_rdx, 1);
	g2m_irel_emit(c, push_rsi, 1);
	g2m_irel_emit(c, push_rdi, 1);
	g2m_irel_emit(c, push_r8, sizeof push_r8);
	g2m_irel_emit(c, push_r9, sizeof push_r9);
	g2m_irel_emit(c, push_r10, sizeof push_r10);
	g2m_irel_emit(c, push_r11, sizeof push_r11);
	g2m_irel_emit(c, sub8, sizeof sub8);
	g2m_irel_emit(c, sub128, sizeof sub128);
	for (i = 0; i < 8; i++) {
		unsigned char insn[5] = { 0xf3, 0x0f, 0x7f,
			(unsigned char)(0x40 | (i << 3) | 4), 0x24 };
		unsigned char disp = (unsigned char)(i * 16);

		g2m_irel_emit(c, insn, sizeof insn);
		g2m_irel_emit1(c, disp);
	}

	/* state check */
	g2m_irel_emit1(c, 0x8b);
	g2m_irel_emit1(c, 0x05);
	g2m_irel_patch32(c, g2m_irel_disp32(c), state_cell, code_vaddr);
	g2m_irel_emit1(c, 0x85);
	g2m_irel_emit1(c, 0xc0);
	g2m_irel_emit1(c, 0x74);
	jz_res = c->n;
	g2m_irel_emit1(c, 0);
	g2m_irel_emit1(c, 0x83);
	g2m_irel_emit1(c, 0xf8);
	g2m_irel_emit1(c, 0x01);
	g2m_irel_emit1(c, 0x74);
	je_wait = c->n;
	g2m_irel_emit1(c, 0);
	g2m_irel_emit1(c, 0xeb);
	jmp_done1 = c->n;
	g2m_irel_emit1(c, 0);

	/* resolve */
	g2m_irel_patch8(c, jz_res, c->n);
	g2m_irel_emit1(c, 0x31);
	g2m_irel_emit1(c, 0xc0);
	g2m_irel_emit1(c, 0xba);
	g2m_irel_emit4(c, 1);
	g2m_irel_emit1(c, 0xf0);
	g2m_irel_emit1(c, 0x0f);
	g2m_irel_emit1(c, 0xb1);
	g2m_irel_emit1(c, 0x15);
	g2m_irel_patch32(c, g2m_irel_disp32(c), state_cell, code_vaddr);
	g2m_irel_emit1(c, 0x75);
	jne_wait1 = c->n;
	g2m_irel_emit1(c, 0);
	/* owner = thread pointer */
	g2m_irel_emit(c, tp, sizeof tp);
	g2m_irel_emit1(c, 0x48);
	g2m_irel_emit1(c, 0x89);
	g2m_irel_emit1(c, 0x05);
	g2m_irel_patch32(c, g2m_irel_disp32(c), owner_cell, code_vaddr);
	/* call the resolver */
	if (via_cell) {
		g2m_irel_emit1(c, 0xff);
		g2m_irel_emit1(c, 0x15);
		g2m_irel_patch32(c, g2m_irel_disp32(c), res_cell,
				code_vaddr);
	} else {
		size_t at;

		g2m_irel_emit1(c, 0xe8);
		at = g2m_irel_disp32(c);
		g2m_irel_patch32(c, at, resolver, code_vaddr);
	}
	g2m_irel_emit1(c, 0x48);
	g2m_irel_emit1(c, 0x89);
	g2m_irel_emit1(c, 0x05);
	g2m_irel_patch32(c, g2m_irel_disp32(c), tgt_cell, code_vaddr);
	g2m_irel_emit1(c, 0xc7);
	g2m_irel_emit1(c, 0x05);
	{
		size_t at = g2m_irel_disp32(c);

		g2m_irel_emit4(c, 2);
		g2m_irel_patch32(c, at, state_cell, code_vaddr);
	}
	g2m_irel_emit1(c, 0xeb);
	jmp_done2 = c->n;
	g2m_irel_emit1(c, 0);

	/* wait */
	g2m_irel_patch8(c, je_wait, c->n);
	g2m_irel_patch8(c, jne_wait1, c->n);
	wait_at = c->n;
	g2m_irel_emit(c, pause_, sizeof pause_);
	g2m_irel_emit1(c, 0x83);
	g2m_irel_emit1(c, 0x3d);
	{
		size_t at = g2m_irel_disp32(c);

		g2m_irel_emit1(c, 0x02);
		g2m_irel_patch32(c, at, state_cell, code_vaddr);
	}
	g2m_irel_emit1(c, 0x74);
	je_done = c->n;
	g2m_irel_emit1(c, 0);
	/* the owner is this thread: call the resolver directly */
	g2m_irel_emit(c, tp, sizeof tp);
	g2m_irel_emit1(c, 0x48);
	g2m_irel_emit1(c, 0x39);
	g2m_irel_emit1(c, 0x05);
	g2m_irel_patch32(c, g2m_irel_disp32(c), owner_cell, code_vaddr);
	g2m_irel_emit1(c, 0x75);
	jne_owner = c->n;
	g2m_irel_emit1(c, 0);
	if (via_cell) {
		g2m_irel_emit1(c, 0xff);
		g2m_irel_emit1(c, 0x15);
		g2m_irel_patch32(c, g2m_irel_disp32(c), res_cell,
				code_vaddr);
	} else {
		size_t at;

		g2m_irel_emit1(c, 0xe8);
		at = g2m_irel_disp32(c);
		g2m_irel_patch32(c, at, resolver, code_vaddr);
	}
	g2m_irel_emit1(c, 0x48);
	g2m_irel_emit1(c, 0x89);
	g2m_irel_emit1(c, 0x05);
	g2m_irel_patch32(c, g2m_irel_disp32(c), tgt_cell, code_vaddr);
	g2m_irel_emit1(c, 0xeb);
	jmp_done3 = c->n;
	g2m_irel_emit1(c, 0);

	/* done */
	g2m_irel_patch8(c, je_done, c->n);
	g2m_irel_patch8(c, jne_owner, wait_at);
	g2m_irel_patch8(c, jmp_done1, c->n);
	g2m_irel_patch8(c, jmp_done2, c->n);
	g2m_irel_patch8(c, jmp_done3, c->n);
	for (i = 0; i < 8; i++) {
		unsigned char insn[5] = { 0xf3, 0x0f, 0x6f,
			(unsigned char)(0x40 | (i << 3) | 4), 0x24 };
		unsigned char disp = (unsigned char)(i * 16);

		g2m_irel_emit(c, insn, sizeof insn);
		g2m_irel_emit1(c, disp);
	}
	g2m_irel_emit(c, add128, sizeof add128);
	g2m_irel_emit(c, add8, sizeof add8);
	g2m_irel_emit1(c, 0x41);
	g2m_irel_emit1(c, 0x5b);
	g2m_irel_emit1(c, 0x41);
	g2m_irel_emit1(c, 0x5a);
	g2m_irel_emit1(c, 0x41);
	g2m_irel_emit1(c, 0x59);
	g2m_irel_emit1(c, 0x41);
	g2m_irel_emit1(c, 0x58);
	g2m_irel_emit1(c, 0x5f);
	g2m_irel_emit1(c, 0x5e);
	g2m_irel_emit1(c, 0x5a);
	g2m_irel_emit1(c, 0x59);
	g2m_irel_emit1(c, 0x58);
	g2m_irel_emit(c, popfq, sizeof popfq);
	g2m_irel_emit1(c, 0x4c);
	g2m_irel_emit1(c, 0x8b);
	g2m_irel_emit1(c, 0x1d);
	g2m_irel_patch32(c, g2m_irel_disp32(c), tgt_cell, code_vaddr);
	g2m_irel_emit(c, jmp_r11, sizeof jmp_r11);
}
#endif /* G2M_WORDSIZE == 64 */

#if G2M_WORDSIZE == 32
/*
 * i386 trampoline.  ebx holds the PIC base (the address after a call to a
 * local thunk), and is saved and restored.  The thunk uses a real ret so
 * CET shadow stacks stay balanced.  The saved eax slot is overwritten with
 * the resolved target before the pops, so the final indirect jump needs no
 * spare register.
 */
static void g2m_irel_gen32(struct g2m_irel_codebuf *c, uint64_t code_vaddr,
			  uint64_t res_cell, uint64_t tgt_cell,
			  uint64_t state_cell, uint64_t owner_cell,
			  uint64_t resolver, int via_cell)
{
	size_t jz_res, je_wait, jmp_done1, jne_wait1, jmp_done2;
	size_t wait_at, je_done, jne_owner, jmp_done3;
	size_t base, call_site, thunk;
	uint64_t pic;

	memset(c, 0, sizeof *c);
	/* ENDBR32: the slot is reached by an indirect call, IBT needs it */
	g2m_irel_emit1(c, 0xf3);
	g2m_irel_emit1(c, 0x0f);
	g2m_irel_emit1(c, 0x1e);
	g2m_irel_emit1(c, 0xfb);
	g2m_irel_emit1(c, 0x9c);			/* pushf */
	g2m_irel_emit1(c, 0x50);			/* push eax */
	g2m_irel_emit1(c, 0x51);			/* push ecx */
	g2m_irel_emit1(c, 0x52);			/* push edx */
	g2m_irel_emit1(c, 0x53);			/* push ebx */
	g2m_irel_emit1(c, 0x83);
	g2m_irel_emit1(c, 0xec);
	g2m_irel_emit1(c, 0x08);			/* sub $8,esp */
	g2m_irel_emit1(c, 0xe8);			/* call .Lthunk */
	call_site = c->n;
	g2m_irel_emit4(c, 0);
	base = c->n;				/* return address */
	pic = code_vaddr + base;		/* ebx at runtime */

#define G2M_IREL_PUT32(x) g2m_irel_emit4(c, (uint32_t)(x))
#define G2M_IREL_DISP32(x) ((uint32_t)((x) - pic))

	/* state check */
	g2m_irel_emit1(c, 0x8b);
	g2m_irel_emit1(c, 0x83);
	G2M_IREL_PUT32(G2M_IREL_DISP32(state_cell));
	g2m_irel_emit1(c, 0x85);
	g2m_irel_emit1(c, 0xc0);
	g2m_irel_emit1(c, 0x74);
	jz_res = c->n;
	g2m_irel_emit1(c, 0);
	g2m_irel_emit1(c, 0x83);
	g2m_irel_emit1(c, 0xf8);
	g2m_irel_emit1(c, 0x01);
	g2m_irel_emit1(c, 0x74);
	je_wait = c->n;
	g2m_irel_emit1(c, 0);
	g2m_irel_emit1(c, 0xeb);
	jmp_done1 = c->n;
	g2m_irel_emit1(c, 0);

	/* resolve */
	g2m_irel_patch8(c, jz_res, c->n);
	g2m_irel_emit1(c, 0x31);
	g2m_irel_emit1(c, 0xc0);			/* xor eax,eax */
	g2m_irel_emit1(c, 0xba);
	g2m_irel_emit4(c, 1);			/* mov $1,edx */
	g2m_irel_emit1(c, 0xf0);
	g2m_irel_emit1(c, 0x0f);
	g2m_irel_emit1(c, 0xb1);
	g2m_irel_emit1(c, 0x93);
	G2M_IREL_PUT32(G2M_IREL_DISP32(state_cell));
	g2m_irel_emit1(c, 0x75);
	jne_wait1 = c->n;
	g2m_irel_emit1(c, 0);
	/* owner = gs:0 (thread pointer) */
	g2m_irel_emit1(c, 0x65);
	g2m_irel_emit1(c, 0xa1);
	g2m_irel_emit4(c, 0);
	g2m_irel_emit1(c, 0x89);
	g2m_irel_emit1(c, 0x83);
	G2M_IREL_PUT32(G2M_IREL_DISP32(owner_cell));
	/* call the resolver */
	if (via_cell) {
		g2m_irel_emit1(c, 0x8b);
		g2m_irel_emit1(c, 0x83);
		G2M_IREL_PUT32(G2M_IREL_DISP32(res_cell));
		g2m_irel_emit1(c, 0xff);
		g2m_irel_emit1(c, 0xd0);		/* call *eax */
	} else {
		size_t at;

		g2m_irel_emit1(c, 0xe8);
		at = c->n;
		g2m_irel_emit4(c, 0);
		g2m_irel_patch32(c, at, resolver, code_vaddr);
	}
	g2m_irel_emit1(c, 0x89);
	g2m_irel_emit1(c, 0x83);
	G2M_IREL_PUT32(G2M_IREL_DISP32(tgt_cell));
	g2m_irel_emit1(c, 0xc7);
	g2m_irel_emit1(c, 0x83);
	G2M_IREL_PUT32(G2M_IREL_DISP32(state_cell));
	g2m_irel_emit4(c, 2);
	g2m_irel_emit1(c, 0xeb);
	jmp_done2 = c->n;
	g2m_irel_emit1(c, 0);

	/* wait */
	g2m_irel_patch8(c, je_wait, c->n);
	g2m_irel_patch8(c, jne_wait1, c->n);
	wait_at = c->n;
	g2m_irel_emit1(c, 0xf3);
	g2m_irel_emit1(c, 0x90);			/* pause */
	g2m_irel_emit1(c, 0x83);
	g2m_irel_emit1(c, 0xbb);
	G2M_IREL_PUT32(G2M_IREL_DISP32(state_cell));
	g2m_irel_emit1(c, 0x02);
	g2m_irel_emit1(c, 0x74);
	je_done = c->n;
	g2m_irel_emit1(c, 0);
	g2m_irel_emit1(c, 0x65);
	g2m_irel_emit1(c, 0xa1);
	g2m_irel_emit4(c, 0);			/* mov gs:0,eax */
	g2m_irel_emit1(c, 0x39);
	g2m_irel_emit1(c, 0x83);
	G2M_IREL_PUT32(G2M_IREL_DISP32(owner_cell));
	g2m_irel_emit1(c, 0x75);
	jne_owner = c->n;
	g2m_irel_emit1(c, 0);
	/* owner: call the resolver directly */
	if (via_cell) {
		g2m_irel_emit1(c, 0x8b);
		g2m_irel_emit1(c, 0x83);
		G2M_IREL_PUT32(G2M_IREL_DISP32(res_cell));
		g2m_irel_emit1(c, 0xff);
		g2m_irel_emit1(c, 0xd0);
	} else {
		size_t at;

		g2m_irel_emit1(c, 0xe8);
		at = c->n;
		g2m_irel_emit4(c, 0);
		g2m_irel_patch32(c, at, resolver, code_vaddr);
	}
	g2m_irel_emit1(c, 0x89);
	g2m_irel_emit1(c, 0x83);
	G2M_IREL_PUT32(G2M_IREL_DISP32(tgt_cell));
	g2m_irel_emit1(c, 0xeb);
	jmp_done3 = c->n;
	g2m_irel_emit1(c, 0);

	/* done */
	g2m_irel_patch8(c, je_done, c->n);
	g2m_irel_patch8(c, jne_owner, wait_at);
	g2m_irel_patch8(c, jmp_done1, c->n);
	g2m_irel_patch8(c, jmp_done2, c->n);
	g2m_irel_patch8(c, jmp_done3, c->n);
	g2m_irel_emit1(c, 0x8b);
	g2m_irel_emit1(c, 0x83);
	G2M_IREL_PUT32(G2M_IREL_DISP32(tgt_cell));
	g2m_irel_emit1(c, 0x89);
	g2m_irel_emit1(c, 0x44);
	g2m_irel_emit1(c, 0x24);
	g2m_irel_emit1(c, 0x14);			/* mov eax,0x14(esp) */
	g2m_irel_emit1(c, 0x83);
	g2m_irel_emit1(c, 0xc4);
	g2m_irel_emit1(c, 0x08);			/* add $8,esp */
	g2m_irel_emit1(c, 0x5b);			/* pop ebx */
	g2m_irel_emit1(c, 0x5a);			/* pop edx */
	g2m_irel_emit1(c, 0x59);			/* pop ecx */
	g2m_irel_emit1(c, 0x58);			/* pop eax = target */
	g2m_irel_emit1(c, 0x9d);			/* popf */
	g2m_irel_emit1(c, 0xff);
	g2m_irel_emit1(c, 0xe0);			/* jmp *eax */

	/* .Lthunk: ebx = return address, then a real ret. */
	thunk = c->n;
	g2m_irel_emit1(c, 0x8b);
	g2m_irel_emit1(c, 0x1c);
	g2m_irel_emit1(c, 0x24);			/* mov (%esp),ebx */
	g2m_irel_emit1(c, 0xc3);			/* ret */
	if (!c->overflow) {
		int32_t rel = (int32_t)(thunk - (call_site + 4));
		uint32_t d = (uint32_t)rel;

		memcpy(c->b + call_site, &d, 4);
	}
#undef G2M_IREL_PUT32
#undef G2M_IREL_DISP32
}
#endif /* G2M_WORDSIZE == 32 */

static int g2m_irel_gen_tramp(struct g2m_irel_codebuf *c,
			      uint64_t code_vaddr, uint64_t res_cell,
			      uint64_t tgt_cell, uint64_t state_cell,
			      uint64_t owner_cell, uint64_t resolver,
			      int via_cell)
{
#if G2M_WORDSIZE == 64
	g2m_irel_gen64(c, code_vaddr, res_cell, tgt_cell, state_cell,
		       owner_cell, resolver, via_cell);
#else
	g2m_irel_gen32(c, code_vaddr, res_cell, tgt_cell, state_cell,
		       owner_cell, resolver, via_cell);
#endif
	if (c->overflow) {
		errno = ENOEXEC;
		return -1;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* image construction                                                 */
/* ------------------------------------------------------------------ */

struct g2m_irel_redirect {
	size_t dyn_index;
	char *name;
	size_t str_off;
};

struct g2m_irel_built {
	int fd;
	char path[PATH_MAX];
	long ntramp;
	int nirel;
};

/* Optionally rewritten DT_NEEDED entry: dynamic index + replacement. */
static const char *g2m_irel_ld_names[] = { "ld-linux", "ld.so" };

static int g2m_irel_is_ld_linux(const char *name)
{
	size_t i;

	if (!name)
		return 0;
	for (i = 0; i < sizeof g2m_irel_ld_names / sizeof *g2m_irel_ld_names;
	     i++) {
		size_t n = strlen(g2m_irel_ld_names[i]);

		if (!strncmp(name, g2m_irel_ld_names[i], n))
			return 1;
	}
	return 0;
}

/*
 * Names musl maps onto its own libc (ldso/dynlink.c load_library): a
 * DT_NEEDED on any of these must be left alone, not redirected.
 */
static int g2m_irel_is_self_needed(const char *name)
{
	static const char *const self[] = {
		"libc.so", "libpthread.so", "librt.so", "libm.so",
		"libdl.so", "libutil.so", "libxnet.so", NULL
	};
	size_t i;

	for (i = 0; self[i]; i++) {
		size_t n = strlen(self[i]);

		if (!strncmp(name, self[i], n) &&
		    (name[n] == 0 || name[n] == '.'))
			return 1;
	}
	return 0;
}

static void g2m_irel_dir_name(const char *path, char *out, size_t size)
{
	const char *slash = strrchr(path, '/');
	size_t len;

	if (!slash) {
		snprintf(out, size, ".");
		return;
	}
	len = (size_t)(slash - path);
	if (!len)
		len = 1; /* "/foo" -> "/" */
	if (len >= size)
		len = size - 1;
	memcpy(out, path, len);
	out[len] = 0;
}

static int g2m_irel_try_path(const char *dir, const char *name, char *out,
			    size_t size)
{
	int n = snprintf(out, size, "%s/%s", dir, name);

	if (n < 0 || (size_t)n >= size)
		return -1;
	return access(out, R_OK) == 0 ? 0 : -1;
}

/*
 * Approximate musl's dependency search: LD_LIBRARY_PATH, the object's
 * DT_RUNPATH/DT_RPATH (with $ORIGIN), then the system directories.  A
 * dependency that is not found is left to musl, which reports the error.
 */
static int g2m_irel_find_needed(const char *parent,
			       const struct g2m_irel_elf *v, const char *name,
			       char *out, size_t size)
{
	const char *env;
	char origin[PATH_MAX];
	int ri;

	if (strchr(name, '/')) {
		if (strlen(name) >= size || access(name, R_OK))
			return -1;
		snprintf(out, size, "%s", name);
		return 0;
	}
	g2m_irel_dir_name(parent, origin, sizeof origin);
	/*
	 * musl only honours LD_LIBRARY_PATH when the process is not
	 * privileged (AT_SECURE); secure_getenv gives the same answer, so a
	 * setuid process never prepares (and redirects a DT_NEEDED to) a
	 * library from an attacker-controlled directory.
	 */
	env = secure_getenv("LD_LIBRARY_PATH");
	if (env) {
		const char *s = env;

		while (*s) {
			size_t l = strcspn(s, ":");
			char dir[PATH_MAX];

			if (l >= sizeof dir)
				l = sizeof dir - 1;
			memcpy(dir, s, l);
			dir[l] = 0;
			if (l && !g2m_irel_try_path(dir, name, out, size))
				return 0;
			s += l;
			if (*s == ':')
				s++;
		}
	}
	ri = g2m_irel_dyn_find(v, DT_RUNPATH);
	if (ri < 0)
		ri = g2m_irel_dyn_find(v, DT_RPATH);
	if (ri >= 0) {
		const char *rp = g2m_irel_dyn_string(v, v->dyn[ri].d_un.d_val);

		if (rp) {
			const char *s = rp;

			while (*s) {
				size_t l = strcspn(s, ":");
				char seg[PATH_MAX], dir[PATH_MAX];
				size_t o = 0, k;

				if (l >= sizeof seg)
					l = sizeof seg - 1;
				memcpy(seg, s, l);
				seg[l] = 0;
				for (k = 0; k < l && o < sizeof dir - 1; ) {
					const char *rest = seg + k;
					size_t room = l - k;
					size_t ol = strlen(origin);

					if (room >= 7 &&
					    !strncmp(rest, "$ORIGIN", 7)) {
						if (o + ol >= sizeof dir - 1)
							break;
						memcpy(dir + o, origin, ol);
						o += ol;
						k += 7;
					} else if (room >= 9 &&
						   !strncmp(rest,
							    "${ORIGIN}", 9)) {
						if (o + ol >= sizeof dir - 1)
							break;
						memcpy(dir + o, origin, ol);
						o += ol;
						k += 9;
					} else {
						dir[o++] = seg[k++];
					}
				}
				dir[o] = 0;
				if (o && !g2m_irel_try_path(dir, name, out, size))
					return 0;
				s += l;
				if (*s == ':')
					s++;
			}
		}
	}
	{
		static const char *const defs[] = {
			"/lib", "/usr/local/lib", "/usr/lib", NULL
		};
		size_t i;

		for (i = 0; defs[i]; i++)
			if (!g2m_irel_try_path(defs[i], name, out, size))
				return 0;
	}
	return -1;
}

/* At-exit cleanup for the named-temp-file fallback. */
struct g2m_irel_tmp {
	char path[PATH_MAX];
	pid_t pid;
	struct g2m_irel_tmp *next;
};

static struct g2m_irel_tmp *g2m_irel_tmps;
static int g2m_irel_tmp_registered;
static int g2m_irel_proc_state;		/* 0 unknown, 1 present, -1 absent */

static void g2m_irel_tmp_cleanup(void)
{
	struct g2m_irel_tmp *t;
	pid_t self = getpid();

	for (t = g2m_irel_tmps; t; t = t->next)
		if (t->pid == self)
			unlink(t->path);
}

/*
 * The fallback keeps the image in TMPDIR (or /tmp) under a unique name
 * until the process exits: without /proc/self/fd there is no way to name an
 * already-open file, and musl needs the name to find the object again for
 * RTLD_NOLOAD or a repeated dlopen.  The directory must therefore allow
 * executable mappings.  A forked child inherits the names but not the
 * cleanup (only the creating process unlinks them at exit).
 */
static int g2m_irel_track_tmp(const char *path)
{
	struct g2m_irel_tmp *t;

	if (!g2m_irel_tmp_registered) {
		if (atexit(g2m_irel_tmp_cleanup))
			return -1;
		g2m_irel_tmp_registered = 1;
	}
	t = malloc(sizeof *t);
	if (!t)
		return -1;
	snprintf(t->path, sizeof t->path, "%s", path);
	t->pid = getpid();
	t->next = g2m_irel_tmps;
	g2m_irel_tmps = t;
	return 0;
}

static int g2m_irel_proc_available(void)
{
	const char *force = secure_getenv("G2M_IRELATIVE_NO_PROC");

	if (force && *force && strcmp(force, "0") != 0)
		return 0;
	if (g2m_irel_proc_state == 0)
		g2m_irel_proc_state =
			access("/proc/self/fd", X_OK) == 0 ? 1 : -1;
	return g2m_irel_proc_state > 0;
}

/*
 * Publish the image.  Preferred form: an anonymous memfd reached through
 * /proc/self/fd/N (no filesystem dependency, closed on exec, kept open for
 * the process lifetime).  Documented fallback: a named temporary file,
 * used when /proc is not mounted or memfd_create() fails (old kernel), and
 * removed at exit by g2m_irel_tmp_cleanup().  On success *FD_OUT is the
 * memfd (or -1 for the fallback) and PATH receives the name to dlopen().
 */
static int g2m_irel_store(const unsigned char *buf, size_t total, int *fd_out,
			 char *path, size_t pathsz)
{
	if (g2m_irel_proc_available()) {
		int fd = memfd_create("g2m-irelative", MFD_CLOEXEC);

		if (fd >= 0) {
			int n;

			if (ftruncate(fd, (off_t)total) == 0 &&
			    g2m_irel_write_all(fd, buf, total) == 0) {
				n = snprintf(path, pathsz,
					     "/proc/self/fd/%d", fd);
				if (n > 0 && (size_t)n < pathsz) {
					*fd_out = fd;
					return 0;
				}
			}
			close(fd);
		}
		G2M_IREL_DBG("memfd unavailable (%s), using a temp file\n",
			     strerror(errno));
	}
	{
		const char *dir = secure_getenv("TMPDIR");
		char tmpl[PATH_MAX];
		int fd, n;

		if (!dir || !*dir)
			dir = "/tmp";
		n = snprintf(tmpl, sizeof tmpl, "%s/g2m-irelative-XXXXXX",
			     dir);
		if (n <= 0 || (size_t)n >= sizeof tmpl) {
			errno = ENAMETOOLONG;
			return -1;
		}
		fd = mkostemp(tmpl, O_CLOEXEC);
		if (fd < 0)
			return -1;
		if (ftruncate(fd, (off_t)total) < 0 ||
		    g2m_irel_write_all(fd, buf, total) < 0) {
			int saved = errno;

			close(fd);
			unlink(tmpl);
			errno = saved;
			return -1;
		}
		close(fd);
		if (g2m_irel_track_tmp(tmpl)) {
			unlink(tmpl);
			return -1;
		}
		snprintf(path, pathsz, "%s", tmpl);
		*fd_out = -1;
		return 0;
	}
}

/*
 * Build the rewritten image.  Everything appended lives in two new
 * PT_LOAD segments; the original bytes are copied verbatim so all existing
 * offsets stay valid.  Every layout sum is checked for overflow and
 * against G2M_IREL_MAX_IMAGE before anything is allocated.
 */
static int g2m_irel_build(struct g2m_irel_built *out,
			 const struct g2m_irel_elf *v,
			 struct g2m_irel_plan *p,
			 struct g2m_irel_redirect *red, size_t nred)
{
	uint64_t ntramp = (uint64_t)p->nslots + p->nifuncs;
	int have_code = ntramp > 0;
	uint64_t phnum = v->phnum + (have_code ? 2 : 1);
	uint64_t phbytes, maxv, code_vaddr, code_size, data_vaddr, used;
	uint64_t code_off, data_off, data_size, total64, t;
	size_t dyn_count = 0, dyn_data_off = 0;
	size_t str_data_off = 0, str_old_off = 0, str_new_size = 0;
	size_t str_old_size = 0;
	size_t sym_data_off = 0;
	size_t phdr_data_off = 0;
	size_t total, i, r, code_off_s = 0, data_off_s = 0;
	unsigned char *buf = NULL;
	ElfW(Phdr) *newph = NULL;

	if (phnum > 0xffff ||
	    g2m_irel_mul_u64(phnum, sizeof(ElfW(Phdr)), &phbytes))
		goto fail;
	if (g2m_irel_mul_u64(ntramp, G2M_IREL_TRAMP_STRIDE, &code_size))
		goto fail;
	if (g2m_irel_max_vaddr(v, &maxv))
		goto fail;
	if (g2m_irel_align_u64(maxv, G2M_IREL_PAGE, &code_vaddr) ||
	    g2m_irel_add_u64(code_vaddr, code_size, &t) ||
	    g2m_irel_align_u64(t, G2M_IREL_PAGE, &data_vaddr) ||
	    g2m_irel_align_u64(v->size, G2M_IREL_PAGE, &code_off))
		goto fail;
#if G2M_WORDSIZE == 32
	/*
	 * On i386 the new phdrs store 32-bit addresses: a hostile PT_LOAD
	 * near the top of the address space must not wrap the appended
	 * segments back over the original image.
	 */
	if (code_vaddr > UINTPTR_MAX || data_vaddr > UINTPTR_MAX)
		goto fail;
#endif
	/*
	 * The data segment's file offset must not alias the original bytes
	 * (which are still reachable through PT_LOADs whose p_offset is
	 * larger than their p_vaddr) nor the trampolines: place it after
	 * both in the file.  Its virtual address is independent.
	 */
	if (g2m_irel_add_u64(code_off, code_size, &t) ||
	    g2m_irel_align_u64(t, G2M_IREL_PAGE, &data_off))
		goto fail;
	if (g2m_irel_mul_u64(ntramp, G2M_IREL_CELL_SIZE, &t) ||
	    g2m_irel_align_u64(t, 8, &used))
		goto fail;

	/* copied relocation tables, one per range that has IRELATIVE */
	for (r = 0; r < (size_t)p->nranges; r++) {
		struct g2m_irel_range *rr = &p->ranges[r];
		size_t esz = rr->rela ? sizeof(ElfW(Rela)) :
			sizeof(ElfW(Rel));
		uint64_t extra, nsz, nva;

		if (!rr->nirel)
			continue;
		if (g2m_irel_align_u64(used, 8, &used) ||
		    g2m_irel_mul_u64(rr->nirel, esz, &extra) ||
		    g2m_irel_add_u64(rr->size, extra, &nsz) ||
		    g2m_irel_add_u64(data_vaddr, used, &nva) ||
		    g2m_irel_to_size(used, &rr->data_off) ||
		    g2m_irel_to_size(nsz, &rr->new_size) ||
		    g2m_irel_add_u64(used, nsz, &used))
			goto fail;
		rr->new_vaddr = nva;
	}

	/* the rebuilt dynamic section */
	for (i = 0; i < v->dynnum && v->dyn[i].d_tag != DT_NULL; i++) {
		if (v->dyn[i].d_tag == DT_NEEDED &&
		    g2m_irel_is_ld_linux(
			    g2m_irel_dyn_string(v, v->dyn[i].d_un.d_val)))
			continue;
		dyn_count++;
	}
	dyn_count++; /* DT_NULL */
	if (g2m_irel_align_u64(used, 8, &used) ||
	    g2m_irel_to_size(used, &dyn_data_off) ||
	    g2m_irel_mul_u64(dyn_count, sizeof(ElfW(Dyn)), &t) ||
	    g2m_irel_add_u64(used, t, &used))
		goto fail;

	/* extended string table, when DT_NEEDED entries are redirected */
	if (nred) {
		int si = g2m_irel_dyn_find(v, DT_STRTAB);
		int zi = g2m_irel_dyn_find(v, DT_STRSZ);

		if (si < 0 || zi < 0)
			goto fail;
		if (g2m_irel_to_size(v->dyn[zi].d_un.d_val, &str_old_size) ||
		    !v->dyn[si].d_un.d_ptr || !str_old_size ||
		    g2m_irel_vaddr_to_off(v, v->dyn[si].d_un.d_ptr,
					  str_old_size, &str_old_off))
			goto fail;
		if (g2m_irel_align_u64(used, 8, &used) ||
		    g2m_irel_to_size(used, &str_data_off))
			goto fail;
		str_new_size = (size_t)str_old_size;
		for (i = 0; i < nred; i++) {
			size_t l = strlen(red[i].name) + 1;

			if (l > G2M_IREL_MAX_IMAGE - str_new_size)
				goto fail;
			str_new_size += l;
		}
		if (g2m_irel_add_u64(used, str_new_size, &used))
			goto fail;
	}

	/* copied symbol table, when IFUNC symbols are rewritten */
	if (p->nifuncs) {
		uint64_t bytes;

		if (g2m_irel_mul_u64(p->nsyms, sizeof(ElfW(Sym)), &bytes) ||
		    g2m_irel_align_u64(used, 8, &used) ||
		    g2m_irel_to_size(used, &sym_data_off) ||
		    g2m_irel_add_u64(used, bytes, &used))
			goto fail;
	}

	if (g2m_irel_align_u64(used, 8, &used) ||
	    g2m_irel_to_size(used, &phdr_data_off) ||
	    g2m_irel_add_u64(used, phbytes, &used) ||
	    g2m_irel_align_u64(used, 8, &used))
		goto fail;
	data_size = used;
#if G2M_WORDSIZE == 32
	if (data_size > UINTPTR_MAX - data_vaddr)
		goto fail;
#endif
	if (g2m_irel_add_u64(data_off, data_size, &total64) ||
	    total64 > G2M_IREL_MAX_IMAGE ||
	    g2m_irel_to_size(total64, &total) ||
	    g2m_irel_to_size(code_off, &code_off_s) ||
	    g2m_irel_to_size(data_off, &data_off_s))
		goto fail;

	G2M_IREL_DBG("layout: ntramp=%llu code=%#llx+%llu data=%#llx+%llu "
		     "total=%zu\n", (unsigned long long)ntramp,
		     (unsigned long long)code_vaddr,
		     (unsigned long long)code_size,
		     (unsigned long long)data_vaddr,
		     (unsigned long long)data_size, total);

	buf = calloc(1, total);
	if (!buf)
		goto fail;
	memcpy(buf, v->data, v->size);

	/* trampolines and cells */
	for (i = 0; i < (size_t)ntramp; i++) {
		uint64_t tcode, cell, resolver;
		struct g2m_irel_codebuf c;
		int via = 1;

		if (g2m_irel_mul_u64(i, G2M_IREL_TRAMP_STRIDE, &t) ||
		    g2m_irel_add_u64(code_vaddr, t, &tcode) ||
		    g2m_irel_mul_u64(i, G2M_IREL_CELL_SIZE, &t) ||
		    g2m_irel_add_u64(data_vaddr, t, &cell))
			goto fail;
		if (i < p->nslots) {
			resolver = p->slots[i].resolver;
		} else {
			resolver = p->ifuncs[i - p->nslots].resolver;
			via = 0;
		}
		if (g2m_irel_gen_tramp(&c, tcode, cell + G2M_IREL_CELL_RES,
				       cell + G2M_IREL_CELL_TGT,
				       cell + G2M_IREL_CELL_STATE,
				       cell + G2M_IREL_CELL_OWNER,
				       resolver, via))
			goto fail;
		memcpy(buf + code_off_s +
		       i * G2M_IREL_TRAMP_STRIDE, c.b, c.n);
		if (i < p->nslots) {
			uintptr_t rv = (uintptr_t)p->slots[i].resolver;

			memcpy(buf + data_off_s + i * G2M_IREL_CELL_SIZE +
			       G2M_IREL_CELL_RES, &rv, sizeof rv);
		}
	}

	/* rebuild the relocation tables */
	for (r = 0; r < (size_t)p->nranges; r++) {
		struct g2m_irel_range *rr = &p->ranges[r];
		size_t esz = rr->rela ? sizeof(ElfW(Rela)) :
			sizeof(ElfW(Rel));
		unsigned char *dst, *src;
		size_t srcoff, nent, pos = 0, k;

		if (!rr->nirel)
			continue;
		if (g2m_irel_vaddr_to_off(v, rr->vaddr, rr->size, &srcoff))
			goto fail;
		src = v->data + srcoff;
		dst = buf + data_off_s + rr->data_off;
		nent = rr->size / esz;
		for (k = 0; k < nent; k++) {
			uint64_t info, got;
			long si;
			int type;

			if (rr->rela) {
				ElfW(Rela) e;

				memcpy(&e, src + k * sizeof e, sizeof e);
				info = e.r_info;
				got = e.r_offset;
				type = (int)G2M_IREL_R_TYPE(info);
				if (type == G2M_IREL_IRELATIVE) {
					si = g2m_irel_slot_find(p, got);
					if (si < 0)
						goto fail;
					e.r_info = G2M_IREL_R_INFO(
						0, G2M_IREL_RELATIVE);
					e.r_addend = (ElfW(Addr))
						(code_vaddr +
						 (uint64_t)si *
						 G2M_IREL_TRAMP_STRIDE);
				}
				if (pos > rr->new_size || rr->new_size - pos < sizeof e)
					goto fail;
				memcpy(dst + pos, &e, sizeof e);
				pos += sizeof e;
			} else {
				ElfW(Rel) e;

				memcpy(&e, src + k * sizeof e, sizeof e);
				info = e.r_info;
				got = e.r_offset;
				type = (int)G2M_IREL_R_TYPE(info);
				if (type == G2M_IREL_IRELATIVE) {
					uintptr_t tv;
					size_t woff;

					si = g2m_irel_slot_find(p, got);
					if (si < 0)
						goto fail;
					e.r_info = G2M_IREL_R_INFO(
						0, G2M_IREL_RELATIVE);
					tv = (uintptr_t)(code_vaddr +
						(uint64_t)si *
						G2M_IREL_TRAMP_STRIDE);
					if (g2m_irel_vaddr_to_off(v, got,
								 sizeof tv,
								 &woff))
						goto fail;
					memcpy(buf + woff, &tv, sizeof tv);
				}
				if (pos > rr->new_size || rr->new_size - pos < sizeof e)
					goto fail;
				memcpy(dst + pos, &e, sizeof e);
				pos += sizeof e;
			}
		}
		/* one RELATIVE per IRELATIVE entry, filling the resolver cell */
		for (k = 0; k < nent; k++) {
			uint64_t got;
			long si;
			int type;

			if (rr->rela) {
				ElfW(Rela) e;

				memcpy(&e, src + k * sizeof e, sizeof e);
				got = e.r_offset;
				type = (int)G2M_IREL_R_TYPE(e.r_info);
				if (type != G2M_IREL_IRELATIVE)
					continue;
				si = g2m_irel_slot_find(p, got);
				if (si < 0)
					goto fail;
				e.r_offset = (ElfW(Addr))
					(data_vaddr + (uint64_t)si *
					 G2M_IREL_CELL_SIZE +
					 G2M_IREL_CELL_RES);
				e.r_info = G2M_IREL_R_INFO(0,
							  G2M_IREL_RELATIVE);
				e.r_addend = (ElfW(Addr))p->slots[si].resolver;
				if (pos > rr->new_size || rr->new_size - pos < sizeof e)
					goto fail;
				memcpy(dst + pos, &e, sizeof e);
				pos += sizeof e;
			} else {
				ElfW(Rel) e;

				memcpy(&e, src + k * sizeof e, sizeof e);
				got = e.r_offset;
				type = (int)G2M_IREL_R_TYPE(e.r_info);
				if (type != G2M_IREL_IRELATIVE)
					continue;
				si = g2m_irel_slot_find(p, got);
				if (si < 0)
					goto fail;
				e.r_offset = (ElfW(Addr))
					(data_vaddr + (uint64_t)si *
					 G2M_IREL_CELL_SIZE +
					 G2M_IREL_CELL_RES);
				e.r_info = G2M_IREL_R_INFO(0,
							  G2M_IREL_RELATIVE);
				if (pos > rr->new_size || rr->new_size - pos < sizeof e)
					goto fail;
				memcpy(dst + pos, &e, sizeof e);
				pos += sizeof e;
			}
		}
		if (pos != rr->new_size)
			goto fail;
	}

	/* extended string table: original prefix + redirected DT_NEEDED */
	if (nred) {
		unsigned char *sd = buf + data_off_s + str_data_off;
		size_t cur = (size_t)str_old_size;

		memcpy(sd, v->data + str_old_off, cur);
		for (i = 0; i < nred; i++) {
			size_t l = strlen(red[i].name) + 1;

			red[i].str_off = cur;
			memcpy(sd + cur, red[i].name, l);
			cur += l;
		}
		if (cur != str_new_size)
			goto fail;
	}

	/* copied symbol table with the IFUNC entries retyped */
	if (p->nifuncs) {
		ElfW(Sym) *ns = (ElfW(Sym) *)(buf + data_off_s +
					     sym_data_off);

		memcpy(ns, v->data + p->symtab_off,
		       p->nsyms * sizeof(ElfW(Sym)));
		for (i = 0; i < p->nifuncs; i++) {
			size_t idx = p->ifuncs[i].sym_index;
			uint64_t tramp = code_vaddr +
				((uint64_t)p->nslots + i) *
				G2M_IREL_TRAMP_STRIDE;

			if (idx >= p->nsyms)
				goto fail;
			ns[idx].st_info = (unsigned char)
				(((ns[idx].st_info >> 4) & 0xf) << 4 |
				 STT_FUNC);
			ns[idx].st_value = (ElfW(Addr))tramp;
		}
	}

	/* rebuilt dynamic section */
	{
		ElfW(Dyn) *nd = (ElfW(Dyn) *)(buf + data_off_s +
					     dyn_data_off);
		size_t k = 0;

		for (i = 0; i < v->dynnum && v->dyn[i].d_tag != DT_NULL;
		     i++) {
			ElfW(Dyn) e = v->dyn[i];
			size_t q;

			if (e.d_tag == DT_NEEDED &&
			    g2m_irel_is_ld_linux(
				    g2m_irel_dyn_string(v,
							e.d_un.d_val)))
				continue;
			if (e.d_tag == DT_NEEDED) {
				for (q = 0; q < nred; q++)
					if (red[q].dyn_index == i)
						e.d_un.d_val =
							(ElfW(Word))
							red[q].str_off;
			}
			if (nred) {
				if (e.d_tag == DT_STRTAB)
					e.d_un.d_ptr = (ElfW(Addr))
						(data_vaddr +
						 str_data_off);
				else if (e.d_tag == DT_STRSZ)
					e.d_un.d_val = (ElfW(Word))
						str_new_size;
			}
			if (p->nifuncs && e.d_tag == DT_SYMTAB)
				e.d_un.d_ptr = (ElfW(Addr))
					(data_vaddr + sym_data_off);
			for (r = 0; r < (size_t)p->nranges; r++) {
				struct g2m_irel_range *rr = &p->ranges[r];

				if (!rr->nirel)
					continue;
				if (e.d_tag == rr->tag_ptr)
					e.d_un.d_ptr = (ElfW(Addr))
						rr->new_vaddr;
				else if (e.d_tag == rr->tag_sz)
					e.d_un.d_val = (ElfW(Word))
						rr->new_size;
			}
			if (k >= dyn_count)
				goto fail;
			nd[k++] = e;
		}
		if (k + 1 != dyn_count)
			goto fail;
		nd[k].d_tag = DT_NULL;
	}

	/* new program header table, placed inside the new data segment */
	newph = calloc((size_t)phnum, sizeof *newph);
	if (!newph)
		goto fail;
	memcpy(newph, v->ph, v->phnum * sizeof *newph);
	{
		size_t pi = v->phnum;

		if (have_code) {
			newph[pi].p_type = PT_LOAD;
			newph[pi].p_flags = PF_R | PF_X;
			newph[pi].p_offset = (ElfW(Off))code_off;
			newph[pi].p_vaddr = (ElfW(Addr))code_vaddr;
			newph[pi].p_paddr = (ElfW(Addr))code_vaddr;
			newph[pi].p_filesz = (ElfW(Xword))code_size;
			newph[pi].p_memsz = (ElfW(Xword))code_size;
			newph[pi].p_align = G2M_IREL_PAGE;
			pi++;
		}
		newph[pi].p_type = PT_LOAD;
		newph[pi].p_flags = PF_R | PF_W;
		newph[pi].p_offset = (ElfW(Off))data_off;
		newph[pi].p_vaddr = (ElfW(Addr))data_vaddr;
		newph[pi].p_paddr = (ElfW(Addr))data_vaddr;
		newph[pi].p_filesz = (ElfW(Xword))data_size;
		newph[pi].p_memsz = (ElfW(Xword))data_size;
		newph[pi].p_align = G2M_IREL_PAGE;
	}
	for (i = 0; i < v->phnum; i++) {
		if (newph[i].p_type == PT_PHDR) {
			newph[i].p_offset = (ElfW(Off))
				(data_off + phdr_data_off);
			newph[i].p_vaddr = (ElfW(Addr))
				(data_vaddr + phdr_data_off);
			newph[i].p_paddr = newph[i].p_vaddr;
			newph[i].p_filesz = (ElfW(Xword))phbytes;
			newph[i].p_memsz = (ElfW(Xword))phbytes;
		} else if (newph[i].p_type == PT_DYNAMIC) {
			newph[i].p_offset = (ElfW(Off))
				(data_off + dyn_data_off);
			newph[i].p_vaddr = (ElfW(Addr))
				(data_vaddr + dyn_data_off);
			newph[i].p_paddr = newph[i].p_vaddr;
			newph[i].p_filesz = (ElfW(Xword))
				(dyn_count * sizeof(ElfW(Dyn)));
			newph[i].p_memsz = newph[i].p_filesz;
		}
	}
	memcpy(buf + data_off_s + phdr_data_off, newph,
	       (size_t)phbytes);
	free(newph);
	newph = NULL;

	{
		ElfW(Ehdr) *eh = (ElfW(Ehdr) *)buf;

		eh->e_phoff = (ElfW(Off))(data_off + phdr_data_off);
		eh->e_phnum = (ElfW(Half))phnum;
	}

	{
		const char *dump = secure_getenv("G2M_IRELATIVE_DUMP");

		if (dump && *dump) {
			static int seq;
			char name[PATH_MAX];
			int dfd;

			snprintf(name, sizeof name, "%s.%d", dump, seq++);
			dfd = open(name, O_WRONLY | O_CREAT | O_TRUNC |
				   O_CLOEXEC, 0600);

			if (dfd >= 0) {
				(void)!g2m_irel_write_all(dfd, buf, total);
				close(dfd);
			}
		}
	}

	out->ntramp = (long)ntramp;
	out->nirel = 0;
	for (r = 0; r < (size_t)p->nranges; r++)
		out->nirel += (int)p->ranges[r].nirel;
	if (g2m_irel_store(buf, total, &out->fd, out->path,
			  sizeof out->path))
		goto fail;
	free(buf);
	return 0;
fail:
	free(newph);
	free(buf);
	return -1;
}

/* ------------------------------------------------------------------ */
/* original-name registry                                             */
/* ------------------------------------------------------------------ */

/*
 * Rewritten objects are loaded from names like /proc/self/fd/17.  This
 * registry maps those names back to the canonical path the caller used.
 * Entries are fully initialized before being published with a release
 * store and are never freed, so readers (inside dl_iterate_phdr callbacks
 * or dlinfo, possibly with musl's loader lock held) need no lock at all.
 */
struct g2m_irel_name {
	char path[PATH_MAX];
	char orig[PATH_MAX];
	struct g2m_irel_name *next;
};

static _Atomic(struct g2m_irel_name *) g2m_irel_names;

static void g2m_irel_copy_str(char *dst, size_t size, const char *src)
{
	size_t n = strlen(src);

	if (n >= size)
		n = size - 1;
	memcpy(dst, src, n);
	dst[n] = 0;
}

static void g2m_irel_publish_name(const char *path, const char *orig)
{
	struct g2m_irel_name *e = malloc(sizeof *e);
	struct g2m_irel_name *head;

	if (!e)
		return;
	g2m_irel_copy_str(e->path, sizeof e->path, path);
	g2m_irel_copy_str(e->orig, sizeof e->orig, orig);
	head = atomic_load_explicit(&g2m_irel_names, memory_order_relaxed);
	do {
		e->next = head;
	} while (!atomic_compare_exchange_weak_explicit(
			&g2m_irel_names, &head, e, memory_order_release,
			memory_order_relaxed));
}

/* Strict /proc/[self|<own pid>]/fd/N parser. */
static int g2m_irel_parse_fd(const char *name, int *fd)
{
	const char *p;
	unsigned long pid = 0, num = 0;
	int digits = 0;

	if (!name || strncmp(name, "/proc/", 6) != 0)
		return 0;
	p = name + 6;
	if (!strncmp(p, "self/", 5)) {
		p += 5;
	} else {
		while (*p >= '0' && *p <= '9') {
			if (pid > (ULONG_MAX - 9) / 10)
				return 0;
			pid = pid * 10 + (unsigned long)(*p - '0');
			p++;
			digits++;
		}
		if (!digits || pid != (unsigned long)getpid() || *p != '/')
			return 0;
		p++;
	}
	if (strncmp(p, "fd/", 3) != 0)
		return 0;
	p += 3;
	digits = 0;
	while (*p >= '0' && *p <= '9') {
		if (num > (unsigned long)(INT_MAX - 9) / 10)
			return 0;
		num = num * 10 + (unsigned long)(*p - '0');
		p++;
		digits++;
	}
	if (!digits || *p)
		return 0;
	*fd = (int)num;
	return 1;
}

const char *g2m_irel_original_path(const char *name)
{
	struct g2m_irel_name *e = atomic_load_explicit(&g2m_irel_names,
						       memory_order_acquire);
	int fd = -1;

	if (!name || !e)
		return name;
	/* Our images are named either /proc/self/fd/N or a
	 * g2m-irelative-XXXXXX temporary file. */
	if (strncmp(name, "/proc/", 6) != 0 && !strstr(name, "g2m-irelative-"))
		return name;
	(void)g2m_irel_parse_fd(name, &fd);
	for (; e; e = e->next) {
		if (!strcmp(e->path, name))
			return e->orig;
		if (fd >= 0) {
			int efd;

			if (g2m_irel_parse_fd(e->path, &efd) && efd == fd)
				return e->orig;
		}
	}
	return name;
}

/* ------------------------------------------------------------------ */
/* prepared-image cache                                               */
/* ------------------------------------------------------------------ */

struct g2m_irel_entry {
	struct stat st;
	char key[PATH_MAX];
	char path[PATH_MAX];
	int fd;
	int rewritten;
	int valid;
	long ntramp;
	struct g2m_irel_entry *next;
};

static struct g2m_irel_entry *g2m_irel_cache;	/* under the lock */
static pthread_mutex_t g2m_irel_lock = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local unsigned g2m_irel_depth;

static int g2m_irel_same_file(const struct stat *a, const struct stat *b)
{
	return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
	       a->st_size == b->st_size && a->st_mtime == b->st_mtime;
}

static struct g2m_irel_entry *g2m_irel_cache_find(const char *key,
						 const struct stat *st)
{
	struct g2m_irel_entry *e;

	for (e = g2m_irel_cache; e; e = e->next)
		if (e->valid && !strcmp(e->key, key) &&
		    g2m_irel_same_file(&e->st, st))
			return e;
	return NULL;
}

static struct g2m_irel_entry *g2m_irel_cache_add(const char *key,
						 const struct stat *st)
{
	struct g2m_irel_entry *e = calloc(1, sizeof *e);

	if (!e)
		return NULL;
	g2m_irel_copy_str(e->key, sizeof e->key, key);
	e->st = *st;
	e->fd = -1;
	e->next = g2m_irel_cache;
	g2m_irel_cache = e;
	return e;
}

/*
 * Canonical absolute path.  realpath(path, NULL) is used so an arbitrarily
 * long input cannot overflow a PATH_MAX buffer before the length is known.
 */
static int g2m_irel_canonical(const char *path, char *buf, size_t size)
{
	char *r = realpath(path, NULL);
	size_t len;

	if (!r)
		return -1;
	len = strlen(r);
	if (len >= size) {
		free(r);
		errno = ENAMETOOLONG;
		return -1;
	}
	memcpy(buf, r, len + 1);
	free(r);
	return 0;
}

struct g2m_irel_build_node {
	const char *key;
	struct g2m_irel_build_node *prev;
};

/*
 * Prepare PATH (and recursively its dependencies).  The cache lock must be
 * held.  Returns 0 for a clean pass-through, 1 when OUT names a rewritten
 * image, -1 on error.
 */
static int g2m_irel_prepare_one(const char *path, int depth,
			       struct g2m_irel_build_node *chain,
			       size_t *budget, char *out, size_t outsz)
{
	char key[PATH_MAX];
	struct stat st;
	struct g2m_irel_entry *e;
	struct g2m_irel_build_node node;
	struct g2m_irel_build_node *n;
	unsigned char *data = NULL;
	size_t size = 0, nred = 0, nneeded = 0, i;
	struct g2m_irel_elf v;
	struct g2m_irel_plan p;
	struct g2m_irel_redirect *red = NULL;
	int fd = -1, rc = -1;

	memset(&p, 0, sizeof p);
	if (depth > G2M_IREL_MAX_DEPTH) {
		errno = ELOOP;
		return -1;
	}
	if (g2m_irel_canonical(path, key, sizeof key))
		return -1;
	for (n = chain; n; n = n->prev) {
		if (!strcmp(n->key, key)) {
			errno = ELOOP;
			return -1;
		}
	}
	node.key = key;
	node.prev = chain;

	/* O_NONBLOCK so a hostile non-regular file (FIFO) cannot hang the
	 * open; it has no effect on regular files. */
	fd = open(key, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st) < 0)
		goto done;
	e = g2m_irel_cache_find(key, &st);
	if (e) {
		close(fd);
		fd = -1;
		if (e->rewritten)
			g2m_irel_copy_str(out, outsz, e->path);
		return e->rewritten;
	}
	if (++*budget > G2M_IREL_MAX_OBJECTS)
		goto done;
	if (g2m_irel_read_fd(fd, &data, &size, &st))
		goto done;
	close(fd);
	fd = -1;
	if (g2m_irel_elf_parse(&v, data, size))
		goto done;
	if (g2m_irel_plan_scan(&p, &v)) {
		g2m_irel_plan_free(&p);
		goto done;
	}

	for (i = 0; i < v.dynnum && v.dyn[i].d_tag != DT_NULL; i++) {
		const char *name;
		char dep[PATH_MAX], depout[PATH_MAX];
		struct g2m_irel_redirect *nr;
		int r;

		if (v.dyn[i].d_tag != DT_NEEDED)
			continue;
		if (++nneeded > G2M_IREL_MAX_NEEDED)
			goto done;
		name = g2m_irel_dyn_string(&v, v.dyn[i].d_un.d_val);
		if (!name || g2m_irel_is_ld_linux(name) ||
		    g2m_irel_is_self_needed(name))
			continue;
		if (g2m_irel_find_needed(key, &v, name, dep, sizeof dep)) {
			G2M_IREL_DBG("%s: dependency %s not found\n", key,
				     name);
			continue;
		}
		r = g2m_irel_prepare_one(dep, depth + 1, &node, budget,
					depout, sizeof depout);
		if (r < 0) {
			G2M_IREL_DBG("%s: dependency %s not preparable\n",
				     key, name);
			continue;
		}
		if (!r)
			continue;
		nr = realloc(red, (nred + 1) * sizeof *red);
		if (!nr)
			goto done;
		red = nr;
		red[nred].dyn_index = i;
		red[nred].name = strdup(depout);
		if (!red[nred].name)
			goto done;
		G2M_IREL_DBG("%s: redirect %s -> %s\n", key, name, depout);
		nred++;
	}

	if (!p.nslots && !p.nifuncs && !nred) {
		e = g2m_irel_cache_add(key, &st);
		if (!e)
			goto done;
		e->valid = 1;
		rc = 0;
		goto done;
	}
	{
		struct g2m_irel_built b;

		memset(&b, 0, sizeof b);
		b.fd = -1;
		if (g2m_irel_build(&b, &v, &p, red, nred))
			goto done;
		e = g2m_irel_cache_add(key, &st);
		if (!e) {
			if (b.fd >= 0)
				close(b.fd);
			goto done;
		}
		e->fd = b.fd;
		e->rewritten = 1;
		e->valid = 1;
		e->ntramp = b.ntramp;
		g2m_irel_copy_str(e->path, sizeof e->path, b.path);
		g2m_irel_publish_name(b.path, key);
		g2m_irel_copy_str(out, outsz, b.path);
		rc = 1;
	}
done:
	if (fd >= 0)
		close(fd);
	for (i = 0; i < nred; i++)
		free(red[i].name);
	free(red);
	free(data);
	g2m_irel_plan_free(&p);
	return rc;
}

/* Look up PATH without building anything: 1 rewritten, 0 clean, -1 unknown. */
static int g2m_irel_cached(const char *path, char *out, size_t outsz)
{
	char key[PATH_MAX];
	struct stat st;
	struct g2m_irel_entry *e;
	int r = -1;

	if (g2m_irel_canonical(path, key, sizeof key) ||
	    stat(key, &st))
		return -1;
	pthread_mutex_lock(&g2m_irel_lock);
	e = g2m_irel_cache_find(key, &st);
	if (e) {
		r = e->rewritten;
		if (r)
			g2m_irel_copy_str(out, outsz, e->path);
	}
	pthread_mutex_unlock(&g2m_irel_lock);
	return r;
}

/* ------------------------------------------------------------------ */
/* interposed entry points                                            */
/* ------------------------------------------------------------------ */

static void *g2m_irel_dlopen_sym;
static void *g2m_irel_dlclose_sym;

/* RTLD_NEXT skips this shim, so this is musl's implementation.  Pointer
 * stores are idempotent and a resolved slot is never cleared. */
static void *g2m_irel_next_sym(void *volatile *slot, const char *name)
{
	void *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);

	if (!p) {
		p = dlsym(RTLD_NEXT, name);
		if (p)
			__atomic_store_n(slot, p, __ATOMIC_RELEASE);
	}
	return p;
}

static int g2m_irel_enabled(void)
{
	const char *s = secure_getenv("G2M_IRELATIVE");

	return !s || strcmp(s, "0") != 0;
}

G2M_EXPORT void *dlopen(const char *file, int mode)
{
	typedef void *(*g2m_irel_dlopen_fn)(const char *, int);
	g2m_irel_dlopen_fn real = (g2m_irel_dlopen_fn)
		g2m_irel_next_sym(&g2m_irel_dlopen_sym, "dlopen");
	char out[PATH_MAX];
	int r;

	if (!real) {
		errno = ENOSYS;
		return NULL;
	}
	if (!file || !g2m_irel_enabled() || g2m_irel_depth)
		return real(file, mode);
	if (!strchr(file, '/'))
		return real(file, mode);
	/* Already one of our images: forward it untouched. */
	if (g2m_irel_original_path(file) != file)
		return real(file, mode);
	if (mode & RTLD_NOLOAD) {
		if (g2m_irel_cached(file, out, sizeof out) == 1)
			return real(out, mode);
		return real(file, mode);
	}
	g2m_irel_depth++;
	pthread_mutex_lock(&g2m_irel_lock);
	{
		size_t budget = 0;

		r = g2m_irel_prepare_one(file, 0, NULL, &budget, out,
					sizeof out);
	}
	pthread_mutex_unlock(&g2m_irel_lock);
	g2m_irel_depth--;
	if (r < 0)
		return real(file, mode);
	return real(r ? out : file, mode);
}

G2M_EXPORT int dlclose(void *handle)
{
	typedef int (*g2m_irel_dlclose_fn)(void *);
	g2m_irel_dlclose_fn real = (g2m_irel_dlclose_fn)
		g2m_irel_next_sym(&g2m_irel_dlclose_sym, "dlclose");

	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(handle);
}

/*
 * Fork safety: the prepare lock is taken by the forking thread before fork,
 * so the child inherits a consistent cache and an unlocked mutex.  The
 * child handler releases the copy that the forking thread still owns.
 */
static void g2m_irel_atfork_prepare(void)
{
	pthread_mutex_lock(&g2m_irel_lock);
}

static void g2m_irel_atfork_parent(void)
{
	pthread_mutex_unlock(&g2m_irel_lock);
}

static void g2m_irel_atfork_child(void)
{
	pthread_mutex_unlock(&g2m_irel_lock);
}

static void g2m_irel_init(void) __attribute__((constructor(101)));

static void g2m_irel_init(void)
{
	pthread_atfork(g2m_irel_atfork_prepare, g2m_irel_atfork_parent,
		       g2m_irel_atfork_child);
}

/* ------------------------------------------------------------------ */
/* test hooks                                                         */
/* ------------------------------------------------------------------ */

G2M_EXPORT int g2m_test_irel_prepared(const char *path)
{
	char key[PATH_MAX];
	struct stat st;
	struct g2m_irel_entry *e;
	int r = -1;

	if (!path || g2m_irel_canonical(path, key, sizeof key) ||
	    stat(key, &st))
		return -1;
	pthread_mutex_lock(&g2m_irel_lock);
	e = g2m_irel_cache_find(key, &st);
	if (e)
		r = e->rewritten;
	pthread_mutex_unlock(&g2m_irel_lock);
	return r;
}

G2M_EXPORT long g2m_test_irel_trampolines(const char *path)
{
	char key[PATH_MAX];
	struct stat st;
	struct g2m_irel_entry *e;
	long r = -1;

	if (!path || g2m_irel_canonical(path, key, sizeof key) ||
	    stat(key, &st))
		return -1;
	pthread_mutex_lock(&g2m_irel_lock);
	e = g2m_irel_cache_find(key, &st);
	if (e && e->rewritten)
		r = e->ntramp;
	pthread_mutex_unlock(&g2m_irel_lock);
	return r;
}

G2M_EXPORT int g2m_test_irel_validate(const char *path)
{
	struct g2m_irel_elf v;
	struct g2m_irel_plan p;
	unsigned char *data = NULL;
	size_t size = 0;
	struct stat st;
	int fd, r = -1;

	if (!path)
		return -1;
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0)
		return -1;
	memset(&p, 0, sizeof p);
	if (!g2m_irel_read_fd(fd, &data, &size, &st)) {
		if (!g2m_irel_elf_parse(&v, data, size) &&
		    !g2m_irel_plan_scan(&p, &v))
			r = 0;
	}
	g2m_irel_plan_free(&p);
	free(data);
	close(fd);
	return r;
}
