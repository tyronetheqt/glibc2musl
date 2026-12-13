/*
 * glibc-style arguments for .init_array constructors.
 *
 * glibc calls every init function as fn(argc, argv, envp); musl calls it
 * with no arguments, so a constructor that reads them (Steam/Chromium
 * does) sees leftover registers (rdi/rsi/rdx on x86-64) or stack words
 * (i386) from the loader and asserts or faults.
 *
 * The shim interposes __libc_start_main: the executable's _start calls it
 * through the PLT, and the shim precedes libc in the lookup scope.  The
 * wrapper saves the exact argc/argv/envp, then walks dl_iterate_phdr and
 * rewrites each startup object's DT_INIT_ARRAY slots to point at generated
 * trampolines that load the glibc arguments and jump to the original
 * constructor.  The executable, preloads, libc and the shim itself are all
 * covered.  This runs before any constructor, while the process is still
 * single-threaded.  DT_PREINIT_ARRAY is deliberately not touched: musl
 * never runs it, so a trampoline there would never execute.  DT_INIT (the
 * legacy single pointer) is not rewritten either, and a DSO loaded later
 * by dlopen() keeps musl's no-argument call: this covers startup objects
 * only.  Slots that point outside their own object are left alone.
 *
 * Opt-in: G2M_INIT_ARRAY_ARGS=1 (read with secure_getenv).  The default
 * is off so a normal run is unchanged: no trampoline page is mapped and
 * no page protection is touched.
 *
 * Safety: the dynamic table, the init array range and every slot value
 * are validated against the object's PT_LOAD segments with overflow
 * checked arithmetic.  Trampolines are written to an RW mapping and only
 * then made RX (never RWX).  The RELRO page protections are recomputed
 * the way musl's loader applies them and restored after every page, also
 * when a later step fails.
 *
 * i386: implemented with a cdecl trampoline (push envp, argv, argc; call;
 * add esp, 12; ret), which preserves the ABI's 16-byte stack alignment.
 * Only x86-64 is exercised by the glibc test suite (there is no i386 glibc
 * fixture); i386 is compile-checked and its trampoline was also run
 * manually against the i386 musl toolchain.
 *
 * G2M_INIT_ARRAY_DEBUG=1 traces the decisions on stderr.  The exported
 * g2m_init_array_patch_count lets tests confirm that nothing is patched
 * when the option is off.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/*
 * One trampoline per init array entry, rounded up to a multiple of 16 so
 * every trampoline starts aligned.  x86-64: optional endbr64 (4) + four
 * 10-byte movabs + jmp rax (2) = 46.  i386: optional endbr32 (4) + three
 * push imm32 (15) + mov eax, imm32 (5) + call eax (2) + add esp, 12 (3)
 * + ret (1) = 30.
 */
#if G2M_WORDSIZE == 64
# define G2M_IA_STRIDE 48u
#else
# define G2M_IA_STRIDE 32u
#endif

#define G2M_IA_MAX_ENTRIES 65536u
#define G2M_IA_MAX_DYN 4096u
#define G2M_IA_MAX_PHDR 4096u

/*
 * Number of init array slots successfully rewritten.  Exported for the
 * regression test, which checks that it stays zero when the option is off.
 */
G2M_EXPORT unsigned long g2m_init_array_patch_count;

/*
 * Everything here runs before the real __libc_start_main, hence before
 * __init_libc() sets the stack canary.  The thread pointer already exists
 * (the dynamic loader created it), but a canary check would compare
 * against an uninitialised value, so no function on this path may use one.
 *
 * AddressSanitizer is disabled for the same reason: its runtime is
 * initialised from .init_array constructors, which run only after this
 * wrapper has returned into the real __libc_start_main.  An instrumented
 * function would write to shadow memory that does not exist yet and
 * crash.  UndefinedBehaviorSanitizer needs no runtime setup and stays on.
 */
#if defined(__has_attribute)
# if __has_attribute(no_sanitize_address)
#  define G2M_IA_NOASAN __attribute__((no_sanitize_address))
# endif
#endif
#ifndef G2M_IA_NOASAN
# define G2M_IA_NOASAN
#endif

#define G2M_IA_EARLY __attribute__((no_stack_protector)) G2M_IA_NOASAN

G2M_IA_EARLY
static void g2m_ia_dbg(const char *fmt, ...)
{
	const char *s = secure_getenv("G2M_INIT_ARRAY_DEBUG");
	char buf[256];
	va_list ap;
	int n;

	if (!s || !*s || !strcmp(s, "0"))
		return;
	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof buf, fmt, ap);
	va_end(ap);
	if (n > 0) {
		size_t len = (size_t)n < sizeof buf ? (size_t)n :
			sizeof buf - 1;
		ssize_t r = write(2, buf, len);

		(void)r;
	}
}

/* ------------------------------------------------------------------ */
/* checked arithmetic                                                 */
/* ------------------------------------------------------------------ */

G2M_IA_EARLY
static int g2m_ia_add(uintptr_t a, uintptr_t b, uintptr_t *out)
{
	if (a > UINTPTR_MAX - b)
		return -1;
	*out = a + b;
	return 0;
}

G2M_IA_EARLY
static uintptr_t g2m_ia_down(uintptr_t v, uintptr_t align)
{
	return v & ~(align - 1);
}

/* Round up, saturating instead of wrapping near the top of the address
 * space (the result is only used for range comparisons). */
G2M_IA_EARLY
static uintptr_t g2m_ia_up(uintptr_t v, uintptr_t align)
{
	if (v > UINTPTR_MAX - (align - 1))
		return UINTPTR_MAX & ~(align - 1);
	return (v + align - 1) & ~(align - 1);
}

/* ------------------------------------------------------------------ */
/* program header validation                                          */
/* ------------------------------------------------------------------ */

/* Is [ADDR, ADDR+LEN) fully inside a readable PT_LOAD of this object? */
G2M_IA_EARLY
static int g2m_ia_range_ok(const struct dl_phdr_info *info, uintptr_t addr,
			  size_t len)
{
	size_t i;

	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start;
		uint64_t delta, avail;

		if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_R))
			continue;
		if (g2m_ia_add(info->dlpi_addr, (uintptr_t)ph->p_vaddr,
			       &start))
			continue;
		if (addr < start)
			continue;
		delta = (uint64_t)(addr - start);
		avail = (uint64_t)ph->p_memsz;
		if (delta > avail || (uint64_t)len > avail - delta)
			continue;
		return 1;
	}
	return 0;
}

/* Is ADDR executable code of this object? */
G2M_IA_EARLY
static int g2m_ia_exec_ok(const struct dl_phdr_info *info, uintptr_t addr)
{
	size_t i;

	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start;

		if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X) ||
		    !ph->p_memsz)
			continue;
		if (g2m_ia_add(info->dlpi_addr, (uintptr_t)ph->p_vaddr,
			       &start))
			continue;
		if (addr >= start && (uint64_t)(addr - start) <
		    (uint64_t)ph->p_memsz)
			return 1;
	}
	return 0;
}

/*
 * Protection the loader left on PAGE.  PT_LOAD flags give the mapping's
 * protection; musl then mprotects [RELRO & -PAGE, (RELRO end) & -PAGE) to
 * PROT_READ (both ends rounded down, see ldso/dynlink.c), so a page in
 * that range is exactly PROT_READ.  This mirrors the loader instead of
 * guessing, which is what makes restoring the original protection safe.
 */
G2M_IA_EARLY
static int g2m_ia_page_prot(const struct dl_phdr_info *info, uintptr_t page,
			   uintptr_t pagesz, int *prot)
{
	size_t i;
	uintptr_t relro_lo = 0, relro_hi = 0;
	int found = 0, agree = 1, p = 0;

	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t start, end;

		if (ph->p_type == PT_GNU_RELRO) {
			if (g2m_ia_add(info->dlpi_addr,
				       (uintptr_t)ph->p_vaddr, &start) ||
			    g2m_ia_add(start, (uintptr_t)ph->p_memsz, &end))
				continue;
			relro_lo = g2m_ia_down(start, pagesz);
			relro_hi = g2m_ia_down(end, pagesz);
		} else if (ph->p_type == PT_LOAD && ph->p_memsz) {
			int q;

			if (g2m_ia_add(info->dlpi_addr,
				       (uintptr_t)ph->p_vaddr, &start) ||
			    g2m_ia_add(start, (uintptr_t)ph->p_memsz, &end))
				continue;
			if (page < g2m_ia_down(start, pagesz) ||
			    page >= g2m_ia_up(end, pagesz))
				continue;
			q = ((ph->p_flags & PF_R) ? PROT_READ : 0) |
			    ((ph->p_flags & PF_W) ? PROT_WRITE : 0) |
			    ((ph->p_flags & PF_X) ? PROT_EXEC : 0);
			if (!found) {
				p = q;
				found = 1;
			} else if (q != p) {
				/*
				 * Overlapping PT_LOADs with different flags:
				 * the loader maps them in order, so the final
				 * protection is not visible from the headers
				 * alone.  Refuse to guess; the slot stays
				 * unpatched and nothing is mprotected.
				 */
				agree = 0;
			}
		}
	}
	if (!found)
		return -1;
	/*
	 * musl rounds both RELRO ends down and mprotects the range to
	 * PROT_READ after relocating, so a page inside it is exactly
	 * read-only regardless of the PT_LOAD flags.
	 */
	if (relro_hi > relro_lo && page >= relro_lo && page < relro_hi) {
		*prot = PROT_READ;
		return 0;
	}
	if (!agree)
		return -1;
	*prot = p;
	return 0;
}

/* ------------------------------------------------------------------ */
/* trampoline code generation                                         */
/* ------------------------------------------------------------------ */

struct g2m_ia_ctx {
	int pass;		/* 0 count, 1 fill, 2 patch */
	uintptr_t argc;
	uintptr_t argv;
	uintptr_t envp;
	unsigned char *pool;
	size_t index;		/* entry number in this pass */
	size_t patched;
	size_t bad;
	size_t pagesz;
};

#if G2M_WORDSIZE == 64
G2M_IA_EARLY
static void g2m_ia_put64(unsigned char *p, uint64_t v)
{
	memcpy(p, &v, sizeof v);
}
#endif

#if G2M_WORDSIZE == 32
G2M_IA_EARLY
static void g2m_ia_put32(unsigned char *p, uint32_t v)
{
	memcpy(p, &v, sizeof v);
}
#endif

#if G2M_WORDSIZE == 64
/*
 * mov rdi, argc; mov rsi, argv; mov rdx, envp; mov rax, ctor; jmp rax.
 * The trampoline replaces the constructor as the target of musl's
 * indirect call, so it must be a valid IBT target when the build enables
 * branch protection (endbr64 then; a plain sequence otherwise).
 */
G2M_IA_EARLY
static void g2m_ia_gen(unsigned char *p, uintptr_t ctor,
		       const struct g2m_ia_ctx *ctx)
{
	size_t n = 0;

#if defined(__CET__) && (__CET__ & 1)
	p[n++] = 0xf3; p[n++] = 0x0f; p[n++] = 0x1e; p[n++] = 0xfa;
#endif
	p[n++] = 0x48; p[n++] = 0xbf;
	g2m_ia_put64(p + n, (uint64_t)ctx->argc); n += 8;
	p[n++] = 0x48; p[n++] = 0xbe;
	g2m_ia_put64(p + n, (uint64_t)ctx->argv); n += 8;
	p[n++] = 0x48; p[n++] = 0xba;
	g2m_ia_put64(p + n, (uint64_t)ctx->envp); n += 8;
	p[n++] = 0x48; p[n++] = 0xb8;
	g2m_ia_put64(p + n, (uint64_t)ctor); n += 8;
	p[n++] = 0xff; p[n++] = 0xe0;
}
#else /* i386 */
/*
 * cdecl: push envp, argv, argc; call ctor; add esp, 12; ret.  The call
 * keeps the return address in the ctor's expected place, and the three
 * pushes plus the call preserve the 16-byte stack alignment the ABI
 * requires at the ctor's entry.  call *eax avoids a rel32 range limit.
 */
G2M_IA_EARLY
static void g2m_ia_gen(unsigned char *p, uintptr_t ctor,
		       const struct g2m_ia_ctx *ctx)
{
	size_t n = 0;

	/*
	 * ENDBR32 unconditionally: it is a NOP on CPUs without CET (the
	 * encoding lives in the NOP space), and the slot is reached by an
	 * indirect call.  Same reasoning as endbr64 above.
	 */
	p[n++] = 0xf3; p[n++] = 0x0f; p[n++] = 0x1e; p[n++] = 0xfb;
	p[n++] = 0x68; g2m_ia_put32(p + n, (uint32_t)ctx->envp); n += 4;
	p[n++] = 0x68; g2m_ia_put32(p + n, (uint32_t)ctx->argv); n += 4;
	p[n++] = 0x68; g2m_ia_put32(p + n, (uint32_t)ctx->argc); n += 4;
	p[n++] = 0xb8; g2m_ia_put32(p + n, (uint32_t)ctor); n += 4;
	p[n++] = 0xff; p[n++] = 0xd0;	/* call *eax */
	p[n++] = 0x83; p[n++] = 0xc4; p[n++] = 0x0c;	/* add $12, esp */
	p[n++] = 0xc3;		/* ret */
}
#endif

/* The generators above must fit in one stride, with CET enabled too. */
#if G2M_WORDSIZE == 64
_Static_assert(G2M_IA_STRIDE >= 46, "x86-64 trampoline does not fit");
#else
_Static_assert(G2M_IA_STRIDE >= 30, "i386 trampoline does not fit");
#endif

/* ------------------------------------------------------------------ */
/* init array walk                                                    */
/* ------------------------------------------------------------------ */

typedef int (*g2m_ia_cb)(struct dl_phdr_info *, size_t, void *);
typedef int (*g2m_ia_iter_fn)(g2m_ia_cb, void *);

static g2m_ia_iter_fn g2m_ia_real_phdr;

G2M_IA_EARLY
static int g2m_ia_object(struct dl_phdr_info *info, size_t size, void *data);

G2M_IA_EARLY
static int g2m_ia_walk(struct g2m_ia_ctx *ctx)
{
	if (!g2m_ia_real_phdr) {
		union {
			void *p;
			g2m_ia_iter_fn f;
		} u;

		u.p = dlsym(RTLD_NEXT, "dl_iterate_phdr");
		g2m_ia_real_phdr = u.f;
		if (!g2m_ia_real_phdr)
			return -1;
	}
	return g2m_ia_real_phdr(g2m_ia_object, ctx);
}

G2M_IA_EARLY
static int g2m_ia_object(struct dl_phdr_info *info, size_t size, void *data)
{
	struct g2m_ia_ctx *ctx = data;
	const ElfW(Dyn) *dyn = 0;
	uintptr_t init = 0, init_sz = 0, end;
	size_t ndyn = 0, n, i;
	int have_init = 0, have_sz = 0;

	(void)size;
	if (!info->dlpi_phdr || !info->dlpi_phnum ||
	    info->dlpi_phnum > G2M_IA_MAX_PHDR)
		return 0;

	for (i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		uintptr_t at;

		if (ph->p_type != PT_DYNAMIC)
			continue;
		if (ph->p_memsz < sizeof(ElfW(Dyn)) ||
		    ph->p_memsz % sizeof(ElfW(Dyn)))
			return 0;
		if (g2m_ia_add(info->dlpi_addr, (uintptr_t)ph->p_vaddr,
			       &at))
			return 0;
		if (at % _Alignof(ElfW(Dyn)))
			return 0;
		if (!g2m_ia_range_ok(info, at, (size_t)ph->p_memsz))
			return 0;
		/*
		 * musl's kernel_mapped_dso records every PT_DYNAMIC and the
		 * last one wins; use the same one.  Any malformed entry
		 * above skips the whole object instead of guessing.
		 */
		dyn = (const ElfW(Dyn) *)at;
		ndyn = (size_t)(ph->p_memsz / sizeof(ElfW(Dyn)));
		if (ndyn > G2M_IA_MAX_DYN)
			ndyn = G2M_IA_MAX_DYN;
	}
	if (!dyn)
		return 0;
	for (i = 0; i < ndyn && dyn[i].d_tag != DT_NULL; i++) {
		if (dyn[i].d_tag == DT_INIT_ARRAY) {
			if (have_init)
				return 0;
			init = (uintptr_t)dyn[i].d_un.d_ptr;
			have_init = 1;
		} else if (dyn[i].d_tag == DT_INIT_ARRAYSZ) {
			if (have_sz)
				return 0;
			init_sz = (uintptr_t)dyn[i].d_un.d_val;
			have_sz = 1;
		}
	}
	if (i == ndyn || !have_init || !have_sz || !init_sz)
		return 0;	/* no terminator, or nothing to patch */
	if (init_sz % sizeof(uintptr_t) ||
	    init_sz / sizeof(uintptr_t) > G2M_IA_MAX_ENTRIES)
		return 0;
	if (init % sizeof(uintptr_t))
		return 0;	/* entries must not straddle pages */
	if (g2m_ia_add(info->dlpi_addr, init, &init))
		return 0;
	if (g2m_ia_add(init, init_sz, &end) ||
	    !g2m_ia_range_ok(info, init, (size_t)init_sz)) {
		g2m_ia_dbg("init_array: skip %s: bad range\n",
			   info->dlpi_name ? info->dlpi_name : "<main>");
		return 0;
	}
	n = (size_t)(init_sz / sizeof(uintptr_t));

	if (ctx->pass != 2) {
		for (i = 0; i < n; i++) {
			uintptr_t ctor;

			memcpy(&ctor, (const void *)(init +
						    i * sizeof ctor),
			       sizeof ctor);
			if (!ctor || !g2m_ia_exec_ok(info, ctor)) {
				ctx->bad++;
				continue;
			}
			if (ctx->index >= G2M_IA_MAX_ENTRIES)
				break;
			if (ctx->pass == 1)
				g2m_ia_gen(ctx->pool + ctx->index *
					   G2M_IA_STRIDE, ctor, ctx);
			ctx->index++;
		}
		return 0;
	}

	/* pass 2: write the slots, page by page, restoring each page */
	{
		uintptr_t cur_page = 0;
		int cur_prot = 0, writable = 0;

		for (i = 0; i < n; i++) {
			uintptr_t slot = init + i * sizeof(uintptr_t);
			uintptr_t ctor, page, tramp;

			memcpy(&ctor, (const void *)slot, sizeof ctor);
			if (!ctor || !g2m_ia_exec_ok(info, ctor)) {
				ctx->bad++;
				continue;
			}
			if (ctx->index >= G2M_IA_MAX_ENTRIES)
				break;
			tramp = (uintptr_t)ctx->pool +
				ctx->index * G2M_IA_STRIDE;
			ctx->index++;
			page = g2m_ia_down(slot, ctx->pagesz);
			if (page != cur_page) {
				if (writable &&
				    mprotect((void *)cur_page, ctx->pagesz,
					     cur_prot) != 0)
					g2m_ia_dbg("init_array: cannot "
						   "restore page %p\n",
						   (void *)cur_page);
				cur_page = page;
				writable = 0;
				if (g2m_ia_page_prot(info, page, ctx->pagesz,
						     &cur_prot) == 0 &&
				    mprotect((void *)page, ctx->pagesz,
					     PROT_READ | PROT_WRITE) == 0)
					writable = 1;
				else
					g2m_ia_dbg("init_array: cannot "
						   "write page %p\n",
						   (void *)page);
			}
			if (writable) {
				memcpy((void *)slot, &tramp, sizeof tramp);
				ctx->patched++;
			}
		}
		if (writable &&
		    mprotect((void *)cur_page, ctx->pagesz, cur_prot))
			g2m_ia_dbg("init_array: cannot restore page %p\n",
				   (void *)cur_page);
	}
	return 0;
}

/*
 * Count, generate, make the pool executable, then rewrite the slots.
 * Nothing points at the pool before it is RX, and a failure at any stage
 * leaves the program running with musl's ordinary no-argument calls.
 */
G2M_IA_EARLY
static void g2m_ia_patch(uintptr_t argc, uintptr_t argv, uintptr_t envp)
{
	struct g2m_ia_ctx ctx;
	unsigned char *pool;
	size_t total, bytes;

	memset(&ctx, 0, sizeof ctx);
	ctx.pagesz = (uintptr_t)getpagesize();
	if (ctx.pagesz < sizeof(uintptr_t) ||
	    (ctx.pagesz & (ctx.pagesz - 1)))
		return;
	ctx.argc = argc;
	ctx.argv = argv;
	ctx.envp = envp;
	ctx.pass = 0;
	if (g2m_ia_walk(&ctx) || ctx.index == 0)
		return;
	total = ctx.index;
	if (total > SIZE_MAX / G2M_IA_STRIDE)
		return;
	bytes = total * G2M_IA_STRIDE;
	pool = mmap(0, bytes, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pool == MAP_FAILED)
		return;
	ctx.pool = pool;
	ctx.index = 0;
	ctx.pass = 1;
	if (g2m_ia_walk(&ctx) || ctx.index != total) {
		munmap(pool, bytes);
		return;
	}
	if (mprotect(pool, bytes, PROT_READ | PROT_EXEC) != 0) {
		munmap(pool, bytes);
		return;
	}
	ctx.index = 0;
	ctx.pass = 2;
	if (g2m_ia_walk(&ctx))
		g2m_ia_dbg("init_array: walk failed while patching\n");
	g2m_ia_dbg("init_array: %zu entries patched, %zu skipped\n",
		   ctx.patched, ctx.bad);
	g2m_init_array_patch_count += ctx.patched;
}

/* ------------------------------------------------------------------ */
/* __libc_start_main interposition                                    */
/* ------------------------------------------------------------------ */

typedef int (*g2m_lsm_fn)(int (*)(int, char **, char **), int, char **,
			  void (*)(void), void (*)(void), void (*)(void));

static g2m_lsm_fn g2m_lsm_real;

/*
 * The executable's _start calls this through its PLT, so the shim's
 * definition is used.  argc/argv are the kernel's exact values and envp
 * directly follows argv; nothing is guessed from /proc/self/cmdline.
 * The real implementation is resolved with RTLD_NEXT (never our own
 * symbol) and the extra stack_end argument glibc passes is ignored,
 * exactly as musl ignores it.
 */
G2M_IA_EARLY
G2M_EXPORT int __libc_start_main(int (*main)(int, char **, char **), int argc,
				 char **argv, void (*init)(void),
				 void (*fini)(void), void (*rtld_fini)(void))
{
	const char *opt = secure_getenv("G2M_INIT_ARRAY_ARGS");

	if (opt && *opt && strcmp(opt, "0") != 0 && argc >= 0 && argv) {
		uintptr_t base = (uintptr_t)(void *)argv;
		uintptr_t n = (uintptr_t)(unsigned int)argc + 1;
		uintptr_t off = n * sizeof(char *);

		if (n <= UINTPTR_MAX / sizeof(char *) &&
		    base <= UINTPTR_MAX - off)
			g2m_ia_patch((uintptr_t)(unsigned int)argc, base,
				     base + off);
	}
	if (!g2m_lsm_real) {
		union {
			void *p;
			g2m_lsm_fn f;
		} u;

		u.p = dlsym(RTLD_NEXT, "__libc_start_main");
		g2m_lsm_real = u.f;
		if (!g2m_lsm_real)
			_exit(127);
	}
	return g2m_lsm_real(main, argc, argv, init, fini, rtld_fini);
}
