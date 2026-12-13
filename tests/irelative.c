/*
 * irelative.c -- regression test for src/lib/irelative.c.
 *
 * Builds tiny DSOs at runtime (there is no compiler at test time and no way
 * to add fixture binaries to the test harness), then dlopens them through
 * the shim:
 *
 *   - a clean DSO: no IRELATIVE/IFUNC, must pass through unchanged;
 *   - a dirty DSO: IRELATIVE slots (including one in PT_GNU_RELRO), a
 *     STT_GNU_IFUNC symbol, a resolver that calls dlsym(), and a resolver
 *     that reads another relocated pointer;
 *   - a dependency DSO with its own IRELATIVE and a root that needs it;
 *   - a clean root that must be rewritten only to redirect DT_NEEDED.
 *
 * The checks cover lazy resolution, resolve-once, RELRO, concurrent first
 * call, dlsym from a resolver, dependency chains, the G2M_IRELATIVE=0
 * escape hatch and the name mapping used by dladdr/dlinfo/
 * _dl_find_object.  Malformed images are fed to dlopen() as well: the
 * rewriter must refuse them without crashing.
 *
 * The fixture builder emits x86-64 ELF; on other targets the test skips.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__,	\
			       #cond);					\
			failures++;					\
		}							\
	} while (0)

#if defined(__x86_64__)

/* ------------------------------------------------------------------ */
/* fixture image layout                                               */
/* ------------------------------------------------------------------ */

#define IMG_RW 0x1000u		/* RW segment: slots (RELRO) + data */
#define IMG_DATA 0x2000u
#define IMG_SIZE 0x3000u
#define IMG_RO_CODE 0x120u	/* Ehdr + 4 Phdr */

#define SLOT(i) (IMG_RW + (uint64_t)(i) * 8)

enum {
	/* data words (fixed vaddrs) */
	L_D_RUNS, L_D_ONE, L_D_TWO, L_D_ORD, L_D_DLSYM,
	L_D_LATE, L_D_TARGET, L_D_GOT, L_D_IFUNC, L_D_NAME,
	L_D_RFLAG, L_D_RRUNS,
	/* code labels */
	L_IMPL_V, L_IMPL_ONE, L_IMPL_TWO, L_IMPL_BAD, L_IMPL_GOOD,
	L_TARGET_IMPL,
	L_RES_V, L_RES_ONE, L_RES_TWO, L_RES_ORD, L_RES_CONST,
	L_RES_DLSYM, L_IFUNC_RES,
	L_ORD_BAD, L_RECUR_DONE,
	L_RES_RECUR,
	L_CALL_V, L_CALL_ONE, L_CALL_PAIR, L_CALL_ORD, L_CALL_CONST,
	L_CALL_DLSYM, L_CALL_IFUNC, L_CALL_RECUR,
	L_GET_RUNS, L_GET_ONE, L_GET_ORD, L_GET_DLSYM, L_GET_RRECUR,
	L_PLT_DLSYM,
	NLABELS
};

static const uint64_t fx_fixed[NLABELS] = {
	[L_D_RUNS] = IMG_DATA + 0x00,
	[L_D_ONE] = IMG_DATA + 0x08,
	[L_D_TWO] = IMG_DATA + 0x10,
	[L_D_ORD] = IMG_DATA + 0x18,
	[L_D_DLSYM] = IMG_DATA + 0x20,
	[L_D_LATE] = IMG_DATA + 0x28,
	[L_D_TARGET] = IMG_DATA + 0x30,
	[L_D_GOT] = IMG_DATA + 0x38,
	[L_D_IFUNC] = IMG_DATA + 0x40,
	[L_D_NAME] = IMG_DATA + 0x50,
	[L_D_RFLAG] = IMG_DATA + 0x60,
	[L_D_RRUNS] = IMG_DATA + 0x68,
};

#define FX_DYN_OFF 0x80u	/* dynamic entries in the data page */

struct fx {
	unsigned char img[IMG_SIZE];
	unsigned char code[0x800];
	size_t clen;
	uint64_t label[NLABELS];
	struct { size_t at; int label; } p32[256];
	size_t np32;
	struct { size_t at; uint64_t target; } a32[64];
	size_t na32;
	struct { size_t at; int label; } p8[64];
	size_t np8;
	int simple;		/* dep/clean fixture */
	int gnu_hash;		/* use DT_GNU_HASH instead of DT_HASH */
	int with_irel;
	int with_ifunc;
	int with_dlsym;
	const char *needed;
	const char *symname;
	int symvalue;
};

static void fx_put(unsigned char *p, uint64_t v, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		p[i] = (unsigned char)(v >> (8 * i));
}

static void fx_b(struct fx *f, unsigned char b)
{
	if (f->clen >= sizeof f->code) {
		printf("FAIL: fixture code overflow\n");
		exit(1);
	}
	f->code[f->clen++] = b;
}

static void fx_u32(struct fx *f, uint32_t v)
{
	unsigned char b[4];

	fx_put(b, v, 4);
	for (int i = 0; i < 4; i++)
		fx_b(f, b[i]);
}

static void fx_label(struct fx *f, int l)
{
	f->label[l] = IMG_RO_CODE + f->clen;
}

static void fx_disp32(struct fx *f, int l)
{
	if (f->np32 >= sizeof f->p32 / sizeof f->p32[0]) {
		printf("FAIL: fixture patch overflow\n");
		exit(1);
	}
	f->p32[f->np32].at = f->clen;
	f->p32[f->np32].label = l;
	f->np32++;
	fx_u32(f, 0);
}

static void fx_abs32(struct fx *f, uint64_t target)
{
	if (f->na32 >= sizeof f->a32 / sizeof f->a32[0]) {
		printf("FAIL: fixture patch overflow\n");
		exit(1);
	}
	f->a32[f->na32].at = f->clen;
	f->a32[f->na32].target = target;
	f->na32++;
	fx_u32(f, 0);
}

static void fx_rel8(struct fx *f, int l)
{
	if (f->np8 >= sizeof f->p8 / sizeof f->p8[0]) {
		printf("FAIL: fixture patch overflow\n");
		exit(1);
	}
	f->p8[f->np8].at = f->clen;
	f->p8[f->np8].label = l;
	f->np8++;
	fx_b(f, 0);
}

static void fx_resolve(struct fx *f)
{
	size_t i;

	for (i = 0; i < f->np32; i++) {
		int64_t d = (int64_t)f->label[f->p32[i].label] -
			(int64_t)(IMG_RO_CODE + f->p32[i].at + 4);
		int32_t d32 = (int32_t)d;

		if ((int64_t)d32 != d) {
			printf("FAIL: fixture disp32 overflow\n");
			exit(1);
		}
		memcpy(f->code + f->p32[i].at, &d32, 4);
	}
	for (i = 0; i < f->na32; i++) {
		int64_t d = (int64_t)f->a32[i].target -
			(int64_t)(IMG_RO_CODE + f->a32[i].at + 4);
		int32_t d32 = (int32_t)d;

		if ((int64_t)d32 != d) {
			printf("FAIL: fixture abs32 overflow\n");
			exit(1);
		}
		memcpy(f->code + f->a32[i].at, &d32, 4);
	}
	for (i = 0; i < f->np8; i++) {
		int64_t d = (int64_t)f->label[f->p8[i].label] -
			(int64_t)(IMG_RO_CODE + f->p8[i].at + 1);

		if (d < -128 || d > 127) {
			printf("FAIL: fixture rel8 overflow\n");
			exit(1);
		}
		f->code[f->p8[i].at] = (unsigned char)(int8_t)d;
	}
}

/* Little x86-64 emitters used by both fixture shapes. */
static void fx_lea(struct fx *f, int l)
{
	fx_b(f, 0x48); fx_b(f, 0x8d); fx_b(f, 0x05); fx_disp32(f, l);
}

static void fx_incq(struct fx *f, int l)
{
	fx_b(f, 0x48); fx_b(f, 0xff); fx_b(f, 0x05); fx_disp32(f, l);
}

static void fx_mov_data_eax(struct fx *f, int l)
{
	fx_b(f, 0x8b); fx_b(f, 0x05); fx_disp32(f, l);
}

static void fx_ret_imm(struct fx *f, int label, uint32_t v)
{
	fx_label(f, label);
	fx_b(f, 0xb8);
	fx_u32(f, v);
	fx_b(f, 0xc3);
}

static void fx_call_slot(struct fx *f, int label, uint64_t slot)
{
	fx_label(f, label);
	fx_b(f, 0x48); fx_b(f, 0x8b); fx_b(f, 0x05);
	fx_abs32(f, slot);
	fx_b(f, 0xff); fx_b(f, 0xe0);		/* jmp *%rax */
}

static void fx_get_counter(struct fx *f, int label, int data)
{
	fx_label(f, label);
	fx_mov_data_eax(f, data);
	fx_b(f, 0xc3);
}

#endif /* __x86_64__ */

#if defined(__x86_64__)

struct fx_sym {
	const char *name;
	uint64_t value;
	unsigned char info;
	unsigned char shndx;
};

#define FX_PAGE 0x1000u

static uint32_t fx_gnu_hash(const char *s)
{
	uint32_t h = 5381;

	while (*s)
		h = h * 33 + (unsigned char)*s++;
	return h;
}

static uint32_t fx_elf_hash(const char *s)
{
	uint32_t h = 0;

	while (*s) {
		uint32_t g;

		h = (h << 4) + (unsigned char)*s++;
		g = h & 0xf0000000u;
		if (g)
			h ^= g >> 24;
		h &= ~g;
	}
	return h;
}

static void fx_emit_full(struct fx *f)
{
	fx_ret_imm(f, L_IMPL_V, 42);
	fx_ret_imm(f, L_IMPL_ONE, 1);
	fx_ret_imm(f, L_IMPL_TWO, 2);
	fx_ret_imm(f, L_IMPL_BAD, 7);
	fx_ret_imm(f, L_IMPL_GOOD, 42);
	fx_ret_imm(f, L_TARGET_IMPL, 43);

	fx_label(f, L_RES_V);
	fx_incq(f, L_D_RUNS);
	fx_lea(f, L_IMPL_V);
	fx_b(f, 0xc3);
	fx_label(f, L_RES_ONE);
	fx_incq(f, L_D_ONE);
	fx_lea(f, L_IMPL_ONE);
	fx_b(f, 0xc3);
	fx_label(f, L_RES_TWO);
	fx_incq(f, L_D_TWO);
	fx_lea(f, L_IMPL_TWO);
	fx_b(f, 0xc3);
	fx_label(f, L_RES_CONST);
	fx_lea(f, L_IMPL_GOOD);
	fx_b(f, 0xc3);
	fx_label(f, L_IFUNC_RES);
	fx_lea(f, L_IMPL_V);
	fx_b(f, 0xc3);

	/* The RELATIVE relocation for late_ptr must already be applied. */
	fx_label(f, L_RES_ORD);
	fx_b(f, 0x48); fx_b(f, 0x8b); fx_b(f, 0x05);
	fx_disp32(f, L_D_LATE);
	fx_b(f, 0x48); fx_b(f, 0x8d); fx_b(f, 0x0d);
	fx_disp32(f, L_D_TARGET);
	fx_b(f, 0x48); fx_b(f, 0x39); fx_b(f, 0xc8);	/* cmp %rcx,%rax */
	fx_b(f, 0x75); fx_rel8(f, L_ORD_BAD);
	fx_b(f, 0x8b); fx_b(f, 0x0d);
	fx_disp32(f, L_D_TARGET);			/* mov target,%ecx */
	fx_b(f, 0x83); fx_b(f, 0xf9); fx_b(f, 0x2a);	/* cmp $42,%ecx */
	fx_b(f, 0x75); fx_rel8(f, L_ORD_BAD);
	fx_incq(f, L_D_ORD);
	fx_lea(f, L_IMPL_GOOD);
	fx_b(f, 0xc3);
	fx_label(f, L_ORD_BAD);
	fx_lea(f, L_IMPL_BAD);
	fx_b(f, 0xc3);

	/* Resolver that re-enters its own slot exactly once. */
	fx_label(f, L_RES_RECUR);
	fx_incq(f, L_D_RRUNS);
	fx_mov_data_eax(f, L_D_RFLAG);
	fx_b(f, 0x85); fx_b(f, 0xc0);			/* test %eax,%eax */
	fx_b(f, 0x75); fx_rel8(f, L_RECUR_DONE);
	fx_b(f, 0xb9); fx_u32(f, 1);			/* mov $1,%ecx */
	fx_b(f, 0x89); fx_b(f, 0x0d);
	fx_disp32(f, L_D_RFLAG);				/* mov %ecx,flag */
	fx_b(f, 0x48); fx_b(f, 0x8b); fx_b(f, 0x05);
	fx_abs32(f, SLOT(6));
	fx_b(f, 0x48); fx_b(f, 0x83); fx_b(f, 0xec); fx_b(f, 0x08);
	fx_b(f, 0xff); fx_b(f, 0xd0);			/* call *%rax */
	fx_b(f, 0x48); fx_b(f, 0x83); fx_b(f, 0xc4); fx_b(f, 0x08);
	fx_label(f, L_RECUR_DONE);
	fx_lea(f, L_IMPL_GOOD);
	fx_b(f, 0xc3);

	/* Resolver that calls dlsym(RTLD_DEFAULT, "target_impl"). */
	fx_label(f, L_RES_DLSYM);
	fx_incq(f, L_D_DLSYM);
	fx_b(f, 0x48); fx_b(f, 0x83); fx_b(f, 0xec); fx_b(f, 0x08);
	fx_b(f, 0x31); fx_b(f, 0xff);			/* xor %edi,%edi */
	fx_b(f, 0x48); fx_b(f, 0x8d); fx_b(f, 0x35);
	fx_disp32(f, L_D_NAME);				/* lea name,%rsi */
	fx_b(f, 0xff); fx_b(f, 0x15); fx_disp32(f, L_D_GOT);
	fx_b(f, 0x48); fx_b(f, 0x83); fx_b(f, 0xc4); fx_b(f, 0x08);
	fx_b(f, 0xc3);

	fx_label(f, L_PLT_DLSYM);
	fx_b(f, 0xff); fx_b(f, 0x25); fx_disp32(f, L_D_GOT);

	fx_call_slot(f, L_CALL_V, SLOT(0));
	fx_call_slot(f, L_CALL_ONE, SLOT(1));
	fx_call_slot(f, L_CALL_ORD, SLOT(3));
	fx_call_slot(f, L_CALL_CONST, SLOT(4));
	fx_call_slot(f, L_CALL_DLSYM, SLOT(5));
	fx_call_slot(f, L_CALL_RECUR, SLOT(6));

	fx_label(f, L_CALL_PAIR);
	fx_b(f, 0x48); fx_b(f, 0x83); fx_b(f, 0xec); fx_b(f, 0x08);
	fx_b(f, 0x48); fx_b(f, 0x8b); fx_b(f, 0x05);
	fx_abs32(f, SLOT(1));
	fx_b(f, 0xff); fx_b(f, 0xd0);
	fx_b(f, 0x89); fx_b(f, 0xc1);			/* mov %eax,%ecx */
	fx_b(f, 0x48); fx_b(f, 0x8b); fx_b(f, 0x05);
	fx_abs32(f, SLOT(2));
	fx_b(f, 0xff); fx_b(f, 0xd0);
	fx_b(f, 0x01); fx_b(f, 0xc8);			/* add %ecx,%eax */
	fx_b(f, 0x48); fx_b(f, 0x83); fx_b(f, 0xc4); fx_b(f, 0x08);
	fx_b(f, 0xc3);

	fx_label(f, L_CALL_IFUNC);
	fx_b(f, 0x48); fx_b(f, 0x8b); fx_b(f, 0x05);
	fx_disp32(f, L_D_IFUNC);
	fx_b(f, 0xff); fx_b(f, 0xe0);

	fx_get_counter(f, L_GET_RUNS, L_D_RUNS);
	fx_get_counter(f, L_GET_ONE, L_D_ONE);
	fx_get_counter(f, L_GET_ORD, L_D_ORD);
	fx_get_counter(f, L_GET_DLSYM, L_D_DLSYM);
	fx_get_counter(f, L_GET_RRECUR, L_D_RRUNS);
}

static void fx_emit_simple(struct fx *f)
{
	fx_ret_imm(f, L_IMPL_V, f->symvalue);
	if (f->with_irel) {
		fx_label(f, L_RES_V);
		fx_incq(f, L_D_RUNS);
		fx_lea(f, L_IMPL_V);
		fx_b(f, 0xc3);
		fx_call_slot(f, L_CALL_V, SLOT(0));
	} else {
		fx_label(f, L_CALL_V);
		fx_b(f, 0xb8);
		fx_u32(f, (uint32_t)f->symvalue);
		fx_b(f, 0xc3);
	}
	fx_get_counter(f, L_GET_RUNS, L_D_RUNS);
}

static int fx_finish(struct fx *f, const char *path)
{
	struct fx_sym syms[40];
	size_t name_off[40];
	size_t nsym = 0, i;
	int idx_ifunc = -1, idx_dlsym = -1;
	unsigned char str[1024];
	size_t strsz = 1;
	Elf64_Rela rela[32], relapl[8];
	size_t nrela = 0, nrelapl = 0;
	Elf64_Dyn dyn[32];
	size_t ndyn = 0;
	size_t ro, dynstr_off, dynsym_off, hash_off, rela_off = 0;
	size_t relapl_off = 0;
	size_t need_off = 0, run_off;
	Elf64_Ehdr *eh;
	Elf64_Phdr *ph;
	int fd;

	memset(f->img, 0, sizeof f->img);
	memset(f->label, 0, sizeof f->label);
	memcpy(f->label, fx_fixed, sizeof fx_fixed);
	f->clen = 0;
	f->np32 = f->na32 = f->np8 = 0;

	if (f->simple)
		fx_emit_simple(f);
	else
		fx_emit_full(f);
	fx_resolve(f);

	syms[nsym].name = "";
	syms[nsym].value = 0;
	syms[nsym].info = 0;
	syms[nsym].shndx = SHN_UNDEF;
	nsym++;

#define FX_SYM(nm, val, typ, sh) do {				\
	syms[nsym].name = (nm);					\
	syms[nsym].value = (val);				\
	syms[nsym].info = (unsigned char)((STB_GLOBAL << 4) | (typ)); \
	syms[nsym].shndx = (sh);					\
	nsym++;							\
} while (0)

	if (f->simple) {
		FX_SYM(f->symname, f->label[L_CALL_V], STT_FUNC, 1);
		if (f->with_irel)
			FX_SYM("simple_runs", f->label[L_GET_RUNS],
			       STT_FUNC, 1);
	} else {
		FX_SYM("call_value", f->label[L_CALL_V], STT_FUNC, 1);
		FX_SYM("call_one", f->label[L_CALL_ONE], STT_FUNC, 1);
		FX_SYM("call_pair", f->label[L_CALL_PAIR], STT_FUNC, 1);
		FX_SYM("call_ordered", f->label[L_CALL_ORD], STT_FUNC, 1);
		FX_SYM("call_const", f->label[L_CALL_CONST], STT_FUNC, 1);
		FX_SYM("get_runs", f->label[L_GET_RUNS], STT_FUNC, 1);
		FX_SYM("get_one_runs", f->label[L_GET_ONE], STT_FUNC, 1);
		FX_SYM("get_ordered_runs", f->label[L_GET_ORD], STT_FUNC, 1);
		FX_SYM("target_impl", f->label[L_TARGET_IMPL], STT_FUNC, 1);
		FX_SYM("call_dlsym", f->label[L_CALL_DLSYM], STT_FUNC, 1);
		FX_SYM("call_ifunc", f->label[L_CALL_IFUNC], STT_FUNC, 1);
		FX_SYM("get_dlsym_runs", f->label[L_GET_DLSYM], STT_FUNC, 1);
		FX_SYM("call_recur", f->label[L_CALL_RECUR], STT_FUNC, 1);
		FX_SYM("get_recur_runs", f->label[L_GET_RRECUR], STT_FUNC, 1);
		FX_SYM("ptr_value", SLOT(0), STT_OBJECT, 1);
		FX_SYM("ptr_const", SLOT(4), STT_OBJECT, 1);
		if (f->with_ifunc) {
			idx_ifunc = (int)nsym;
			FX_SYM("ifunc_sym", f->label[L_IFUNC_RES],
			       STT_GNU_IFUNC, 1);
		}
		if (f->with_dlsym) {
			idx_dlsym = (int)nsym;
			FX_SYM("dlsym", 0, STT_NOTYPE, SHN_UNDEF);
		}
	}
#undef FX_SYM

	/* string table */
	str[0] = 0;
	for (i = 0; i < nsym; i++) {
		size_t l = strlen(syms[i].name) + 1;

		if (strsz + l > sizeof str)
			return -1;
		name_off[i] = strsz;
		memcpy(str + strsz, syms[i].name, l);
		strsz += l;
	}
	if (f->needed) {
		size_t l = strlen(f->needed) + 1;

		if (strsz + l > sizeof str)
			return -1;
		need_off = strsz;
		memcpy(str + strsz, f->needed, l);
		strsz += l;
	}
	run_off = strsz;
	if (strsz + 8 > sizeof str)
		return -1;
	memcpy(str + strsz, "$ORIGIN", 8);
	strsz += 8;

	/* layout of the read-only segment */
	ro = IMG_RO_CODE + f->clen;
	ro = (ro + 7) & ~(size_t)7;
	dynstr_off = ro;
	ro += strsz;
	ro = (ro + 7) & ~(size_t)7;
	dynsym_off = ro;
	ro += nsym * sizeof(Elf64_Sym);
	ro = (ro + 3) & ~(size_t)3;
	hash_off = ro;
	ro += f->gnu_hash ? 16 + 8 + 4 + (nsym - 1) * 4
			  : 8 + 8 * 4 + nsym * 4;
	ro = (ro + 7) & ~(size_t)7;

	/* relocation entries */
	if (f->simple && f->with_irel) {
		rela[nrela].r_offset = SLOT(0);
		rela[nrela].r_info = ELF64_R_INFO(0, R_X86_64_IRELATIVE);
		rela[nrela].r_addend = (Elf64_Sxword)f->label[L_RES_V];
		nrela++;
	} else if (!f->simple) {
		static const int res[7] = {
			L_RES_V, L_RES_ONE, L_RES_TWO,
			L_RES_ORD, L_RES_CONST, L_RES_DLSYM,
			L_RES_RECUR
		};

		for (i = 0; i < 7; i++) {
			rela[nrela].r_offset = SLOT(i);
			rela[nrela].r_info =
				ELF64_R_INFO(0, R_X86_64_IRELATIVE);
			rela[nrela].r_addend =
				(Elf64_Sxword)f->label[res[i]];
			nrela++;
		}
		rela[nrela].r_offset = f->label[L_D_LATE];
		rela[nrela].r_info = ELF64_R_INFO(0, R_X86_64_RELATIVE);
		rela[nrela].r_addend = (Elf64_Sxword)f->label[L_D_TARGET];
		nrela++;
		if (idx_ifunc >= 0) {
			rela[nrela].r_offset = f->label[L_D_IFUNC];
			rela[nrela].r_info = ELF64_R_INFO(
				(Elf64_Xword)idx_ifunc, R_X86_64_64);
			rela[nrela].r_addend = 0;
			nrela++;
		}
		if (idx_dlsym >= 0) {
			relapl[nrelapl].r_offset = f->label[L_D_GOT];
			relapl[nrelapl].r_info = ELF64_R_INFO(
				(Elf64_Xword)idx_dlsym, R_X86_64_JUMP_SLOT);
			relapl[nrelapl].r_addend = 0;
			nrelapl++;
		}
	}
	if (nrela) {
		rela_off = ro;
		ro += nrela * sizeof(Elf64_Rela);
	}
	if (nrelapl) {
		ro = (ro + 7) & ~(size_t)7;
		relapl_off = ro;
		ro += nrelapl * sizeof(Elf64_Rela);
	}
	if (ro > IMG_RW)
		return -1;

	/* dynamic entries */
#define FX_DYN(tag, val) do {					\
	if (ndyn >= sizeof dyn / sizeof dyn[0])			\
		return -1;					\
	dyn[ndyn].d_tag = (tag);					\
	dyn[ndyn].d_un.d_val = (val);				\
	ndyn++;							\
} while (0)
	if (f->gnu_hash)
		FX_DYN(DT_GNU_HASH, hash_off);
	else
		FX_DYN(DT_HASH, hash_off);
	FX_DYN(DT_STRTAB, dynstr_off);
	FX_DYN(DT_STRSZ, strsz);
	FX_DYN(DT_SYMTAB, dynsym_off);
	FX_DYN(DT_SYMENT, sizeof(Elf64_Sym));
	if (nrela) {
		FX_DYN(DT_RELA, rela_off);
		FX_DYN(DT_RELASZ, nrela * sizeof(Elf64_Rela));
		FX_DYN(DT_RELAENT, sizeof(Elf64_Rela));
	}
	if (nrelapl) {
		FX_DYN(DT_JMPREL, relapl_off);
		FX_DYN(DT_PLTRELSZ, nrelapl * sizeof(Elf64_Rela));
		FX_DYN(DT_PLTREL, DT_RELA);
	}
	if (f->needed)
		FX_DYN(DT_NEEDED, need_off);
	FX_DYN(DT_RUNPATH, run_off);
	FX_DYN(DT_NULL, 0);
#undef FX_DYN
	if (FX_DYN_OFF + ndyn * sizeof(Elf64_Dyn) > IMG_SIZE - IMG_DATA)
		return -1;

	/* write the image */
	memcpy(f->img + IMG_RO_CODE, f->code, f->clen);
	memcpy(f->img + dynstr_off, str, strsz);
	for (i = 0; i < nsym; i++) {
		Elf64_Sym s;

		memset(&s, 0, sizeof s);
		s.st_name = (Elf64_Word)name_off[i];
		s.st_info = syms[i].info;
		s.st_shndx = (Elf64_Section)syms[i].shndx;
		s.st_value = (Elf64_Addr)syms[i].value;
		memcpy(f->img + dynsym_off + i * sizeof s, &s, sizeof s);
	}
	if (f->gnu_hash) {
		/* One bucket: the chain is then the whole symbol run from
		 * symoffset, which is exactly what the GNU hash format
		 * requires (symbols must be contiguous per bucket). */
		uint64_t bloom = 0;
		uint32_t chain;

		for (i = 1; i < nsym; i++) {
			uint32_t gh = fx_gnu_hash(syms[i].name);

			bloom |= (uint64_t)1 << (gh % 64);
			bloom |= (uint64_t)1 << ((gh >> 6) % 64);
		}
		fx_put(f->img + hash_off, 1, 4);		/* nbuckets */
		fx_put(f->img + hash_off + 4, 1, 4);	/* symoffset */
		fx_put(f->img + hash_off + 8, 1, 4);	/* bloom_size */
		fx_put(f->img + hash_off + 12, 6, 4);	/* bloom_shift */
		fx_put(f->img + hash_off + 16, bloom, 8);
		fx_put(f->img + hash_off + 24, nsym > 1 ? 1 : 0, 4);
		for (i = 1; i < nsym; i++) {
			chain = fx_gnu_hash(syms[i].name) & ~1u;
			if (i == nsym - 1)
				chain |= 1;
			fx_put(f->img + hash_off + 28 + (i - 1) * 4,
			       chain, 4);
		}
	} else {
		uint32_t buckets[8] = { 0 };
		uint32_t chains[40] = { 0 };

		for (i = 1; i < nsym; i++) {
			uint32_t h = fx_elf_hash(syms[i].name) % 8;

			chains[i] = buckets[h];
			buckets[h] = (uint32_t)i;
		}
		fx_put(f->img + hash_off, 8, 4);
		fx_put(f->img + hash_off + 4, nsym, 4);
		for (i = 0; i < 8; i++)
			fx_put(f->img + hash_off + 8 + i * 4, buckets[i], 4);
		for (i = 0; i < nsym; i++)
			fx_put(f->img + hash_off + 8 + 32 + i * 4,
			       chains[i], 4);
	}
	for (i = 0; i < nrela; i++)
		memcpy(f->img + rela_off + i * sizeof(Elf64_Rela),
		       &rela[i], sizeof(Elf64_Rela));
	for (i = 0; i < nrelapl; i++)
		memcpy(f->img + relapl_off + i * sizeof(Elf64_Rela),
		       &relapl[i], sizeof(Elf64_Rela));
	for (i = 0; i < ndyn; i++)
		memcpy(f->img + IMG_DATA + FX_DYN_OFF +
		       i * sizeof(Elf64_Dyn), &dyn[i], sizeof(Elf64_Dyn));
	fx_put(f->img + fx_fixed[L_D_TARGET], 42, 4);
	memcpy(f->img + fx_fixed[L_D_NAME], "target_impl", 12);

	/* program headers */
	eh = (Elf64_Ehdr *)f->img;
	ph = (Elf64_Phdr *)(f->img + sizeof *eh);
	memset(ph, 0, 4 * sizeof *ph);
	ph[0].p_type = PT_LOAD;
	ph[0].p_flags = PF_R | PF_X;
	ph[0].p_offset = 0;
	ph[0].p_vaddr = 0;
	ph[0].p_paddr = 0;
	ph[0].p_filesz = ro;
	ph[0].p_memsz = ro;
	ph[0].p_align = FX_PAGE;
	ph[1].p_type = PT_LOAD;
	ph[1].p_flags = PF_R | PF_W;
	ph[1].p_offset = IMG_RW;
	ph[1].p_vaddr = IMG_RW;
	ph[1].p_paddr = IMG_RW;
	ph[1].p_filesz = IMG_SIZE - IMG_RW;
	ph[1].p_memsz = IMG_SIZE - IMG_RW;
	ph[1].p_align = FX_PAGE;
	ph[2].p_type = PT_DYNAMIC;
	ph[2].p_flags = PF_R | PF_W;
	ph[2].p_offset = IMG_DATA + FX_DYN_OFF;
	ph[2].p_vaddr = IMG_DATA + FX_DYN_OFF;
	ph[2].p_paddr = IMG_DATA + FX_DYN_OFF;
	ph[2].p_filesz = ndyn * sizeof(Elf64_Dyn);
	ph[2].p_memsz = ndyn * sizeof(Elf64_Dyn);
	ph[2].p_align = 8;
	ph[3].p_type = PT_GNU_RELRO;
	ph[3].p_flags = PF_R;
	ph[3].p_offset = IMG_RW;
	ph[3].p_vaddr = IMG_RW;
	ph[3].p_paddr = IMG_RW;
	ph[3].p_filesz = FX_PAGE;
	ph[3].p_memsz = FX_PAGE;
	ph[3].p_align = FX_PAGE;

	/* ELF header */
	eh->e_ident[EI_MAG0] = ELFMAG0;
	eh->e_ident[EI_MAG1] = ELFMAG1;
	eh->e_ident[EI_MAG2] = ELFMAG2;
	eh->e_ident[EI_MAG3] = ELFMAG3;
	eh->e_ident[EI_CLASS] = ELFCLASS64;
	eh->e_ident[EI_DATA] = ELFDATA2LSB;
	eh->e_ident[EI_VERSION] = EV_CURRENT;
	eh->e_type = ET_DYN;
	eh->e_machine = EM_X86_64;
	eh->e_version = EV_CURRENT;
	eh->e_entry = f->label[L_CALL_V];
	eh->e_phoff = sizeof *eh;
	eh->e_shoff = 0;
	eh->e_flags = 0;
	eh->e_ehsize = sizeof *eh;
	eh->e_phentsize = sizeof(Elf64_Phdr);
	eh->e_phnum = 4;
	eh->e_shentsize = 0;
	eh->e_shnum = 0;
	eh->e_shstrndx = SHN_UNDEF;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		return -1;
	if (write(fd, f->img, sizeof f->img) != (ssize_t)sizeof f->img) {
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

#endif /* __x86_64__ */

#if defined(__x86_64__)

static char fx_tmpdir[PATH_MAX];

static int write_blob(const char *path, const void *data, size_t len)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (fd < 0)
		return -1;
	if (write(fd, data, len) != (ssize_t)len) {
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static int read_blob(const char *path, void *data, size_t len)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, data, len);
	close(fd);
	return n == (ssize_t)len ? 0 : -1;
}

/* File offset of the (single) PT_DYNAMIC segment of a fixture image. */
static size_t image_dyn_off(const unsigned char *img)
{
	const Elf64_Ehdr *eh = (const Elf64_Ehdr *)img;
	const Elf64_Phdr *ph = (const Elf64_Phdr *)(img + eh->e_phoff);
	size_t i;

	for (i = 0; i < eh->e_phnum; i++)
		if (ph[i].p_type == PT_DYNAMIC)
			return (size_t)ph[i].p_offset;
	return 0;
}

static int maps_contains(const char *needle)
{
	FILE *fp = fopen("/proc/self/maps", "r");
	char line[PATH_MAX + 128];
	int found = 0;

	if (!fp)
		return 0;
	while (fgets(line, sizeof line, fp)) {
		if (strstr(line, needle)) {
			found = 1;
			break;
		}
	}
	fclose(fp);
	return found;
}

/* 1 writable, 0 read-only, -1 not mapped. */
static int maps_writable(uintptr_t addr)
{
	FILE *fp = fopen("/proc/self/maps", "r");
	char line[PATH_MAX + 128];
	int r = -1;

	if (!fp)
		return -1;
	while (fgets(line, sizeof line, fp)) {
		unsigned long lo, hi;
		char perms[8];

		if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3)
			continue;
		if (addr >= lo && addr < hi) {
			r = perms[1] == 'w';
			break;
		}
	}
	fclose(fp);
	return r;
}

/* Anonymous writable memory in kB, to catch leaked file images. */
static long vmdata_kb(void)
{
	FILE *fp = fopen("/proc/self/status", "r");
	char line[256];
	long kb = -1;

	if (!fp)
		return -1;
	while (fgets(line, sizeof line, fp))
		if (sscanf(line, "VmData: %ld kB", &kb) == 1)
			break;
	fclose(fp);
	return kb;
}

#define NTHREADS 16
static int (*volatile th_call)(void);
static volatile int th_start;

static void *th_worker(void *arg)
{
	(void)arg;
	while (!th_start)
		;
	return (void *)(long)th_call();
}

static const char *th_dl_path;

static void *th_dl_worker(void *arg)
{
	(void)arg;
	while (!th_start)
		;
	return dlopen(th_dl_path, RTLD_NOW | RTLD_LOCAL);
}

int main(void)
{
	struct fx f;
	unsigned char dirty_img[IMG_SIZE];
	char path_dirty[PATH_MAX], path_dirty2[PATH_MAX], path_dep[PATH_MAX];
	char path_root[PATH_MAX], path_cleanroot[PATH_MAX];
	char path_clean[PATH_MAX], path_hostile[PATH_MAX];
	char path_gnu[PATH_MAX], path_ld[PATH_MAX];
	char canon[PATH_MAX];
	void *h = NULL;
	const char *tmp;
	int i;

	setvbuf(stdout, NULL, _IONBF, 0);
	tmp = getenv("TMPDIR");
	if (!tmp || !*tmp)
		tmp = "/tmp";
	if (snprintf(fx_tmpdir, sizeof fx_tmpdir, "%s/g2m-irel-test.XXXXXX",
		     tmp) >= (int)sizeof fx_tmpdir ||
	    !mkdtemp(fx_tmpdir)) {
		perror("mkdtemp");
		return 1;
	}

	{
		int (*test_prepared)(const char *) = dlsym(
			RTLD_DEFAULT, "g2m_test_irel_prepared");
		long (*test_tramps)(const char *) = dlsym(
			RTLD_DEFAULT, "g2m_test_irel_trampolines");
		int (*test_validate)(const char *) = dlsym(
			RTLD_DEFAULT, "g2m_test_irel_validate");

		CHECK(test_prepared && test_tramps && test_validate);
		if (!test_prepared || !test_tramps || !test_validate)
			goto done;

		/* ---- fixtures ------------------------------------------- */
		memset(&f, 0, sizeof f);
		f.with_ifunc = 1;
		f.with_dlsym = 1;
		f.needed = "libc.so.6";
		snprintf(path_dirty, sizeof path_dirty, "%s/libdirty.so",
			 fx_tmpdir);
		CHECK(fx_finish(&f, path_dirty) == 0);
		memcpy(dirty_img, f.img, sizeof dirty_img);

		memset(&f, 0, sizeof f);
		snprintf(path_dirty2, sizeof path_dirty2, "%s/libdirty2.so",
			 fx_tmpdir);
		CHECK(fx_finish(&f, path_dirty2) == 0);

		memset(&f, 0, sizeof f);
		f.with_ifunc = 1;
		f.gnu_hash = 1;
		snprintf(path_gnu, sizeof path_gnu, "%s/libgnu.so",
			 fx_tmpdir);
		CHECK(fx_finish(&f, path_gnu) == 0);

		/* A DT_NEEDED on ld-linux must be dropped, not loaded. */
		memset(&f, 0, sizeof f);
		f.needed = "ld-linux-fake.so.1";
		snprintf(path_ld, sizeof path_ld, "%s/libld.so", fx_tmpdir);
		CHECK(fx_finish(&f, path_ld) == 0);

		memset(&f, 0, sizeof f);
		f.simple = 1;
		f.with_irel = 1;
		f.symname = "dep_value";
		f.symvalue = 7;
		snprintf(path_dep, sizeof path_dep, "%s/libdep.so",
			 fx_tmpdir);
		CHECK(fx_finish(&f, path_dep) == 0);

		memset(&f, 0, sizeof f);
		f.needed = "libdep.so";
		snprintf(path_root, sizeof path_root, "%s/libroot.so",
			 fx_tmpdir);
		CHECK(fx_finish(&f, path_root) == 0);

		memset(&f, 0, sizeof f);
		f.simple = 1;
		f.symname = "clean_root";
		f.symvalue = 11;
		f.needed = "libdep.so";
		snprintf(path_cleanroot, sizeof path_cleanroot,
			 "%s/libcleanroot.so", fx_tmpdir);
		CHECK(fx_finish(&f, path_cleanroot) == 0);

		memset(&f, 0, sizeof f);
		f.simple = 1;
		f.symname = "clean_value";
		f.symvalue = 7;
		snprintf(path_clean, sizeof path_clean, "%s/libclean.so",
			 fx_tmpdir);
		CHECK(fx_finish(&f, path_clean) == 0);

		snprintf(path_hostile, sizeof path_hostile,
			 "%s/hostile.bin", fx_tmpdir);

		/* ---- a clean DSO passes through untouched -------------- */
		h = dlopen(path_clean, RTLD_NOW | RTLD_LOCAL);
		CHECK(h != NULL);
		if (h) {
			int (*fn)(void) = (int (*)(void))dlsym(
				h, "clean_value");

			CHECK(fn != NULL && fn() == 7);
		}
		CHECK(test_prepared(path_clean) == 0);
		CHECK(maps_contains(path_clean));
		if (h)
			dlclose(h);
		h = NULL;

		/* ---- G2M_IRELATIVE=0 escape hatch ----------------------- */
		CHECK(setenv("G2M_IRELATIVE", "0", 1) == 0);
		h = dlopen(path_dirty, RTLD_NOW | RTLD_LOCAL);
		CHECK(h == NULL);
		if (!h)
			CHECK(dlerror() != NULL);
		else
			dlclose(h);
		h = NULL;
		unsetenv("G2M_IRELATIVE");
		CHECK(test_prepared(path_dirty) == -1);

		/* ---- dirty DSO: lazy, once, RELRO, IFUNC, dlsym -------- */
		{
			char origin[PATH_MAX];
			Dl_info info;
			struct dl_find_object fo;
			int (*call_value)(void), (*call_one)(void);
			int (*call_pair)(void), (*call_ord)(void);
			int (*call_const)(void), (*call_dlsym)(void);
			int (*call_ifunc)(void), (*call_recur)(void);
			int (*get_runs)(void), (*get_one)(void);
			int (*get_ord)(void), (*get_dl)(void);
			int (*get_rr)(void);
			int (**ptr_value)(void), (**ptr_const)(void);

			h = dlopen(path_dirty, RTLD_NOW | RTLD_GLOBAL);
			CHECK(h != NULL);
			if (!h) {
				printf("dlopen(dirty): %s\n", dlerror());
				goto done;
			}
			CHECK(test_prepared(path_dirty) == 1);
			CHECK(test_tramps(path_dirty) == 8);

			call_value = (int (*)(void))dlsym(h, "call_value");
			call_one = (int (*)(void))dlsym(h, "call_one");
			call_pair = (int (*)(void))dlsym(h, "call_pair");
			call_ord = (int (*)(void))dlsym(h, "call_ordered");
			call_const = (int (*)(void))dlsym(h, "call_const");
			call_dlsym = (int (*)(void))dlsym(h, "call_dlsym");
			call_ifunc = (int (*)(void))dlsym(h, "call_ifunc");
			call_recur = (int (*)(void))dlsym(h, "call_recur");
			get_rr = (int (*)(void))dlsym(h, "get_recur_runs");
			get_runs = (int (*)(void))dlsym(h, "get_runs");
			get_one = (int (*)(void))dlsym(h, "get_one_runs");
			get_ord = (int (*)(void))dlsym(h, "get_ordered_runs");
			get_dl = (int (*)(void))dlsym(h, "get_dlsym_runs");
			ptr_value = (int (**)(void))dlsym(h, "ptr_value");
			ptr_const = (int (**)(void))dlsym(h, "ptr_const");
			CHECK(call_value && call_one && call_pair && call_ord &&
			      call_const && call_dlsym && call_ifunc &&
			      call_recur && get_runs && get_one && get_ord &&
			      get_dl && get_rr && ptr_value && ptr_const);
			if (call_value && get_runs && call_pair && call_ord &&
			    get_ord && call_const && call_dlsym && get_dl &&
			    ptr_value && ptr_const) {
				CHECK(get_runs() == 0);	/* lazy */
				CHECK(call_value() == 42);
				CHECK(get_runs() == 1);
				CHECK(call_value() == 42);
				CHECK(get_runs() == 1);
				CHECK(call_pair() == 3);
				CHECK(call_ord() == 42);
				CHECK(get_ord() == 1);
				CHECK(call_const() == 42);
				CHECK((*ptr_value)() == 42);
				/* the slot lives in PT_GNU_RELRO */
				CHECK(maps_writable((uintptr_t)ptr_const) ==
				      0);
				CHECK(call_ifunc() == 42);
				{
					int (*ifsym)(void) =
						(int (*)(void))dlsym(
							h, "ifunc_sym");

					CHECK(ifsym != NULL);
					if (ifsym)
						CHECK(ifsym() == 42);
				}
				CHECK(call_dlsym() == 43);
				CHECK(get_dl() == 1);
				/* the resolver re-entered its own slot:
				 * no deadlock, two resolver runs */
				CHECK(call_recur() == 42);
				CHECK(get_rr() == 2);
			}

			/* dl.c name mapping */
			CHECK(realpath(path_dirty, canon) != NULL);
			memset(&info, 0, sizeof info);
			CHECK(dladdr((void *)call_value, &info) != 0);
			CHECK(info.dli_fname &&
			      strcmp(info.dli_fname, canon) == 0);
			origin[0] = 0;
			CHECK(dlinfo(h, RTLD_DI_ORIGIN, origin) == 0);
			{
				char dir[PATH_MAX];
				char *slash;

				snprintf(dir, sizeof dir, "%s", canon);
				slash = strrchr(dir, '/');
				if (slash)
					*slash = 0;
				CHECK(strcmp(origin, dir) == 0);
				CHECK(strncmp(origin, "/proc/", 6) != 0);
			}
			memset(&fo, 0, sizeof fo);
			CHECK(_dl_find_object((void *)call_value, &fo) == 0);
			CHECK(fo.dlfo_link_map && fo.dlfo_link_map->l_name &&
			      strcmp(fo.dlfo_link_map->l_name, canon) == 0);

			/* RTLD_NOLOAD finds the rewritten inode */
			{
				void *again = dlopen(path_dirty,
						     RTLD_NOLOAD | RTLD_LAZY);

				CHECK(again == h);
				if (again)
					dlclose(again);
			}
			dlclose(h);
			h = NULL;
			h = dlopen(path_dirty, RTLD_NOW | RTLD_GLOBAL);
			CHECK(h != NULL);
			if (h) {
				int (*gr)(void) =
					(int (*)(void))dlsym(h, "get_runs");

				CHECK(gr && gr() == 1);
				dlclose(h);
				h = NULL;
			}
		}

		/* ---- ld-linux DT_NEEDED is dropped ----------------------- */
		h = dlopen(path_ld, RTLD_NOW | RTLD_LOCAL);
		CHECK(h != NULL);
		if (h) {
			int (*cv)(void) = (int (*)(void))dlsym(h,
							      "call_value");

			CHECK(cv != NULL && cv() == 42);
			dlclose(h);
			h = NULL;
		}

		/* ---- GNU hash symbol table ------------------------------ */
		h = dlopen(path_gnu, RTLD_NOW | RTLD_LOCAL);
		CHECK(h != NULL);
		if (h) {
			int (*cv)(void) = (int (*)(void))dlsym(h,
							      "call_value");
			int (*ifs)(void) = (int (*)(void))dlsym(h,
							       "ifunc_sym");

			CHECK(cv != NULL && cv() == 42);
			CHECK(ifs != NULL && ifs() == 42);
			dlclose(h);
			h = NULL;
		}

		/* ---- concurrent first call ------------------------------ */
		h = dlopen(path_dirty2, RTLD_NOW | RTLD_GLOBAL);
		CHECK(h != NULL);
		if (h) {
			pthread_t t[NTHREADS];
			int started = 0;

			th_call = (int (*)(void))dlsym(h, "call_one");
			CHECK(th_call != NULL);
			th_start = 0;
			if (th_call) {
				for (i = 0; i < NTHREADS; i++)
					CHECK(pthread_create(&t[i], NULL,
							     th_worker,
							     NULL) == 0);
				th_start = 1;
				for (i = 0; i < NTHREADS; i++) {
					void *rv = NULL;

					if (pthread_join(t[i], &rv) == 0) {
						CHECK((long)rv == 1);
						started++;
					}
				}
				CHECK(started == NTHREADS);
				{
					int (*g1)(void) = (int (*)(void))
						dlsym(h, "get_one_runs");

					CHECK(g1 && g1() == 1);
				}
			}
			dlclose(h);
			h = NULL;
		}

		/* ---- dependency chains --------------------------------- */
		h = dlopen(path_cleanroot, RTLD_NOW | RTLD_GLOBAL);
		CHECK(h != NULL);
		CHECK(test_prepared(path_cleanroot) == 1);
		CHECK(test_prepared(path_dep) == 1);
		{
			void *dh = dlopen(path_dep, RTLD_NOLOAD | RTLD_LAZY);
			int (*dep_value)(void) = dh ? (int (*)(void))
				dlsym(dh, "dep_value") : NULL;

			CHECK(dep_value != NULL);
			if (dep_value)
				CHECK(dep_value() == 7);
			if (dh)
				dlclose(dh);
		}
		if (h)
			dlclose(h);
		h = NULL;

		h = dlopen(path_root, RTLD_NOW | RTLD_GLOBAL);
		CHECK(h != NULL);
		if (h) {
			int (*cv)(void) = (int (*)(void))
				dlsym(h, "call_value");

			CHECK(cv && cv() == 42);
			dlclose(h);
			h = NULL;
		}

		/* ---- hostile input ------------------------------------- */
		/* Cases musl itself rejects without touching the image. */
		{
			static const unsigned char tiny[] =
				{ 0x7f, 'E', 'L', 'F' };
			unsigned char hdr[64];

			CHECK(write_blob(path_hostile, "", 0) == 0);
			h = dlopen(path_hostile, RTLD_NOW);
			CHECK(h == NULL);
			if (h)
				dlclose(h);
			else
				dlerror();

			CHECK(write_blob(path_hostile, tiny, sizeof tiny) == 0);
			h = dlopen(path_hostile, RTLD_NOW);
			CHECK(h == NULL);
			if (h)
				dlclose(h);
			else
				dlerror();

			memset(hdr, 0, sizeof hdr);
			memcpy(hdr, dirty_img, sizeof hdr);
			((Elf64_Ehdr *)hdr)->e_phoff = 0xffff0000;
			CHECK(write_blob(path_hostile, hdr, sizeof hdr) == 0);
			h = dlopen(path_hostile, RTLD_NOW);
			CHECK(h == NULL);
			if (h)
				dlclose(h);
			else
				dlerror();
		}
		/*
		 * ---- hostile images that reach the image builder --------
		 * Each fixture starts as a valid DSO and is then mutated.
		 * A refusal must be clean (no crash, dlopen error) and an
		 * accepted image must still work.
		 */
		{
			char path[PATH_MAX];
			unsigned char img[IMG_SIZE];
			Elf64_Dyn *dyn;
			Elf64_Phdr phdrs[8];
			size_t dyn_off, k, nph;

			/* Trailing bytes beyond every PT_LOAD: the appended
			 * segments must not be laid over the original file
			 * image (that used to overflow the output buffer
			 * and put the trampolines past EOF). */
			memset(&f, 0, sizeof f);
			f.with_ifunc = 1;
			f.with_dlsym = 1;
			f.needed = "libc.so.6";
			snprintf(path, sizeof path, "%s/libtail.so",
				 fx_tmpdir);
			CHECK(fx_finish(&f, path) == 0);
			CHECK(truncate(path, IMG_SIZE + 0x5000) == 0);
			h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
			CHECK(h != NULL);
			if (h) {
				int (*cv)(void) = (int (*)(void))
					dlsym(h, "call_value");

				CHECK(cv != NULL && cv() == 42);
				dlclose(h);
				h = NULL;
			}
			unlink(path);

			/* Two REL IRELATIVE entries for one slot: musl adds
			 * the load bias for every REL_RELATIVE, so a
			 * duplicate would corrupt the trampoline pointer
			 * and the resolver cell. */
			memset(&f, 0, sizeof f);
			f.with_ifunc = 1;
			snprintf(path, sizeof path, "%s/libreldup.so",
				 fx_tmpdir);
			CHECK(fx_finish(&f, path) == 0);
			CHECK(read_blob(path, img, sizeof img) == 0);
			dyn_off = image_dyn_off(img);
			CHECK(dyn_off != 0);
			dyn = (Elf64_Dyn *)(img + dyn_off);
			for (k = 0; k < 32 && dyn[k].d_tag != DT_NULL;
			     k++) {
				if (dyn[k].d_tag == DT_RELA) {
					dyn[k].d_tag = DT_REL;
					dyn[k].d_un.d_ptr = IMG_DATA + 0x800;
				} else if (dyn[k].d_tag == DT_RELASZ) {
					dyn[k].d_tag = DT_RELSZ;
					dyn[k].d_un.d_val =
						2 * sizeof(Elf64_Rel);
				} else if (dyn[k].d_tag == DT_RELAENT) {
					dyn[k].d_tag = DT_RELENT;
					dyn[k].d_un.d_val =
						sizeof(Elf64_Rel);
				}
			}
			{
				Elf64_Rel rl;
				uint64_t res = f.label[L_RES_V];

				/* a REL entry takes its addend from the slot */
				memcpy(img + SLOT(0), &res, sizeof res);
				memset(&rl, 0, sizeof rl);
				rl.r_offset = SLOT(0);
				rl.r_info = ELF64_R_INFO(
					0, R_X86_64_IRELATIVE);
				memcpy(img + IMG_DATA + 0x800, &rl,
				       sizeof rl);
				memcpy(img + IMG_DATA + 0x800 + sizeof rl,
				       &rl, sizeof rl);
			}
			CHECK(write_blob(path, img, sizeof img) == 0);
			CHECK(test_validate(path) < 0);
			h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
			CHECK(h == NULL);
			if (h)
				dlclose(h);
			else
				dlerror();
			h = NULL;
			unlink(path);

			/* Overlapping PT_LOADs: a later read-only mapping
			 * covers the slot, so the loader's final protection
			 * is not writable even though an earlier segment is. */
			memset(&f, 0, sizeof f);
			f.with_ifunc = 1;
			snprintf(path, sizeof path, "%s/libovl.so",
				 fx_tmpdir);
			CHECK(fx_finish(&f, path) == 0);
			CHECK(read_blob(path, img, sizeof img) == 0);
			nph = ((Elf64_Ehdr *)img)->e_phnum;
			memcpy(phdrs, img + sizeof(Elf64_Ehdr),
			       nph * sizeof(Elf64_Phdr));
			for (k = 0; k < nph; k++)
				if (phdrs[k].p_type == PT_GNU_RELRO) {
					phdrs[k].p_type = PT_LOAD;
					phdrs[k].p_flags = PF_R;
				}
			memcpy(img + sizeof(Elf64_Ehdr), phdrs,
			       nph * sizeof(Elf64_Phdr));
			CHECK(write_blob(path, img, sizeof img) == 0);
			CHECK(test_validate(path) < 0);
			h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
			CHECK(h == NULL);
			if (h)
				dlclose(h);
			else
				dlerror();
			h = NULL;
			unlink(path);

			/* PT_GNU_RELRO reaching past the last PT_LOAD must
			 * not swallow the appended trampolines. */
			memset(&f, 0, sizeof f);
			f.with_ifunc = 1;
			snprintf(path, sizeof path, "%s/librelro.so",
				 fx_tmpdir);
			CHECK(fx_finish(&f, path) == 0);
			CHECK(read_blob(path, img, sizeof img) == 0);
			nph = ((Elf64_Ehdr *)img)->e_phnum;
			memcpy(phdrs, img + sizeof(Elf64_Ehdr),
			       nph * sizeof(Elf64_Phdr));
			for (k = 0; k < nph; k++)
				if (phdrs[k].p_type == PT_GNU_RELRO)
					phdrs[k].p_memsz = 0x3000;
			memcpy(img + sizeof(Elf64_Ehdr), phdrs,
			       nph * sizeof(Elf64_Phdr));
			CHECK(write_blob(path, img, sizeof img) == 0);
			h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
			CHECK(h != NULL);
			if (h) {
				int (*ci)(void) = (int (*)(void))
					dlsym(h, "call_ifunc");

				CHECK(ci != NULL && ci() == 42);
				dlclose(h);
				h = NULL;
			}
			unlink(path);

			/* DT_JMPREL without DT_PLTREL: musl reads the table
			 * as REL entries on every architecture. */
			memset(&f, 0, sizeof f);
			f.with_dlsym = 1;
			snprintf(path, sizeof path, "%s/libpltrel.so",
				 fx_tmpdir);
			CHECK(fx_finish(&f, path) == 0);
			CHECK(read_blob(path, img, sizeof img) == 0);
			dyn_off = image_dyn_off(img);
			CHECK(dyn_off != 0);
			dyn = (Elf64_Dyn *)(img + dyn_off);
			for (k = 0; k < 32 && dyn[k].d_tag != DT_NULL;
			     k++) {
				if (dyn[k].d_tag == DT_JMPREL)
					dyn[k].d_un.d_ptr = IMG_DATA + 0x800;
				else if (dyn[k].d_tag == DT_PLTRELSZ)
					dyn[k].d_un.d_val = 48;
				else if (dyn[k].d_tag == DT_PLTREL)
					dyn[k].d_tag = DT_DEBUG;
			}
			{
				Elf64_Rela ra[2];

				memset(ra, 0, sizeof ra);
				ra[0].r_offset = SLOT(0);
				ra[0].r_info = ELF64_R_INFO(
					0, R_X86_64_IRELATIVE);
				ra[0].r_addend =
					(Elf64_Sxword)f.label[L_RES_V];
				ra[1].r_offset = SLOT(1);
				ra[1].r_info = ELF64_R_INFO(
					0, R_X86_64_NONE);
				memcpy(img + IMG_DATA + 0x800, ra,
				       sizeof ra);
			}
			CHECK(write_blob(path, img, sizeof img) == 0);
			CHECK(test_validate(path) < 0);
			h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
			CHECK(h == NULL);
			if (h)
				dlclose(h);
			else
				dlerror();
			h = NULL;
			unlink(path);

			/* DT_RELR is applied after REL/RELA: a target on a
			 * rewritten slot (here a bitmap hit) is refused. */
			memset(&f, 0, sizeof f);
			snprintf(path, sizeof path, "%s/librelr.so",
				 fx_tmpdir);
			CHECK(fx_finish(&f, path) == 0);
			CHECK(read_blob(path, img, sizeof img) == 0);
			dyn_off = image_dyn_off(img);
			CHECK(dyn_off != 0);
			dyn = (Elf64_Dyn *)(img + dyn_off);
			{
				int have_relr = 0, have_sz = 0;

				for (k = 0;
				     k < 32 && dyn[k].d_tag != DT_NULL;
				     k++) {
					if (dyn[k].d_tag == DT_RUNPATH) {
						dyn[k].d_tag = DT_RELR;
						dyn[k].d_un.d_ptr =
							IMG_DATA + 0x900;
						have_relr = 1;
					} else if (dyn[k].d_tag ==
						   DT_RELAENT) {
						dyn[k].d_tag = DT_RELRSZ;
						dyn[k].d_un.d_val = 16;
						have_sz = 1;
					}
				}
				CHECK(have_relr && have_sz);
			}
			{
				uint64_t words[2];

				/* plain address 0xff8, bitmap targeting
				 * the IRELATIVE slot at 0x1000 */
				words[0] = 0xff8;
				words[1] = (2u << 2) | 1u;
				memcpy(img + IMG_DATA + 0x900, words,
				       sizeof words);
			}
			CHECK(write_blob(path, img, sizeof img) == 0);
			CHECK(test_validate(path) < 0);

			/* The same shape without a slot target is fine:
			 * no false positive on ordinary RELR data. */
			{
				uint64_t words[2];

				words[0] = fx_fixed[L_D_RUNS];
				words[1] = 3;	/* address words[0]+8 */
				memcpy(img + IMG_DATA + 0x900, words,
				       sizeof words);
			}
			CHECK(write_blob(path, img, sizeof img) == 0);
			CHECK(test_validate(path) == 0);
			unlink(path);

			/* Duplicate dynamic tag: musl's decode_vec keeps the
			 * last occurrence, so the rewriter must too.  The
			 * second DT_RELASZ here is absurd. */
			memset(&f, 0, sizeof f);
			snprintf(path, sizeof path, "%s/libdup.so",
				 fx_tmpdir);
			CHECK(fx_finish(&f, path) == 0);
			CHECK(read_blob(path, img, sizeof img) == 0);
			dyn_off = image_dyn_off(img);
			CHECK(dyn_off != 0);
			dyn = (Elf64_Dyn *)(img + dyn_off);
			{
				int have = 0;

				for (k = 0;
				     k < 32 && dyn[k].d_tag != DT_NULL;
				     k++) {
					if (dyn[k].d_tag == DT_RUNPATH) {
						dyn[k].d_tag = DT_RELASZ;
						dyn[k].d_un.d_val =
							~(Elf64_Xword)0;
						have = 1;
					}
				}
				CHECK(have);
			}
			CHECK(write_blob(path, img, sizeof img) == 0);
			CHECK(test_validate(path) < 0);
			unlink(path);

			/* A clean pass-through DSO must not leak its file
			 * image: with a large trailing size the leak would
			 * be visible as anonymous memory.  ASan keeps freed
			 * chunks in quarantine, so the measurement is only
			 * meaningful without it. */
			if (!dlsym(RTLD_DEFAULT, "__asan_init")) {
				memset(&f, 0, sizeof f);
				f.simple = 1;
				f.symname = "clean_value";
				f.symvalue = 7;
				snprintf(path, sizeof path, "%s/libleak.so",
					 fx_tmpdir);
				CHECK(fx_finish(&f, path) == 0);
				CHECK(truncate(path,
					       IMG_SIZE + (16u << 20)) == 0);
				{
					long before = vmdata_kb(), after;

					h = dlopen(path, RTLD_NOW |
						   RTLD_LOCAL);
					after = vmdata_kb();

					CHECK(h != NULL);
					if (h) {
						dlclose(h);
						h = NULL;
					}
					CHECK(before > 0 && after > 0 &&
					      after - before < 4096);
				}
				unlink(path);
			}

			/* ---- no /proc: the documented temp-file fallback --- */
			{
				char p2[PATH_MAX];
				int (*cv)(void);

				memset(&f, 0, sizeof f);
				f.with_ifunc = 1;
				snprintf(p2, sizeof p2, "%s/libnoproc.so",
					 fx_tmpdir);
				CHECK(fx_finish(&f, p2) == 0);
				CHECK(setenv("G2M_IRELATIVE_NO_PROC", "1",
					     1) == 0);
				h = dlopen(p2, RTLD_NOW | RTLD_LOCAL);
				CHECK(h != NULL);
				if (h) {
					cv = (int (*)(void))
						dlsym(h, "call_value");
					CHECK(cv != NULL && cv() == 42);
					dlclose(h);
					h = NULL;
				}
				unsetenv("G2M_IRELATIVE_NO_PROC");
				unlink(p2);
			}

			/* ---- fork inherits the cache and an unlocked lock -- */
			{
				char p3[PATH_MAX];
				pid_t pid;
				int st = 0;

				memset(&f, 0, sizeof f);
				f.with_ifunc = 1;
				snprintf(p3, sizeof p3, "%s/libfork.so",
					 fx_tmpdir);
				CHECK(fx_finish(&f, p3) == 0);
				h = dlopen(p3, RTLD_NOW | RTLD_LOCAL);
				CHECK(h != NULL);
				if (h) {
					dlclose(h);
					h = NULL;
				}
				fflush(NULL);
				pid = fork();
				if (pid == 0) {
					void *ch;
					int (*fcv)(void);

					alarm(20);
					ch = dlopen(p3, RTLD_NOW | RTLD_LOCAL);
					fcv = ch ? (int (*)(void))
						dlsym(ch, "call_value") : NULL;
					_exit(fcv && fcv() == 42 ? 0 : 1);
				}
				CHECK(pid > 0);
				if (pid > 0) {
					while (waitpid(pid, &st, 0) < 0)
						;
					CHECK(WIFEXITED(st) &&
					      WEXITSTATUS(st) == 0);
				}
				unlink(p3);
			}

			/* ---- concurrent dlopen of one fresh image --------- */
			{
				char p4[PATH_MAX];
				pthread_t t[8];
				int started = 0;

				memset(&f, 0, sizeof f);
				f.with_ifunc = 1;
				snprintf(p4, sizeof p4, "%s/libmt.so",
					 fx_tmpdir);
				CHECK(fx_finish(&f, p4) == 0);
				th_dl_path = p4;
				th_start = 0;
				for (i = 0; i < 8; i++)
					CHECK(pthread_create(&t[i], NULL,
							     th_dl_worker,
							     NULL) == 0);
				th_start = 1;
				for (i = 0; i < 8; i++) {
					void *rv = NULL;

					if (pthread_join(t[i], &rv) == 0 &&
					    rv != NULL) {
						started++;
						dlclose(rv);
					}
				}
				CHECK(started == 8);
				unlink(p4);
			}
		}
		/* Parser-level mutations: must be refused, never crash.
		 * These run under ASan/UBSan in check-sanitize. */
		CHECK(test_validate(path_dirty) == 0);
		{
			static const size_t trunc[] = {
				0, 1, 63, 64, 100, 287, 288, 512,
				IMG_RW, IMG_DATA, IMG_DATA + 0x80, IMG_SIZE - 1
			};
			int rejected = 0;

			for (i = 0; i < (int)(sizeof trunc /
					      sizeof trunc[0]); i++) {
				CHECK(write_blob(path_hostile, dirty_img,
						 trunc[i]) == 0);
				if (test_validate(path_hostile) < 0)
					rejected++;
			}
			CHECK(rejected == (int)(sizeof trunc /
						sizeof trunc[0]));
			for (i = 0; i < 1024; i++) {
				size_t at = ((size_t)i * 7919u) %
					sizeof dirty_img;
				unsigned char save = dirty_img[at];

				dirty_img[at] ^= 0xa5;
				CHECK(write_blob(path_hostile, dirty_img,
						 sizeof dirty_img) == 0);
				(void)test_validate(path_hostile);
				dirty_img[at] = save;
			}
			/* a declared relocation range far outside the file */
			{
				Elf64_Phdr phdrs[4];
				Elf64_Dyn *dyn;
				size_t dyn_off = 0, k;
				int patched = 0;

				CHECK(write_blob(path_hostile, dirty_img,
						 sizeof dirty_img) == 0);
				memcpy(phdrs, dirty_img + sizeof(Elf64_Ehdr),
				       sizeof phdrs);
				for (k = 0; k < 4; k++)
					if (phdrs[k].p_type == PT_DYNAMIC)
						dyn_off = phdrs[k].p_offset;
				CHECK(dyn_off != 0);
				dyn = (Elf64_Dyn *)(dirty_img + dyn_off);
				for (k = 0; k < 64; k++) {
					if (dyn[k].d_tag == DT_RELASZ) {
						dyn[k].d_un.d_val =
							~(Elf64_Xword)0;
						patched = 1;
						break;
					}
					if (dyn[k].d_tag == DT_NULL)
						break;
				}
				CHECK(patched == 1);
				CHECK(write_blob(path_hostile, dirty_img,
						 sizeof dirty_img) == 0);
				CHECK(test_validate(path_hostile) < 0);
			}
		}
	}

done:
	if (h)
		dlclose(h);
	/* G2M_KEEP=1 leaves the generated fixtures behind for debugging. */
	if (!getenv("G2M_KEEP")) {
		static const char *const names[] = {
			"libdirty.so", "libdirty2.so", "libdep.so",
			"libroot.so", "libcleanroot.so", "libclean.so",
			"libgnu.so", "libld.so", "hostile.bin", NULL
		};
		char path[PATH_MAX];
		size_t k;

		for (k = 0; names[k]; k++) {
			snprintf(path, sizeof path, "%s/%s", fx_tmpdir,
				 names[k]);
			unlink(path);
		}
		rmdir(fx_tmpdir);
	}
	printf(failures ? "RESULT: FAIL (%d)\n" : "RESULT: PASS\n",
	       failures);
	return failures ? 1 : 0;
}

#else /* !__x86_64__ */

int main(void)
{
	puts("SKIP: the IRELATIVE fixture builder is x86-64 only");
	return 77;
}

#endif
