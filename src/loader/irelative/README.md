# R_X86_64_IRELATIVE prototype for musl 1.2.6

**Status: experimental prototype, not integrated.** Everything here is
self-contained in this directory. Nothing is built by the project Makefile,
nothing is used by the production loader, and the vendor tree is never
modified. This is a feasibility study of what it would take to run
glibc-built binaries that depend on GNU IFUNC in a musl-based loader.

Files:

| File | Purpose |
| --- | --- |
| `irelative.patch` | Patch against musl 1.2.6 (`ldso/dynlink.c`, `arch/x86_64/reloc.h`) |
| `test-irelative.sh` | Builds stock and patched musl 1.2.6, builds an IFUNC DSO and consumer, compares behavior |

## Background: what R_X86_64_IRELATIVE is

GNU IFUNC is an ELF extension for glibc: a symbol of type
`STT_GNU_IFUNC` (10) whose value is a *resolver* function instead of the
implementation. The resolver is called at load time and returns the address
of the real implementation to use on this machine.

When the linker cannot express the target as a normal symbol reference
(for example for a local IFUNC, or for the canonical PLT slot of an IFUNC),
it emits an `R_X86_64_IRELATIVE` relocation (type 37) instead:

* `r_offset` is the slot to write (PLT entry, GOT entry, or data pointer),
* `r_info` has symbol index 0 (there is no symbol),
* `r_addend` is the resolver's offset relative to the load base.

glibc applies it as `value = l_addr + r_addend;
*slot = ((ElfW(Addr)(*)(void))value)();` (see
`sysdeps/x86_64/dl-machine.h`, the `R_X86_64_IRELATIVE` case). In
`elf/do-rel.h` glibc deliberately defers IRELATIVE entries to the end of a
relocation range so resolvers can read data relocated earlier in the same
range, and glibc relocates dependencies before dependents.

## musl 1.2.6 baseline

* `do_relocs()` has no case for type 37, so it hits the default branch:
  `"Error relocating %s: unsupported relocation type %d"`
  (`ldso/dynlink.c:550-554`). With the stock loader the test program exits
  127 with that message.
* `IS_RELATIVE()` only matches `REL_RELATIVE` and symbol-less
  `REL_SYM_OR_REL` (`src/internal/dynlink.h:80-89`), so IRELATIVE is *not*
  silently applied as a relative relocation by `_dlstart_c`
  (`ldso/dlstart.c:128-142`) or by the `skip_relative` optimization in
  `do_relocs()`. This is important: IRELATIVE must call the resolver, not
  just add the load base.
* `reloc_all()` processes `DT_JMPREL`, then `DT_REL`, then `DT_RELA`, then
  applies `mprotect(PROT_READ)` to the `PT_GNU_RELRO` range
  (`ldso/dynlink.c:1408-1435`).
* At startup, libraries are relocated first and the main application last
  (to support copy relocations), in BFS load order rather than dependency
  order (`ldso/dynlink.c:2024-2027`).
* Lazy relocation only defers `REL_PLT`/`REL_GOT` entries whose symbol
  lookup failed (`ldso/dynlink.c:435-440`); `redo_lazy_relocs()` re-enters
  `do_relocs()` with saved entries.

## The patch

```diff
--- a/ldso/dynlink.c
+++ b/ldso/dynlink.c
@@ -475,6 +475,14 @@
                case REL_RELATIVE:
                        *reloc_addr = (size_t)base + addend;
                        break;
+#ifdef REL_IRELATIVE
+		case REL_IRELATIVE:
+			/* IFUNC-style relocation: there is no symbol and
+			 * base+addend points at a resolver function whose
+			 * return value is the address to store in the slot. */
+			*reloc_addr = (size_t)((void *(*)(void))((size_t)base + addend))();
+			break;
+#endif
                case REL_SYM_OR_REL:
                        if (sym) *reloc_addr = sym_val + addend;
                        else *reloc_addr = (size_t)base + addend;
--- a/arch/x86_64/reloc.h
+++ b/arch/x86_64/reloc.h
@@ -10,6 +10,7 @@
 #define REL_DTPOFF      R_X86_64_DTPOFF64
 #define REL_TPOFF       R_X86_64_TPOFF64
 #define REL_TLSDESC     R_X86_64_TLSDESC
+#define REL_IRELATIVE   R_X86_64_IRELATIVE

 #define CRTJMP(pc,sp) __asm__ __volatile__( \
        "mov %1,%%rsp ; jmp *%0" : : "r"(pc), "r"(sp) : "memory" )
```

How it fits musl's `do_relocs()` structure:

* The existing pre-switch addend logic already does the right thing for
  both relocation encodings: for RELA (`stride > 2`) the addend is
  `rel[2]`; for REL it is the value currently in the slot. The new case
  therefore works for either form.
* `R_SYM(rel[1])` is 0 for IRELATIVE, so no symbol lookup happens and
  `def.dso` is the DSO itself. The case does not use `sym_val`/`tls_val`.
* `base + addend` is cast to a function pointer and called. On x86-64 the
  resolver ABI returns its result in `%rax`, so typing it as
  `void *(*)(void)` and casting the result to `size_t` is correct.
* The `#ifdef REL_IRELATIVE` keeps every other architecture compiling with
  exactly the old behavior.

Why the inline placement preserves RELRO/lazy semantics:

* The write happens inside `do_relocs()`, i.e. before `reloc_all()`
  mprotects the RELRO range. In the test the PLT IRELATIVE slot is inside
  `PT_GNU_RELRO`, so a deferred implementation that ran after the
  `mprotect` would fault.
* IRELATIVE is never queued for lazy resolution: it has no symbol, so the
  lazy branch at `dynlink.c:435-440` is not taken. It is resolved eagerly
  even for `dlopen(..., RTLD_LAZY)`, which matches the requirement that
  IFUNC resolvers run at load time. If an IRELATIVE entry ever reached
  `redo_lazy_relocs()`, it would go through the same switch case.

## Test

Requirements: a musl-targeting C compiler (`CC`, default `cc`), `make`,
`patch`, `readelf`. Everything is written to `build/irelative/` (ignored by
git); the vendor source tree is only read.

```sh
src/loader/irelative/test-irelative.sh
```

The script:

1. Copies `vendor/musl-1.2.6` to a scratch directory and applies
   `irelative.patch` (only the copy is patched).
2. Configures and builds stock and patched musl 1.2.6 out of tree,
   installing each under its own prefix with `--syslibdir` inside the
   prefix (no root, no writes to `/lib`).
3. Builds `libifunc.so` with a local `STT_GNU_IFUNC` symbol whose resolver
   returns `impl_value` (which returns 42). The DSO references it two ways,
   producing IRELATIVE in both relocation tables: a data pointer
   (`.rela.dyn`) and a PLT call (`.rela.plt`).
4. Runs the consumer under both loaders.

Observed output on x86-64 musl (Gentoo musl gcc 16.2.1):

```
== reusing patched musl build in build/irelative-selftest/patched-build
== reusing stock musl build in build/irelative-selftest/stock-build
== building IFUNC DSO and consumer
== relocations in the test DSO
0000000000004008  0000000000000025 R_X86_64_IRELATIVE                        1160
0000000000003fc8  0000000000000025 R_X86_64_IRELATIVE                        1160
== running consumer under stock musl 1.2.6 loader
   exit=127 output: Error relocating .../libifunc.so: unsupported relocation type 37
== running consumer under patched musl 1.2.6 loader
   exit=0 output: call_get_value() = 42, call_saved_value() = 42

PASS: stock loader rejected R_X86_64_IRELATIVE; patched loader resolved it
```

Note on the DSO source: GCC on musl targets commonly rejects
`__attribute__((ifunc(...)))` with *"'ifunc' is not supported on this
target"*. The test therefore describes the IFUNC at the ELF level
(`.type symbol, @gnu_indirect_function`), which is exactly what makes the
linker emit IRELATIVE and is independent of libc headers.

## Limitations and risks

1. **Resolver ordering.** This prototype applies IRELATIVE inline, in table
   order. glibc defers them to the end of the range, and relocates
   dependencies before dependents. musl relocates in BFS order and the main
   application last, so a resolver in a DSO could run before a dependency
   it calls into is relocated. The test resolver only computes a local code
   address, deliberately. A production version should queue IRELATIVE
   slots, finish relocating all DSOs, then run the resolvers, and only then
   apply RELRO and run constructors.
2. **Not full IFUNC support.** `JUMP_SLOT`, `GLOB_DAT` and `R_X86_64_64`
   relocations against an `STT_GNU_IFUNC` symbol are still resolved by musl
   as ordinary symbol references: the resolver address is stored instead of
   being called. The test avoids that by keeping the IFUNC local
   (IRELATIVE) and exporting wrapper functions. glibc handles IFUNC symbols
   in `elf_machine_rela` too; a compatibility loader needs both.
3. **Resolver environment.** Resolvers run during relocation, before
   init/fini arrays and before the program entry point. They must not rely
   on constructors, and calling into parts of libc that are not relocated
   yet is unsafe. musl already notes that calling application code before
   entry does not work in its model (`ldso/dynlink.c:2002-2007`); IFUNC
   resolvers are such application code.
4. **RELRO.** Any design that defers IRELATIVE past `reloc_all()`'s
   `mprotect` will fault on slots inside `PT_GNU_RELRO`. Deferral has to
   happen inside `reloc_all()` before the protection step.
5. **Security.** IRELATIVE executes DSO-chosen code at load time with the
   loader's privileges, before RELRO and constructors. It widens the
   loader's attack surface; treat it like any other load-time code
   execution feature and do not enable it for untrusted DSOs. Resolver
   return values are trusted by this patch (no validation).
6. **Scope.** Only x86-64 RELA was tested. The REL addend path is handled by
   the same generic logic but is untested here (x86-64 uses RELA). FDPIC,
   other architectures, static linking and IFUNC in `libc.so` itself are
   not covered. An IRELATIVE in the loader itself would run in stage 2
   before the thread pointer exists; musl's own libc has no IFUNCs, but a
   custom loader should reject or defer those.

## Verdict

For a future custom loader aimed at glibc compatibility: **worth
integrating, but only as part of a larger IFUNC design**, not as this
one-line case. The minimal patch proves the relocation itself is easy and
safe with respect to RELRO/lazy semantics; the hard parts are resolver
ordering (defer until all objects are relocated), full IFUNC symbol
handling in every relocation path, and the security policy for running
resolver code. Until those are addressed this stays an experiment.

For upstream musl: probably not. musl deliberately does not implement GNU
IFUNC, and the feature adds load-time code execution and ordering
complexity for a glibc-specific ABI. It is justified here only by this
project's glibc-compatibility goal.
