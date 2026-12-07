# FILE bridge plan: glibc stdio ABI over musl

> **Status: engineering plan, not a compatibility claim.** This document
> works out how far glibc's `FILE` ABI can be bridged to musl 1.2.6 on
> x86-64 without patching or forking musl. It is research against the
> vendored source trees and the existing shim, not a promise that a
> particular glibc program will run. The policy baseline is the one in
> [GLIBC-BRIDGE-ROADMAP.md](GLIBC-BRIDGE-ROADMAP.md): musl is never patched;
> compatibility is delivered by shims, preloads and hooks.

## 1. Summary and recommendation

`FILE *` is the hardest object in the glibc-to-musl boundary because it is
not opaque in practice. glibc's `struct _IO_FILE` is a frozen part of its
binary interface (216 bytes), and glibc-compiled code reads and writes its
fields directly, sometimes without a call that a shim could interpose.
musl's `FILE` is a different 232-byte private object whose fields sit at
different offsets and mean different things.

The findings that drive the plan:

- **The two layouts cannot be unified into one object.** At offset 0x18
  glibc keeps a data pointer (`_IO_read_base`) and musl keeps a function
  pointer (`close`); at 0x40 glibc keeps `_IO_buf_end` and musl keeps
  `read`; at 0x70 glibc keeps `_fileno` and musl keeps `next`; at 0x88
  glibc keeps `_lock` and musl keeps `mode` plus `lock`; at 0xd8 glibc
  keeps the vtable and musl keeps `next_locked`. There is no overlap region
  that is valid in both interpretations.
- **Inline field access cannot be wrapped.** In an optimized glibc build,
  `getc_unlocked`, `putc_unlocked`, `feof_unlocked` and `ferror_unlocked`
  compile to loads and stores at fixed offsets inside the caller's code
  (`vendor/glibc-src/glibc-2.41/libio/bits/types/struct_FILE.h:105-111`,
  `vendor/glibc-src/glibc-2.41/libio/libio.h:171-180`). There is no symbol
  at that boundary. A wrapper can change a callee; it cannot change a load.
- **Today's accidental overlap is why ordinary programs work at all.**
  glibc's `_IO_read_ptr`/`_IO_read_end` happen to coincide with musl's
  `rpos`/`rend` at 0x08/0x10, and musl's `F_EOF`/`F_ERR` bits equal glibc's
  `_IO_EOF_SEEN`/`_IO_ERR_SEEN`. A probe shows inline `getc_unlocked`
  reading correctly through a musl `FILE`, inline `putc_unlocked` always
  taking the `__overflow` slow path, and `feof_unlocked` working. The same
  probe shows `fp->_fileno` reading 0 while `fileno(fp)` is 3,
  `_IO_read_base` holding musl's `close` function pointer, and
  `_IO_buf_end` holding musl's `read` function pointer.
- **A shadow object can give glibc code a true layout, but only if the
  entire stdio surface is interposed.** A shadow is a glibc-layout object
  that owns a musl `FILE` and is recognized by a registry. Every entry
  point that can receive a `FILE *` must translate shadow to musl and back.
  Because any shadow can be assigned to `stdin`, `stdout` or `stderr`, the
  surface also includes functions that use those globals implicitly
  (`printf`, `puts`, `perror`, `getchar`, ...). A partial matrix is a crash
  waiting for the first un-interposed call.
- **The corpus does not demand the shadow yet.** In
  `vendor/analysis/symbols/corpus-undefined.tsv`, no binary imports
  `_IO_2_1_stdin_`, `_IO_file_jumps`, `_IO_list_all` or any `_IO_*`
  symbol. `fileno` is referenced by 124 of 125 binaries,
  `__overflow`/`__freading`/`__fpending` by 105 each, `fwrite_unlocked` by
  43, `setvbuf` by 34, `__uflow` by 30, `__fpurge` by 19 and
  `stdin`/`stdout`/`stderr` by 3 each. Those are function-level needs that
  musl already satisfies for its own `FILE`.

**Recommendation.** Prototype the small function-level work now (writable
standard-stream pointers, the `stdio_ext` audit, `fpos_t` and `fdopen`
semantics, the caller classifier), and treat the shadow as a conditional,
opt-in prototype that starts only when a concrete consumer needs field-level
access. Do not start with standard-stream shadowing, and do not port libio.
The ranked milestones are in Section 11; the smallest useful milestone is
M1 (Section 11.2).

## 2. Scope, baselines and method

| Component | Baseline | Location |
|---|---|---|
| glibc source | 2.41 | `vendor/glibc-src/glibc-2.41` |
| glibc runtime and headers | Debian 2.41-12+deb13u5 | `vendor/glibc-deb/root` |
| musl | 1.2.6 | `vendor/musl-1.2.6` |
| Native shim | 0.2.0 tree | `src/lib`, `src/loader/loader.c` |
| Target | x86-64, LP64, Linux | [g2m.h](../include/g2m.h) |

Layout numbers were measured by compiling one probe translation unit
against each header set: glibc through the vendored Debian headers with
`-nostdinc`, musl through the vendored tree and a musl-targeting compiler
(`x86_64-pc-linux-musl-gcc`). Symbol sizes come from `nm -S -D` and
`readelf -sW` on the vendored glibc `libc.so.6` and the host musl
`libc.so`. Source references are file and line numbers in the vendored
trees. `vendor/` paths are written in backticks and are never link
targets, following the convention of the existing roadmap.

Runtime probes were glibc-linked test programs built with
`scripts/build-glibc-test.sh` and executed through the loader stub with the
shim preloaded. Their source and output are in Appendix C.

## 3. The two `FILE` ABIs

### 3.1 glibc: `struct _IO_FILE` and `_IO_FILE_plus`

glibc's public `FILE` is `struct _IO_FILE`
(`vendor/glibc-src/glibc-2.41/libio/bits/types/struct_FILE.h:50-102`). The
header itself says the contents are not the official stdio API but much of
them are the official *binary* interface
(`vendor/glibc-src/glibc-2.41/libio/bits/types/struct_FILE.h:23-25`).
`_IO_FILE_plus` adds the vtable pointer
(`vendor/glibc-src/glibc-2.41/libio/libioP.h:326-330`).

Measured on x86-64: `sizeof(struct _IO_FILE)` = 216 (0xd8),
`sizeof(struct _IO_FILE_plus)` = 224 (0xe0). The full field map is
Appendix A. The ABI-relevant facts:

- The vtable pointer lives at 0xd8, outside `_IO_FILE` but inside every
  real stream object.
- `_fileno` is at 0x70 and `_lock` at 0x88. `_lock` points to a separate
  `_IO_lock_t`, which is not a pthread mutex:
  `typedef struct { int lock; int cnt; void *owner; } _IO_lock_t;`
  (`vendor/glibc-src/glibc-2.41/sysdeps/nptl/stdio-lock.h:26`).
- `_wide_data` at 0xa0 points to a `struct _IO_wide_data`
  (`vendor/glibc-src/glibc-2.41/libio/libio.h:121-144`) and `_mode` at
  0xc0 records orientation.
- Fields after `_lock` are documented as internal and opaque to
  applications, but their existence and the total size are frozen because
  the exported standard-stream objects are sized in the ABI
  (`vendor/glibc-src/glibc-2.41/libio/genops.c:54-61`).

The three standard streams are `struct _IO_FILE_plus` objects named
`_IO_2_1_stdin_`, `_IO_2_1_stdout_` and `_IO_2_1_stderr_`
(`vendor/glibc-src/glibc-2.41/libio/stdfiles.c:35-54`), each measured at
224 bytes with a separate static lock and `_IO_wide_data`. The `stdin`,
`stdout` and `stderr` variables are separate writable pointers in `.data`
that point at those objects
(`vendor/glibc-src/glibc-2.41/libio/stdio.c:30-35`).

The vtable is a 168-byte `struct _IO_jump_t` (21 pointer-sized entries
including two dummies;
`vendor/glibc-src/glibc-2.41/libio/libioP.h:295-330`). `_IO_file_jumps`
and `_IO_wfile_jumps` are exported data objects
(`vendor/glibc-src/glibc-2.41/libio/Versions:23,109`), measured at 168
bytes each.

### 3.2 musl: the private `FILE`

musl's `FILE` is `struct _IO_FILE` in the private header
`vendor/musl-1.2.6/src/internal/stdio_impl.h:21-48`. It is not installed;
the public `<stdio.h>` only forwards an incomplete type. Measured size:
232 bytes (0xe8). The full field map is Appendix B.

The engine is a `FILE`-embedded set of callbacks rather than a vtable:
`close` at 0x18, `read` at 0x40, `write` at 0x48, `seek` at 0x50, plus
`cookie` at 0x98. The buffer is `buf`/`buf_size` at 0x58/0x60, the
descriptor is `fd` at 0x78, and the lock is `volatile int lock` at 0x8c.
`mustbezero_1` at 0x30 and `mustbezero_2` at 0xb0 are named for an
invariant: they are always zero.

`fopen`/`fdopen` allocate `sizeof(FILE) + UNGET + BUFSIZ` in one block and
put the buffer after the struct (`vendor/musl-1.2.6/src/stdio/__fdopen.c:12-45`),
so `fclose` frees the `FILE` and its buffer together. The standard
streams are static objects with `F_PERM` set and `lock = -1`
(`vendor/musl-1.2.6/src/stdio/stdin.c:5-17`, `stdout.c`, `stderr.c`).

musl's `stdin`, `stdout` and `stderr` are `FILE *const` objects in
`.data.rel.ro` (readelf section 13 on the host musl), which is made
read-only by RELRO after relocation. That detail matters in Section 6.10.

### 3.3 Why one object cannot satisfy both

The overlay of the two layouts is the central proof. Both tables are at
their measured offsets for glibc 2.41 and musl 1.2.6 on x86-64.

| Offset | glibc 2.41 | musl 1.2.6 | Compatible? |
|---:|---|---|---|
| 0x00 | `_flags` (int) | `flags` (unsigned) | partially: low bits coincide; glibc's magic is in the high 16 bits |
| 0x08 | `_IO_read_ptr` | `rpos` | yes, by accident |
| 0x10 | `_IO_read_end` | `rend` | yes, by accident |
| 0x18 | `_IO_read_base` | `close` (function) | no: data versus code pointer |
| 0x20 | `_IO_write_base` | `wend` | no |
| 0x28 | `_IO_write_ptr` | `wpos` | no |
| 0x30 | `_IO_write_end` | `mustbezero_1` | no: always NULL in musl |
| 0x38 | `_IO_buf_base` | `wbase` | no |
| 0x40 | `_IO_buf_end` | `read` (function) | no |
| 0x48 | `_IO_save_base` | `write` (function) | no |
| 0x50 | `_IO_backup_base` | `seek` (function) | no |
| 0x58 | `_IO_save_end` | `buf` | no |
| 0x60 | `_markers` | `buf_size` | no |
| 0x68 | `_chain` | `prev` | no: both `FILE *`, different meaning |
| 0x70 | `_fileno` (int) | `next` (`FILE *`, low word read) | no |
| 0x78 | `_old_offset` | `fd`, `pipe_pid` | no |
| 0x80 | `_cur_column`, `_vtable_offset`, `_shortbuf` | `lockcount` | no |
| 0x88 | `_lock` (pointer) | `mode`, `lock` | no |
| 0x90 | `_offset` | `lbf` and padding | no |
| 0x98 | `_codecvt` | `cookie` | no |
| 0xa0 | `_wide_data` | `off` | no |
| 0xa8 | `_freeres_list` | `getln_buf` | no |
| 0xb0 | `_freeres_buf` | `mustbezero_2` | no |
| 0xb8 | `_prevchain` | `shend` | no |
| 0xc0 | `_mode` | `shlim` (low word) | no |
| 0xd8 | vtable | `next_locked` | no |
| 0xe0 | past glibc's `FILE` | `locale` | n/a |

One concrete counterexample is enough for a proof, and there are a dozen.
If a single object were valid in both ABIs, offset 0x18 would have to be
both a readable buffer pointer and a callable function pointer. Setting it
to a buffer breaks `fclose`; setting it to `__stdio_close` breaks every
glibc read path. The same argument applies at 0x40, 0x70, 0x88 and 0xd8.

### 3.4 Related objects

| Object | glibc 2.41 | musl 1.2.6 | Notes |
|---|---:|---:|---|
| `FILE` | 216 | 232 | incompatible fields |
| `_IO_FILE_plus` / stream object | 224 | n/a | musl has no separate vtable object |
| `_IO_lock_t` | 16 | n/a | musl lock is an `int` inside `FILE` |
| `_IO_jump_t` | 168 | n/a | musl uses per-FILE callbacks |
| `fpos_t` | 16 | 16 | same size; glibc stores offset plus `mbstate_t`, musl stores the offset in the first 8 bytes |
| `cookie_io_functions_t` | 32 | 32 | same shape |
| `_IO_wide_data` | private | n/a | musl has no wide buffer object |
| standard-stream pointer variable | 8, writable `.data` | 8, RELRO `.data.rel.ro` | writable versus read-only after relocation |
| `_IO_2_1_stdin_` etc. | 224, exported | n/a | not referenced by the corpus |

## 4. Inline field access

### 4.1 What glibc headers inline

`__USE_EXTERN_INLINES` is on for normal optimized builds
(`vendor/glibc-deb/root/usr/include/features.h:536-540`), so
`vendor/glibc-deb/root/usr/include/x86_64-linux-gnu/bits/stdio.h` emits
inline bodies for `getc_unlocked`, `fgetc_unlocked`, `getchar_unlocked`,
`putc_unlocked`, `fputc_unlocked`, `putchar_unlocked`, `feof_unlocked` and
`ferror_unlocked`. The two field-touching bodies are
(`vendor/glibc-src/glibc-2.41/libio/bits/types/struct_FILE.h:104-112`):

```c
#define __getc_unlocked_body(_fp)					\
  (__glibc_unlikely ((_fp)->_IO_read_ptr >= (_fp)->_IO_read_end)	\
   ? __uflow (_fp) : *(unsigned char *) (_fp)->_IO_read_ptr++)

#define __putc_unlocked_body(_ch, _fp)					\
  (__glibc_unlikely ((_fp)->_IO_write_ptr >= (_fp)->_IO_write_end)	\
   ? __overflow (_fp, (unsigned char) (_ch))				\
   : (unsigned char) (*(_fp)->_IO_write_ptr++ = (_ch)))
```

`feof_unlocked` and `ferror_unlocked` are just tests of `_flags`
(`vendor/glibc-src/glibc-2.41/libio/bits/types/struct_FILE.h:114-121`).
Wide equivalents read `_wide_data` and its buffer pointers
(`vendor/glibc-src/glibc-2.41/libio/libio.h:171-180`).

Beyond the macros, the fields are ordinary struct members, so application
code can write `fp->_fileno`, `fp->_IO_buf_base`, `fp->_lock` or
`fp->_mode` directly. Some historical programs do exactly that.

### 4.2 Disassembly evidence

A glibc-linked probe built with `-O2` shows the emitted accesses:

```text
fileno probe:
  40113a: mov    0x70(%rax),%ebp        # fp->_fileno, direct load
  401149: call   4010b0 <fileno@plt>

putc_unlocked probe:
  401193: mov    0x28(%rbx),%rax        # fp->_IO_write_ptr
  401197: cmp    0x30(%rbx),%rax        # fp->_IO_write_end
  40119b: jb     401180
  4011a5: call   401080 <__overflow@plt>

getc_unlocked probe:
  4011fe: mov    0x8(%rbx),%rax         # fp->_IO_read_ptr
  401202: cmp    0x10(%rbx),%rax        # fp->_IO_read_end
  401206: jb     4011e0
  40120b: call   401030 <__uflow@plt>
```

The first load has no symbol and no call. The only reason the other two
are manageable is the layout accident described next.

### 4.3 Why a wrapper cannot hide it

Interposition changes which definition a *symbol reference* binds to. The
offsets above are immediates in the instruction stream; there is no symbol
to rebind. Linker tricks (`--wrap`), preloading, `LD_AUDIT` and symbol
versioning all operate at the same call boundary, so none of them see it.

The remaining theoretical levers are not usable:

- Trapping faults with `mprotect` and a signal handler cannot distinguish
  `fp->_fileno` from a neighbouring field in the same cache line, is not
  async-signal-safe with stdio, and would not help reads of other fields on
  the same page.
- Binary rewriting of every loaded text segment is out of scope and
  conflicts with the project's "no loader changes" policy.
- Changing the compiler or headers is not available for prebuilt
  applications, which are the target.

Therefore the only implementable lever is the memory that the pointer
designates: make it a glibc-layout object. That is the shadow design in
Section 6.

### 4.4 What actually works today with a musl `FILE`

The probe in Appendix C calls glibc-header inline functions on a `FILE *`
returned by musl's `tmpfile` at runtime. Measured results:

| Observation | Result | Explanation |
|---|---|---|
| `fileno(fp)` | 3 | musl function reads `fd` at 0x78 |
| `fp->_fileno` | 0 | glibc reads `next`'s low word at 0x70 |
| inline `getc_unlocked` | reads `A`..`J` correctly | glibc read pointers alias musl `rpos`/`rend` |
| inline `putc_unlocked` | correct but always slow | `_IO_write_end` = musl `mustbezero_1` = NULL, so `__overflow` is called for every byte |
| `feof_unlocked` / `feof` | consistent after a read past EOF | `F_EOF` equals `_IO_EOF_SEEN` |
| `fp->_IO_read_base` | musl `close` function pointer | offset 0x18 |
| `fp->_IO_buf_end` | musl `read` function pointer | offset 0x40 |
| `fp->_IO_buf_base` | 0 before first write | musl `wbase` is NULL until `__towrite` |
| `setvbuf(fp, mybuf, _IOFBF, 1024)` | musl uses `mybuf + 8`, 1016 bytes | `UNGET` reservation in `vendor/musl-1.2.6/src/stdio/setvbuf.c:9-30` |
| `stdin = f` in a `-fPIC` PIE | SIGSEGV | `stdin` is RELRO; see Section 6.10 |

This is why many glibc binaries "just work": the common unlocked macros
either coincide or fall back to an interposable slow path. It is also why
the failures are silent: a program that reads `_fileno`, `_IO_buf_base` or
`_IO_read_base` gets plausible garbage instead of a fault.

### 4.5 Consequence

Function-level interposition is necessary but not sufficient. It fixes
semantics for code that calls functions; it cannot fix code that reads
fields. The plan therefore separates "function bridge" (achievable now)
from "object bridge" (shadow, all-or-nothing).

## 5. Interposable entry points

### 5.1 What interposition can and cannot reach

Because the shim is preloaded ahead of musl in the global lookup scope,
any dynamically imported function or data symbol can be interposed; the
existing `regcomp` bridge in [regex_compat.c](../src/lib/regex_compat.c)
is proof of the mechanism. What cannot be interposed is inline code,
copy-relocated storage whose size or address assumptions we cannot change,
and private musl internals that are hidden or protected.

### 5.2 Inventory

The full inventory should be generated from three sources rather than
maintained by hand: glibc's `vendor/glibc-src/glibc-2.41/libio/Versions`
for the `_IO_*` names, the declarations in glibc's `stdio.h`,
`stdio_ext.h`, `wchar.h` and `stdio.h` bits headers, and `nm -D` of the
host musl for what already exists natively. The families are:

| Family | Representative names | Receives `FILE *`? | Already in musl? |
|---|---|---|---|
| creation | `fopen`, `fopen64`, `fdopen`, `freopen`, `freopen64`, `tmpfile`, `tmpfile64`, `fmemopen`, `open_memstream`, `open_wmemstream`, `fopencookie`, `popen` | returns one | yes |
| destruction | `fclose`, `pclose`, `fcloseall` | yes | `fclose`, `pclose` |
| flushing | `fflush`, `fflush_unlocked`, `__fpurge`, `fpurge` | yes | yes |
| byte I/O | `fread`, `fwrite`, `fgetc`, `fputc`, `getc`, `putc`, `ungetc`, `fgets`, `fputs`, `gets`, `puts`, `getline`, `getdelim`, `fgetln`, and the `_unlocked` forms | yes | mostly |
| positioning | `fseek`, `ftell`, `fseeko`, `ftello`, `rewind`, `fgetpos`, `fsetpos`, and `*64` aliases | yes | yes |
| state | `feof`, `ferror`, `clearerr`, `fileno`, `fileno_unlocked`, `fwide` | yes | yes |
| locking | `flockfile`, `ftrylockfile`, `funlockfile` | yes | yes |
| introspection | `setvbuf`, `setbuf`, `setbuffer`, `setlinebuf`, `__fbufsize`, `__fpending`, `__freading`, `__fwriting`, `__freadable`, `__fwritable`, `__flbf`, `__freadahead`, `__freadptr`, `__freadptrinc`, `__fseterr`, `__fsetlocking` | yes | yes |
| formatting | `printf`, `fprintf`, `vfprintf`, `dprintf`, `sprintf`, `snprintf`, `scanf`, `fscanf`, `sscanf`, and `v` forms | some | yes |
| wide | `fgetwc`, `fputwc`, `ungetwc`, `fgetws`, `fputws`, `getwc`, `putwc`, `fwprintf`, `fwscanf`, `fwide` | yes | yes |
| std-stream only | `getchar`, `getchar_unlocked`, `putchar`, `putchar_unlocked`, `puts`, `perror`, `wprintf`, `getwchar`, `putwchar` | no, but uses the globals | yes |
| glibc internals | 133 `_IO_*` names in the roadmap's gap list | many | a handful |
| data | `stdin`, `stdout`, `stderr`, `_IO_2_1_*`, `_IO_file_jumps`, `_IO_wfile_jumps`, `_IO_list_all` | n/a | `stdin`/`stdout`/`stderr` only |

Interposing any of these is mechanically possible. The question is whether
the implementation is correct for the object it receives, which is what the
rest of this document is about.

### 5.3 What the shim has today

[stdio.c](../src/lib/stdio.c) currently wraps `_IO_flockfile`,
`_IO_funlockfile`, `_IO_ftrylockfile`, `_IO_puts`, `_IO_feof`,
`_IO_ferror`, `_IO_peekc_locked`, `__uflow`, `__overflow`, `__underflow`
and the `stdio_ext` helpers, and defines `_IO_stdin_used`.

Two problems follow from the audit:

1. The `stdio_ext` wrappers at [stdio.c](../src/lib/stdio.c) lines 49-78
   are stubs (`__freadahead` returns 0, `__freadptr` returns NULL,
   `__fseterr` does nothing). musl already exports correct implementations
   in `vendor/musl-1.2.6/src/stdio/ext.c` and `ext2.c`. Because the shim
   preempts libc, these stubs are *worse* than doing nothing: a caller that
   asks how much input is buffered is told zero and may read the descriptor
   directly, losing buffered data. They must be removed or forward to musl.
2. `__overflow` and `__uflow` call locked `putc`/`getc`. That is correct
   but adds a lock round trip to every inline slow path. They should use
   the unlocked forms when the caller already holds the lock, or preserve
   the current behavior deliberately and document it.

A runtime probe with `dlsym(RTLD_DEFAULT)` confirms the split: `__overflow`,
`__uflow` and `__freadahead` resolve to the shim, while `fread`, `fflush`,
`setvbuf`, `fileno`, `stdin` and `stdout` resolve to musl. musl's protected
visibility keeps its own internal calls to `__overflow`/`__uflow` bound
locally while external callers reach the shim, which is exactly the
property the shadow design needs.

### 5.4 Data symbols are a different problem

A function reference goes through `.plt`/`.got`, so the shim can win. A
data reference may be satisfied by a copy relocation: the executable gets
its own copy of the object and all references bind to that copy
(`vendor/glibc-src/glibc-2.41/libio/genops.c:54-61` discusses exactly this
for `_IO_FILE`). The consequences:

- Defining `stdin` in the shim does not guarantee that the shim's own
  reference and the application's reference are the same object; the
  executable's copy is authoritative when one exists.
- Any private state attached *after* an exported data object is invisible
  once the object is copy-relocated. A registry keyed by address is the
  only safe place for private state.
- The exported object's size must match what the application linked
  against. `_IO_2_1_stdin_` must be exactly 224 bytes and `stdin` exactly
  8, or a copy relocation overflows or truncates.
- `_IO_stdin_used` is special: the executable's `crt1.o` normally defines
  it, so the executable's copy is authoritative. The shim's 4-byte
  definition ([stdio.c](../src/lib/stdio.c)) only matters for a program
  that does not define it, and its value (0x20001) tells glibc-era code
  that the modern stream layout is in use.

## 6. Shadow-handle design

### 6.1 Goals and non-goals

Goals:

- Give glibc-compiled code a `FILE *` with glibc's field layout, so direct
  field access and inline macros are correct.
- Keep musl's stdio engine as the implementation, so buffering, locking,
  `readv`/`writev`, popen, memstreams and wide conversions are not
  reimplemented.
- Never let musl interpret a shadow as a `FILE`, and never let glibc code
  interpret a musl `FILE` as a shadow.
- Fail closed on unrecognized pointers instead of corrupting memory.

Non-goals: reproducing libio's internal algorithms, supporting foreign
vtables, or making `FILE` objects that the application constructs itself.

The invariant the design enforces is easiest to state as a matrix:

| Access | musl `FILE` | shadow |
|---|---|---|
| glibc function call | forward; function semantics correct, glibc fields not | translate; correct |
| glibc inline or field read | partial (Section 4.4) | correct |
| musl function call | correct | translate; correct |
| musl internal field access | correct | must never happen |

The last cell is why the interposition matrix is a correctness requirement
and not an optimization.

### 6.2 Object model

A shadow is a glibc-layout public prefix plus a private state block. The
public prefix is exactly `_IO_FILE_plus`'s 224 bytes, followed by private
fields that glibc code has no business reading.

```c
enum g2m_file_kind {
	G2M_FILE_FD,		/* regular file/descriptor stream */
	G2M_FILE_STD,		/* stdin/stdout/stderr */
	G2M_FILE_PIPE,		/* popen */
	G2M_FILE_MEM,		/* fmemopen/open_memstream */
	G2M_FILE_COOKIE,	/* fopencookie */
};

struct g2m_file_state {
	struct g2m_file_pub pub;	/* 224 bytes, glibc-visible */
	_IO_lock_t lock;		/* pub._lock points here */
	uint64_t magic;
	uint64_t cookie;
	uint64_t generation;
	FILE *musl;			/* the engine object */
	uintptr_t pub_addr;		/* may differ from &pub after copy reloc */
	enum g2m_file_kind kind;
	unsigned owns_musl : 1;
	unsigned is_std : 1;
	unsigned closed : 1;
	struct g2m_file_state *shadow_next;	/* _IO_list_all chain */
	struct g2m_file_state *hash_next;	/* registry chain */
};
```

The public prefix mirrors Appendix A field for field and is asserted at
compile time. All glibc-shaped types (`_IO_lock_t`, `_IO_FILE_plus`,
`_IO_jump_t`, `_IO_wide_data`) are defined privately by the shim; musl's
headers provide none of them.

```c
_Static_assert(sizeof(struct g2m_file_pub) == 224, "FILE_plus ABI");
_Static_assert(offsetof(struct g2m_file_pub, _fileno) == 0x70, "fileno ABI");
_Static_assert(offsetof(struct g2m_file_pub, _lock) == 0x88, "lock ABI");
_Static_assert(offsetof(struct g2m_file_pub, _mode) == 0xc0, "mode ABI");
_Static_assert(offsetof(struct g2m_file_pub, vtable) == 0xd8, "vtable ABI");
```

For heap streams, `pub` is at the start of the state and `&pub` is the
handle returned to the application. For standard streams, the handle is
the address of the exported `_IO_2_1_*` object (which may be a copy in the
executable), and `pub_addr` records it; private state is separate and found
through the registry. This is the only design that survives copy
relocations.

### 6.3 Registry

The registry is the safety boundary. It maps addresses to state in both
directions:

- `pub_addr -> state` for handles given to glibc code;
- `musl FILE * -> state` for engine objects, including musl-only entries
  (a `FILE` created by musl internals with no shadow yet).

Rules:

1. **Look up before dereferencing.** Hashing a pointer is safe; reading
   `p->magic` is not. Only after a registry hit is the magic/cookie
   validated.
2. **Magic and cookie are corruption detectors, not authentication.**
   `cookie = MAGIC ^ (uintptr_t)state ^ GENERATION_CONST ^ generation`.
   A process-local attacker can forge them; they exist to catch stale or
   confused pointers, not to create a privilege boundary. The loader
   refuses `AT_SECURE`, and this shim must never be setuid
   ([DESIGN.md](DESIGN.md) says the same).
3. **Tombstones on removal.** A closed handle must not match a later
   allocation at the same address. Use open addressing with tombstones or
   a chained table with removed entries. Use-after-`fclose` remains
   undefined behavior, as in glibc, but the registry should turn the
   common case into `EBADF` rather than a vtable call.
4. **No lock-free promises.** The registry lock is a futex word like
   [pthread_object.c](../src/lib/pthread_object.c)'s, or a musl mutex.
   It is not async-signal-safe. A thread-local one-entry cache
   (`{handle, state, generation}`) can remove the lock from the hot path;
   invalidate it by generation on close.
5. **Capacity failure is an error.** If the registry cannot grow,
   `fopen` returns NULL with `ENOMEM` and closes the underlying descriptor;
   it never returns an untracked shadow.
6. **Registry entries are inserted for every `FILE` the shim creates or
   sees**, not only shadows. Otherwise an unrecognized valid musl `FILE`
   would be rejected later.

### 6.4 Creation paths and ownership

| Creator | Underlying musl call | Shadow kind | Owner of musl `FILE` |
|---|---|---|---|
| `fopen`, `fopen64` | `fopen` | `FD` | shadow |
| `fdopen` | `fdopen` | `FD` | shadow |
| `freopen` | `freopen` on existing | same as existing | unchanged |
| `tmpfile` | `tmpfile` | `FD` | shadow |
| `fmemopen` | `fmemopen` | `MEM` | shadow |
| `open_memstream`, `open_wmemstream` | same | `MEM` | shadow |
| `fopencookie` | `fopencookie` | `COOKIE` | shadow |
| `popen` | `popen` | `PIPE` | shadow; closed with `pclose` |
| standard streams | musl static objects | `STD` | borrowed |

Creation sequence: classify the caller; if it is musl, call the real
function and register the result as a musl-only entry; if it is glibc, call
the real function, allocate state, fill the public prefix, register both
keys, and return the shadow. Every failure path unwinds in reverse:
unregister, close the real `FILE` (or `pclose` for pipes), free state, set
`errno`.

When a musl-only entry is later wrapped (for example, the `FILE` returned
by `popen` after musl's internal `fdopen`), the existing musl entry is
*upgraded* to point at the new state instead of creating a second entry for
the same engine object.

### 6.5 Caller ABI classification

Caller classification is needed only by creation functions. Everything
else decides from the registry, because the object itself carries
provenance. The classifier should reuse the approach of
[pthread_object.c](../src/lib/pthread_object.c) (read
`/proc/self/maps`, find the containing file mapping, parse the in-memory ELF
dynamic section, treat `DT_NEEDED libc.so.6` as glibc) rather than
[regex_compat.c](../src/lib/regex_compat.c)'s `dl_iterate_phdr`, because
`dl_iterate_phdr` takes the loader lock and a stdio call can happen while
the loader holds it (a constructor during `dlopen`).

Safety requirements for the classifier:

- Check the mapping's permissions; never read a non-readable mapping.
- Validate ELF magic, class and machine before trusting header fields.
- Bounds-check every program header and the dynamic array against the
  mapping; reject on overflow.
- `DT_STRTAB` is absolute in glibc objects and a virtual address in musl
  objects; accept either only if it falls inside a `PT_LOAD` range.
- Check `DT_STRSZ` before using a `DT_NEEDED` string index.
- Return "musl" for unknown, anonymous, JIT, truncated or unreadable
  mappings. The native ABI is the safe default.
- Cache only *negative* results, or key the cache on the mapping identity
  (start, offset, device, inode). A stale positive after `dlclose` would
  hand a shadow to a musl caller, which is the dangerous direction; a stale
  negative merely falls back to musl.
- Do not call `malloc`, stdio or `dlopen` from the classifier while it
  walks mappings.

### 6.6 Field synchronization and the fast path

The shadow's glibc fields must stay consistent with the musl engine. There
are two defensible policies:

**Q (quiescent, recommended for a prototype).** Keep the inline fast-path
fields "empty" so every inline access falls back to an interposed function:

- `_IO_read_ptr == _IO_read_end` (both point at musl's `rend` or NULL), so
  inline `getc_unlocked` calls `__uflow`.
- `_IO_write_ptr == _IO_write_end`, so inline `putc_unlocked` calls
  `__overflow`.
- `_flags` mirrors EOF and error after every operation, so inline
  `feof_unlocked`/`ferror_unlocked` are correct as long as the shim is the
  only writer.
- `_fileno`, `_lock`, `_mode`, `_offset` and the vtable are maintained at
  each entry.

Q is safe and simple. It costs a function call per unlocked character
operation on shadows. It also deliberately reports an empty buffer to code
that reads `_IO_read_ptr`/`_IO_write_ptr` directly, which is a fidelity
loss but not a corruption.

**M (mirrored, later optimization).** Mirror real buffer pointers and
allow the inline fast path, then reconcile at every entry: bytes consumed
inline are advanced in musl with a discard `fread`, bytes written inline
are pushed with `fwrite`. This is faster and closer to glibc's field
values, but requires reconciliation at `fclose`, `fflush`, `exit`, `fork`
and any raw-fd operation, and is much easier to get wrong. Do not start
here.

The field policy in Q:

| glibc field | Value | Exactness |
|---|---|---|
| `_flags` | magic, `NO_READS`/`NO_WRITES` from mode, `EOF`/`ERR` from `feof`/`ferror`, `LINKED`, `IS_FILEBUF` | exact for bits we own |
| `_IO_read_ptr`, `_IO_read_end` | equal (quiescent) | deliberately lossy |
| `_IO_read_base` | recorded `setvbuf` base or NULL | best effort |
| `_IO_write_base/ptr/end` | equal (quiescent) | deliberately lossy |
| `_IO_buf_base`, `_IO_buf_end` | recorded `setvbuf` base, or NULL and `__fbufsize` | best effort |
| `_fileno` | `fileno(musl)` | exact |
| `_flags2` | `0`, plus `CLOEXEC`/`NOCLOSE` mirrors | exact enough |
| `_old_offset`, `_cur_column`, `_shortbuf` | inert values (`-1`, 0, 0) | inert |
| `_lock` | `&state->lock` | exact |
| `_offset` | `-1` or `ftello(musl)` on demand | exact on demand |
| `_codecvt` | NULL | unsupported |
| `_wide_data` | NULL | unsupported (see 6.12) |
| `_freeres_list`, `_freeres_buf` | NULL | inert |
| `_prevchain` | our chain | shadow only |
| `_mode` | `fwide(musl, 0)` | exact |
| vtable | `&_IO_file_jumps` (runtime address) | exact for our table |

`setvbuf` deserves its own note: musl reserves 8 bytes of the caller's
buffer for `ungetc` (`vendor/musl-1.2.6/src/stdio/setvbuf.c:9-30`), while
glibc uses it from byte 0 (`vendor/glibc-src/glibc-2.41/libio/iosetvbuf.c:30-100`,
`vendor/glibc-src/glibc-2.41/libio/genops.c:354-365`). A thin shadow cannot
fix that. Either document it, or move buffering into the shim (Design B,
not recommended initially).

### 6.7 Locking and ownership

The shadow lock is a glibc-compatible recursive lock in the 16-byte
`_IO_lock_t` (futex word, recursion count, owner pointer), because glibc
code and applications can call `flockfile`/`funlockfile` recursively and
may read the lock through the `_lock` pointer. The underlying musl `FILE`
keeps its own lock.

Lock order is always **shadow lock, then musl lock**:

- `fread(shadow)`: acquire shadow lock, call musl `fread` (takes musl
  lock), release.
- `flockfile(shadow)`: acquire shadow lock only. A nested `fread` from the
  same thread re-enters the shadow lock and then takes the musl lock.
- `fclose(shadow)`: acquire shadow lock, flush, call musl `fclose` (takes
  and releases musl lock), release and free.

For a musl `FILE` passed to a glibc caller, `flockfile` forwards to musl's
recursive `flockfile`. Do not hold both locks in opposite orders; document
the classic two-FILE ABBA deadlock as the application's responsibility,
exactly as it is in glibc.

### 6.8 Flush, close, fork, dup and related semantics

| Operation | Translation |
|---|---|
| `fflush(shadow)` | shadow lock; call musl `fflush`; resync fields; return result. |
| `fflush(NULL)` | call musl `fflush(NULL)` (flushes every underlying stream through musl's open-file list), then resync every shadow in the registry. |
| `fclose(shadow)` | shadow lock; flush; call real `fclose` (or `pclose` for `PIPE`); mark public object closed (`_flags` = magic word with `CLOSED_FILEBUF_FLAGS`, `_fileno = -1`, `_offset = -1`); unregister; free state unless `STD`/copy-relocated. |
| `fclose` twice | second call sees a closed/tombstoned handle and returns EOF with `EBADF`; no double free. |
| `fclose(stdin)` | underlying musl `fclose` closes fd 0 and keeps the `F_PERM` object; shadow is marked closed and stays allocated. |
| `fork` | memory and descriptors are inherited. The registry lock is registered with `pthread_atfork` (prepare lock, parent unlock, child reinitialize). Per-shadow locks are not reset, matching glibc's treatment of per-FILE locks. Buffers are duplicated, so a child exit can flush data already buffered in the parent, exactly as in glibc and musl. |
| `dup`/`dup2` | no `FILE` involved. `fdopen(dup(fd))` creates an independent shadow with an independent buffer over the same file description. |
| `freopen` | shadow lock; call real `freopen` on the underlying `FILE`; on success resync `_fileno` and flags; on failure musl's `freopen` has already `fclose`d the engine (freeing it unless it is a permanent standard stream, `vendor/musl-1.2.6/src/stdio/freopen.c`), so mark the shadow's engine as gone and return NULL without a later double close. |
| `popen`/`pclose` | `PIPE` kind; `pclose(shadow)` must call real `pclose` on the engine (it `fclose`s and waits), then unregister. Calling `fclose` on a pipe stream remains the application's undefined behavior, as in glibc. |
| `exit` | musl's `exit` flushes underlying streams through its own hidden list (`vendor/musl-1.2.6/src/exit/exit.c:30-50`, `src/stdio/__stdio_exit.c`). With Q there is no shadow-side buffered data, so this is sufficient. An `atexit` hook can resync shadows for the benefit of diagnostics, but must not double-flush. |
| `exec` | no flush; `CLOEXEC` is the descriptor's flag, set by `fopen` mode `e` or `fdopen`. |
| `posix_spawn`/`vfork` | inherited as for `fork`; atfork handlers may not run, so do not hold the registry lock across spawn. |

Double ownership is the main hazard: the shadow must own the engine exactly
once, and the engine must own the descriptor exactly once. Every path that
can free the engine (`fclose`, `pclose`, failed `freopen`, failed `fopen`
unwind) must clear `state->musl` before a later wrapper can see it.

### 6.9 Descriptors and open modes

- `_fileno` is always `fileno(musl)`; resync after `freopen` only, since
  other operations do not change it.
- `fdopen` must add glibc's access-mode check (`F_GETFL` and `O_ACCMODE`
  against the mode string, `vendor/glibc-src/glibc-2.41/libio/iofdopen.c:110-150`).
  musl's `__fdopen` does not (it only parses the mode,
  `vendor/musl-1.2.6/src/stdio/__fdopen.c:8-60`).
- `fopen` mode differences:
  - `e`: both set `O_CLOEXEC` (`musl __fmodeflags.c`, glibc `fileops.c`
    around the mode loop).
  - `x`: both set `O_EXCL`.
  - `m`: glibc enables mmap streams; musl just buffers. Function-level
    behavior is equivalent; field-level (`_IO_buf_base` mapping the file)
    is not reproducible.
  - `c`: glibc marks the stream not-cancellable; musl has no equivalent.
    This only affects cancellation points and can be a documented no-op.
  - `,ccs=ENC`: glibc loads a gconv module and makes the stream wide.
    musl has no gconv and ignores the suffix. This is a real, documented
    gap; reject with `EINVAL` or ignore, never pretend.
- `'a'` mode: both request `O_APPEND`; glibc's `fdopen` may `fseek` to the
  end as well. The resulting write position is the same.
- `O_CLOEXEC` already present on the descriptor is preserved; `fdopen`
  must not clear it.

### 6.10 Standard streams

There are two independent decisions: whether `stdin`/`stdout`/`stderr`
point at a shadow, and whether the pointer variables are writable.

**Pointer writability (small, do first).** glibc declares the pointers
mutable; musl declares them `const` in `.data.rel.ro`. Measured: a `-fPIC`
PIE glibc test that executes `stdin = tmpfile()` segfaults, while a non-PIE
build with a copy relocation succeeds. Two ways to fix it:

- **W1, mprotect.** Find the addresses with `dlsym(RTLD_NEXT, "stdin")`,
  page-align, and `mprotect(PROT_READ|PROT_WRITE)`. This preserves musl's
  object identity and needs no constructor ordering for the value. Cost:
  the RELRO page also contains other read-only-after-relocation data,
  including part of the GOT, so this weakens one page of full RELRO. The
  process must not be privileged (it already cannot be).
- **W2, define the symbols.** Define writable `FILE *` objects in the shim
  with `__asm__("stdin")` (the musl header declares `stdin` as const, so a
  different C name is needed) and initialize them in a constructor from
  `dlsym(RTLD_NEXT, "stdin")`. This keeps RELRO intact but creates an
  initialization window: a constructor that runs before the shim's and
  uses stdio would see NULL. Constructor order is dependencies-first
  (`vendor/musl-1.2.6/ldso/dynlink.c:1508-1574`); a preloaded shim is
  normally constructed before the application, but the order among
  preloads is not a contract. A lazy "if NULL, initialize" check in every
  wrapper is the belt-and-braces version.

W1 is the smaller experiment; W2 is the principled fix. Either way, test
both a copy-relocated and a GOT-referenced binary.

**Pointing the pointers at shadows (large, defer).** This requires
`_IO_2_1_stdin_` and friends to be consistent (`stdin == &_IO_2_1_stdin_`),
the vtable objects to exist, `_IO_list_all` to be coherent, and every musl
internal use of the globals to be intercepted. It is the point where
"bridge a few functions" becomes "replace the stdio ABI surface". Section
11 keeps it behind a gate.

### 6.11 Buffers the application supplies or reads

| API | Contract | Shadow consequence |
|---|---|---|
| `setvbuf`, `setbuf`, `setbuffer`, `setlinebuf` | application buffer is used from byte 0 | musl reserves 8 bytes; cannot be fixed without moving buffering |
| `fmemopen` | application buffer is the stream storage | function-level works through musl's cookie; field-level `_IO_buf_*` is not the application buffer |
| `open_memstream` | application reads `*bufp`/`*sizep` after flush/close | musl updates on write, glibc on flush; timing differs |
| `fgetln` | returns internal line buffer | forward to musl; pointer is musl's, valid until next call |
| `__freadptr`, `__freadahead` | read pointer and count into internal buffer | forward to musl; correct for the engine |
| `fread`, `fgets`, `getline` | application buffer | unaffected |
| `fopencookie` | application cookie and callbacks | works; the `FILE` is musl's cookie stream |
| `gets` | unsafe, removed from modern headers | do not add anything |

### 6.12 Wide streams and vtables

Wide streams are where the shadow stops being useful. glibc's wide state
lives in `_wide_data` (11 wide buffer pointers, two `mbstate_t`s, codecvt
state and a wide vtable, `vendor/glibc-src/glibc-2.41/libio/libio.h:121-144`),
while musl's wide conversion is driven by `mode`, `locale` and the same byte
buffer. Reproducing glibc's `_IO_wide_data` without porting libio's wide
engine is not realistic.

The prototype should set `_wide_data = NULL`, keep `_mode` equal to
`fwide(musl, 0)`, and provide `__wuflow`/`__woverflow` entry points that
forward to musl's `fgetwc`/`fputwc`. The glibc inline wide macros check
`_wide_data == NULL` and then call those functions
(`vendor/glibc-src/glibc-2.41/libio/libio.h:171-180`), so this degrades
correctly. Code that dereferences `_wide_data` directly is unsupported and
must be documented as such.

The vtable objects `_IO_file_jumps` and `_IO_wfile_jumps` are 168-byte data
objects. The prototype can provide `_IO_file_jumps` with real entries and
`_IO_wfile_jumps` with honest stubs (`WEOF`, `EOF`, `errno = ENOTSUP`). Any
application that installs a foreign vtable or expects glibc's wide vtable
semantics is outside the design.

### 6.13 Reentrancy and recursion

Interposing libc functions means musl itself will sometimes call the
interposer:

- musl's `freopen` calls `fopen` and `fclose`
  (`vendor/musl-1.2.6/src/stdio/freopen.c`).
- musl's `popen` calls `fdopen`.
- musl's `exit` calls internal flush code, not public `fflush`.

The caller classifier handles most of this: an internal call from musl
classifies as musl, so the wrapper forwards without creating a shadow. A
thread-local recursion depth (incremented around every real musl call) is
the belt-and-braces guard for the cases the classifier cannot see (a JIT or
a signal handler calling stdio while a wrapper is on the stack).

Real function pointers must be resolved eagerly in a constructor, not with
`dlsym` inside a stdio call, because `dlsym` can allocate and take loader
locks. If eager resolution is impossible, cache with an atomic and a
recursion guard, as [regex_compat.c](../src/lib/regex_compat.c) does.

### 6.14 Symbol versions and copy relocations

musl ignores symbol versions, so one shim definition serves every
`GLIBC_*` version of a name. That is fine when the ABI is stable across
versions and wrong when it is not. Never provide a `GLIBC_PRIVATE` name with
a guessed signature; those are internal handshake symbols, not a
compatibility surface (see [RESEARCH-SYMBOLS.md](RESEARCH-SYMBOLS.md)).

Copy relocations are the reason the public prefix must be exactly 224
bytes and `stdin` exactly 8. Private state never lives after an exported
data object; it lives in the registry.

### 6.15 Worked walkthrough

`fp = fopen("x", "r")` from a glibc caller:

1. Wrapper classifies the return address as glibc.
2. Calls real musl `fopen`, gets `FILE *m`.
3. Allocates state, fills `pub` from `m` (`_fileno = fileno(m)`,
   `_mode = fwide(m, 0)`, `_lock = &state->lock`, quiescent buffer fields,
   vtable), registers `&state->pub` and `m`, returns `&state->pub`.

`fprintf(fp, "%d", n)`:

1. The formatting implementation inside musl eventually calls fwrite on
   the `FILE *`. If `fprintf` itself is interposed, it translates `fp` to
   `m` first and calls real musl `fprintf(m, ...)`.
2. If it is not interposed, musl receives the shadow and interprets it as
   its own `FILE`, which is the failure mode this design exists to prevent.
   Hence the coverage requirement.

`fclose(fp)`:

1. Registry hit, state validated.
2. Shadow lock, musl `fflush(m)`, musl `fclose(m)` (closes fd, frees `m`).
3. Mark `pub` closed, unregister both keys, free state.

## 7. What is achievable without replacing all of stdio

"Without replacing all of stdio" means musl remains the engine and the shim
only adds functions and translates at the boundary.

| Capability | Today | After function-level work | Needs shadow |
|---|---|---|---|
| Ordinary byte I/O on musl `FILE` | yes | yes | no |
| `stdio_ext` queries on musl `FILE` | partial: shim stubs preempt musl | yes, forward to musl | no |
| `fileno` and descriptor semantics | yes | yes | no |
| `flockfile` family | yes | yes | no |
| Writable `stdin`/`stdout`/`stderr` | no for GOT references | yes (W1/W2) | no |
| `fpos_t` round-trip across the boundary | partial | yes with interposed `fgetpos`/`fsetpos` | no |
| `fdopen` mode validation | no | yes | no |
| `setvbuf` exact buffer contract | no | no | only by moving buffering |
| Direct `_fileno`, buffer, lock fields | no | no | yes |
| `_IO_*` internals taking `FILE *` | partial wrappers | more wrappers | yes for field semantics |
| `_IO_2_1_*` objects and jump tables | not provided | not provided | yes (std shadow) |
| Wide `_wide_data` fields | no | no | libio port |
| App-constructed `FILE` objects | no | no | no |

## 8. What is impossible

1. **One `FILE` object valid in both ABIs.** Section 3.3's offset conflicts
   are a proof, not a heuristic.
2. **Hiding field access behind wrappers.** Section 4.3.
3. **glibc's exact `setvbuf` contract over musl's buffering.** musl always
   reserves `UNGET` in a caller buffer. Fixing it requires the shim to own
   buffering.
4. **A complete `_IO_list_all` chain containing musl's streams.** musl's
   open-file list is private and its objects have the wrong layout. A
   glibc-layout chain can contain only shadows.
5. **Faithful `_wide_data`/codecvt without porting libio.** Section 6.12.
6. **Arbitrary or foreign vtables.** glibc validates vtables against its
   own DSO ranges (`vendor/glibc-src/glibc-2.41/libio/vtables.c:500-550`);
   we can host only our own table and cannot reproduce glibc's dispatch.
7. **Field-level compatibility for `_IO_str_*`, `_IO_wstr_*`, memstreams
   and cookie streams as glibc lays them out.** glibc's memstream is an
   `_IO_FILE_memstream` extended object
   (`vendor/glibc-src/glibc-2.41/libio/memstream.c:34-52`), not a plain
   `FILE`; only function-level behavior is portable.
8. **Application-constructed `FILE` objects.** `FILE f;` is legal to
   compile against glibc headers (216 bytes) but musl needs 232, and the
   registry cannot know an arbitrary stack object. Reject.
9. **`FILE` objects shared across processes by address.** `FILE *` is a
   process-local pointer; fork gives copies, not shared state.
10. **Full glibc formatted-I/O semantics.** This is not strictly a `FILE`
    issue, but it is part of the stdio ABI surface: musl's `printf`/`scanf`
    differ in corner cases from glibc's. The shim can translate objects,
    not formatting internals.
11. **Making a shadow indistinguishable from glibc's libio object.**
    Internal fields after `_lock`, wide state and vtable behavior are
    glibc's implementation, not an interface we can reproduce without
    porting it.

## 9. Security and robustness risks

- **Arbitrary pointer handling.** Never dereference an unrecognized
  `FILE *`. Registry first, magic second. Otherwise a bug or malicious
  input becomes a controlled vtable call.
- **Forged magic.** Magic and cookies are not a security boundary; the
  process has no privilege separation and the loader refuses `AT_SECURE`.
  Say so rather than implying the shim is a hardening layer.
- **Use after close and address reuse.** Tombstones and a generation
  counter reduce false matches; a quarantined state (not freed until exit)
  removes them at the cost of memory. Use-after-`fclose` stays undefined.
- **Deadlocks.** Shadow lock plus musl lock ordering, `flockfile` nesting,
  fork with locks held, and two-FILE ABBA. Register atfork handlers and
  document that stdio is not async-signal-safe.
- **Fork.** A registry lock held by another thread at fork would deadlock
  the child; reset it in the child handler. Per-stream locks are inherited
  like glibc's.
- **RELRO weakening.** W1 mprotects a page that may contain GOT entries.
  Prefer W2 if the initialization window can be closed.
- **Recursion and stack overflow.** dlsym/malloc/stdio inside a wrapper;
  use eager resolution and a recursion guard.
- **Incomplete interposition.** A single missing wrapper turns a shadow
  into a corrupt musl `FILE`. The coverage check is a release gate, not a
  nice-to-have.
- **Symbol version confusion.** One definition serves all versions. Omit
  names whose ABI changed or is `GLIBC_PRIVATE`.
- **Copy-relocation size mismatch.** Export exactly the ABI sizes.
- **Resource exhaustion.** Registry growth and descriptor limits; fail
  with `ENOMEM`/`EMFILE`, never silently.
- **Desynchronized descriptors.** Mixing raw `read`/`write` with buffered
  stdio is already undefined; the shadow must not make it worse by caching
  offsets it does not own.

## 10. Test plan and acceptance criteria

The project's evidence levels are extended as follows
([GLIBC-BRIDGE-ROADMAP.md](GLIBC-BRIDGE-ROADMAP.md) Section 5):

| Level | What it proves | Where |
|---|---|---|
| Layout guard | Our glibc-view struct still matches the ABI constants | native test with `_Static_assert` |
| Drift probe | musl's actual `FILE` still has the properties the accidental shortcuts rely on | glibc-linked probe, opt-in |
| Call-level unit | One wrapper behaves as documented | `tests/stdio.c` and new tests |
| Cross-ABI | shadow to musl and musl `FILE` to glibc code | glibc main plus musl helper DSO |
| Differential | glibc and musl+shim produce the same observable bytes | real-glibc runtime versus shim |
| Stress/fault | no deadlock, no corruption, honest errors | threads, alarms, fault injection |

### 10.1 Static layout guards

- `_Static_assert` on `sizeof(struct g2m_file_pub) == 224` and offsets
  0x70, 0x88, 0xc0, 0xd8.
- `_Static_assert(sizeof(_IO_lock_t) == 16)` and its member offsets.
- `_Static_assert` that the jump-table size is 168.
- A comment and a test tying each constant to
  `vendor/glibc-src/glibc-2.41/libio/bits/types/struct_FILE.h` and
  `libioP.h`.

### 10.2 Native unit tests

- Registry: insert, find both directions, upgrade musl-only to shadow,
  remove with tombstone, reinsert, capacity failure, concurrent lookup and
  close under a stress loop.
- Validation: arbitrary aligned and unaligned addresses, NULL, pointers
  whose magic/cookie is wrong, stale addresses. The validator must return
  "not ours" without reading through the pointer.
- Lock: recursive flockfile/funlockfile counts, trylock from another
  thread, unlock by a non-owner.
- Classifier parser: synthetic `/proc/self/maps` lines (truncated,
  anonymous, file-backed, deleted, huge addresses), synthetic ELF headers
  (bad magic, bad class, no `PT_DYNAMIC`, `DT_STRTAB` outside `PT_LOAD`,
  `DT_NEEDED` out of `DT_STRSZ`). Every malformed input returns "musl",
  no crash, no out-of-bounds read (run under ASan/UBSan).

### 10.3 glibc-linked fixture tests

Extend [tests/stdio.c](../tests/stdio.c):

- `__freadahead`/`__freadptr`/`__freadptrinc` return real data after a
  buffered read (today the shim's stubs return zero).
- `__fseterr` makes `ferror` true or is removed in favor of musl's.
- `__fpending` after `fwrite` equals the bytes not yet flushed.
- `fpos_t` round-trip: `fgetpos`, write, `fsetpos`, reread the same bytes.
- `fdopen` with a write mode on a read-only descriptor returns `EINVAL`
  (glibc contract).
- `setvbuf` with a caller buffer: assert the documented offset behavior
  explicitly (a deliberate XFAIL against glibc's contract, with a comment,
  until buffering moves) rather than pretending it matches.
- Writable standard streams: assign `stdin`/`stdout`/`stderr` to temporary
  streams and restore them, in both a non-PIE (copy relocation) and a
  `-fPIC` PIE (GOT) build. The GOT build is the regression test; it
  segfaults today.
- `popen`/`pclose` status and `fclose` of a standard stream.

Acceptance: all tests exit 0 under `make check-shim` after the milestone;
the writable-GOT test must be demonstrated failing before the fix.

### 10.4 Cross-ABI tests

Build a glibc-linked main with `scripts/build-glibc-test.sh` and a
musl-linked helper DSO with the musl compiler, loaded with `dlopen`:

- main `fopen`s a file, passes the pointer to the helper, which calls
  `fread`/`fwrite`/`fileno`/`fflush`; data must be correct.
- helper `fopen`s a file (musl caller, gets a musl `FILE`), passes it to
  main, which calls glibc stdio functions; data must be correct and the
  pointer must not be mistreated as a shadow.
- main `fopen`s, helper `fdopen`s the duplicated descriptor, both write and
  flush in an interleaved order; the file content must match the same
  program run under real glibc.
- main assigns a shadow to `stdin`, helper calls `getchar` and `fgets`;
  restore afterwards. This is the test that justifies full interposition.
- `dlclose` the helper and repeat; stale classifier cache entries must not
  produce a shadow for a musl caller.

### 10.5 Differential tests

Run the same source against (a) real glibc through the runtime launcher
(`make check-runtime` infrastructure) and (b) musl plus the shim, then
compare stdout, stderr and exit status byte for byte. Cases:

- `fopen`/`fclose` in all modes (`r`, `w`, `a`, `+`, `x`, `e`) on files
  and pipes;
- `setvbuf` with caller buffers of sizes 0, 1, 8, 1024;
- `fread`/`fwrite`/`ungetc`/`fseek`/`ftell`/`fgetpos`/`fsetpos`;
- `fmemopen`, `open_memstream`, `fopencookie`, `popen`;
- `flockfile` nesting, two threads, `fork`;
- wide orientation (`fwide`, `fgetwc`, `fputwc`);
- `printf`/`fprintf`/`scanf` corner cases that are in scope.

Any difference is either fixed or recorded in the document with a reason.
The differential harness is the only way to keep "works" from meaning "did
not crash once".

### 10.6 Stress and fault tests

- 8 threads, one shadow, 100,000 locked character operations each, with
  `flockfile`/`funlockfile` nesting; alarm-based timeout; exact byte count.
- Threads doing `fopen`/`fclose` in a loop while others read; registry
  integrity and no use-after-free (run under ASan).
- Fork while another thread holds a shadow lock; the child must not
  deadlock on the registry (per-stream deadlock is documented glibc
  behavior, but the registry must be reset).
- Fault injection: registry full, malloc failure, `fdopen` failure,
  double `fclose`, `fclose` after failed `freopen`. Each returns an error
  and leaks nothing.
- Leak check: registry count returns to the standard-stream baseline after
  the test.

### 10.7 Caller-classification acceptance

- A glibc-linked executable classifies as glibc; a musl-linked helper DSO
  as musl; an anonymous executable mapping (JIT trampoline) as musl; a
  deleted file mapping still classifies by its in-memory headers.
- Malformed ELF and maps inputs return musl with no read outside the
  mapping.
- Negative-only caching: after `dlclose` and reload, no stale positive can
  occur. The test may inspect the cache directly through a test hook.

### 10.8 Release gates

Before any shadow mode is enabled by default:

1. The coverage check passes: every public musl stdio symbol that can
   receive or reach a `FILE *` has a shim wrapper or an explicit,
   documented exception.
2. `make check`, `make check-shim`, `make check-mvec` and
   `make check-sanitize` pass with shadow mode off.
3. The shadow suite passes with the mode on, including cross-ABI,
   differential, stress and fork cases.
4. No test relies on the accidental offset overlap; the drift probe is
   allowed to fail on a future musl and must fail loudly rather than
   corrupting memory.

### 10.9 What the tests do not prove

They do not prove that every glibc application works, that an arbitrary
field poke is safe, that a copied `_IO_2_1_*` object has glibc's wide state,
or that process-shared and signal-handler use is safe. Those remain
real-glibc-runtime cases.

## 11. Milestones, ranking and recommendation

### 11.1 Ranked milestones

Sizes follow the roadmap: S < 300 lines, M 300-1500, L 1500-5000,
XL > 5000 (estimates, not measurements).

| Rank | Milestone | Size | Risk | Value | Gate |
|---:|---|---|---|---|---|
| 1 | **M1: writable standard-stream pointers** (W1 or W2) plus the `stdio_ext` stub audit | S | low-medium | fixes a real SIGSEGV for GOT-referenced `stdin` assignment; removes stubs that can lose data | GOT and copy-reloc tests |
| 2 | **M2: function-level semantics**: `fpos_t`, `fdopen` mode check, `setvbuf` documentation/XFAIL, mode parsing, `_IO_fileno`/`_IO_fflush`/`_IO_fclose` wrappers | M | low | closes the remaining function-level gaps without object ownership | `tests/stdio.c` extension and differential cases |
| 3 | **M3: shared caller-ABI helper** extracted from [pthread_object.c](../src/lib/pthread_object.c), with parser tests and negative-only caching | S-M | low | prerequisite for any shadow; also improves the pthread bridge | native fuzz/parser tests |
| 4 | **M4: registry and heap-stream shadow**, opt-in via `G2M_STDIO_SHADOW=1`, with the full interposition matrix and Q field policy | L | high | actual glibc field layout for heap streams | coverage check, cross-ABI, differential, stress |
| 5 | **M5: standard-stream shadow** (`stdin`/`stdout`/`stderr` and `_IO_2_1_*` are shadows, vtable objects, wide stubs) | XL | high | field layout for the standard streams | all of M4 plus std-stream and copy-reloc tests |
| 6 | **M6: libio-on-musl engine** (port glibc libio algorithms over musl descriptors) | XL | high | closest to glibc semantics | full libio test set |

### 11.2 Smallest useful milestone

**M1.** It is small, it fixes a demonstrable crash, it does not require the
registry or the shadow, and it does not depend on musl's private layout.
M2 follows naturally and is still function-level.

The smallest useful *shadow* milestone is the first slice of M4: registry,
validation, and one heap stream created by an internal test hook, with the
coverage check already enforced. It is not user-visible until the whole
matrix exists, and it should stay behind the environment flag.

### 11.3 Recommendation

- **Prototype now:** M1, M2 and M3. They are bounded, testable and improve
  behavior without owning `FILE` objects.
- **Conditional prototype:** M4, only after a concrete application needs
  field-level access, and only behind `G2M_STDIO_SHADOW=1` with the
  coverage gate. The design above is complete enough to implement, but the
  cost is L and the value is unproven by the corpus.
- **Do not start:** M5 without M4's stability, and M6 at all. The
  real-glibc runtime is the supported answer for applications that poke
  deep into libio, wide state or custom vtables.

## Appendix A: glibc `struct _IO_FILE` field map

Measured with the vendored glibc 2.41 headers on x86-64. `_IO_FILE_plus`
appends `vtable` at 0xd8; total 224.

| Offset | Size | Field |
|---:|---:|---|
| 0x00 | 4 | `_flags` |
| 0x04 | 4 | padding |
| 0x08 | 8 | `_IO_read_ptr` |
| 0x10 | 8 | `_IO_read_end` |
| 0x18 | 8 | `_IO_read_base` |
| 0x20 | 8 | `_IO_write_base` |
| 0x28 | 8 | `_IO_write_ptr` |
| 0x30 | 8 | `_IO_write_end` |
| 0x38 | 8 | `_IO_buf_base` |
| 0x40 | 8 | `_IO_buf_end` |
| 0x48 | 8 | `_IO_save_base` |
| 0x50 | 8 | `_IO_backup_base` |
| 0x58 | 8 | `_IO_save_end` |
| 0x60 | 8 | `_markers` |
| 0x68 | 8 | `_chain` |
| 0x70 | 4 | `_fileno` |
| 0x74 | 3 | `_flags2:24` |
| 0x77 | 1 | `_short_backupbuf[1]` |
| 0x78 | 8 | `_old_offset` |
| 0x80 | 2 | `_cur_column` |
| 0x82 | 1 | `_vtable_offset` |
| 0x83 | 1 | `_shortbuf[1]` |
| 0x84 | 4 | padding |
| 0x88 | 8 | `_lock` |
| 0x90 | 8 | `_offset` |
| 0x98 | 8 | `_codecvt` |
| 0xa0 | 8 | `_wide_data` |
| 0xa8 | 8 | `_freeres_list` |
| 0xb0 | 8 | `_freeres_buf` |
| 0xb8 | 8 | `_prevchain` |
| 0xc0 | 4 | `_mode` |
| 0xc4 | 20 | `_unused2` |
| 0xd8 | 8 | `vtable` (in `_IO_FILE_plus`) |

## Appendix B: musl 1.2.6 `FILE` field map

Measured with the vendored musl source and a musl-targeting compiler.
Total 232 (0xe8).

| Offset | Size | Field |
|---:|---:|---|
| 0x00 | 4 | `flags` |
| 0x04 | 4 | padding |
| 0x08 | 8 | `rpos` |
| 0x10 | 8 | `rend` |
| 0x18 | 8 | `close` |
| 0x20 | 8 | `wend` |
| 0x28 | 8 | `wpos` |
| 0x30 | 8 | `mustbezero_1` |
| 0x38 | 8 | `wbase` |
| 0x40 | 8 | `read` |
| 0x48 | 8 | `write` |
| 0x50 | 8 | `seek` |
| 0x58 | 8 | `buf` |
| 0x60 | 8 | `buf_size` |
| 0x68 | 8 | `prev` |
| 0x70 | 8 | `next` |
| 0x78 | 4 | `fd` |
| 0x7c | 4 | `pipe_pid` |
| 0x80 | 8 | `lockcount` |
| 0x88 | 4 | `mode` |
| 0x8c | 4 | `lock` |
| 0x90 | 4 | `lbf` |
| 0x94 | 4 | padding |
| 0x98 | 8 | `cookie` |
| 0xa0 | 8 | `off` |
| 0xa8 | 8 | `getln_buf` |
| 0xb0 | 8 | `mustbezero_2` |
| 0xb8 | 8 | `shend` |
| 0xc0 | 8 | `shlim` |
| 0xc8 | 8 | `shcnt` |
| 0xd0 | 8 | `prev_locked` |
| 0xd8 | 8 | `next_locked` |
| 0xe0 | 8 | `locale` |

## Appendix C: probe method and code

The glibc probe compiles the same translation unit with
`-nostdinc -isystem <glibc-deb include> -isystem <multiarch> -isystem
<gcc include>`; the musl probe uses `x86_64-pc-linux-musl-gcc` with
`-I vendor/musl-1.2.6/src/include -I vendor/musl-1.2.6/arch/x86_64 \
-I vendor/musl-1.2.6/src/internal -I vendor/musl-1.2.6/include`.

Field probe:

```c
#include <stddef.h>
#include <stdio.h>
#define P(f) printf("%-22s %3zu\n", #f, offsetof(FILE, f))
int main(void)
{
	printf("sizeof(FILE) = %zu\n", sizeof(FILE));
	P(_flags); P(_IO_read_ptr); P(_IO_read_end); P(_IO_read_base);
	P(_IO_write_base); P(_IO_write_ptr); P(_IO_write_end);
	P(_IO_buf_base); P(_IO_buf_end); P(_IO_save_base);
	P(_IO_backup_base); P(_IO_save_end); P(_markers); P(_chain);
	P(_fileno); P(_old_offset); P(_cur_column); P(_vtable_offset);
	P(_shortbuf); P(_lock); P(_offset); P(_codecvt); P(_wide_data);
	P(_freeres_list); P(_freeres_buf); P(_prevchain); P(_mode);
	P(_unused2);
	return 0;
}
```

For the musl side the same field names are the private ones from
`stdio_impl.h` (`flags`, `rpos`, `rend`, `close`, ... `locale`). The inline
probe is:

```c
#define _GNU_SOURCE
#include <stdio.h>
#include <stdio_ext.h>
int main(void)
{
	FILE *f = tmpfile();
	printf("fileno=%d fp->_fileno=%d\n", fileno(f), f->_fileno);
	for (int i = 0; i < 10; i++) putc_unlocked('A' + i, f);
	printf("wptr=%p wend=%p wbase=%p\n", (void *)f->_IO_write_ptr,
	       (void *)f->_IO_write_end, (void *)f->_IO_write_base);
	fflush(f); rewind(f);
	for (int i = 0; i < 10; i++) printf("%c", getc_unlocked(f));
	fclose(f);
	return 0;
}
```

Measured output and the field interpretation are in Section 4.4. The
standard-stream object dump comes from `objdump -s` of the vendored
`libc.so.6` at `_IO_2_1_stdin_` (0x1e58e0 in that DSO, `_flags` =
0xfbad2088) and `nm -S -D` for the object sizes.

## Appendix D: source reference index

**Project**

- [stdio.c](../src/lib/stdio.c) - existing `_IO_*`/`stdio_ext` wrappers
- [fortify.c](../src/lib/fortify.c) - `__*_chk` family
- [largefile.c](../src/lib/largefile.c) - `*64` stdio aliases and `fpos` helpers
- [regex_compat.c](../src/lib/regex_compat.c) - caller classification and shadow-handle precedent
- [pthread_object.c](../src/lib/pthread_object.c) - registry,
  /proc/self/maps classifier, shadow precedent
- [tests/stdio.c](../tests/stdio.c) - current stdio fixture test
- [tests/pthread_object.c](../tests/pthread_object.c) - object-interpreter test model
- [GLIBC-BRIDGE-ROADMAP.md](GLIBC-BRIDGE-ROADMAP.md) - project policy and prior conclusions
- [RESEARCH-SYMBOLS.md](RESEARCH-SYMBOLS.md) - corpus baseline and stdio gap list
- [DESIGN.md](DESIGN.md) - runtime and shim scope

**glibc 2.41**

- `libio/bits/types/struct_FILE.h` - public `_IO_FILE`, inline bodies
- `libio/libio.h` - flags, wide data, standard stream declarations
- `libio/libioP.h` - `_IO_FILE_plus`, jump table, jump macros
- `libio/stdio.h`, `libio/stdio.c`, `libio/stdfiles.c` - stream globals and standard objects
- `sysdeps/nptl/stdio-lock.h` - `_IO_lock_t`
- `libio/fileops.c` - file vtable implementation, close, sync, seek, read/write
- `libio/genops.c` - `_IO_list_all`, link/unlink, `_IO_setb`, flush-all
- `libio/iofopen.c`, `iofdopen.c`, `memstream.c`, `fmemopen.c`, `iopopen.c` - object construction
- `libio/iosetvbuf.c` - `setvbuf`
- `libio/vtables.c` - vtable validation and standard-stream interposition
- `libio/Versions` - exported names

**musl 1.2.6**

- `src/internal/stdio_impl.h` - private `FILE`, flags, protected `__overflow`/`__uflow`
- `src/stdio/stdin.c`, `stdout.c`, `stderr.c` - standard streams
- `src/stdio/__fdopen.c`, `fopen.c`, `freopen.c`, `fmemopen.c`,
  `open_memstream.c`, `fopencookie.c`, `popen.c`, `pclose.c`
- `src/stdio/fclose.c`, `fflush.c`, `setvbuf.c`, `setbuf.c`
- `src/stdio/__stdio_read.c`, `__stdio_write.c`, `__stdio_close.c`,
  `__stdio_seek.c`, `__stdio_exit.c`, `__toread.c`, `__towrite.c`
- `src/stdio/ext.c`, `ext2.c` - `stdio_ext` implementations
- `src/stdio/ofl.c`, `src/process/fork.c`, `src/exit/exit.c` - list, fork, exit
- `ldso/dynlink.c` - `libc.so.6` redirect and constructor ordering
