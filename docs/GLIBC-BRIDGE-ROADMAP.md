# glibc-to-musl bridge roadmap

> **Status: engineering plan, not a compatibility claim.** This document
> describes what can be translated from glibc to musl, what cannot, and in
> what order the work is worth doing. It records research against the source
> trees in `vendor/` and the shim in `src/`; it does not promise that any
> particular glibc program will run.

## Compatibility policy

**Policy set by the project owner: never patch or fork musl.** All glibc
compatibility in this project must be delivered as one of:

- a shim in `src/lib`, including caller-classified wrappers and
  glibc-layout object interpreters;
- `LD_PRELOAD` interposition;
- hooking a function that musl itself exports;
- a companion DSO built against musl (for example `libmvec.so.1`).

Changing musl's loader source, patching `vendor/musl-1.2.6/ldso/dynlink.c`,
shipping a custom musl loader, or changing how the loader calls
`.init_array` entries is **outside project policy**. Loader analysis is kept
in this document as reference only and marked *research-only*. Where the
analysis says "the fix must be in the loader", read it as "this cannot be
fixed within project policy"; the supported answer for such a program is the
real-glibc runtime described in [DESIGN.md](DESIGN.md).

## 1. Scope, baselines and method

### 1.1 Baselines

| Component | Baseline | Location |
|---|---|---|
| glibc source | 2.41 | `vendor/glibc-src/glibc-2.41` |
| glibc runtime and headers | Debian 2.41-12+deb13u5 | `vendor/glibc-deb/root` |
| musl | 1.2.6 | `vendor/musl-1.2.6` |
| Native shim | 0.2.0 tree | `src/lib`, `src/loader/loader.c` |
| Target | x86-64, LP64, Linux | enforced by [g2m.h](../include/g2m.h) and [loader.c](../src/loader/loader.c) |

All layout numbers below are for x86-64 LP64. They were obtained by
compiling the same probe translation unit twice: once with the vendored
glibc 2.41 headers (`-nostdinc` plus the glibc include directories) and once
with the host musl 1.2.6 headers. Symbol and relocation counts come from
`nm -D` and `readelf -rW` on the vendored glibc DSOs. Source references are
file and line numbers in the vendored trees.

Only `vendor/` paths are written in backticks here. `vendor/` is excluded
from releases, so it is not link target material; links point at shipped
files.

### 1.2 The central finding

The user hypothesis is right in an important but limited way: glibc is open
source, so the *behavior* can be copied instead of guessed. The existing
ports of `fts`, `obstack`, `argp`, `ucontext` and the ctype part of
`locale_compat` are examples of that working.

The limit is the ABI boundary. A bridge can translate a call when the
caller passes a pointer to an object that only the bridge interprets. It
cannot translate a call when the caller and the libc both dereference the
same object using different layouts. That second case covers `FILE`,
pthread lock objects, the thread control block, `locale_t`, `regex_t` match
arrays, resolver state and the loader's `link_map`. In those cases the
choice is not "bridge or not": it is "who owns the object".

There are only four honest answers:

| Decision | Meaning |
|---|---|
| **Bridge now** | Extend call-level interposition in the shim. No layout ownership changes. |
| **Bridge later** | Feasible, but blocked on loader/TLS work or a large port. |
| **Never as a bridge** | Interposition cannot make it safe. Use the real-glibc runtime. |
| **Musl-native DSO** | Rebuild the functionality against musl instead of loading glibc's DSO. |
| **Real-glibc runtime** | Use the supported Bubblewrap launcher path in [DESIGN.md](DESIGN.md). |

Under the current policy, "change the musl loader" is not a fifth option:
work that would require it is marked *research-only* instead. Shims,
preloads and hooks on musl-exported functions are the only implementable
answers.

Copying glibc source is allowed by the licenses (Section 3), but copying it
does not remove the ownership problem. A second complete `FILE` or pthread
implementation in the same process creates two worlds that corrupt each
other when a pointer crosses.

### 1.3 Decision summary

| Subsystem | Current shim | Recommended decision | Size | Risk |
|---|---|---|---|---|
| stdio/FILE | call-level `_IO_*` wrappers | bridge now, call-level only; never layout | S / XL | low / high |
| pthreads/locks | attrs, clock waits, cancellation bits | bridge attrs now; object layer later | S / L | low / high |
| TLS/TCB | none | never as preload; loader-level work is out of policy | L | high |
| locale | ctype pointers | bridge more fields; never full archive | S / M / XL | low / medium |
| regex | POSIX + GNU handle bridge | extend now; port glibc engine later | M / L | medium |
| NSS/resolver | res_n* forwards, ignores state | bridge state and nsswitch now | M | medium |
| iconv/gconv | none | bridge common set; musl-native gconv later | S / XL | low / high |
| malloc internals | `__libc_*` and hooks | introspection now; never replace allocator | S / L | low / high |
| loader | stub that re-execs musl | research only (out of policy); wrappers where hookable | M | high |
| dlopen/namespaces | `_dl_find_object` only | bridge wrappers; never fake namespaces | S / XL | low / high |
| ucontext | glibc-derived implementation | bridge now; add CET coverage | S | medium |
| math | `_Float128` ABI bridge, 10 libmvec symbols | keep ABI bridge; musl-native libmvec | M / L | medium |

Sizes: S < 300 lines, M 300-1500, L 1500-5000, XL > 5000 (estimates, not
measurements).

## 2. Subsystem roadmaps

### 2.1 stdio/FILE

**Surface.** `FILE *` crosses the boundary: a glibc-built caller receives a
musl `FILE *` from `fopen`, then may call glibc inline accessors, glibc
internal `_IO_*` functions, or read fields directly. It may also reference
the exported objects `_IO_2_1_stdin_`, `_IO_2_1_stdout_`, `_IO_2_1_stderr_`
and the vtables `_IO_file_jumps`, `_IO_wfile_jumps`.

**Evidence.**

- glibc `libio/bits/types/struct_FILE.h:50-102` defines `struct _IO_FILE`
  (216 bytes measured). `libio/libio.h:146-150` defines `_IO_FILE_plus`
  (adds the vtable pointer); `libio/Versions:23,81,109` export the file
  jumps, standard streams and wide-file jumps.
- glibc's `_IO_lock_t` is not a pthread mutex: `sysdeps/nptl/stdio-lock.h:26`
  defines it as `struct { int lock; int cnt; void *owner; }`.
- musl `src/internal/stdio_impl.h:21-48` defines its own `FILE`
  (232 bytes measured). Field meanings do not correspond:
  glibc `_fileno` is at 0x70, musl `fd` at 0x78; glibc `_lock` at 0x88,
  musl `lock` at 0x8c; musl keeps its locale pointer at 0xe0.
- Project [stdio.c](../src/lib/stdio.c) wraps `_IO_flockfile`,
  `_IO_funlockfile`, `_IO_peekc_locked`, `__uflow`, `__overflow`,
  `__underflow`, `__fsetlocking`, `__freadahead`, `__freadptr`,
  `__freadptrinc` and `__fseterr` in terms of musl calls.
  [fortify.c](../src/lib/fortify.c) covers the `__*_chk` family.

**Required glibc-compatible layout/behavior.** Function-level behavior is
translatable. Object-level layout is not: `_flags`, the read/write pointers,
`_chain`, `_fileno`, `_lock`, `_offset`, `_wide_data`, `_mode` and the vtable
are read and written directly by glibc code. The two structures are close in
size (216 versus 232), so a wrong access often does not fault; it silently
reads the wrong field.

**Bridge or reimplement?** Call-level: bridge. Layout-level: only by
replacing musl stdio with glibc libio. That is a subsystem reimplementation,
creates two incompatible `FILE` worlds, and is not recommended.

**Size and risk.** Call-level bridge: S, low-to-medium risk. Full libio port:
XL, high risk.

**Licensing.** libio is LGPL-2.1-or-later. Adaptation into this GPL-3.0-or-later
tree is permitted by LGPL 2.1 section 3 when the upstream notice allows a
later version (Section 3 below).

**Decision.** **Bridge now** at call level. **Never as a bridge** for direct
field or vtable access. Use the **real-glibc runtime** for programs that poke
`FILE` internals; keep musl-native stdio for everything else.

### 2.2 pthreads/locks

**Surface.** Mutexes, condition variables, rwlocks, barriers and attribute
objects are caller-owned. Static initializers are baked into glibc-built
objects; process-shared objects may live in shared memory.

**Evidence.**

- glibc sizes: `sysdeps/nptl/bits/pthreadtypes-arch.h:25-40` gives, for
  `__WORDSIZE == 64`, `pthread_mutex_t` 40, `pthread_cond_t` 48,
  `pthread_rwlock_t` 56, `pthread_attr_t` 56, `pthread_barrier_t` 32,
  `pthread_mutexattr_t` 4, `pthread_condattr_t` 4, `pthread_rwlockattr_t` 8.
- glibc mutex fields: `sysdeps/nptl/bits/struct_mutex.h` (`__lock`,
  `__count`, `__owner`, `__nusers`, `__kind` at offset 16, then
  `__spins`/`__elision`/`__list`). Condition fields:
  `sysdeps/nptl/bits/thread-shared-types.h:94-102`.
- musl sizes: `include/alltypes.h.in:85-91` are numerically identical to
  glibc's. Internal meanings differ: `src/internal/pthread_impl.h:86-107`
  defines `_m_type` at `__i[0]`, `_m_lock` at `__vi[1]`, `_m_waiters`,
  `_m_prev`, `_m_next`, `_m_count`; condition `_c_seq`, `_c_waiters`,
  `_c_clock`, `_c_lock`.
- Measured: every public pthread type above is the same size in both libcs.
  Same size means a mismatch is silent.
- Project [linux_compat.c](../src/lib/linux_compat.c) bridges cancellation
  cleanup buffers, 16-byte atomics and affinity;
  [pthread_clock.c](../src/lib/pthread_clock.c) bridges `*_clockwait`.

**Required glibc-compatible layout/behavior.** A glibc recursive mutex has
`__kind == 1` at byte 16. musl never reads that field, so it treats the
object as a normal mutex and deadlocks on the second lock. Condition
variables and rwlocks have the same class of mismatch. Process-shared
objects cannot be translated by a per-process side table because another
process may map the same memory.

**Bridge or reimplement?** Attribute objects are bridgeable. Lock objects
are only bridgeable with caller-ABI dispatch, like the regex bridge: a
glibc caller gets a glibc-layout interpreter built on musl futexes, a musl
caller gets musl's implementation. That still fails when one object is used
by both kinds of caller. The alternative is porting glibc's NPTL lock
implementation onto musl's futex/syscall layer, a subsystem
reimplementation.

**Size and risk.** Attribute bridge: S/M, low risk. Object layer: L, high
risk (deadlock and lost-wakeup failures are hard to reproduce).

**Licensing.** NPTL is LGPL-2.1-or-later; LGPL 2.1 section 3 applies.

**Decision.** **Bridge now** for attributes, clock waits and cancellation
bits. **Bridge later** for the object layer only with caller dispatch and a
hard `EINVAL` failure mode. **Never as a bridge** to silently alias the
layouts. Use the **real-glibc runtime** for multithreaded glibc DSOs today.

### 2.3 TLS/TCB

**Surface.** The compiler emits thread-pointer-relative memory accesses:
the stack canary at `%fs:0x28`, `__tls_get_addr` calls, initial-exec
`%fs:offset` accesses, and `pthread_self` reads. glibc header macros also
dereference the TCB directly.

**Evidence.**

- glibc `sysdeps/x86_64/nptl/tls.h:42-70` defines `tcbhead_t` (`tcb`, `dtv`,
  `self`, `multiple_threads`, `gscope_flag`, `sysinfo`, `stack_guard`,
  `pointer_guard`, ...); line 114 selects `TLS_TCB_AT_TP`; line 196 sets the
  stack guard. `nptl/descr.h:130-170` embeds that TCB as the first member of
  `struct pthread`.
- musl `src/internal/pthread_impl.h:19-68` defines `struct pthread`;
  `arch/x86_64/pthread_arch.h` reads the thread pointer from `%fs:0`;
  `src/env/__init_tls.c:12-30,46-60` sets up TLS;
  `src/env/__stack_chk_fail.c:5-22` stores the canary.
- Measured TCB offsets:

  ```text
  offset   glibc tcbhead_t        musl struct pthread
  0x00     tcb                   self
  0x08     dtv                   dtv
  0x10     self                  prev
  0x18     multiple_threads      next
  0x20     sysinfo               sysinfo
  0x28     stack_guard           canary
  0x30     pointer_guard         tid / errno_val
  ```

  Three slots agree by construction (dtv, sysinfo, canary/stack_guard), which
  is why simple stack-protector code works. `self` and `pointer_guard` do
  not: glibc code reading `%fs:0x10` gets musl's `prev` pointer.
- glibc static TLS surplus: `elf/dl-tls.c:109-139,356,440`. musl's TLS
  accounting: `ldso/dynlink.c:149-150,456-460,505-515,2022`.

**Required glibc-compatible layout/behavior.** The DTV entry format differs
(glibc `dtv_t` union with a generation counter versus musl's raw pointer
array with the count at `[0]`). Initial-exec offsets are computed by the
loader with the same formula in both (`sym - module_offset + addend`), but
module offsets and static surplus differ. Direct TCB field accesses cannot
be interposed at all.

**Bridge or reimplement?** Neither a preload nor a call-level wrapper can
change a `%fs:` memory access. It requires a patched musl TCB layout or a
hybrid TCB that mirrors glibc fields. Mirroring `self` at 0x10 conflicts
with musl's `prev`; `pointer_guard` conflicts with musl's `tid`/`errno_val`.
That is loader/TLS reimplementation territory.

**Size and risk.** L in the loader plus M in the shim, high risk.

**Licensing.** Ported glibc TLS pieces are LGPL-2.1-or-later; musl patches
are MIT and compatible with GPL-3.

**Decision.** **Never as a preload-only bridge.** Loader-level changes are
*research-only* and out of policy. Use the **real-glibc runtime** now,
especially for `libgomp`-style initial-exec TLS.

### 2.4 locale

**Surface.** `locale_t` is a pointer whose target is dereferenced by glibc
header macros. Category numbers and masks, `__names`, ctype tables,
`nl_langinfo`, `localeconv`, `strftime` and collation all cross the
boundary.

**Evidence.**

- glibc `locale/bits/types/__locale_t.h:26-43`: `__locales[13]`,
  `__ctype_b/tolower/toupper`, `__names[13]`.
  `locale/bits/locale.h:26-38` numbers the categories: `LC_ALL` is 6,
  `LC_PAPER` through `LC_IDENTIFICATION` are 7-12.
  `locale/localeinfo.h:49-90` describes `struct __locale_data`.
- musl `src/internal/libc.h:10-12`: `struct __locale_struct { cat[6]; }`.
  `include/locale.h:18-24` defines six categories plus `LC_ALL`.
- Project [locale_compat.c](../src/lib/locale_compat.c) asserts the glibc
  layout (232 bytes, `__ctype_b` at 0x68, `__ctype_tolower` at 0x70,
  `__ctype_toupper` at 0x78, `__names` at 0x80) and wraps musl handles.
- Measured: `locale_t` is 8 bytes in both; the target is 232 bytes in glibc
  and 48 in musl.
- glibc locale data lives in a compiled locale archive; musl reads its own
  locale format through `src/locale/locale_map.c`.

**Required glibc-compatible layout/behavior.** The ctype fields are already
valid. `__names[]` and glibc's category masks are not. glibc `nl_langinfo`
item numbers differ from musl's. Collation data has no musl equivalent.

**Bridge or reimplement?** Bridging ctype, `__names`, `nl_langinfo` and
`localeconv` to musl's locale data is feasible. Translating glibc's binary
locale archive into musl's representation is a large subsystem port with
little payoff; the categories are more numerous and the collation model
differs.

**Size and risk.** Existing ctype bridge: S. `nl_langinfo`/`localeconv`
mapping: M. Full archive emulation: XL, medium-high risk.

**Licensing.** LGPL-2.1-or-later.

**Decision.** **Bridge now** for ctype (done) and the next field mappings.
**Never as a bridge** for the full locale archive. Use the **real-glibc
runtime** for locale-heavy applications.

### 2.5 regex (POSIX and GNU `re_*`)

**Surface.** `regex_t` (64 bytes in both, different fields),
`regmatch_t` (8 bytes glibc, 16 musl), GNU `struct re_pattern_buffer`,
`re_registers`, syntax bits and matching semantics.

**Evidence.**

- glibc `posix/regex.h:486-490` makes `regoff_t` an `int` for applications
  (unless large offsets are requested); lines 552-610 declare the GNU
  `re_*` API. Engine sources: `posix/regcomp.c` (3936 lines),
  `posix/regexec.c` (4269), `posix/regex_internal.c` (1753),
  `posix/regex_internal.h` (846).
- musl `include/regex.h:20-25`; engine `src/regex/regcomp.c` (2953),
  `src/regex/regexec.c` (1028), `src/regex/tre-mem.c` (158).
- Project [regex_compat.c](../src/lib/regex_compat.c) keeps a private musl
  `regex_t` behind a validated handle, classifies the caller from the ELF
  object containing the return address, and emulates `REG_STARTEND` over
  NUL-free ranges. [regex_gnu.c](../src/lib/regex_gnu.c) implements the GNU
  API on the musl engine and rejects constructs it cannot reproduce.
- Measured: `regex_t` 64 both; `regmatch_t` 8 versus 16. The match-array
  size difference is the one that corrupts caller memory if confused.

**Required glibc-compatible layout/behavior.** glibc's engine has
backreferences, GNU syntax bits, word-boundary and anchoring rules,
collating elements and equivalence classes, and `REG_STARTEND` over
embedded NULs. musl's engine is a TRE derivative with different syntax
coverage. A handle bridge can translate the object, but not the language
semantics.

**Bridge or reimplement?** The existing bridge is the right shape for the
POSIX object. For GNU semantics, porting glibc's engine is attractive
because it is self-contained: ~11.6k lines with malloc/string dependencies
and locale collation hooks that can be limited to the C locale. That would
also replace the conservative `regex_gnu.c` mapping.

**Size and risk.** Extending the bridge: M, medium risk. Porting the glibc
engine: L (large but mechanical), medium risk.

**Licensing.** LGPL-2.1-or-later.

**Decision.** **Bridge now** (already present). **Bridge later** by porting
the glibc engine if GNU-semantics failures accumulate. Use the
**real-glibc runtime** for collation-sensitive patterns until then.

### 2.6 NSS/resolver

**Surface.** `_res`/`res_state`, `res_n*` calls that honor caller state,
`nsswitch.conf` dispatch, NSS modules, `getaddrinfo`, `getpwnam`,
`h_errno`, `__h_errno_location`, `__resp`.

**Evidence.**

- glibc `resolv/bits/types/res_state.h:13-57` defines the 568-byte
  `struct __res_state`. `resolv/res_init.c:620-633` attaches resolver
  configuration; `resolv/res_send.c:201-352` uses `statp->nscount`,
  `nsaddr_list`, `options`, `retry`.
- musl `include/resolv.h:26-60` uses the same size (568 measured), but
  `src/network/res_state.c` returns a static unused object with the comment
  "completely unused, and exists purely to satisfy broken apps", and
  `src/network/res_init.c` is a no-op returning 0. musl's real resolver
  reads `/etc/resolv.conf` through `src/network/resolvconf.c:9` and uses
  `src/network/res_msend.c:79,319`.
- glibc NSS: `nss/nss_module.h:29-101` (module function table),
  `nss/function.def`, `nss/nss_database.c`, `nss/nsswitch.c`. In glibc 2.41,
  the `files` and `dns` backends are inside `libc.so.6` as `GLIBC_PRIVATE`
  symbols; external modules such as `libnss_hesiod.so.2` remain separate.
  musl has no `nsswitch.conf` parser; `src/passwd` and `src/group` read
  files directly.
- Project [resolv.c](../src/lib/resolv.c) forwards `res_n*` while ignoring
  the caller's state.

**Required glibc-compatible layout/behavior.** A caller that sets
`_res.options`, `_res.nsaddr_list`, `_res.retrans` or `_res.retry` expects
those to affect queries. Today they do not. `nsswitch.conf` ordering,
`[NOTFOUND=return]` actions and modules also have no effect.

**Bridge or reimplement?** Resolver state is a real bridge: parse
`resolv.conf` and caller updates into the glibc-layout state, then send
queries using that state. musl's `__res_msend_rc` is hidden, so the shim
needs its own send loop or an upstream musl change. `nsswitch.conf` parsing
and dispatch to musl's files/DNS backends is feasible. Loading glibc NSS
DSOs is not: they are glibc-built and depend on libc internals. Modules such
as `resolve` or `mdns` need a native client or the real-glibc runtime.

**Size and risk.** M (roughly 1-2k lines), medium risk.

**Licensing.** LGPL-2.1-or-later for adapted NSS/resolver code; the
`nsswitch.conf` parser can be original.

**Decision.** **Bridge now** for resolver state and `nsswitch.conf`
dispatch. **Never as a bridge** for glibc NSS DSOs. Use the
**real-glibc runtime** for module-only NSS.

### 2.7 iconv/gconv

**Surface.** `iconv_t` is opaque. Encoding names and aliases, conversion
behavior, `iconvctl` extensions and gconv module DSOs cross the boundary.

**Evidence.**

- glibc `iconv/gconv.h:71` defines `__gconv_fct`, line 96 embeds it in
  `struct __gconv_step`. The framework is `iconv/gconv_db.c` (834 lines),
  `iconv/gconv_conf.c` (538), `iconv/gconv_dl.c` (228, using
  `__libc_dlopen`), `iconv/gconv_open.c` (172) and `iconv/iconv.c` (94).
- The vendored runtime has 253 gconv modules (8.2 MB) plus
  `gconv-modules` and `gconv-modules.cache`. Modules such as `ISO8859-1.so`
  have `DT_NEEDED libc.so.6` and import
  `__gconv_transliterate@GLIBC_PRIVATE`.
- musl `src/locale/iconv.c` is 696 lines with a fixed built-in set
  (UTF-8/16/32, UCS-2/4, ASCII, wchar, the common single-byte sets,
  Shift-JIS, EUC-JP, GBK/GB18030, Big5, EUC-KR, ISO-2022-JP).
- Project: no iconv bridge.

**Required glibc-compatible layout/behavior.** Common encodings can be
forwarded to musl. Exotic encodings need glibc's gconv modules and the
`__gconv_step` ABI, which only glibc's own libc implements.

**Bridge or reimplement?** Three options: bridge the common set; compile
glibc's gconv module sources against musl as musl-native DSOs and port a
minimal gconv framework; or use the real-glibc runtime. Loading the
existing glibc gconv DSOs is not viable without glibc's libc.

**Size and risk.** Common bridge: S/M, low risk. Full gconv: XL (253
modules), high risk.

**Licensing.** LGPL-2.1-or-later.

**Decision.** **Bridge now** for common encodings and `iconvctl`.
**Musl-native DSO** later for a prioritized encoding list. **Never as a
bridge** for glibc gconv modules. Use the **real-glibc runtime** for exotic
encodings.

### 2.8 malloc internals

**Surface.** `mallinfo`/`mallinfo2`, `malloc_info` XML, `mallopt`,
`malloc_stats`, `mcheck`, `mtrace`, hook variables, `__libc_malloc`
family, `malloc_usable_size`.

**Evidence.**

- glibc `malloc/malloc.c` (6106 lines) defines `struct malloc_chunk` at
  line 1138; `malloc/malloc.h:96-158` declares the public introspection API.
- musl's allocator is mallocng: `src/malloc/mallocng/*.c` (701 lines
  total). musl explicitly anticipates an interposed allocator:
  `src/malloc/replaced.c`, `src/malloc/calloc.c:41`, and
  `ldso/dynlink.c:2049-2053` set `__malloc_replaced`.
- Project [malloc.c](../src/lib/malloc.c) maps `__libc_*` names and legacy
  hook variables onto musl.

**Required glibc-compatible layout/behavior.** Introspection callers
expect glibc's arena accounting and XML schema. Heap layout is not a stable
ABI; code that walks `malloc_chunk` is inherently glibc-specific.

**Bridge or reimplement?** Introspection stubs are feasible and honest if
they report that accounting is unavailable. Replacing the allocator through
`LD_PRELOAD` is possible because musl anticipates it, but allocations made
by musl internals before/after the replacement and cross-allocator frees
remain hazards. Porting glibc malloc into musl as the system allocator is a
subsystem reimplementation.

**Size and risk.** S for introspection, L for allocator replacement, high
risk.

**Licensing.** LGPL-2.1-or-later.

**Decision.** **Bridge now** for best-effort introspection. **Never as a
bridge** for wholesale allocator replacement. Use the **real-glibc
runtime** for programs that parse `malloc_info` or depend on `mcheck`.

### 2.9 loader (symbol versioning, IFUNC/IRELATIVE, link_map/r_debug) -- research-only

This is the subsystem where call-level bridging does not exist. It is kept
here as reference: under the current policy, none of the loader changes
below may be implemented.

**Surface.** Symbol versions, IFUNC symbols, `R_X86_64_IRELATIVE`
relocations, `link_map`, `_r_debug`, `DT_DEBUG`, TLS module IDs and the DTV.

**Evidence.**

- musl stores `DT_VERSYM` (`ldso/dynlink.c:990`) but never processes
  `DT_VERNEED`/`DT_VERDEF`; `find_sym2` (`:314-343`) only checks that a
  symbol's version index is non-negative (`:264,283`). There is no requested
  version to match.
- glibc parses versions in `elf/dl-version.c:154`
  (`_dl_check_map_versions`) and compares hash and name in
  `elf/dl-lookup.c:93-105`; the lookup entry is `elf/dl-lookup.c:754`.
- musl's `OK_TYPES` (`ldso/dynlink.c:305`) excludes `STT_GNU_IFUNC`.
  glibc accepts it (`elf/dl-lookup.c:85`) and invokes the resolver in
  `elf/dl-runtime.c:124-125`.
- musl's relocation switch (`ldso/dynlink.c:465-558`) has no IRELATIVE case;
  an unknown type reaches the diagnostic at `:555-558`. glibc handles it in
  `sysdeps/x86_64/dl-machine.h:470,541`.
- Measured in the vendored glibc DSOs:

  | DSO | IFUNC dynamic symbols | `R_X86_64_IRELATIVE` |
  |---|---|---:|
  | `libc.so.6` | 63 | 46 |
  | `libm.so.6` | 91 | 27 |
  | `libmvec.so.1` | 162 | 104 |
  | `ld-linux-x86-64.so.2` | - | 1 |

  Any of these DSOs, if loaded by musl, hits an unsupported relocation or an
  unresolvable IFUNC symbol.
- `_r_debug`: musl's internal `struct debug` (`ldso/dynlink.c:50-56`) is
  layout-compatible with glibc's `struct r_debug` (`elf/link.h:40-66`), and
  musl writes its address into `DT_DEBUG` (`:1988-1999`) and initializes it
  (`:2062-2067`). But musl does not export `_r_debug` as a symbol. Project
  [misc.c](../src/lib/misc.c) exports a separate static stub, so a debugger
  that looks up `_r_debug` sees a different object from `DT_DEBUG`'s.
- `link_map`: glibc's public prefix (`include/link.h:101-111`) is
  `l_addr`, `l_name`, `l_ld`, `l_next`, `l_prev`, followed by private fields
  (`l_real`, `l_ns`, version tables at `:154,249`). musl's `struct dso`
  (`ldso/dynlink.c:63-108`) begins with the same five-field shape
  (`base`, `name`, `dynv`, `next`, `prev`), which is why
  `dlinfo(RTLD_DI_LINKMAP)` (`src/ldso/dlinfo.c`) is prefix-compatible. Code
  that walks past `l_prev` is not.
- Project [dl.c](../src/lib/dl.c) provides `_dl_find_object` from
  `dl_iterate_phdr`; [loader.c](../src/loader/loader.c) re-execs into musl.

**Required glibc-compatible layout/behavior.** Version-aware binding is
required for any glibc DSO that imports two ABI variants of one name.
IFUNC/IRELATIVE is required for essentially every real glibc math or libc
DSO. `_r_debug` must be the live object, and `link_map` must contain the
public prefix for every loaded object.

**Bridge or reimplement?** No preload can fix this: symbol lookup and
relocation happen before the shim's constructors run. The only technical fix
is in the loader (patching musl's `ldso/dynlink.c` or shipping a custom
loader), which is *out of policy*. The IRELATIVE prototype kept in
[src/loader/irelative/](../src/loader/irelative/) is research-only and not
integrated. For programs that need versioned binding, IFUNC/IRELATIVE or a
live `_r_debug`, the supported answer is the **real-glibc runtime**; wrappers
that only consume public data (`dlinfo`, `dladdr1`) remain in scope.

**Size and risk (research estimate).** Version tables and matching: roughly
300-600 lines. IFUNC/IRELATIVE: roughly 50-100. `_r_debug`/`link_map`
population: roughly 100-200. Risk is high because loader mistakes are
process-fatal. These figures describe a hypothetical custom loader, not
planned work.

**Licensing.** musl is MIT, so patches are compatible with GPL-3.0-or-later.
glibc is used as a behavioral reference; if code is adapted, LGPL 2.1
section 3 applies.

**Decision.** **Research only (out of policy).** Keep the source analysis as
reference. Use the **real-glibc runtime** for programs that need it.

**Init-array arguments (research note).** glibc calls each `.init_array`
entry as a function taking `(argc, argv, envp)`, even though the ELF ABI
declares no arguments; musl calls them with no arguments. Rust 1.63 is a
concrete case: its runtime expected the glibc-passed values and gets none on
musl. A preloaded shim cannot generally fix this: the loader calls the DSO's
init function directly and there is no interposable symbol at that boundary.
Aligning musl would be a loader change (out of policy); the practical answers
are a toolchain/application fix or the real-glibc runtime.

### 2.10 dlopen/namespaces

**Surface.** `dlmopen`, `dlvsym`, `dladdr1`, `dlinfo` requests, `RTLD_DEEPBIND`,
`LD_AUDIT`, GNU-unique symbols and `DF_1_*` flags.

**Evidence.**

- glibc `dlfcn/dlfcn.h:131-170` lists `RTLD_DI_*` (including `LMID`,
  `SERINFO`, `ORIGIN`, `TLS_MODID`, `TLS_DATA`, `PHDR`). `dlfcn/dlmopen.c`,
  `dlfcn/dlvsym.c`, `dlfcn/dlinfo.c` implement them; `elf/dl-open.c:822-856`
  selects namespaces; `sysdeps/generic/ldsodefs.h:311` sets `DL_NNS` to 16;
  `elf/dl-audit.c` implements auditing.
- musl `include/dlfcn.h:10-20` has a small mode set;
  `src/ldso/dlinfo.c` supports only `RTLD_DI_LINKMAP`; `dlopen` is in
  `ldso/dynlink.c:2099`. There is no `dlmopen`, `dlvsym` or audit support.
- Project [dl.c](../src/lib/dl.c) provides `_dl_find_object` only.

**Required glibc-compatible layout/behavior.** `dlmopen(LM_ID_BASE)` is
just `dlopen`. `LM_ID_NEWLM` needs a second namespace with isolated symbol
scopes. `dlvsym` needs version information from the loader. `dlinfo`
requests can be emulated from `dl_iterate_phdr`. `LD_AUDIT` needs loader
callbacks.

**Bridge or reimplement?** Wrappers are feasible now. Namespaces and audit
are loader work. Faking `LM_ID_NEWLM` with `RTLD_LOCAL` is not a namespace:
symbols still collide through dependencies and global objects.

**Size and risk.** S for wrappers, XL for namespaces/audit, high risk.

**Licensing.** LGPL-2.1-or-later for adapted glibc code; musl patches MIT.

**Decision.** **Bridge now** for `dlinfo`/`dladdr1`. `dlvsym` can only be
best-effort default-version lookup without loader support; true version
selection is *research-only* and out of policy. **Never as a bridge** for
true namespaces or audit. Use the **real-glibc runtime** for plugin
isolation.

### 2.11 ucontext

**Surface.** `getcontext`, `setcontext`, `makecontext`, `swapcontext`,
`ucontext_t`, `mcontext_t`, `gregset_t` and the FPU state.

**Evidence.**

- glibc x86-64 sources: `sysdeps/unix/sysv/linux/x86_64/makecontext.c` (158
  lines), `getcontext.S` (116), `setcontext.S` (196), `swapcontext.S` (236),
  plus `__start_context.S`.
- musl `include/ucontext.h:17-20` declares the functions, but there are no
  implementations under `vendor/musl-1.2.6/src`.
- Project [ucontext.c](../src/lib/ucontext.c) and
  [ucontext_x86_64.S](../src/lib/ucontext_x86_64.S) implement the glibc
  layout; the C part is adapted from glibc's `makecontext.c`
  ([THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md), summary row).
- Measured: `ucontext_t` is 968 bytes in glibc and 936 in musl. Offsets
  through `uc_sigmask` are identical (0, 8, 16, 40, 296); the difference is
  glibc's trailing CET `__ssp[4]` shadow-stack area.

**Required glibc-compatible layout/behavior.** The shared prefix, gregs
order, FPU state, signal-mask restore and `uc_link` chaining. CET shadow
stacks need `rstorssp`/`saveprevssp` handling that the current code
deliberately does not do.

**Bridge or reimplement?** Already a small, self-contained port of glibc
behavior. This is the model case for "copy glibc behavior".

**Size and risk.** S, medium risk (signal mask and FPU state are easy to
get subtly wrong).

**Licensing.** LGPL-2.1-or-later, already recorded.

**Decision.** **Bridge now** (done); add CET coverage or an explicit
`ENOTSUP`, and keep the selftests. Use the **real-glibc runtime** for
shadow-stack-enabled processes.

### 2.12 math (libmvec and `_Float128`)

**Surface.** `_Float128` entry points (`expf128`, `strtof128`, complex
variants) and libmvec vector ABI names (`_ZGVbN2v_exp`, `_ZGVbN4v_exp`,
masked `vv` forms, `_finite` forms).

**Evidence.**

- glibc `sysdeps/ieee754/float128/` contains 112 C files plus its
  `Versions`; the implementations are binary128 (`_Float128`) versions of
  the ldbl-128 algorithms.
- glibc libmvec symbols are generated per vector width in
  `sysdeps/x86_64/fpu/multiarch/svml_{d,f}_{func}{2,4,8}_core.c`; version
  nodes are in `sysdeps/x86_64/fpu/Versions:1-16` (`GLIBC_2.22`,
  `GLIBC_2.35`). The real `libmvec.so.1` has 162 IFUNC symbols and 104
  IRELATIVE relocations (Section 2.9).
- musl `src/math` has 254 files and 17,618 lines of C.
  `arch/x86_64/bits/float.h:12` sets `LDBL_MANT_DIG` to 64 (x87 80-bit).
  There are no `_Float128` sources in musl.
- Project [float128_math.c](../src/lib/float128_math.c) converts through
  `long double`, so accuracy is capped at a 64-bit significand.
  [libmvec.c](../src/libmvec/libmvec.c) implements ten SSE baseline symbols
  by dispatching each lane to musl's scalar function.
  [DESIGN.md](DESIGN.md) documents both limits.

**Required glibc-compatible layout/behavior.** `_Float128` is a value type,
so the ABI is registers and symbol names, not object layout. Binary128
semantics (113-bit significand, subnormals, NaN payloads, rounding modes,
exceptions) cannot be reproduced through 80-bit `long double`. libmvec
requires the vector register ABI and per-symbol semantics.

**Bridge or reimplement?** The current `_Float128` bridge is a legitimate
ABI-presence measure with documented accuracy loss. Accurate binary128
requires porting glibc's float128 implementation or implementing basic
operations with libgcc soft-fp. libmvec is best delivered as a
musl-native DSO with generated scalar-lane wrappers; porting the SVML
assembly is not practical.

**Size and risk.** ABI presence: M (done), low risk. Accurate binary128:
L, medium-high risk. Full libmvec symbol set: M-L of generated wrappers,
medium risk.

**Licensing.** LGPL-2.1-or-later.

**Decision.** **Bridge now** for ABI presence. **Musl-native DSO** for
libmvec. **Bridge later** for binary128 accuracy. Use the **real-glibc
runtime** for accuracy-critical quad or vector math.

## 3. Licensing implications (LGPL into GPL-3)

This is a provenance rule, not legal advice.

- glibc 2.41 source files carry LGPL-2.1-or-later notices: "either version
  2.1 of the License, or (at your option) any later version"
  (`vendor/glibc-src/glibc-2.41/COPYING.LIB` is LGPL 2.1). The files examined
  for this roadmap (libio, NPTL, TLS, locale, regex, NSS, resolv, gconv,
  malloc, elf, libmvec, float128) all carry that same form.
- LGPL 2.1 section 3 allows a copy to be converted to the ordinary GPL,
  version 2 or, when the upstream permits a later version, a later GPL.
  Because glibc says "or later", conversion to GPL-3.0-or-later is
  consistent with the existing project practice recorded in
  [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
- Obligations that remain: preserve copyright and license notices, mark
  modified files and dates, state the license change, keep the LGPL text
  available, and record the provenance. Existing files such as
  [ucontext.c](../src/lib/ucontext.c) show the pattern (upstream notice,
  modification note, SPDX line, `THIRD_PARTY_NOTICES` entry).
- A file that is LGPL-2.1 *only* (without "or later") should not be folded
  into GPL-3 code without legal review.
- musl is MIT. Adapting musl code into this GPL-3 tree is permitted by MIT
  as long as its notice is kept.
- Runtime-loaded glibc DSOs (gconv modules, NSS modules, libmvec) are not
  incorporated into this tree; their own licenses apply to those copies.
- Do not mix glibc and musl shared objects in one process merely because
  their licenses are compatible. The ABI analysis above is the constraint.

## 4. Ranked next steps

Ranking criterion: how many real glibc binaries stop failing at load time or
in ordinary use, per unit of risk. Under the owner's policy only work
deliverable by shims, `LD_PRELOAD` or hooks on musl-exported functions is
ranked. Loader-source work is research only and appears in Section 4.2.

### 4.1 Ranked within-policy steps

#### Step 1 (locks): glibc-layout pthread object interpreter

**Why first.** Lock objects are ubiquitous in glibc DSOs, and the failure
mode is severe (deadlock or lost wakeups), but the fix is caller-classified
interposition and is testable without touching musl.

**Work items.**

1. Interpose the mutex, cond, rwlock, barrier and attr entry points.
2. Classify callers by the ELF object containing the return address, as
   [regex_compat.c](../src/lib/regex_compat.c) already does.
3. For glibc callers, interpret the glibc layout on musl futexes; for musl
   callers, forward to musl.
4. Detect and reject ambiguous objects (for example a musl-created mutex
   passed from a glibc caller) with `EINVAL` instead of corrupting them.

**Acceptance criteria.**

- New `tests/pthread_object.c`: a statically initialized glibc recursive
  mutex (`PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP`) is locked twice and
  unlocked twice; a glibc-initialized condition variable waits and signals
  with a glibc mutex; two threads increment a counter 100,000 times under a
  glibc-initialized mutex; a rwlock reader/writer pair completes.
- The test runs under the suite's timeout (no deadlock), exits 0, and the
  counter is exact.
- A negative case passes a musl-initialized mutex from a glibc caller and
  expects `EINVAL`, not a hang or corruption.
- `make check-shim` passes.

**Does not prove.** Process-shared locks across glibc and musl processes,
robust mutex ownership recovery, or arbitrary condition-variable clock
semantics. Those remain real-glibc-runtime cases.

#### Step 2 (resolver): honor caller `res_state` and `nsswitch.conf`

**Why second.** Resolver state is a real object-level bridge: the caller owns
a 568-byte glibc-layout `struct __res_state` and expects its options to take
effect. musl ignores it today.

**Work items.**

1. Parse `/etc/resolv.conf` and caller updates into a glibc-layout state
   object, then send queries using that state (musl's `__res_msend_rc` is
   hidden, so the shim needs its own loop or a hookable export).
2. Parse `nsswitch.conf` and dispatch to musl's files/DNS backends.
3. Keep `res_n*` forwarding as the fallback for state the shim cannot honor.

**Acceptance criteria.**

- New `tests/res_state.c`: setting `_res.options`, `nsaddr_list`,
  `retrans` and `retry` in a glibc-layout state changes the behavior of a
  subsequent `res_nquery` against a local test server.
- New `tests/nsswitch.c`: a `hosts:` line with `files` before `dns`
  resolves from `/etc/hosts` without a network query; reversing the order
  queries DNS first.
- `make check-shim` passes.

**Does not prove.** Loading glibc NSS modules or reproducing every resolver
option. Those are real-glibc-runtime cases.

#### Step 3 (companion DSOs and init hooks): extend what a preload can provide

**Why third.** It is the place to settle which remaining gaps are reachable
without loader changes, and to record the ones that are not.

**Work items.**

1. Keep companion DSOs musl-native: `libmvec.so.1` already exists; identify
   other glibc library names that can be satisfied by musl-built code
   instead of glibc's DSO.
2. Evaluate preload-based init hooks: whether interposing a musl-exported
   entry point (`__libc_start_main`, `__libc_start_init`) can supply
   `argc`/`argv`/`envp` to `.init_array` callbacks without patching the
   loader.
3. Record negative results explicitly instead of leaving them as maybes.

**Acceptance criteria.**

- A written feasibility note in this document or `docs/` for each candidate
  hook, with a test if it works and an explicit "not fixable by preload" if
  it does not.
- The Rust 1.63 `.init_array` argument mismatch is the reference negative
  case (Section 2.9): glibc passes `argc`/`argv`/`envp`, musl passes none,
  and no interposable symbol sits at that call boundary.

**Does not prove.** That every glibc DSO can be replaced by a companion DSO.

### 4.2 Research notes (out of policy)

None of this is planned work. It is retained so the boundary of what shims
can do stays documented; the source analysis is in Sections 2.3 and 2.9.

- **Version-aware lookup, IFUNC/IRELATIVE, live `_r_debug`.** A patched musl
  could parse `DT_VERDEF`/`DT_VERNEED`, match requested versions in
  `find_sym2`, accept `STT_GNU_IFUNC`, handle `R_X86_64_IRELATIVE`, and export
  the live `_r_debug`. The IRELATIVE prototype in
  [src/loader/irelative/](../src/loader/irelative/) demonstrates the
  relocation change only; it is not integrated. Would-be acceptance
  criteria: `dlvsym` selects `G2M_1.0` versus the default `G2M_2.0`, a
  resolver runs exactly once, and `_r_debug` matches `DT_DEBUG` for every
  object.
- **Static TLS surplus and TCB guard rails.** Reserving static TLS surplus
  for late initial-exec DSOs and pinning the TCB offsets are loader/TLS
  changes; a preload cannot change `%fs:` accesses. TCB layout guards that
  only assert current offsets remain within policy.
- **Init-array arguments.** glibc passes `argc`/`argv`/`envp` to
  `.init_array` callbacks; musl passes none. Aligning musl is a loader change
  and is out of policy; a preload cannot generally fix it (see Section 2.9,
  Rust 1.63).

## 5. Test strategy and evidence levels

| Level | What it proves | Where |
|---|---|---|
| Layout guard | Structures still have the measured size/offset | native static-assert tests |
| Call-level unit | One bridge function behaves as documented | native tests under `tests/` |
| glibc-linked fixture | A real glibc-built binary can call the bridged path | `make check-shim` with `G2M_GLIBC_SYSROOT` |
| Differential | glibc and musl outputs agree on a corpus | opt-in scripts |
| Runtime integration | The supported launcher path still works | `make check-runtime` |

Rules for new tests:

- Prefer a negative test that fails loudly over a positive test that hides a
  layout mismatch.
- Pin every layout claim with `_Static_assert` so a musl or glibc upgrade
  breaks the build, not the process.
- Do not assert that a program "works" from one successful run; the project
  already treats a working program as one data point.

## 6. Claims this roadmap does not make

- It does not claim that any particular glibc application runs under the
  native shim.
- It does not claim that the shim is a glibc replacement or that the musl
  loader can be made universally compatible.
- It does not claim that the runtime launcher is a sandbox; it is a
  compatibility mechanism.
- It does not claim that LGPL adaptation is legal clearance. It records the
  license conditions and points to [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
- It does not claim the measured layouts are stable across glibc or musl
  versions. They are true for glibc 2.41 and musl 1.2.6 on x86-64.

## Appendix A: measured x86-64 layouts

Probe method: one translation unit compiled against each header set; symbol
sizes read from the object file.

| Type | glibc 2.41 | musl 1.2.6 | Consequence |
|---|---:|---:|---|
| `FILE` | 216 | 232 | Same order of magnitude, different fields; silent misread |
| `pthread_mutex_t` | 40 | 40 | Same size, different field meanings |
| `pthread_cond_t` | 48 | 48 | Same size, different field meanings |
| `pthread_rwlock_t` | 56 | 56 | Same size, different field meanings |
| `pthread_attr_t` | 56 | 56 | Same size, partly different meanings |
| `pthread_barrier_t` | 32 | 32 | Same size, different field meanings |
| `pthread_mutexattr_t` | 4 | 4 | Same size, different encoding |
| `pthread_condattr_t` | 4 | 4 | Same size, different encoding |
| `pthread_rwlockattr_t` | 8 | 8 | Same size, different encoding |
| `struct __res_state` | 568 | 568 | Layout copied, but musl ignores it |
| `regex_t` | 64 | 64 | Same size, different fields |
| `regmatch_t` | 8 | 16 | Different stride; memory corruption if confused |
| `locale_t` | 8 | 8 | Pointer only; target is 232 versus 48 |
| `ucontext_t` | 968 | 936 | Prefix identical; glibc adds CET `__ssp[4]` |
| `pthread_t` | 8 | 8 | Both are thread-pointer values |

TCB offsets (derived from field order in `sysdeps/x86_64/nptl/tls.h` and
`src/internal/pthread_impl.h`, confirmed for musl by probe):

| Offset | glibc | musl |
|---:|---|---|
| 0x00 | `tcb` | `self` |
| 0x08 | `dtv` | `dtv` |
| 0x10 | `self` | `prev` |
| 0x18 | `multiple_threads` | `next` |
| 0x20 | `sysinfo` | `sysinfo` |
| 0x28 | `stack_guard` | `canary` |
| 0x30 | `pointer_guard` | `tid` / `errno_val` |

## Appendix B: source reference index

Vendor paths are working-tree references, not release contents.

**Project bridges**

- `src/lib/regex_compat.c`, `src/lib/regex_gnu.c`
- `src/lib/locale_compat.c`
- `src/lib/fts.c`, `src/lib/obstack.c`, `src/lib/argp.c`
- `src/lib/ucontext.c`, `src/lib/ucontext_x86_64.S`
- `src/lib/largefile.c`, `src/lib/misc.c`, `src/lib/stdio.c`
- `src/lib/malloc.c`, `src/lib/dl.c`, `src/lib/resolv.c`
- `src/lib/float128_math.c`, `src/libmvec/libmvec.c`
- `src/loader/loader.c`

**glibc 2.41**

- stdio: `libio/bits/types/struct_FILE.h`, `libio/libio.h`,
  `sysdeps/nptl/stdio-lock.h`, `libio/Versions`
- pthreads: `sysdeps/nptl/bits/pthreadtypes.h`,
  `sysdeps/nptl/bits/pthreadtypes-arch.h`,
  `sysdeps/nptl/bits/thread-shared-types.h`,
  `sysdeps/nptl/bits/struct_mutex.h`
- TLS/TCB: `sysdeps/x86_64/nptl/tls.h`, `nptl/descr.h`,
  `elf/dl-tls.c`
- locale: `locale/bits/types/__locale_t.h`, `locale/bits/locale.h`,
  `locale/localeinfo.h`
- regex: `posix/regex.h`, `posix/regcomp.c`, `posix/regexec.c`,
  `posix/regex_internal.c`, `posix/regex_internal.h`
- NSS/resolver: `nss/nss_module.h`, `nss/nss_database.c`,
  `nss/nsswitch.c`, `nss/getaddrinfo.c`, `resolv/bits/types/res_state.h`,
  `resolv/res_init.c`, `resolv/res_send.c`
- iconv/gconv: `iconv/gconv.h`, `iconv/gconv_db.c`,
  `iconv/gconv_conf.c`, `iconv/gconv_dl.c`, `iconv/gconv_open.c`
- malloc: `malloc/malloc.c`, `malloc/malloc.h`
- loader: `elf/dl-version.c`, `elf/dl-lookup.c`, `elf/dl-runtime.c`,
  `elf/dl-debug.c`, `elf/dl-open.c`, `include/link.h`, `elf/link.h`,
  `sysdeps/x86_64/dl-machine.h`, `sysdeps/generic/ldsodefs.h`
- dlopen: `dlfcn/dlfcn.h`, `dlfcn/dlmopen.c`, `dlfcn/dlvsym.c`,
  `dlfcn/dlinfo.c`
- ucontext: `sysdeps/unix/sysv/linux/x86_64/makecontext.c`,
  `.../getcontext.S`, `.../setcontext.S`, `.../swapcontext.S`
- math: `sysdeps/ieee754/float128/`, `sysdeps/x86_64/fpu/Versions`,
  `sysdeps/x86_64/fpu/multiarch/svml_*_core.c`

**musl 1.2.6**

- stdio: `src/internal/stdio_impl.h`
- pthreads: `include/alltypes.h.in`, `src/internal/pthread_impl.h`
- TLS/TCB: `src/internal/pthread_impl.h`, `arch/x86_64/pthread_arch.h`,
  `src/env/__init_tls.c`, `src/env/__stack_chk_fail.c`, `ldso/dynlink.c`
- locale: `src/internal/libc.h`, `include/locale.h`,
  `src/locale/locale_map.c`
- regex: `include/regex.h`, `src/regex/regcomp.c`, `src/regex/regexec.c`,
  `src/regex/tre-mem.c`
- NSS/resolver: `include/resolv.h`, `src/network/res_state.c`,
  `src/network/res_init.c`, `src/network/resolvconf.c`,
  `src/network/res_msend.c`, `src/network/lookup_name.c`
- iconv: `src/locale/iconv.c`
- malloc: `src/malloc/mallocng/`, `src/malloc/replaced.c`
- loader: `ldso/dynlink.c`, `include/link.h`
- dlopen: `include/dlfcn.h`, `src/ldso/dlinfo.c`, `ldso/dynlink.c`
- ucontext: `include/ucontext.h`
- math: `src/math/`, `arch/x86_64/bits/float.h`
