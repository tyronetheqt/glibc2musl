# Symbol versions and the native shim

> Status: research note, 2026-12-08. It records an investigation for the
> native musl shim, not a compatibility promise. No code accompanies it.
>
> Question: glibc binaries request symbol versions that musl ignores.
> Which same-name ABI variants actually differ, which are already handled,
> and can a shim select a variant from the caller's `DT_VERNEED` at
> runtime?

## 1. Summary and recommendation

- **glibc binds by version.** The requesting object's `.gnu.version`
  array selects a version index for each imported symbol. glibc compares
  that version's hash and name against every candidate definition
  (`vendor/glibc-src/glibc-2.41/elf/dl-lookup.c:93-109`). The index comes
  from the relocation (`elf/do-rel.h:117-139`) or, for lazy PLT slots,
  from `elf/dl-runtime.c:69-76`. Required versions are validated against
  each dependency's `DT_VERDEF` at load time; a missing one is fatal
  (`elf/dl-version.c:70-84`, `:107-117`, `:141-147`).
- **musl does not bind by version.** `ldso/dynlink.c` stores `DT_VERSYM`
  and uses it only to reject definitions whose hidden bit is set
  (`vendor/musl-1.2.6/ldso/dynlink.c:79`, `:257-290`, `:974-992`). The
  caller's requested version is never read and `DT_VERNEED` is never
  processed by the dynamic linker.
- **Consequence.** Every same-name version collapses to the default
  (non-hidden) definition. For a modern glibc binary that is what glibc
  itself would pick. For a binary linked before a symbol changed ABI, it
  silently picks the wrong one.
- **Census.** In the shipped glibc 2.41 DSOs, 224 names in `libc.so.6`
  and 35 in `libm.so.6` have more than one version entry. Only 33 of the
  libc names resolve to distinct addresses; all 35 libm names do. The rest
  of the libc names are aliases
  created by moving symbols between DSOs (mostly the 2.34 merge). The
  variants that actually change ABI or observable behavior are a small
  set: `memcpy`,
  `pthread_cond_*`, `glob`, `realpath`, `pthread_*affinity_np`,
  `sched_*affinity`, `timer_*`, `lio_listio`, `fmemopen`, `regexec`,
  `posix_spawn`, `quick_exit`, `nftw`, the math errno variants and
  `totalorder`.
- **Corpus.** Across 2,312 x86-64 ELF objects in `vendor/corpus`, no object
  imports an old layout-changing variant. `memcpy@GLIBC_2.2.5`,
  `pthread_cond_wait@GLIBC_2.2.5`, `glob@GLIBC_2.2.5` and
  `realpath@GLIBC_2.2.5` each have zero references. The only old-version
  imports whose definitions differ are math functions (errno or accuracy).
  Every other old-version import (`pthread_*`, `sem_*`, `dl*`,
  `__libc_start_main`, including `pthread_create@GLIBC_2.2.5`) is a
  same-address alias.
- **Feasibility.** A shim can read the caller object's `DT_VERNEED` and
  `DT_VERSYM` at runtime; this tree already classifies callers by reading
  ELF headers. But using that to select a variant is expensive on the hot
  path, needs per-call-site caching with unsafe invalidation, must avoid
  musl's loader lock during `dlopen`, and cannot fix variants that change
  an object layout or a calling convention. Post-load GOT repair avoids
  the hot-path cost but has a constructor window for `dlopen`ed objects
  and needs RELRO handling.
- **Recommendation: do not implement version-based dispatch now.** Keep
  the existing separate-name shims and caller-layout bridges. Send old
  binaries to the real-glibc runtime, which the README already recommends.
  If a concrete consumer appears, restrict the work to `memcpy@2.2.5`
  (alias to `memmove`) and `realpath@2.2.5` (reject a NULL buffer), with
  the acceptance tests in §8.3.

## 2. Method

Sources:

- `vendor/glibc-src/glibc-2.41/`: glibc 2.41 source.
- `vendor/musl-1.2.6/`: musl 1.2.6 source.
- `vendor/glibc-deb/root/usr/lib/x86_64-linux-gnu/`: the real Debian
  glibc 2.41 `libc.so.6`, `libm.so.6` and companion DSOs used by the
  project's test fixture. Addresses and versions below come from
  `readelf --dyn-syms --wide` and `readelf -V` on these files.
- `vendor/corpus/`: extracted Debian packages. For this note, every ELF
  file under a `bin`, `sbin`, `lib` or `libexec` directory was scanned
  with `readelf --dyn-syms --wide`; 2,312 x86-64 ELF objects were
  scanned, and the counts below are references (symbol entries) among
  those importing one or more `@GLIBC_*` symbols, with distinct objects
  noted where it matters.
- Two throwaway probes compiled against `vendor/glibc-deb/root` with
  `scripts/build-glibc-test.sh` and run under both the real glibc loader
  and the shim. They are not part of the tree. One parses its own
  `DT_VERNEED`/`DT_VERSYM` and resolves version indexes to names under both
  loaders. The other imports `memcpy@GLIBC_2.2.5` and performs an
  overlapping copy: under glibc the 2.2.5 compatibility symbol is
  overlap-safe, under the shim (musl's `memcpy`) it is not.

The corpus is a modern Debian userland. It shows what current binaries
need; it cannot prove that an old prebuilt AppImage never uses an old
version.

## 3. How glibc binds a versioned symbol

### 3.1 Version definitions and requirements

A versioned DSO carries three parallel structures:

- `DT_VERDEF` / `.gnu.version_d`: the version nodes it defines, such as
  `GLIBC_2.2.5` and `GLIBC_2.14`.
- `DT_VERNEED` / `.gnu.version_r`: the versions it requires from each
  dependency, one `Verneed` per needed file and one `Vernaux` per version.
- `DT_VERSYM` / `.gnu.version`: a 16-bit index per dynamic symbol. The low
  15 bits select a node; bit 15 marks a non-default ("hidden") version.

At load time glibc walks each object's `DT_VERNEED`, finds the matching
dependency, and checks every required version against that dependency's
`DT_VERDEF` by hash and name (`elf/dl-version.c:53-150`, `:154-221`). If a
dependency has no version information, glibc only warns
(`elf/dl-version.c:70-84`). If it has version information but not the
requested node, the load fails with `version 'GLIBC_X' not found`
(`elf/dl-version.c:141-147`).

### 3.2 Per-relocation selection

During relocation, glibc reads the requesting object's own `DT_VERSYM`
using the relocation's symbol index:

```c
ElfW(Half) ndx = version[ELFW(R_SYM) (r->r_info)] & 0x7fff;
const struct r_found_version *rversion = &map->l_versions[ndx];
```

That is `elf/do-rel.h:117-139` (the same code is at `:59-68` in the
bootstrap path). `map->l_versions` was built from the object's
`DT_VERNEED` in `elf/dl-version.c:276-350`. Lazy PLT binding repeats the
index lookup in `elf/dl-runtime.c:69-76`.

`check_match` then accepts a definition when its version hash and name
match the requested version (`elf/dl-lookup.c:93-109`). A definition with
no version information is accepted for interposition (`:96-98`).

### 3.3 Unversioned references and default versions

When a reference carries no version, glibc accepts the default version:
the one whose `versym` entry is not marked hidden. If no default matches
and exactly one versioned candidate was seen, it accepts that one too, so
very old binaries with a single definition still work. This is the same
lookup path with `version == NULL`, and its comment explains the two
callers, an old unversioned binary and `dlsym`
(`elf/dl-lookup.c:111-145`, `:453-457`). `dlvsym` is the only interface
that asks for a named version explicitly.

### 3.4 The x86-64 baseline

x86-64 starts at `GLIBC_2.2.5`, not `GLIBC_2.0`:

```
# from sysdeps/unix/sysv/linux/x86_64/64/shlib-versions
DEFAULT  GLIBC_2.2.5
```

(`vendor/glibc-src/glibc-2.41/sysdeps/unix/sysv/linux/x86_64/64/shlib-versions:3`).
Version script entries written for `GLIBC_2.0` or `GLIBC_2.1` collapse
into `GLIBC_2.2.5` on this architecture; `readelf -V libc.so.6` shows no
`GLIBC_2.0` or `GLIBC_2.1` node. This is why source citations below may
name `GLIBC_2.0` while the shipped binary shows `GLIBC_2.2.5`.

## 4. How musl ignores versions

### 4.1 Only `DT_VERSYM` is consumed

`struct dso` stores one version pointer:

```c
int16_t *versym;
```

(`vendor/musl-1.2.6/ldso/dynlink.c:79`). `decode_dyn` fills it and nothing
else version-related:

```c
if (search_vec(p->dynv, dyn, DT_VERSYM))
        p->versym = laddr(p, *dyn);
```

(`:988-991`). In `sysv_lookup` and `gnu_lookup` the only test is that the
candidate's version index is non-negative:

```c
if ((!dso->versym || dso->versym[i] >= 0)
    && (!strcmp(s, strings+syms[i].st_name)))
```

(`:264-265`, `:283-284`). Because `versym` is `int16_t`, `>= 0` rejects
exactly the entries with the 0x8000 hidden bit. There is no comparison
against the caller's requested version, and no `DT_VERNEED` or `DT_VERDEF`
walk in `ldso/dynlink.c`.

### 4.2 Consequences

- A glibc object's import of `foo@GLIBC_2.2.5` and another's import of
  `foo@@GLIBC_2.14` both resolve to the same visible `foo`.
- Non-default (compat) definitions are invisible, so the normal
  `.symver` mechanism cannot expose two same-name variants to musl.
- A binary that requires a version the provider does not have still
  loads; musl validates nothing. glibc would have refused it.
- `dlvsym` does not exist in musl. The shim's `dlvsym` ignores its
  version argument and calls `dlsym` (`src/lib/misc.c:164-168`).
- `dlsym` uses the same version-blind lookup, so even an explicit
  `dlopen`/`dlsym` cannot request an old variant.

### 4.3 The vDSO exception

musl does parse `DT_VERDEF` for the vDSO, to find e.g. a specific
`gettimeofday` version (`vendor/musl-1.2.6/src/internal/vdso.c:25-38`,
`:85-110`). That code proves the parsing algorithm is understood in-tree,
but it is not wired into `find_sym`; it only serves `__vdsosym`.

## 5. Same-name variants in glibc 2.41

### 5.1 Census

From `readelf --dyn-syms` on the shipped DSOs:

| DSO | Names with more than one version entry | Names with entries at different addresses |
|---|---:|---:|
| `libc.so.6` | 224 | 33 |
| `libm.so.6` | 35 | 35 |

Same-address entries are aliases: the version exists for compatibility with
an old DSO identity, but both entries point at one implementation. The
different-address entries are the candidates for real ABI variants; some
of those are data symbols or narrow behavior changes.

### 5.2 Genuine semantic or ABI variants

"Versions" are the versions seen on x86-64 (after the 2.2.5 baseline fold).
"Today" is what a glibc caller gets under musl, which is musl's single
definition of that name.

| Symbol(s) | Versions | What differs | Today | Shim status |
|---|---|---|---|---|
| `memcpy` | 2.2.5, 2.14 | 2.2.5 is the unaligned `memmove` and is overlap-safe; 2.14 is the optimized IFUNC `memcpy`, undefined for overlap (`sysdeps/x86_64/multiarch/memmove-shlib-compat.h:18-25`, `memcpy.c:29-38`, `sysdeps/x86_64/Versions:2-4`) | musl `memcpy`, overlap-unsafe | none |
| `realpath` | 2.2.5, 2.3 | 2.2.5 rejects a NULL output buffer with `EINVAL`; 2.3 allocates (`stdlib/canonicalize.c:438-455`, `stdlib/Versions:58`, `:98-101`) | musl allocates (2.3 behavior; `vendor/musl-1.2.6/src/misc/realpath.c:150-151`) | none |
| `glob`, `glob64` | 2.2.5, 2.27 | 2.2.5 calls `gl_stat`, not `gl_lstat`, with `GLOB_ALTDIRFUNC`; 2.27 is the gnulib-derived rewrite (`posix/glob-lstat-compat.c:21-36`, `posix/Versions:38`, `:145-147`) | musl `glob`; it reads only `gl_offs`/`gl_pathc`/`gl_pathv`, never the callback fields (`vendor/musl-1.2.6/src/regex/glob.c:227-298`) | `glob64` alias only (`src/lib/largefile.c:560-569`) |
| `pthread_cond_wait`, `pthread_cond_timedwait`, `pthread_cond_signal`, `pthread_cond_broadcast`, `pthread_cond_init`, `pthread_cond_destroy` | 2.2.5, 2.3.2 | 2.2.5 stores a heap pointer in the first word (`sysdeps/nptl/internaltypes.h:193-197`); 2.3.2+ is a 48-byte in-place structure (`sysdeps/nptl/bits/thread-shared-types.h:94-102`); musl's 48-byte type is a different union (`vendor/musl-1.2.6/include/alltypes.h.in:88`) | musl condvar; incompatible with both glibc layouts | none |
| `posix_spawn`, `posix_spawnp` | 2.2.5, 2.15 | 2.2.5 falls back to `/bin/sh` on `ENOEXEC`; 2.15 does not (`posix/spawn.c:24-47`, `sysdeps/unix/sysv/linux/spawni.c:74-97`, `posix/Versions:101`, `:142-143`) | musl's, with the shim's glibc-layout bridge on top | bridge, version-independent (`src/lib/spawn_compat.c:1-25`, `:1040`) |
| `quick_exit` | 2.10, 2.24 | 2.10 runs thread-local destructors; 2.24 does not (`stdlib/quick_exit.c:27-47`, `stdlib/Versions:106`, `:115`) | musl `quick_exit` | none |
| `nftw`, `nftw64` | 2.2.5, 2.3.3 | 2.2.5 ignores unknown flags; 2.3.3 returns `EINVAL` (`io/ftw.c:835-862`, `io/Versions:73`, `:98`) | musl ignores unknown flags (old behavior; `vendor/musl-1.2.6/src/misc/nftw.c:123-141`) | `nftw64` alias (`src/lib/largefile.c:580-589`) |
| `fmemopen` | 2.2.5, 2.22 | Two unrelated implementations with different seek/append/NUL semantics (`libio/fmemopen.c:225-226`, `libio/oldfmemopen.c:272`, `libio/Versions:131`, `:156`) | musl `fmemopen` | none |
| `regexec` | 2.2.5, 2.3.4 | 2.2.5 masks `eflags` to `REG_NOTBOL`/`REG_NOTEOL`; 2.3.4 passes the rest, including `REG_STARTEND` (`posix/regexec.c:225-244`, `posix/Versions:50`, `:127`) | musl `regexec` through the layout bridge | layout bridge, version not distinguished (`src/lib/regex_compat.c:148-250`, `:483-594`) |
| `pthread_attr_getaffinity_np`, `pthread_attr_setaffinity_np`, `pthread_getaffinity_np`, `pthread_setaffinity_np` | 2.3.3, 2.3.4 (+2.32/2.34 aliases) | 2.3.3 has no `cpusetsize` argument and assumes 1024 CPUs; 2.3.4 adds it (`nptl/pthread_getaffinity.c:47-61`, `nptl/pthread_attr_getaffinity.c:60-74`) | musl uses the new signature (`vendor/musl-1.2.6/src/sched/affinity.c:30`) | partial (`src/lib/pthread_ext.c`, `src/lib/linux_compat.c`) |
| `sched_getaffinity`, `sched_setaffinity` | 2.3.3, 2.3.4 | Same `cpusetsize` change (`sysdeps/unix/sysv/linux/sched_getaffinity.c:27-60`) | musl new signature | none |
| `timer_create`, `timer_delete`, `timer_getoverrun`, `timer_gettime`, `timer_settime` | 2.2.5, 2.3.3, 2.34 | 2.2.5 used an `int` `timer_t`; 2.3.3 changed it to a pointer-sized type (`sysdeps/unix/sysv/linux/timer_create.c:139-184`) | musl `timer_t` | none |
| `lio_listio`, `lio_listio64` | 2.2.5, 2.4, 2.34 | 2.2.5 adds `LIO_NO_INDIVIDUAL_EVENT` to the mode (`rt/lio_listio-common.c:232-282`) | musl AIO | none |
| `exp`, `exp2`, `log`, `log2`, `pow` | 2.2.5, 2.29 | 2.29 removed SVID-compatible errno handling (`math/Versions:578-581`) | musl (no SVID errno) = new behavior | none |
| `expf`, `exp2f`, `logf`, `log2f`, `powf` | 2.2.5, 2.27 | New implementations; errno and accuracy differ (`math/Versions:341-343`) | musl | none |
| `exp10`, `exp10f` | 2.2.5, 2.39 / 2.32 | SVID errno removed (`math/Versions:638-641`) | musl | none |
| `fmod`, `fmodf` | 2.2.5, 2.38 | SVID errno removed (`math/Versions:634-637`) | musl | none |
| `hypot`, `hypotf` | 2.2.5, 2.35 | SVID errno removed (`math/Versions:630-633`) | musl | none |
| `lgamma`, `lgammaf`, `lgammal` | 2.2.5, 2.23 | 2.23 sets `__signgam`; old binaries import `signgam` (`math/Versions:205-213`) | musl sets `__signgam` | none |
| `totalorder*`, `totalordermag*` | 2.25/2.26/2.27, 2.31 | 2.31 takes pointer arguments; the old form takes values (`math/Versions:582-586`) | musl | none; calling convention cannot be dispatched safely |
| `pthread_kill` | 2.2.5, 2.34 | 2.2.5 returns `ESRCH` when the thread id is gone; 2.34 returns 0 (`nptl/pthread_kill.c:103-122`) | musl returns 0 for a dead thread (`vendor/musl-1.2.6/src/thread/pthread_kill.c`) | none |

The `fmemopen`, `quick_exit`, `totalorder` and `timer_*` rows are the ones
that cannot be fixed by a version check alone: the object layout or the
calling convention is different, so the shim would need a full alternate
implementation or shadow objects.

### 5.3 Version-only aliases

Most multi-version names are aliases. The largest cause is the glibc 2.34
merge of libpthread, libdl, libutil and libanl into libc
(`vendor/glibc-src/glibc-2.41/NEWS:1522-1535`): `pthread_create`,
`pthread_join`, `sem_init`, `dlopen`, `dlsym`, `mq_open`, `shm_open`,
`forkpty`, `aio_*` and many more keep their old version and gain a
`GLIBC_2.34` one. `readelf` shows both entries at the same address, for
example:

```
0000000000092ab0 3902 FUNC GLOBAL DEFAULT 15 pthread_create@@GLIBC_2.34
0000000000092ab0 3902 FUNC GLOBAL DEFAULT 15 pthread_create@GLIBC_2.2.5
0000000000099b60   52 FUNC GLOBAL DEFAULT 15 sem_init@@GLIBC_2.34
0000000000099b60   52 FUNC GLOBAL DEFAULT 15 sem_init@GLIBC_2.2.5
0000000000092330   24 FUNC GLOBAL DEFAULT 15 pthread_condattr_setclock@@GLIBC_2.34
0000000000092330   24 FUNC GLOBAL DEFAULT 15 pthread_condattr_setclock@GLIBC_2.3.3
```

Other alias families are DSO moves such as `clock_*` at 2.17 and the C11
threads (`thrd_*`, `mtx_*`, `cnd_*`, `tss_*`) at 2.28. They are not
semantic variants and must not be treated as such by any dispatcher. The
one exception worth knowing is `__libc_start_main`: same address, but the
version is a protocol marker for the `init == NULL` convention, not an ABI
change in the function itself.

### 5.4 Variants expressed as different symbol names

glibc often avoids versioning altogether by exporting a new name. These
are the cases often described as "version" problems, and they need no
version dispatch:

| API area | Distinct dynamic names | Providers | Shim |
|---|---|---|---|
| `strerror_r` | GNU `strerror_r@GLIBC_2.2.5` returns `char *`; POSIX `__xpg_strerror_r@GLIBC_2.3.4` returns `int` (`string/Versions:10-11`, `:39`, `:76-79`; `string/_strerror.c:24-36`, `string/xpg-strerror.c:26-45`) | musl has POSIX `strerror_r` and a weak `__xpg_strerror_r` alias (`vendor/musl-1.2.6/src/string/strerror_r.c:4-19`); the shim adds the GNU form and a strong `__xpg_strerror_r` (`src/lib/misc.c:103-145`) | both names provided |
| stat family | `__xstat`, `__fxstat`, `__lxstat`, `__fxstatat` (+`*64`) at 2.2.5; `stat`, `fstat`, `lstat`, `fstatat` (+`*64`) at 2.33 (`io/Versions:4-6`, `:132-138`) | musl implements plain and `__xstat` forms (`vendor/musl-1.2.6/src/stat/__xstat.c:5-25`); the shim adds the `*64` forms (`src/lib/largefile.c:276-350`) | both families provided |
| `fcntl` | `fcntl@GLIBC_2.2.5`; `fcntl64@GLIBC_2.28` (`io/Versions:132-133`) | musl `fcntl`; shim `fcntl64` (`src/lib/largefile.c:130-192`) | both names provided; identical on LP64 |
| scanf/strtol | plain `sscanf@GLIBC_2.2.5` (pre-C99), `__isoc99_*@GLIBC_2.7`, `__isoc23_*@GLIBC_2.38` (`stdio-common/Versions:34`, `:53-54`, `:67-72`; `stdlib/Versions:147-152`; `wcsmbs/Versions:32-33`, `:56-67`) | musl exports the plain names and `__isoc99_*` weak aliases (`vendor/musl-1.2.6/src/stdio/sscanf.c:14`); the shim adds `__isoc23_*` (`src/lib/isoc23.c:1-9`) | `__isoc23_*` provided; the scanf family is partial (see `docs/DESIGN.md:213-220`) |
| fortified I/O | `__memcpy_chk`, `__open_2`, `__open64_2`, `__openat_2`, `__printf_chk`, ... | shim (`src/lib/fortify.c`, `src/lib/fortify_extra.c`, `src/lib/largefile.c:97-123`) | provided |

The `strerror_r` case is worth stating precisely: glibc does **not** export
two versions of the name `strerror_r`. It exports one `strerror_r` (GNU)
and a differently named `__xpg_strerror_r` (POSIX). The "GNU vs POSIX"
choice is a header redirection, not a versioned symbol. musl chose the
POSIX ABI for the name `strerror_r`, so the shim has to interpose it to
give glibc binaries the GNU ABI. That interposition also applies to
musl-native callers, which then get the wrong return type. That is a
caller-ABI problem, not a version problem: `DT_VERNEED` would not help,
because musl callers have no `DT_VERNEED`.

### 5.5 What the corpus actually references

References in `vendor/corpus` (2,312 ELF objects), shown as
references / distinct objects:

| Symbol | Versions referenced |
|---|---|
| `memcpy` | `2.14`: 1,167 / 1,153; `2.2.5`: 0 |
| `realpath` | `2.3`: 44 / 44; `2.2.5`: 0 |
| `glob` | `2.27`: 16 / 16; `2.2.5`: 0 |
| `glob64` | `2.27`: 5 / 5; `2.2.5`: 0 |
| `pthread_cond_wait` | `2.3.2`: 94 / 94; `2.2.5`: 0 |
| `pthread_cond_init` | `2.3.2`: 88 / 88; `2.2.5`: 0 |
| `fmod` | `2.2.5`: 89 / 88; `2.38`: 2 / 2 |
| `pow` | `2.29`: 215 / 211; `2.2.5`: 4 / 4 |
| `exp` | `2.29`: 128 / 126; `2.2.5`: 1 / 1 |
| `hypot` | `2.35`: 54 / 54; `2.2.5`: 1 / 1 |
| `pthread_create` | `2.34`: 114 / 112; `2.2.5`: 11 / 11 (same code) |
| `strerror_r` / `__xpg_strerror_r` | 146 / 23 (different names) |
| `__xstat` / `stat` | 10 / 195 (different names) |
| `fcntl` / `fcntl64` | 224 / 61 (different names) |
| `__isoc99_sscanf` / `__isoc23_sscanf` | 333 / 20 (different names) |

Exactly one object in the corpus imports two versions of the same glibc
name: `liblua5.2-c++.so` imports `dlerror@GLIBC_2.2.5` and
`dlerror@GLIBC_2.34` (alias entries, same implementation). Every other
object has at most one version per name, so per-object version inspection
would be sufficient for all semantically meaningful cases in this corpus.

## 6. What the shim handles today

| Family | Strategy in this tree |
|---|---|
| `strerror_r` | Interposes the name with the GNU ABI; exports `__xpg_strerror_r` with the POSIX ABI (`src/lib/misc.c:103-145`) |
| stat family | Relies on musl for `stat`/`fstat`/`lstat`/`fstatat` and `__xstat`/...; adds `stat64`, `fstat64`, `lstat64`, `fstatat64`, `__xstat64`, `__fxstat64`, `__lxstat64`, `__fxstatat64` (`src/lib/largefile.c:276-350`) |
| `fcntl` | Relies on musl `fcntl`; adds `fcntl64` and `__libc_fcntl64` (`src/lib/largefile.c:130-192`) |
| `glob` | Relies on musl `glob`; adds `glob64`/`globfree64` as casts (`src/lib/largefile.c:560-569`) |
| `nftw` | Relies on musl `nftw`; adds `nftw64`/`ftw64` as casts (`src/lib/largefile.c:571-589`) |
| `pthread_cond_*` | No bridge; musl's implementation operates on glibc-layout objects (mutexes and rwlocks have bridges in `src/lib/pthread_object.c`, condvars do not) |
| `pthread_mutex_*` | Caller-classified shadow mutex (`src/lib/pthread_object.c:1-33`) |
| regex | Caller-classified `regex_t`/`regmatch_t` layout bridge (`src/lib/regex_compat.c:1-29`, `:148-250`) |
| `posix_spawn*` | Owns the file-actions entry points and replays them; caller layout is glibc's (`src/lib/spawn_compat.c:1-25`) |
| `__isoc23_*` | Implemented on top of musl's classic parsers, including the binary prefix for `strto*` (`src/lib/isoc23.c:1-9`); the scanf family is forwarded |
| `dlvsym` | Ignores the version (`src/lib/misc.c:164-168`) |

The shim is linked without a version script
(`Makefile:78-82`), so all its exports are unversioned and carry no
`DT_VERDEF`. That is deliberate for musl, which would ignore the
definitions anyway.

### 6.1 Existing caller-ABI bridges

Several modules already identify whether a caller was built against glibc
by looking at the ELF object containing its return address:

- `src/lib/regex_compat.c:148-250` uses `dl_iterate_phdr` and treats an
  object as glibc when its `DT_NEEDED` names `libc.so.6`.
- `src/lib/pthread_object.c:12-21` and `:135-202` use
  `/proc/self/maps` instead, because musl's loader holds its rwlock while
  calling `pthread_mutex_lock` during `dlopen`, and `dl_iterate_phdr`
  acquires that lock (`vendor/musl-1.2.6/ldso/dynlink.c:2415-2417`).
- The per-call-site answer is cached in a 256-entry direct-mapped table
  keyed by return address (`src/lib/pthread_object.c:284-312`). There is
  no invalidation on `dlclose`/address reuse.

This machinery is exactly what a `DT_VERNEED` reader would reuse, but it
classifies *caller origin*, not *requested version*.

### 6.2 Gaps that versioning would not close

- glibc `pthread_cond_t` (2.3.2+) and musl `pthread_cond_t` are both 48
  bytes but have different fields. Even the default version is
  incompatible; a version check cannot fix it, only a shadow-object
  bridge (like the mutex bridge) could.
- `fmemopen` returns a `FILE *` whose internals belong to the provider.
  Cross-libc `FILE` interchange is already out of scope
  (`README.md:124-127`).
- `totalorder@2.25` and `totalorder@2.31` differ in calling convention.
  A dispatcher would have to know which registers hold arguments before it
  could decide, which is circular.
- musl's `nftw` already behaves like the *old* glibc version (unknown
  flags ignored), so "musl gets the default version" does not mean "musl
  gets the newest semantics" in every case.

## 7. Can a shim select a variant from the caller's `DT_VERNEED`?

Short answer: reading the data is feasible; selecting a variant safely is
feasible only for a small class of variants. The details decide the
recommendation.

### 7.1 Reaching the caller object

The shim can get the return address with `__builtin_return_address(0)`
and find the containing ELF object in two ways:

1. `dl_iterate_phdr`. It gives base, program headers, name and generation
   counters. It costs tens of nanoseconds (a trivial callback measured
   about 50-56 ns per call over 20,000 iterations on the musl test host),
   but musl takes the loader rwlock per entry
   (`vendor/musl-1.2.6/ldso/dynlink.c:2415-2417`), so calling it from
   inside `dlopen` can deadlock.
2. `/proc/self/maps` plus the mapped headers. It avoids the loader lock
   and is what `src/lib/pthread_object.c:18-21` already does, but it costs
   microseconds. An open/read/close of the file measured about 4.3 us over
   20,000 iterations on the same host; parsing the lines adds more. It is
   also not async-signal-safe and can race with `dlclose`.

For a hot function such as `memcpy`, a per-call maps scan is out of the
question. Any dispatcher needs a cache keyed by return address or object,
and that cache needs invalidation on unload and address reuse. The
existing 256-entry cache has no such invalidation
(`src/lib/pthread_object.c:284-312`), which is tolerable for a mutex
attribute but not obviously tolerable for a wrong-ABI `memcpy`.

### 7.2 Reading `DT_VERNEED` and `DT_VERSYM`

Given the object's base and `PT_DYNAMIC`, the reader is straightforward:

- `DT_SYMTAB`, `DT_STRTAB`, `DT_VERSYM`, `DT_VERNEED`, `DT_VERNEEDNUM`.
- Walk each `Elf64_Verneed` and its `Elf64_Vernaux` chain, remembering
  `vna_other & 0x7fff` -> version name. `vn_file` names the dependency
  (for example `libc.so.6` or `libm.so.6`), which should be matched when
  selecting a variant of a symbol that exists in more than one DSO.
  `DT_VERNEEDNUM` is a bound; stop at `vn_next == 0` as well.
- Walk `.dynsym` (count from `DT_HASH` or `DT_GNU_HASH`; musl's vDSO code
  has the GNU-hash counter at
  `vendor/musl-1.2.6/src/internal/vdso.c:43-58`).
- For an undefined symbol with the wanted name, read
  `versym[i] & 0x7fff` and look up the version name.

Pointers must be validated against the object's `PT_LOAD` ranges, and
`d_ptr` may be absolute (main executable, glibc-style) or a vaddr
(`DT_STRTAB` handling in `src/lib/regex_compat.c:156-191` is the existing
precedent). A malformed or truncated table must fail closed to the default
variant, not read out of bounds.

This gives *name -> set of requested versions in the object*. It does not
give *call site -> version* when one object imports two versions of the
same name. That case is real: the probe for this note, which calls both
`memcpy@GLIBC_2.2.5` and plain `memcpy`, produced one object with:

```
1: ... UND memcpy@GLIBC_2.2.5 (2)
8: ... UND memcpy@GLIBC_2.14 (5)
```

The corpus has only one such object (`dlerror` in liblua), but a two-line
test can create one.

#### 7.2.1 Mapping a call site to a version

Options, in increasing fragility:

1. **Per-object policy.** If an object imports exactly one version of the
   name, use it. If it imports several, use the default. This covers every
   object in the corpus, including the one two-version alias pair, but it
   cannot distinguish a real two-version object.
2. **Relocation mapping.** Parse `DT_JMPREL`/`DT_PLTRELSZ` and
   `DT_RELA`/`DT_RELASZ`; each `r_info` names a symbol index, whose
   `versym` gives the version. This is exact per GOT slot, and `r_offset`
   gives the slot itself, which is what a self-patching dispatcher would
   rewrite after the first call. It requires the object to be loaded and
   relocated, and gives no answer for function pointers obtained through
   `dlsym`.
3. **Call-site disassembly.** Decode backwards from the return address to
   find the `call` and its target PLT/GOT slot. This breaks with tail
   calls, `-fno-plt` indirect calls, inlining, IFUNC thunks and JIT code.

Option 2 is the only exact one, and it is essentially the GOT-repair
approach in §7.4. Option 1 is cheap and sufficient for the corpus, whose
only two-version object is an alias pair, but it is not correct in
general.

### 7.3 Per-call dispatch

A dispatcher exported under the public name:

```c
void *memcpy(void *d, const void *s, size_t n)
{
        uintptr_t ra = (uintptr_t)__builtin_return_address(0);
        if (caller_wants_old(ra, "memcpy", "GLIBC_2.2.5"))
                return memmove(d, s, n);
        return real_memcpy(d, s, n);
}
```

works, but has these costs and hazards:

- The shim now interposes the name for *every* caller, including musl
  DSOs and the shim itself. It must forward to musl's implementation via
  `RTLD_NEXT`, and internal calls need hidden aliases to avoid recursion.
- The first call per call site pays the maps scan. Cached lookups still
  add a load, compare, branch and the extra PLT jump to every call. For a
  small `memcpy` that can be a large fraction of the total.
- Tail calls make the return address belong to the caller's caller.
- `dlsym`/`dlvsym`-obtained pointers have no relocation and therefore no
  reliable version context; the shim's `dlvsym` discards the version.
- Cache invalidation after `dlclose` is unsolved in the existing cache.
- The dispatcher cannot help when the two variants disagree about object
  layout (`pthread_cond_t`) or calling convention (`totalorder`,
  `pthread_getaffinity_np@2.3.3`), unless it also implements an alternate
  object model or reads registers in assembly.

### 7.4 Post-load GOT repair

Instead of dispatching on every call, the shim can walk the glibc
objects' relocation tables and rewrite the GOT slots for the allowlisted
names to the chosen variant:

1. Find the object (same maps or `dl_iterate_phdr` machinery).
2. For each `R_X86_64_JUMP_SLOT` and `R_X86_64_GLOB_DAT`, get the symbol
   index, name and `versym` index.
3. If the name is allowlisted and the version selects an old variant,
   `mprotect` the containing page read-write, write the variant address,
   restore the protection.

Advantages: exact per relocation, zero per-call overhead, no return-address
heuristics, and the default namespace is untouched (the old variant does
not need to be exported at all).

Problems:

- `GNU_RELRO` protection is applied by musl after relocation
  (`vendor/musl-1.2.6/ldso/dynlink.c:1416-1427`), so the GOT is read-only by
  the time a constructor runs. `mprotect` is required.
- musl can defer PLT relocations (`:435-441`), but reprocesses them before
  constructors (`:2203-2206`). A slot that is still unresolved stays lazy.
- `dlopen`ed objects are relocated and their constructors run inside
  `dlopen`, before it returns. A shim wrapper can only repair their GOT
  after their constructors have already run. Objects loaded by musl
  internally never pass through the wrapper at all.
- Other threads may call through a slot while it is being rewritten. An
  aligned pointer store is atomic, so the worst case is one call to the
  other (valid) implementation, but the `mprotect` window is process-wide.
- Copy relocations for data symbols (`signgam`) cannot be repaired per
  version: the executable owns one copy.

### 7.5 Exporting multiple variants

Three options:

1. **Private names only** (`g2m_memcpy_2_2_5`) plus GOT repair or a
   dispatcher. Normal resolution is untouched; `dlsym` does not see the
   variants. This is the only option that does not perturb the global
   namespace.
2. **One public interposer** plus private variants. All callers bind to
   the interposer; it must forward musl callers and dispatch glibc ones.
3. **Versioned exports** (`memcpy@GLIBC_2.2.5`, `memcpy@@GLIBC_2.14`)
   with a version script and `.symver`. This does **not** work under musl:
   the lookup never reads the caller's version and simply skips the
   non-default entry because of its hidden bit
   (`vendor/musl-1.2.6/ldso/dynlink.c:257-290`). Both entries could exist,
   but only the default would ever be selected by name. The shim's own
   `dlvsym` would also have to be taught about them (`src/lib/misc.c:164-168`).

Option 1 is the only one that satisfies "without breaking normal
resolution". Options 2 and 3 change what `dlsym(RTLD_DEFAULT, ...)` and
`dladdr` report and can shadow musl's definitions for everyone.

### 7.6 Unversioned and musl callers

- A caller with no `DT_VERSYM`/`DT_VERNEED` (musl DSOs, JIT code, static
  code, very old unversioned glibc binaries) has no requested version.
  glibc's own behavior for an unversioned reference is the default
  version, with the single-candidate fallback (`elf/dl-lookup.c:111-145`,
  `:453-457`), so "default variant" matches glibc in the normal case.
- A musl caller must get musl's native ABI, never a glibc-layout variant.
  This is the same rule the existing bridges implement.
- Caller-origin classification is heuristic: an object counts as glibc
  when `DT_NEEDED` lists `libc.so.6` (`src/lib/pthread_object.c:205-282`).
  Static binaries, code from a JIT, and calls made from inside
  `libc.so.6` itself classify as "not glibc". The regex bridge treats
  unknown mappings as musl on purpose (`src/lib/regex_compat.c:20-23`).
- Version selection and caller-origin selection are orthogonal. A version
  dispatcher still needs the origin classifier to decide whether to
  forward to musl, and the origin classifier does not tell which version a
  glibc caller wants.

### 7.7 Feasibility verdict

| Variant class | Read VERNEED | Select per call | GOT repair | Verdict |
|---|---|---|---|---|
| Same prototype and layout, behavior only (`memcpy`, `realpath`, `nftw`, `posix_spawn` ENOEXEC, `quick_exit`) | yes | yes, with cache | yes, with dlopen window | bounded and feasible |
| Different `struct` layout (`pthread_cond_*`, `fmemopen`, `timer_t`) | yes | only with shadow objects | only with shadow objects | large, partial (process-shared impossible) |
| Different calling convention or argument count (`totalorder`, `pthread_getaffinity_np@2.3.3`, `sched_getaffinity@2.3.3`) | yes | needs assembly or variadic tricks | same | not recommended |
| Math errno/accuracy (`exp`, `pow`, `fmod`, `hypot`, `lgamma`) | yes | yes | yes | technically easy, practically low value |
| Version-only aliases (2.34 merge, 2.17 clock move) | yes | must be excluded | must be excluded | no action |

## 8. Recommendation and acceptance tests

### 8.1 Decision

**Do not implement general `DT_VERNEED`-based variant selection.** The
current strategy already covers the cases that occur:

- glibc's own ABI variants are mostly expressed as different names, and
  the shim supplies those names (`strerror_r`/`__xpg_strerror_r`,
  `__xstat*`/`stat*`, `fcntl64`, `__isoc99_*`/`__isoc23_*`).
- Where the name is the same, musl's default definition matches what a
  modern glibc binary asked for.
- The remaining mismatches are old binaries, and the supported answer
  for those is the real-glibc runtime launcher (`README.md:12-16`), which
  reproduces glibc's versioning exactly.

The cost of a general mechanism is not justified by the corpus: zero
references to the old layout-changing variants, and the only old-version
references are math functions whose behavior difference is errno or a few
ULPs.

### 8.2 If a concrete consumer appears

Bounded plan, in order:

1. Add a private version-query helper (object lookup, `DT_VERNEED`/
   `DT_VERSYM` parse, fail closed) with no public interposition.
2. Use it only in a diagnostic mode first: warn when a loaded glibc object
   requests an old version of an allowlisted, known-different symbol.
   This has no hot-path cost and no global resolution change.
3. If actual breakage is reported, implement `memcpy@2.2.5` as `memmove`
   and `realpath@2.2.5` as "reject NULL with EINVAL" via GOT repair for the
   initial link map. Both have identical prototypes and layouts, so a
   wrong decision is at worst a performance or errno difference, not
   memory corruption.
4. Do not attempt `pthread_cond_*`, `fmemopen`, `totalorder`, `timer_*`
   or the affinity functions unless a real consumer and a complete
   alternate object model exist. Route those users to the runtime.

### 8.3 Acceptance tests for the bounded plan

All tests should run both under the shim and, where possible, under the
real glibc fixture so that expected behavior is defined by glibc.

1. **Version parser unit test.** Build a glibc object with `.symver`
   references to known old and new versions; assert the helper returns
   `GLIBC_2.2.5` for the old `memcpy` entry and `GLIBC_2.14` for the new
   one. Include an object with two versions of one name (see §7.2) and
   assert that the per-relocation path, not the per-object path, is used.
2. **Malformed input test.** Truncated `DT_VERNEED`, `vn_next`/`vna_next`
   pointing outside the load segment, version index larger than the table,
   missing `DT_STRTAB`, and a zero-length `DT_VERSYM` must all fall back to
   the default without reading out of bounds.
3. **Old `memcpy` end to end.** A glibc-linked program with
   `.symver memcpy,memcpy@GLIBC_2.2.5` performs an overlapping copy with
   destination after source and compares with `memmove`. It must pass under
   the shim and under glibc. (The current shim fails this; the probe in
   §2 produced "overlap-safe: no" under the shim and "yes" under glibc.)
4. **New `memcpy` end to end.** A default-version program does normal
   copies; the result must be exact, and the default path must remain
   musl's `memcpy` (no behavior change for unversioned callers).
5. **`realpath` end to end.** Old-version caller: `realpath(path, NULL)`
   returns NULL with `EINVAL`. New-version caller: it returns an allocated
   path. A musl-native caller keeps the allocating behavior.
6. **`glob` callback test.** Old-version caller sets `GLOB_ALTDIRFUNC`
   with distinct `gl_stat`/`gl_lstat` callbacks that record which is used;
   the old version must use `gl_stat`, the new one `gl_lstat`. (musl's
   glob ignores both, which is a separate known gap.)
7. **musl-caller regression test.** A musl-native program calls every
   interposed name with musl's expected ABI, especially `strerror_r`
   (expects `int`) and `pthread_cond_*`. No interposer may change musl's
   own ABI.
8. **Late `dlopen` test.** A glibc DSO that imports an old variant is
   loaded after startup; call the variant from its constructor and from
   `main`. This distinguishes a dispatcher (both work) from GOT repair
   (constructor call may use the default; document the result).
9. **Unknown-caller test.** Anonymous executable memory (or a mapping with
   no ELF headers) calls the interposed name; it must take the default path
   and not crash.
10. **Concurrency test.** Several threads call the variant while another
    thread `dlopen`s/`dlclose`s a DSO. No deadlock, no crash, no torn
    pointer. Run under the available sanitizers where they work.
11. **Performance test.** A tight loop of 64-byte and 4 KiB copies. The
    default path must add zero indirection for GOT repair, or record the
    dispatch overhead if a dispatcher is chosen. Set a budget before
    implementing (for example, no more than 5 percent on 4 KiB copies).
12. **Namespace test.** `dlsym(RTLD_DEFAULT, "memcpy")` returns the same
    object as before the change, and private variant names are not in the
    global scope.

### 8.4 What would change the recommendation

New evidence that an old, layout-changing variant is in a real target
binary, or a consumer that cannot use the runtime launcher. In that case
the first step is still the diagnostic (8.2 item 2), not dispatch.

## 9. References

Primary sources cited above, relative to the project root:

- `vendor/glibc-src/glibc-2.41/elf/dl-lookup.c`, `dl-version.c`,
  `dl-runtime.c`, `do-rel.h`
- `vendor/glibc-src/glibc-2.41/sysdeps/unix/sysv/linux/x86_64/64/shlib-versions`
- `vendor/glibc-src/glibc-2.41/string/Versions`,
  `sysdeps/x86_64/Versions`, `sysdeps/x86_64/multiarch/memmove-shlib-compat.h`,
  `sysdeps/x86_64/multiarch/memcpy.c`
- `vendor/glibc-src/glibc-2.41/stdlib/Versions`, `stdlib/canonicalize.c`
- `vendor/glibc-src/glibc-2.41/posix/Versions`, `posix/glob-lstat-compat.c`,
  `posix/regexec.c`, `posix/spawn.c`
- `vendor/glibc-src/glibc-2.41/nptl/Versions`,
  `nptl/old_pthread_cond_*.c`, `nptl/pthread_kill.c`,
  `sysdeps/nptl/internaltypes.h`,
  `sysdeps/nptl/bits/thread-shared-types.h`
- `vendor/glibc-src/glibc-2.41/io/Versions`, `io/ftw.c`,
  `libio/Versions`, `libio/fmemopen.c`, `libio/oldfmemopen.c`
- `vendor/glibc-src/glibc-2.41/stdlib/quick_exit.c`,
  `rt/lio_listio-common.c`, `math/Versions`, `csu/libc-start.c`,
  `csu/Versions`, `NEWS`
- `vendor/glibc-deb/root/usr/lib/x86_64-linux-gnu/libc.so.6`,
  `libm.so.6` (readelf observations)
- `vendor/musl-1.2.6/ldso/dynlink.c`, `src/internal/vdso.c`,
  `src/string/strerror_r.c`, `src/stdio/sscanf.c`, `src/stat/__xstat.c`,
  `src/sched/affinity.c`, `src/misc/nftw.c`, `src/misc/realpath.c`,
  `src/regex/glob.c`, `src/thread/pthread_kill.c`,
  `include/alltypes.h.in`, `src/env/__libc_start_main.c`
- `src/lib/misc.c`, `src/lib/largefile.c`, `src/lib/regex_compat.c`,
  `src/lib/pthread_object.c`, `src/lib/spawn_compat.c`,
  `src/lib/isoc23.c`, `src/lib/version.c`, `Makefile`
- `docs/RESEARCH-SYMBOLS.md` (§8), `docs/GLIBC-BRIDGE-ROADMAP.md`
  (§2.9), `docs/DESIGN.md`, `README.md`
