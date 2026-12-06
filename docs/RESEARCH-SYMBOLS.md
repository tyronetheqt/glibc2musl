# glibc symbol surface vs musl + gcompat

Compatibility research for glibc2musl, 2026-12-05.

Environment: x86_64, musl Gentoo 1.2.6 (`/lib/libc.so`), gcompat 1.1.0
(`/usr/lib/libgcompat.so.0`), reference glibc Debian trixie 2.41
(`2.41-12+deb13u5`), glibc source 2.41.

## 1. Executive summary

- The Debian glibc runtime and development packages were downloaded and
  extracted, and the matching glibc 2.41 source tarball was unpacked.
- `libc.so.6` exports **2,859 unique symbol names** (3,102 versioned entries
  across 43 version nodes including `GLIBC_PRIVATE`). `ld-linux-x86-64.so.2`
  exports 33 names across 6 nodes.
- musl 1.2.6 exports 1,650 names; gcompat 1.1.0 exports 265. Their union is
  1,895 names (20 names overlap).
- **1,377 `libc.so.6` names and 30 `ld-linux` names are not provided by
  musl+gcompat.**
- A corpus of 125 Debian ELF binaries from 8 packages references 680 unique
  `GLIBC_*` symbol names. musl alone satisfies 600 (88.2%), musl+gcompat
  satisfies 628 (92.4%), and **52 names (7.6%) remain unprovided**. 73 of the
  125 binaries (58%) reference at least one unprovided name.
- The two highest-impact real-world clusters are **LFS `*64` aliases**
  (28 referenced names, 15 binaries) and **C23 `__isoc23_*`/`stdc_*`**
  (7 referenced names, 67 binaries). Together they touch 67 of the 125
  binaries. GNU obstack, GNU regex, and a few modern POSIX extensions are the
  next tier.
- Most of the 1,407 missing names are internal, legacy, or tooling ABI:
  `_IO_*` stdio internals, resolver/NSS internals, Sun RPC/XDR, thread_db,
  locale/iconv internals, and `GLIBC_PRIVATE` loader internals. They are not
  referenced by this corpus but are the risky long tail for older binaries.

## 2. Artifacts and exact file locations

All paths are relative to the project root.

### glibc packages and extracted runtime/development tree

| Item | Path |
|---|---|
| Debian package index used | `vendor/Packages.gz` |
| Runtime .deb | `vendor/glibc-deb/libc6_2.41-12+deb13u5_amd64.deb` |
| Development .deb | `vendor/glibc-deb/libc6-dev_2.41-12+deb13u5_amd64.deb` |
| `ar` members (libc6) | `vendor/glibc-deb/libc6_2.41-12+deb13u5_amd64/{data.tar.xz,control.tar.xz,debian-binary}` |
| Extracted package root | `vendor/glibc-deb/root/` |
| Runtime `libc.so.6` | `vendor/glibc-deb/root/usr/lib/x86_64-linux-gnu/libc.so.6` (1,995,216 B) |
| Runtime loader | `vendor/glibc-deb/root/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2` (225,672 B) |
| `libm.so.6`, `libpthread.so.0` | same directory (977,112 B and 14,408 B) |
| Companion DSOs | same directory: `libdl.so.2`, `libresolv.so.2`, `librt.so.1`, `libutil.so.1`, `libanl.so.1`, `libnsl.so.1`, `libnss_*.so.2`, `libmvec.so.1` |
| Dev linker script | `vendor/glibc-deb/root/usr/lib/x86_64-linux-gnu/libc.so` |
| Static/nonshared libs | same directory: `libc.a`, `libc_nonshared.a`, `libm.a`, `libpthread.a`, `libresolv.a`, ... |
| Startup objects | same directory: `crt1.o`, `Scrt1.o`, `crti.o`, `crtn.o`, `rcrt1.o`, `gcrt1.o` |
| glibc headers | `vendor/glibc-deb/root/usr/include/` and `.../usr/include/x86_64-linux-gnu/` |

The runtime `libc.so` linker script groups
`/lib/x86_64-linux-gnu/libc.so.6`, `/usr/lib/x86_64-linux-gnu/libc_nonshared.a`
and `AS_NEEDED(/lib64/ld-linux-x86-64.so.2)`.

### glibc source

| Item | Path |
|---|---|
| Source tarball | `vendor/glibc-src/glibc_2.41.orig.tar.xz` |
| Extracted source | `vendor/glibc-src/glibc-2.41/` |

### Analysis data and scripts

| Item | Path |
|---|---|
| glibc `libc.so.6` defined names | `vendor/analysis/symbols/glibc-libc.defined.txt` |
| glibc `libc.so.6` versioned entries | `vendor/analysis/symbols/glibc-libc.versioned.txt` |
| glibc loader names / versions | `vendor/analysis/symbols/glibc-ld.{defined,versioned}.txt` |
| musl defined names | `vendor/analysis/symbols/musl-libc.defined.txt` |
| gcompat defined names | `vendor/analysis/symbols/gcompat.defined.txt` |
| Unprovided libc names | `vendor/analysis/symbols/gap-libc.txt` (1,377) |
| Unprovided loader names | `vendor/analysis/symbols/gap-ld.txt` (30) |
| Corpus undefined-symbol dump | `vendor/analysis/symbols/corpus-undefined.tsv` (10,943 rows) |
| Per-symbol corpus counts | `vendor/analysis/symbols/corpus-counts.tsv` |
| Categorized gap data | `vendor/analysis/symbols/gap-categories.tsv` |
| Categorizer | `scripts/categorize_symbols.py` |
| Report fragment generator | `scripts/build_report_fragments.py` |

Analysis output is kept under `vendor/analysis/` rather than `build/` because
`make clean` removes `build/` entirely; a concurrent build did exactly that
during this research.

### Corpus

Downloaded Debian binary packages and their extracted trees are under
`vendor/corpus/`:

`bash_5.2.37-2+b10_amd64`, `coreutils_9.7-3_amd64`,
`curl_8.14.1-2+deb13u7_amd64`, `libcurl4t64_8.14.1-2+deb13u7_amd64`,
`git_2.47.3-0+deb13u1_amd64`, `python3_3.13.5-1_amd64`,
`python3.13-minimal_3.13.5-2+deb13u5_amd64`,
`libpython3.13_3.13.5-2+deb13u5_amd64`.

`/usr/bin/go-md2man` was inspected but contributes nothing: it is a static Go
PIE with a one-entry empty `.dynsym` and no `NEEDED libc.so.6`. No other
glibc-linked executable was found under `/usr/bin`, `/usr/local/bin`, `/opt`,
`/usr/libexec`, or `~/.local/bin` on this machine.

## 3. Method

1. Fetched the Debian stable amd64 `Packages.gz`, selected `libc6` and
   `libc6-dev`, downloaded the `.debs` with curl, unpacked with
   `ar x` + `tar -xJf data.tar.xz`.
2. Downloaded `glibc_2.41.orig.tar.xz` from the Debian pool and extracted it.
3. For each DSO, collected dynamic definitions with
   `nm -D --defined-only` and versioned names with `readelf --dyn-syms -W`.
   Version suffixes (`name@@GLIBC_x.y`) were split into a base name and a
   version. Version-definition pseudo-symbols (`GLIBC_2.x`, `GLIBC_PRIVATE`,
   `GLIBC_ABI_*`) were removed from the defined-name lists.
4. Gap set = `comm -23` of glibc names against the sorted union of musl and
   gcompat names. This is a name-level comparison only: it says nothing about
   signature, semantics, or ABI layout.
5. Corpus: every regular file under `vendor/corpus/` was checked with
   `file(1)`; ELF files were scanned with `readelf --dyn-syms -W`, keeping
   undefined entries whose name carries `@GLIBC_`. Rows were de-duplicated per
   `(binary, symbol)`, then aggregated per base name. A symbol counts as
   "referenced by N binaries" if N distinct binaries import it.
6. `scripts/categorize_symbols.py` assigns each gap name to a category by
   ordered regex rules (first match wins). `scripts/build_report_fragments.py`
   renders the tables and appendices in this document from the raw data.

Limitations: x86_64 only; only Debian trixie binaries were sampled; weak
undefined references are included (the TSV preserves `GLOBAL`/`WEAK`); the
corpus does not exercise RPC, NSS plugins, thread_db, or legacy stdio macros.

## 4. Symbol inventory

| Object | Defined dynamic names | Versioned entries | Version nodes |
|---|---:|---:|---:|
| glibc 2.41 `libc.so.6` | 2,859 | 3,102 | 43 (39 `GLIBC_2.x`, 3 `GLIBC_ABI_*`, `GLIBC_PRIVATE`) |
| glibc 2.41 `ld-linux-x86-64.so.2` | 33 | 33 | 6 (`GLIBC_2.2.5`, `2.3`, `2.4`, `2.34`, `2.35`, `GLIBC_PRIVATE`) |
| musl 1.2.6 `/lib/libc.so` | 1,650 | unversioned | none |
| gcompat 1.1.0 `libgcompat.so.0` | 265 | unversioned | none |
| musl ∪ gcompat | 1,895 | | |
| **Gap: glibc libc not in union** | **1,377** | | |
| **Gap: glibc loader not in union** | **30** | | |

musl and gcompat share only 20 names; gcompat contributes 245 names musl does
not have. The 28 gcompat-only names actually used by the corpus are:

`__asprintf_chk __explicit_bzero_chk __fdelt_chk __fprintf_chk __fread_chk
__longjmp_chk __mbrlen __memcpy_chk __memmove_chk __memset_chk __open64_2
__printf_chk __realpath_chk __sched_cpualloc __sched_cpufree __snprintf_chk
__sprintf_chk __stpcpy_chk __strcpy_chk __strncat_chk __strncpy_chk __sysconf
__syslog_chk __vasprintf_chk __vfprintf_chk __vsnprintf_chk gnu_get_libc_version
rawmemchr`

## 5. Corpus and coverage

### Packages

| Debian package | ELF binaries with GLIBC refs | Unique GLIBC symbols |
|---|---:|---:|
| bash_5.2.37-2+b10_amd64 | 2 | 223 |
| coreutils_9.7-3_amd64 | 106 | 331 |
| curl_8.14.1-2+deb13u7_amd64 | 1 | 75 |
| git_2.47.3-0+deb13u1_amd64 | 13 | 230 |
| libcurl4t64_8.14.1-2+deb13u7_amd64 | 1 | 111 |
| libpython3.13_3.13.5-2+deb13u5_amd64 | 1 | 466 |
| python3.13-minimal_3.13.5-2+deb13u5_amd64 | 1 | 463 |

A total of 125 distinct ELF binaries import at least one `GLIBC_*` symbol.
Coverage of the 680 unique imported base names:

| Provider set | Unique names covered | Share |
|---|---:|---:|
| musl 1.2.6 alone | 600 | 88.2% |
| musl + gcompat 1.1.0 | 628 | 92.4% |
| **Still missing** | **52** | **7.6%** |

Per-category impact is uneven: the 52 missing names are spread over 73 of the
125 binaries. C23 additions touch 67 binaries, LFS aliases 15, obstack 13,
misc 11, GNU regex 5, fortify 3, pthreads 2 (categories overlap).

### Required GLIBC versions in the corpus

| GLIBC version | Symbol references | Distinct binaries |
|---|---:|---:|
| GLIBC_2.2.5 | 8816 | 125 |
| GLIBC_2.3 | 214 | 110 |
| GLIBC_2.3.2 | 32 | 9 |
| GLIBC_2.3.4 | 545 | 124 |
| GLIBC_2.4 | 241 | 125 |
| GLIBC_2.5 | 2 | 2 |
| GLIBC_2.6 | 29 | 21 |
| GLIBC_2.7 | 38 | 23 |
| GLIBC_2.8 | 14 | 10 |
| GLIBC_2.9 | 7 | 3 |
| GLIBC_2.10 | 6 | 6 |
| GLIBC_2.11 | 1 | 1 |
| GLIBC_2.12 | 1 | 1 |
| GLIBC_2.14 | 126 | 123 |
| GLIBC_2.15 | 9 | 5 |
| GLIBC_2.16 | 117 | 107 |
| GLIBC_2.17 | 42 | 34 |
| GLIBC_2.25 | 16 | 11 |
| GLIBC_2.26 | 4 | 2 |
| GLIBC_2.27 | 8 | 6 |
| GLIBC_2.28 | 24 | 24 |
| GLIBC_2.29 | 10 | 2 |
| GLIBC_2.32 | 18 | 18 |
| GLIBC_2.33 | 160 | 65 |
| GLIBC_2.34 | 306 | 124 |
| GLIBC_2.35 | 2 | 2 |
| GLIBC_2.36 | 1 | 1 |
| GLIBC_2.38 | 154 | 67 |

The newest required node is `GLIBC_2.38` (`__isoc23_*`). `GLIBC_2.34` is
required by 124 of the 125 binaries, essentially the whole corpus. Version
nodes are advisory to musl's loader, which does not implement glibc's version
matching (see ABI traps).

## 6. Gap analysis by category

| Category | Gap symbols | Referenced by corpus | Top referenced symbol |
|---|---:|---:|---|
| stdio internals | 133 | 0 | `_IO_2_1_stderr_` (0) |
| fortify/chk | 37 | 2 | `__openat_2` (2) |
| malloc | 26 | 3 | `_obstack_begin` (13) |
| resolver/NSS | 172 | 0 | `__dn_comp` (0) |
| pthreads | 56 | 1 | `sem_clockwait` (2) |
| ld.so internals | 24 | 0 | `__libc_dlerror_result` (0) |
| ctype | 9 | 0 | `__ctype32_b` (0) |
| regex | 12 | 4 | `re_compile_pattern` (5) |
| locale | 23 | 0 | `__dcgettext` (0) |
| iconv | 7 | 0 | `__gconv_create_spec` (0) |
| LFS *64 aliases | 72 | 28 | `fcntl64` (15) |
| C23 additions | 102 | 7 | `__isoc23_strtoumax` (44) |
| RPC/XDR | 126 | 0 | `__libc_rpc_getport` (0) |
| thread_db | 50 | 0 | `_thread_db___nptl_last_event` (0) |
| misc | 558 | 7 | `canonicalize_file_name` (6) |

Category notes:

- **stdio internals (133).** Almost all are `_IO_*` functions, vtables and
  objects (`_IO_2_1_stdin_`, `_IO_file_*`, `_IO_file_jumps`). gcompat provides
  only `_IO_feof` and `_IO_puts`. These are ABI-coupled to glibc's
  `struct _IO_FILE`; they cannot be shimmed with thin wrappers if binaries
  reference the objects directly. Modern binaries mostly call public stdio
  functions, so the corpus shows zero references, but older binaries compiled
  with stdio macros do import them.
- **fortify/chk (37).** gcompat already covers the common `_chk` set. What
  remains is wide-character/obstack variants, `__openat_2`, `__fread_unlocked_chk`
  and `__fortify_fail`. Mostly mechanical wrappers.
- **malloc (26).** The important entries are GNU obstack
  (`_obstack_begin`, `_obstack_newchunk`, `obstack_free`) used by 13 corpus
  binaries. The rest are malloc hooks and `__libc_*` internals.
- **resolver/NSS (172).** Internal resolver contexts (`__res_context_*`),
  NSS lookup machinery (`__nss_*`, `_nss_dns_*`), and `__ns_name_*` helpers.
  Public `getaddrinfo`/`gethostbyname` are musl-provided; this gap matters for
  binaries that link `libresolv` or use the legacy `res_*` API directly.
- **pthreads (56).** Mostly `__pthread_*` internals and glibc-specific
  `_np`/clock APIs. The pthread type sizes happen to match on x86_64, but the
  internal layouts do not; aliasing glibc internal mutex functions to musl
  public ones is only safe if the object was initialized by musl.
- **ld.so internals (24).** `_dl_*` and `_r_debug`, all `GLIBC_PRIVATE`.
  Only glibc's own companion DSOs need these. Implementing them faithfully is
  not realistic; the design should avoid loading glibc's `libpthread`/`libdl`.
- **ctype (9).** `__ctype_tolower`, `__ctype_toupper`, `__ctype32_*`,
  `__ctype_init`, `_tolower`, `_toupper`. musl exports the `*_loc` accessors but
  its tables are fixed C-locale tables; gcompat exports a separate `__ctype_b`.
- **regex (12).** GNU regex (`re_compile_pattern`, `re_search`, `re_match`,
  `re_compile_fastmap`, `re_comp`, `re_exec`, ...). musl only has POSIX
  `regcomp`/`regexec`.
- **locale (23).** `_nl_*` internals, `_l`-suffixed conversion functions,
  `__strfmon_l`, gettext internals. Several `_l` functions can be aliased to
  their non-`_l` musl counterparts when the locale argument is the current
  locale.
- **iconv (7).** `__gconv_*` internals only; public `iconv*` is musl-provided.
  musl has no gconv module system, so these are only relevant to binaries that
  dlopen glibc gconv modules.
- **LFS `*64` aliases (72, 28 referenced).** The largest concrete cluster.
  On x86_64 most are pure aliases (`open64`→`open`, `fopen64`→`fopen`,
  `stat64`→`stat`, ...). `preadv64v2`/`pwritev64v2` are offset-64 variants of
  `preadv2`/`pwritev2`.
- **C23 additions (102, 7 referenced).** `__isoc23_strto*`, `__isoc23_*scanf`,
  `__isoc23_wcstol`, and the C23 `<stdbit.h>` `stdc_*` helpers. glibc 2.38+
  headers redirect ordinary `strtol`/`sscanf` calls here.
- **RPC/XDR (126).** Sun RPC/XDR, `clnt_*`, `svc_*`, `xdr_*`, `pmap_*`,
  `key_*`, NTP and `getnetconfig` APIs. musl does not ship RPC. Only legacy
  NIS/RPC applications need this.
- **thread_db (50).** `_thread_db_*` introspection symbols used by gdb. Not
  needed to run programs.
- **misc (558, 7 referenced).** The referenced remainder is
  `canonicalize_file_name`, `rpmatch`, `strerrorname_np`, `close_range`,
  `closefrom`, `posix_spawn_file_actions_addclosefrom_np`, `arc4random`.
  The bulk of the 558 are `__libc_*` internals (41), inet/netdb helpers (19),
  argp/argz/envz (28), math-adjacent `strtof`/`wcstof`/`strfromf` (24),
  `pidfd_*` (6), `__sched_*` (6), `pkey_*` (5), FTS (5), aio, and old
  compatibility aliases.

## 7. Prioritized implementation

The table ranks every gap symbol that the corpus actually imports, by the
number of distinct binaries importing it. "GLIBC version" is the version node
on the undefined reference.

| # | Symbol | Category | Binaries | GLIBC version | Suggested implementation |
|---:|---|---|---:|---|---|
| 1 | `__isoc23_strtoumax` | C23 additions | 44 | GLIBC_2.38 | Alias to strto*; differs on `0b` prefix |
| 2 | `__isoc23_strtol` | C23 additions | 33 | GLIBC_2.38 | Alias to strto*; differs on `0b` prefix |
| 3 | `__isoc23_strtoimax` | C23 additions | 29 | GLIBC_2.38 | Alias to strto*; differs on `0b` prefix |
| 4 | `__isoc23_strtoul` | C23 additions | 22 | GLIBC_2.38 | Alias to strto*; differs on `0b` prefix |
| 5 | `__isoc23_sscanf` | C23 additions | 20 | GLIBC_2.38 | Alias to non-C23 function; differs on `%i`/`0b` |
| 6 | `fcntl64` | LFS *64 aliases | 15 | GLIBC_2.28 | Alias to `fcntl` on LP64 |
| 7 | `fopen64` | LFS *64 aliases | 15 | GLIBC_2.2.5 | Alias to `fopen` on LP64 |
| 8 | `fstat64` | LFS *64 aliases | 15 | GLIBC_2.33 | Alias to `fstat` on LP64; check struct stat/statfs layout |
| 9 | `ftruncate64` | LFS *64 aliases | 15 | GLIBC_2.2.5 | Alias to `ftruncate` on LP64 |
| 10 | `getrlimit64` | LFS *64 aliases | 15 | GLIBC_2.2.5 | Alias to `getrlimit` on LP64 |
| 11 | `lseek64` | LFS *64 aliases | 15 | GLIBC_2.2.5 | Alias to `lseek` on LP64 |
| 12 | `lstat64` | LFS *64 aliases | 15 | GLIBC_2.33 | Alias to `lstat` on LP64; check struct stat/statfs layout |
| 13 | `mmap64` | LFS *64 aliases | 15 | GLIBC_2.2.5 | Alias to `mmap` on LP64 |
| 14 | `open64` | LFS *64 aliases | 15 | GLIBC_2.2.5 | Alias to `open` on LP64 |
| 15 | `pread64` | LFS *64 aliases | 15 | GLIBC_2.2.5 | Alias to `pread` on LP64 |
| 16 | `readdir64` | LFS *64 aliases | 15 | GLIBC_2.2.5 | Alias to `readdir` on LP64 |
| 17 | `stat64` | LFS *64 aliases | 15 | GLIBC_2.33 | Alias to `stat` on LP64; check struct stat/statfs layout |
| 18 | `_obstack_begin` | malloc | 13 | GLIBC_2.2.5 | Port GNU obstack (glibc malloc/obstack.c or gnulib) |
| 19 | `_obstack_newchunk` | malloc | 13 | GLIBC_2.2.5 | Port GNU obstack (glibc malloc/obstack.c or gnulib) |
| 20 | `mkstemp64` | LFS *64 aliases | 13 | GLIBC_2.2.5 | Alias to `mkstemp` on LP64 |
| 21 | `obstack_free` | malloc | 13 | GLIBC_2.2.5 | Port GNU obstack (glibc malloc/obstack.c or gnulib) |
| 22 | `canonicalize_file_name` | misc | 6 | GLIBC_2.2.5 | `realpath(name, NULL)` |
| 23 | `re_compile_pattern` | regex | 5 | GLIBC_2.2.5 | Port GNU regex (glibc regex/ or gnulib) |
| 24 | `rpmatch` | misc | 5 | GLIBC_2.2.5 | yes/no answer parser; locale rules |
| 25 | `ftello64` | LFS *64 aliases | 4 | GLIBC_2.2.5 | Alias to `ftello` on LP64 |
| 26 | `re_search` | regex | 4 | GLIBC_2.2.5 | Port GNU regex (glibc regex/ or gnulib) |
| 27 | `statvfs64` | LFS *64 aliases | 4 | GLIBC_2.2.5 | Alias to `statvfs` on LP64; check struct stat/statfs layout |
| 28 | `freopen64` | LFS *64 aliases | 3 | GLIBC_2.2.5 | Alias to `freopen` on LP64 |
| 29 | `__isoc23_fscanf` | C23 additions | 2 | GLIBC_2.38 | Alias to non-C23 function; differs on `%i`/`0b` |
| 30 | `__isoc23_wcstol` | C23 additions | 2 | GLIBC_2.38 | Alias to non-C23 function; differs on `%i`/`0b` |
| 31 | `__openat_2` | fortify/chk | 2 | GLIBC_2.7 | Thin bounds-check wrapper; add to gcompat |
| 32 | `close_range` | misc | 2 | GLIBC_2.34 | syscall `close_range` |
| 33 | `closefrom` | misc | 2 | GLIBC_2.34 | loop over /proc/self/fd or `close_range` |
| 34 | `fstatat64` | LFS *64 aliases | 2 | GLIBC_2.33 | Alias to `fstatat` on LP64; check struct stat/statfs layout |
| 35 | `fstatvfs64` | LFS *64 aliases | 2 | GLIBC_2.2.5 | Alias to `fstatvfs` on LP64; check struct stat/statfs layout |
| 36 | `lockf64` | LFS *64 aliases | 2 | GLIBC_2.2.5 | Alias to `lockf` on LP64 |
| 37 | `openat64` | LFS *64 aliases | 2 | GLIBC_2.4 | Alias to `openat` on LP64 |
| 38 | `posix_fadvise64` | LFS *64 aliases | 2 | GLIBC_2.2.5 | Alias to `posix_fadvise` on LP64 |
| 39 | `posix_fallocate64` | LFS *64 aliases | 2 | GLIBC_2.2.5 | Alias to `posix_fallocate` on LP64 |
| 40 | `posix_spawn_file_actions_addclosefrom_np` | misc | 2 | GLIBC_2.34 | extend file_actions |
| 41 | `preadv64v2` | LFS *64 aliases | 2 | GLIBC_2.26 | Alias to `preadv64v2` on LP64 |
| 42 | `pwrite64` | LFS *64 aliases | 2 | GLIBC_2.2.5 | Alias to `pwrite` on LP64 |
| 43 | `pwritev64v2` | LFS *64 aliases | 2 | GLIBC_2.26 | Alias to `pwritev64v2` on LP64 |
| 44 | `re_match` | regex | 2 | GLIBC_2.2.5 | Port GNU regex (glibc regex/ or gnulib) |
| 45 | `sem_clockwait` | pthreads | 2 | GLIBC_2.34 | Implement over existing musl primitive |
| 46 | `sendfile64` | LFS *64 aliases | 2 | GLIBC_2.3 | Alias to `sendfile` on LP64 |
| 47 | `setrlimit64` | LFS *64 aliases | 2 | GLIBC_2.2.5 | Alias to `setrlimit` on LP64 |
| 48 | `strerrorname_np` | misc | 2 | GLIBC_2.32 | errno-to-name table |
| 49 | `truncate64` | LFS *64 aliases | 2 | GLIBC_2.2.5 | Alias to `truncate` on LP64 |
| 50 | `__fread_unlocked_chk` | fortify/chk | 1 | GLIBC_2.7 | Thin bounds-check wrapper; add to gcompat |
| 51 | `arc4random` | misc | 1 | GLIBC_2.36 | wrap getrandom(2) |
| 52 | `re_compile_fastmap` | regex | 1 | GLIBC_2.2.5 | Port GNU regex (glibc regex/ or gnulib) |

Suggested tiers:

| Tier | Contents | Rationale |
|---|---|---|
| **P0** | All `*64` LFS aliases and `__isoc23_*`/`__isoc23_*scanf` | 28 + 7 names, touches 67 of 125 binaries, mostly one-line aliases or small parsers. This is the cheapest large win. |
| **P1** | GNU obstack trio, GNU regex API, `__openat_2`, `sem_clockwait`, `canonicalize_file_name`, `rpmatch`, `strerrorname_np`, `close_range`/`closefrom`, `arc4random`, `__fread_unlocked_chk` | 13, 5, 2, 2, 6, 5, 2, 2, 1, 1 binaries respectively; each is a small self-contained implementation. |
| **P2** | `_IO_*` function-level wrappers, `__ctype_*` globals, `__gconv_*`, `posix_spawn_file_actions_addclosefrom_np`, `preadv64v2`/`pwritev64v2` | Needed by older/legacy binaries; some require layout emulation or extra ABI work. |
| **P3** | resolver/NSS internals, RPC/XDR, thread_db, `_dl_*` internals, locale `_nl_*` | Only needed for legacy subsystems, debugging, or glibc's own DSOs. Document as unsupported unless a concrete consumer appears. |

## 8. ABI traps and design notes

- **`__libc_start_main` is provided by musl but the ABI differs.**
  glibc's `crt1.o` passes seven arguments including `stack_end` and the
  `rtld_fini` pointer; musl's implementation (`src/env/__libc_start_main.c`)
  takes six, ignores `init`/`fini`/`rtld_fini`, and runs `_init`,
  `init_array`, `fini_array` and `_fini` through its own startup/exit paths.
  It works for ordinary C programs, but constructor/destructor ordering,
  `atexit` registration from constructors, and `rtld_fini` cleanup deserve
  targeted tests. The corpus references `__libc_start_main@GLIBC_2.34` from
  122 of 125 binaries.
- **Versioned symbols are matched by name, not by version.** musl's
  `ldso/dynlink.c` has no `.gnu.version_r` / `VERNEED` processing; gcompat's
  loader stub simply re-execs musl's loader with `libgcompat.so` preloaded.
  This is why `foo@GLIBC_2.38` can bind to an unversioned musl `foo`. It also
  means you cannot provide two ABI variants of the same name (for example
  `memcpy@GLIBC_2.2.5` vs `memcpy@GLIBC_2.14`); whichever definition is first
  in the lookup order wins.
- **`__isoc23_*` is not a plain rename.** C23 changed `strtol` base-0 parsing
  (binary `0b` prefix) and `scanf` `%i` handling. Aliasing to the existing
  musl function is correct for all inputs except those using the new syntax.
  Document the difference or implement the binary-prefix case.
- **LFS `*64` aliases need per-type review.** On x86_64, `struct stat`,
  `struct statfs`, `struct statvfs`, `struct dirent`, `struct rlimit` and
  `struct flock` have the same size in glibc 2.41 and musl 1.2.6 (checked by
  compiling the same TU against both header sets). Field order was checked for
  `stat` and `statvfs` and matches. Still verify each aliased function rather
  than assuming; on 32-bit architectures these layouts diverge sharply.
- **ctype is a semantic trap.** musl's `__ctype_b_loc`/`__ctype_tolower_loc`
  return pointers to static C-locale tables (`table+128`), while glibc updates
  its tables on `setlocale`. gcompat's `__ctype_b` is yet another array.
  Mixing classification done by musl with tables read by a glibc binary can
  disagree after a locale change. `_tolower`/`_toupper` are also not
  equivalent to `tolower`/`toupper` (they assume the argument is already
  cased).
- **stdio internals are layout-coupled.** `_IO_2_1_stdin_` is an object whose
  fields the binary may read/write directly (`_IO_read_ptr`, `_fileno`,
  `_flags`, vtable pointer). A shim cannot satisfy it with musl's `FILE`.
  Function-only `_IO_*` references can be wrapped, but object references
  require either a glibc-compatible FILE implementation or rejection.
  `_IO_stdin_used` is different: it is defined *by the executable*, not
  imported, so it needs no provider.
- **pthread type sizes match but layouts do not.** On x86_64 both libcs have
  40-byte `pthread_mutex_t`, 48-byte `pthread_cond_t`, 56-byte
  `pthread_rwlock_t` and 56-byte `pthread_attr_t`, but the field meanings
  differ. Glibc `__pthread_mutex_*` internals must not be blindly aliased to
  musl's public functions. Statically initialized recursive/error-check
  mutexes are especially risky; the normal zero-initialized mutex happens to
  work in both.
  `posix_spawn_file_actions_addclosefrom_np` has the same problem: the
  `posix_spawn_file_actions_t` object is manipulated by both the shim and
  musl's `posix_spawn`.
- **`_dl_*`/`GLIBC_PRIVATE` are not a compatibility surface.** These symbols
  exist for glibc's own loader-to-libpthread/libdl handshake. A glibc-built
  `libpthread.so.0` loaded into a musl process would require matching loader
  internals and TLS layout. The practical rule is to prevent glibc companion
  DSOs from being loaded at all rather than to implement `_dl_*`.
- **`_r_debug` and thread_db.** musl does not export `_r_debug` or the
  `_thread_db_*` ABI, so gdb thread debugging of glibc binaries will not work.
  This does not affect program execution.
- **TLS and IFUNC.** musl provides `__tls_get_addr` and supports RELR
  relocations (verified in `ldso/dynlink.c`). glibc-specific TLS helpers
  (`_dl_allocate_tls`, `_dl_get_tls_static_info`) remain gaps and are only
  needed by glibc's loader/thread internals.
- **`__h_errno_location`, `__resp`, `__libc_single_threaded`.** These are
  global-state ABI, not functions. gcompat provides
  `__libc_single_threaded`; the resolver globals remain gaps. A binary that
  reads them expects glibc's resolver state, not musl's.
- **Weak references are common and benign.** `_ITM_*`, `__gmon_start__` and
  similar weak undefined symbols are tolerated by the loader when absent;
  they are included in the raw TSV but should not drive implementation.

## 9. Full gap lists

Every name below is exported by glibc but absent from both musl 1.2.6 and
gcompat 1.1.0. A number in parentheses is the count of corpus binaries
importing that name.

### stdio internals (133 symbols, 0 referenced)

```
`_IO_2_1_stderr_``_IO_2_1_stdin_`, `_IO_2_1_stdout_`, `_IO_adjust_column`, `_IO_adjust_wcolumn`,
`_IO_default_doallocate`, `_IO_default_finish`, `_IO_default_pbackfail`, `_IO_default_uflow`,
`_IO_default_xsgetn`, `_IO_default_xsputn`, `_IO_do_write`, `_IO_doallocbuf`, `_IO_enable_locks`,
`_IO_fclose`, `_IO_fdopen`, `_IO_ferror`, `_IO_fflush`, `_IO_fgetpos`, `_IO_fgetpos64`, `_IO_fgets`,
`_IO_file_attach`, `_IO_file_close`, `_IO_file_close_it`, `_IO_file_doallocate`, `_IO_file_finish`,
`_IO_file_fopen`, `_IO_file_init`, `_IO_file_jumps`, `_IO_file_open`, `_IO_file_overflow`, `_IO_file_read`,
`_IO_file_seek`, `_IO_file_seekoff`, `_IO_file_setbuf`, `_IO_file_stat`, `_IO_file_sync`,
`_IO_file_underflow`, `_IO_file_write`, `_IO_file_xsputn`, `_IO_flockfile`, `_IO_flush_all`,
`_IO_flush_all_linebuffered`, `_IO_fopen`, `_IO_fprintf`, `_IO_fputs`, `_IO_fread`, `_IO_free_backup_area`,
`_IO_free_wbackup_area`, `_IO_fsetpos`, `_IO_fsetpos64`, `_IO_ftell`, `_IO_ftrylockfile`, `_IO_funlockfile`,
`_IO_fwrite`, `_IO_getline`, `_IO_getline_info`, `_IO_gets`, `_IO_init`, `_IO_init_marker`,
`_IO_init_wmarker`, `_IO_iter_begin`, `_IO_iter_end`, `_IO_iter_file`, `_IO_iter_next`, `_IO_least_wmarker`,
`_IO_link_in`, `_IO_list_all`, `_IO_list_lock`, `_IO_list_resetlock`, `_IO_list_unlock`, `_IO_marker_delta`,
`_IO_marker_difference`, `_IO_padn`, `_IO_peekc_locked`, `_IO_popen`, `_IO_printf`, `_IO_proc_close`,
`_IO_proc_open`, `_IO_remove_marker`, `_IO_seekmark`, `_IO_seekoff`, `_IO_seekpos`, `_IO_seekwmark`,
`_IO_setb`, `_IO_setbuffer`, `_IO_setvbuf`, `_IO_sgetn`, `_IO_sprintf`, `_IO_sputbackc`, `_IO_sputbackwc`,
`_IO_sscanf`, `_IO_str_init_readonly`, `_IO_str_init_static`, `_IO_str_overflow`, `_IO_str_pbackfail`,
`_IO_str_seekoff`, `_IO_str_underflow`, `_IO_sungetc`, `_IO_sungetwc`, `_IO_switch_to_get_mode`,
`_IO_switch_to_main_wget_area`, `_IO_switch_to_wbackup_area`, `_IO_switch_to_wget_mode`, `_IO_un_link`,
`_IO_ungetc`, `_IO_unsave_markers`, `_IO_unsave_wmarkers`, `_IO_vfprintf`, `_IO_vfscanf`, `_IO_vsprintf`,
`_IO_wdefault_doallocate`, `_IO_wdefault_finish`, `_IO_wdefault_pbackfail`, `_IO_wdefault_uflow`,
`_IO_wdefault_xsgetn`, `_IO_wdefault_xsputn`, `_IO_wdo_write`, `_IO_wdoallocbuf`, `_IO_wfile_jumps`,
`_IO_wfile_overflow`, `_IO_wfile_seekoff`, `_IO_wfile_sync`, `_IO_wfile_underflow`, `_IO_wfile_xsputn`,
`_IO_wmarker_delta`, `_IO_wsetb`, `__asprintf`, `__fseeko64`, `__ftello64`, `__printf_fp`, `__underflow`,
`__vsnprintf`
```

### fortify/chk (37 symbols, 2 referenced)

```
`__openat_2`(2)`__fread_unlocked_chk`(1), `__fgetws_chk`, `__fgetws_unlocked_chk`, `__fortify_fail`,
`__getdomainname_chk`, `__gets_chk`, `__getwd_chk`, `__mbsnrtowcs_chk`, `__mbsrtowcs_chk`, `__mbstowcs_chk`,
`__obstack_printf_chk`, `__obstack_vprintf_chk`, `__ppoll_chk`, `__ptsname_r_chk`, `__readlinkat_chk`,
`__strlcat_chk`, `__strlcpy_chk`, `__vdprintf_chk`, `__vwprintf_chk`, `__wcpcpy_chk`, `__wcpncpy_chk`,
`__wcrtomb_chk`, `__wcscat_chk`, `__wcslcat_chk`, `__wcslcpy_chk`, `__wcsncat_chk`, `__wcsncpy_chk`,
`__wcsnrtombs_chk`, `__wcsrtombs_chk`, `__wcstombs_chk`, `__wctomb_chk`, `__wmemcpy_chk`, `__wmemmove_chk`,
`__wmempcpy_chk`, `__wmemset_chk`, `__wprintf_chk`
```

### malloc (26 symbols, 3 referenced)

```
`_obstack_begin`(13)`_obstack_newchunk`(13), `obstack_free`(13), `__after_morecore_hook`,
`__default_morecore`, `__free_hook`, `__malloc_hook`, `__malloc_initialize_hook`, `__memalign_hook`,
`__morecore`, `__realloc_hook`, `_obstack_allocated_p`, `_obstack_begin_1`, `_obstack_free`,
`_obstack_memory_used`, `malloc_info`, `malloc_stats`, `mallopt`, `mcheck`, `mcheck_check_all`,
`mcheck_pedantic`, `obstack_alloc_failed_handler`, `obstack_exit_failure`, `obstack_printf`,
`obstack_vprintf`, `pvalloc`
```

### resolver/NSS (172 symbols, 0 referenced)

```
`__dn_comp``__dn_expand`, `__dn_skipname`, `__h_errno`, `__libc_res_dnok`, `__libc_res_hnok`,
`__libc_res_nameinquery`, `__libc_res_queriesmatch`, `__ns_name_compress`, `__ns_name_ntop`,
`__ns_name_pack`, `__ns_name_pton`, `__ns_name_skip`, `__ns_name_uncompress`, `__ns_name_unpack`,
`__nss_configure_lookup`, `__nss_database_get`, `__nss_database_lookup`, `__nss_disable_nscd`,
`__nss_files_data_endent`, `__nss_files_data_open`, `__nss_files_data_put`, `__nss_files_data_setent`,
`__nss_files_fopen`, `__nss_group_lookup`, `__nss_group_lookup2`, `__nss_hash`, `__nss_hostname_digits_dots`,
`__nss_hosts_lookup`, `__nss_hosts_lookup2`, `__nss_lookup`, `__nss_lookup_function`, `__nss_next`,
`__nss_next2`, `__nss_parse_line_result`, `__nss_passwd_lookup`, `__nss_passwd_lookup2`, `__nss_readline`,
`__nss_services_lookup2`, `__res_context_hostalias`, `__res_context_mkquery`, `__res_context_query`,
`__res_context_search`, `__res_context_send`, `__res_dnok`, `__res_get_nsaddr`, `__res_hnok`, `__res_iclose`,
`__res_init`, `__res_mailok`, `__res_mkquery`, `__res_nmkquery`, `__res_nopt`, `__res_nquery`,
`__res_nquerydomain`, `__res_nsearch`, `__res_nsend`, `__res_ownok`, `__res_query`, `__res_querydomain`,
`__res_randomid`, `__res_send`, `__resolv_context_get`, `__resolv_context_get_override`,
`__resolv_context_get_preinit`, `__resolv_context_put`, `__resp`, `_nss_dns_getcanonname_r`,
`_nss_dns_gethostbyaddr2_r`, `_nss_dns_gethostbyaddr_r`, `_nss_dns_gethostbyname2_r`,
`_nss_dns_gethostbyname3_r`, `_nss_dns_gethostbyname4_r`, `_nss_dns_gethostbyname_r`,
`_nss_dns_getnetbyaddr_r`, `_nss_dns_getnetbyname_r`, `_nss_files_endaliasent`, `_nss_files_endetherent`,
`_nss_files_endgrent`, `_nss_files_endhostent`, `_nss_files_endnetent`, `_nss_files_endnetgrent`,
`_nss_files_endprotoent`, `_nss_files_endpwent`, `_nss_files_endrpcent`, `_nss_files_endservent`,
`_nss_files_endsgent`, `_nss_files_endspent`, `_nss_files_getaliasbyname_r`, `_nss_files_getaliasent_r`,
`_nss_files_getetherent_r`, `_nss_files_getgrent_r`, `_nss_files_getgrgid_r`, `_nss_files_getgrnam_r`,
`_nss_files_gethostbyaddr_r`, `_nss_files_gethostbyname2_r`, `_nss_files_gethostbyname3_r`,
`_nss_files_gethostbyname4_r`, `_nss_files_gethostbyname_r`, `_nss_files_gethostent_r`,
`_nss_files_gethostton_r`, `_nss_files_getnetbyaddr_r`, `_nss_files_getnetbyname_r`,
`_nss_files_getnetent_r`, `_nss_files_getnetgrent_r`, `_nss_files_getntohost_r`,
`_nss_files_getprotobyname_r`, `_nss_files_getprotobynumber_r`, `_nss_files_getprotoent_r`,
`_nss_files_getpwent_r`, `_nss_files_getpwnam_r`, `_nss_files_getpwuid_r`, `_nss_files_getrpcbyname_r`,
`_nss_files_getrpcbynumber_r`, `_nss_files_getrpcent_r`, `_nss_files_getservbyname_r`,
`_nss_files_getservbyport_r`, `_nss_files_getservent_r`, `_nss_files_getsgent_r`, `_nss_files_getsgnam_r`,
`_nss_files_getspent_r`, `_nss_files_getspnam_r`, `_nss_files_init`, `_nss_files_initgroups_dyn`,
`_nss_files_parse_etherent`, `_nss_files_parse_grent`, `_nss_files_parse_netent`,
`_nss_files_parse_protoent`, `_nss_files_parse_pwent`, `_nss_files_parse_rpcent`, `_nss_files_parse_servent`,
`_nss_files_parse_sgent`, `_nss_files_parse_spent`, `_nss_files_setaliasent`, `_nss_files_setetherent`,
`_nss_files_setgrent`, `_nss_files_sethostent`, `_nss_files_setnetent`, `_nss_files_setnetgrent`,
`_nss_files_setprotoent`, `_nss_files_setpwent`, `_nss_files_setrpcent`, `_nss_files_setservent`,
`_nss_files_setsgent`, `_nss_files_setspent`, `_nss_netgroup_parseline`, `_res`, `gai_cancel`, `gai_error`,
`gai_suspend`, `getaddrinfo_a`, `getnetbyaddr_r`, `getnetbyname_r`, `iruserok`, `iruserok_af`,
`ns_name_compress`, `ns_name_ntop`, `ns_name_pack`, `ns_name_pton`, `ns_name_skip`, `ns_name_unpack`,
`res_dnok`, `res_hnok`, `res_mailok`, `res_nmkquery`, `res_nquery`, `res_nquerydomain`, `res_nsearch`,
`res_nsend`, `res_ownok`, `ruserok`, `ruserok_af`
```

### pthreads (56 symbols, 1 referenced)

```
`sem_clockwait`(2)`__nptl_create_event`, `__nptl_death_event`, `__nptl_initial_report_events`,
`__nptl_last_event`, `__nptl_nthreads`, `__nptl_rtld_global`, `__nptl_threads_events`, `__nptl_version`,
`__pthread_cleanup_routine`, `__pthread_get_minstack`, `__pthread_getspecific`, `__pthread_key_create`,
`__pthread_keys`, `__pthread_mutex_destroy`, `__pthread_mutex_init`, `__pthread_mutex_lock`,
`__pthread_mutex_trylock`, `__pthread_mutex_unlock`, `__pthread_mutexattr_destroy`,
`__pthread_mutexattr_init`, `__pthread_mutexattr_settype`, `__pthread_once`,
`__pthread_register_cancel_defer`, `__pthread_rwlock_destroy`, `__pthread_rwlock_init`,
`__pthread_rwlock_rdlock`, `__pthread_rwlock_tryrdlock`, `__pthread_rwlock_trywrlock`,
`__pthread_rwlock_unlock`, `__pthread_rwlock_wrlock`, `__pthread_setspecific`,
`__pthread_unregister_cancel_restore`, `__pthread_unwind_next`, `_pthread_cleanup_pop_restore`,
`_pthread_cleanup_push_defer`, `pthread_attr_getaffinity_np`, `pthread_attr_getsigmask_np`,
`pthread_attr_getstackaddr`, `pthread_attr_setaffinity_np`, `pthread_attr_setsigmask_np`,
`pthread_attr_setstackaddr`, `pthread_clockjoin_np`, `pthread_cond_clockwait`,
`pthread_kill_other_threads_np`, `pthread_mutex_clocklock`, `pthread_mutex_consistent_np`,
`pthread_mutexattr_getprioceiling`, `pthread_mutexattr_getrobust_np`, `pthread_mutexattr_setprioceiling`,
`pthread_mutexattr_setrobust_np`, `pthread_rwlock_clockrdlock`, `pthread_rwlock_clockwrlock`,
`pthread_rwlockattr_getkind_np`, `pthread_rwlockattr_setkind_np`, `pthread_sigqueue`
```

### ld.so internals (24 symbols, 0 referenced)

```
`__libc_dlerror_result``__libc_enable_secure`, `_dl_allocate_tls`, `_dl_allocate_tls_init`, `_dl_argv`,
`_dl_audit_preinit`, `_dl_audit_symbind_alt`, `_dl_catch_exception`, `_dl_deallocate_tls`,
`_dl_exception_create`, `_dl_exception_create_format`, `_dl_exception_free`, `_dl_fatal_printf`,
`_dl_find_dso_for_object`, `_dl_find_object`, `_dl_get_tls_static_info`, `_dl_mcount`, `_dl_mcount_wrapper`,
`_dl_mcount_wrapper_check`, `_dl_rtld_di_serinfo`, `_dl_signal_error`, `_dl_signal_exception`,
`_dl_x86_get_cpu_features`, `_r_debug`
```

### ctype (9 symbols, 0 referenced)

```
`__ctype32_b``__ctype32_tolower`, `__ctype32_toupper`, `__ctype_init`, `__ctype_tolower`, `__ctype_toupper`,
`__isctype`, `_tolower`, `_toupper`
```

### regex (12 symbols, 4 referenced)

```
`re_compile_pattern`(5)`re_search`(4), `re_match`(2), `re_compile_fastmap`(1), `re_comp`, `re_exec`,
`re_match_2`, `re_max_failures`, `re_search_2`, `re_set_registers`, `re_set_syntax`, `re_syntax_options`
```

### locale (23 symbols, 0 referenced)

```
`__dcgettext``__dgettext`, `__mbrtowc`, `__strfmon_l`, `__wcscasecmp_l`, `__wcsncasecmp_l`,
`__wcstod_internal`, `__wcstod_l`, `__wcstof128_internal`, `__wcstof_internal`, `__wcstof_l`, `__wcstol_l`,
`__wcstold_internal`, `__wcstold_l`, `__wcstoll_internal`, `__wcstoll_l`, `__wcstoul_internal`,
`__wcstoul_l`, `__wcstoull_internal`, `__wcstoull_l`, `_nl_default_dirname`, `_nl_domain_bindings`,
`_nl_msg_cat_cntr`
```

### iconv (7 symbols, 0 referenced)

```
`__gconv_create_spec``__gconv_destroy_spec`, `__gconv_get_alias_db`, `__gconv_get_cache`,
`__gconv_get_modules_db`, `__gconv_open`, `__gconv_transliterate`
```

### LFS *64 aliases (72 symbols, 28 referenced)

```
`fcntl64`(15)`fopen64`(15), `fstat64`(15), `ftruncate64`(15), `getrlimit64`(15), `lseek64`(15),
`lstat64`(15), `mmap64`(15), `open64`(15), `pread64`(15), `readdir64`(15), `stat64`(15), `mkstemp64`(13),
`ftello64`(4), `statvfs64`(4), `freopen64`(3), `fstatat64`(2), `fstatvfs64`(2), `lockf64`(2), `openat64`(2),
`posix_fadvise64`(2), `posix_fallocate64`(2), `preadv64v2`(2), `pwrite64`(2), `pwritev64v2`(2),
`sendfile64`(2), `setrlimit64`(2), `truncate64`(2), `__fstat64`, `__fxstat64`, `__fxstatat64`,
`__libc_fcntl64`, `__lxstat64`, `__open64`, `__pread64`, `__pwrite64`, `__xstat64`, `aio_cancel64`,
`aio_error64`, `aio_fsync64`, `aio_read64`, `aio_return64`, `aio_suspend64`, `aio_write64`, `alphasort64`,
`creat64`, `fallocate64`, `fgetpos64`, `fseeko64`, `fsetpos64`, `fstatfs64`, `ftw64`, `getdents64`,
`getdirentries64`, `glob64`, `globfree64`, `lio_listio64`, `mkostemp64`, `mkostemps64`, `mkstemps64`,
`nftw64`, `preadv64`, `prlimit64`, `pwritev64`, `scandir64`, `scandirat64`, `statfs64`, `strfromf64`,
`strtof64`, `tmpfile64`, `versionsort64`, `wcstof64`
```

### C23 additions (102 symbols, 7 referenced)

```
`__isoc23_strtoumax`(44)`__isoc23_strtol`(33), `__isoc23_strtoimax`(29), `__isoc23_strtoul`(22),
`__isoc23_sscanf`(20), `__isoc23_fscanf`(2), `__isoc23_wcstol`(2), `__isoc23_fwscanf`, `__isoc23_scanf`,
`__isoc23_strtol_l`, `__isoc23_strtoll`, `__isoc23_strtoll_l`, `__isoc23_strtoul_l`, `__isoc23_strtoull`,
`__isoc23_strtoull_l`, `__isoc23_swscanf`, `__isoc23_vfscanf`, `__isoc23_vfwscanf`, `__isoc23_vscanf`,
`__isoc23_vsscanf`, `__isoc23_vswscanf`, `__isoc23_vwscanf`, `__isoc23_wcstoimax`, `__isoc23_wcstol_l`,
`__isoc23_wcstoll`, `__isoc23_wcstoll_l`, `__isoc23_wcstoul`, `__isoc23_wcstoul_l`, `__isoc23_wcstoull`,
`__isoc23_wcstoull_l`, `__isoc23_wcstoumax`, `__isoc23_wscanf`, `stdc_bit_ceil_uc`, `stdc_bit_ceil_ui`,
`stdc_bit_ceil_ul`, `stdc_bit_ceil_ull`, `stdc_bit_ceil_us`, `stdc_bit_floor_uc`, `stdc_bit_floor_ui`,
`stdc_bit_floor_ul`, `stdc_bit_floor_ull`, `stdc_bit_floor_us`, `stdc_bit_width_uc`, `stdc_bit_width_ui`,
`stdc_bit_width_ul`, `stdc_bit_width_ull`, `stdc_bit_width_us`, `stdc_count_ones_uc`, `stdc_count_ones_ui`,
`stdc_count_ones_ul`, `stdc_count_ones_ull`, `stdc_count_ones_us`, `stdc_count_zeros_uc`,
`stdc_count_zeros_ui`, `stdc_count_zeros_ul`, `stdc_count_zeros_ull`, `stdc_count_zeros_us`,
`stdc_first_leading_one_uc`, `stdc_first_leading_one_ui`, `stdc_first_leading_one_ul`,
`stdc_first_leading_one_ull`, `stdc_first_leading_one_us`, `stdc_first_leading_zero_uc`,
`stdc_first_leading_zero_ui`, `stdc_first_leading_zero_ul`, `stdc_first_leading_zero_ull`,
`stdc_first_leading_zero_us`, `stdc_first_trailing_one_uc`, `stdc_first_trailing_one_ui`,
`stdc_first_trailing_one_ul`, `stdc_first_trailing_one_ull`, `stdc_first_trailing_one_us`,
`stdc_first_trailing_zero_uc`, `stdc_first_trailing_zero_ui`, `stdc_first_trailing_zero_ul`,
`stdc_first_trailing_zero_ull`, `stdc_first_trailing_zero_us`, `stdc_has_single_bit_uc`,
`stdc_has_single_bit_ui`, `stdc_has_single_bit_ul`, `stdc_has_single_bit_ull`, `stdc_has_single_bit_us`,
`stdc_leading_ones_uc`, `stdc_leading_ones_ui`, `stdc_leading_ones_ul`, `stdc_leading_ones_ull`,
`stdc_leading_ones_us`, `stdc_leading_zeros_uc`, `stdc_leading_zeros_ui`, `stdc_leading_zeros_ul`,
`stdc_leading_zeros_ull`, `stdc_leading_zeros_us`, `stdc_trailing_ones_uc`, `stdc_trailing_ones_ui`,
`stdc_trailing_ones_ul`, `stdc_trailing_ones_ull`, `stdc_trailing_ones_us`, `stdc_trailing_zeros_uc`,
`stdc_trailing_zeros_ui`, `stdc_trailing_zeros_ul`, `stdc_trailing_zeros_ull`, `stdc_trailing_zeros_us`
```

### RPC/XDR (126 symbols, 0 referenced)

```
`__libc_rpc_getport``__rpc_thread_createerr`, `__rpc_thread_svc_fdset`, `__rpc_thread_svc_max_pollfd`,
`__rpc_thread_svc_pollfd`, `authdes_create`, `authdes_getucred`, `authdes_pk_create`, `clnt_broadcast`,
`clnt_create`, `clnt_pcreateerror`, `clnt_perrno`, `clnt_perror`, `clnt_spcreateerror`, `clnt_sperrno`,
`clnt_sperror`, `getpublickey`, `getsecretkey`, `key_decryptsession`, `key_decryptsession_pk`,
`key_encryptsession`, `key_encryptsession_pk`, `key_gendes`, `key_get_conv`, `key_secretkey_is_set`,
`key_setnet`, `key_setsecret`, `ntp_adjtime`, `ntp_gettime`, `ntp_gettimex`, `pmap_getmaps`, `pmap_getport`,
`pmap_rmtcall`, `pmap_set`, `pmap_unset`, `registerrpc`, `svc_exit`, `svc_fdset`, `svc_getreq`,
`svc_getreq_common`, `svc_getreq_poll`, `svc_getreqset`, `svc_max_pollfd`, `svc_pollfd`, `svc_register`,
`svc_run`, `svc_sendreply`, `svc_unregister`, `svcauthdes_stats`, `svcerr_auth`, `svcerr_decode`,
`svcerr_noproc`, `svcerr_noprog`, `svcerr_progvers`, `svcerr_systemerr`, `svcerr_weakauth`,
`svcudp_bufcreate`, `svcudp_create`, `svcudp_enablecache`, `xdecrypt`, `xdr_accepted_reply`, `xdr_array`,
`xdr_authdes_cred`, `xdr_authdes_verf`, `xdr_authunix_parms`, `xdr_bool`, `xdr_bytes`, `xdr_callhdr`,
`xdr_callmsg`, `xdr_char`, `xdr_cryptkeyarg`, `xdr_cryptkeyarg2`, `xdr_cryptkeyres`, `xdr_des_block`,
`xdr_double`, `xdr_enum`, `xdr_float`, `xdr_free`, `xdr_getcredres`, `xdr_hyper`, `xdr_int`, `xdr_int16_t`,
`xdr_int32_t`, `xdr_int64_t`, `xdr_int8_t`, `xdr_key_netstarg`, `xdr_key_netstres`, `xdr_keybuf`,
`xdr_keystatus`, `xdr_long`, `xdr_longlong_t`, `xdr_netnamestr`, `xdr_netobj`, `xdr_opaque`,
`xdr_opaque_auth`, `xdr_pmap`, `xdr_pmaplist`, `xdr_pointer`, `xdr_quad_t`, `xdr_reference`,
`xdr_rejected_reply`, `xdr_replymsg`, `xdr_rmtcall_args`, `xdr_rmtcallres`, `xdr_short`, `xdr_sizeof`,
`xdr_string`, `xdr_u_char`, `xdr_u_hyper`, `xdr_u_int`, `xdr_u_long`, `xdr_u_longlong_t`, `xdr_u_quad_t`,
`xdr_u_short`, `xdr_uint16_t`, `xdr_uint32_t`, `xdr_uint64_t`, `xdr_uint8_t`, `xdr_union`, `xdr_unixcred`,
`xdr_vector`, `xdr_void`, `xdr_wrapstring`, `xencrypt`, `xprt_register`, `xprt_unregister`
```

### thread_db (50 symbols, 0 referenced)

```
`_thread_db___nptl_last_event``_thread_db___nptl_nthreads`, `_thread_db___nptl_rtld_global`,
`_thread_db___pthread_keys`, `_thread_db_const_thread_area`, `_thread_db_dtv_dtv`,
`_thread_db_dtv_slotinfo_gen`, `_thread_db_dtv_slotinfo_list_len`, `_thread_db_dtv_slotinfo_list_next`,
`_thread_db_dtv_slotinfo_list_slotinfo`, `_thread_db_dtv_slotinfo_map`, `_thread_db_dtv_t_counter`,
`_thread_db_dtv_t_pointer_val`, `_thread_db_link_map_l_tls_modid`, `_thread_db_link_map_l_tls_offset`,
`_thread_db_list_t_next`, `_thread_db_list_t_prev`, `_thread_db_pthread_cancelhandling`,
`_thread_db_pthread_dtvp`, `_thread_db_pthread_eventbuf`, `_thread_db_pthread_eventbuf_eventmask`,
`_thread_db_pthread_eventbuf_eventmask_event_bits`, `_thread_db_pthread_key_data_data`,
`_thread_db_pthread_key_data_level2_data`, `_thread_db_pthread_key_data_seq`,
`_thread_db_pthread_key_struct_destr`, `_thread_db_pthread_key_struct_seq`, `_thread_db_pthread_list`,
`_thread_db_pthread_nextevent`, `_thread_db_pthread_report_events`,
`_thread_db_pthread_schedparam_sched_priority`, `_thread_db_pthread_schedpolicy`,
`_thread_db_pthread_specific`, `_thread_db_pthread_start_routine`, `_thread_db_pthread_tid`,
`_thread_db_rtld_global__dl_stack_used`, `_thread_db_rtld_global__dl_stack_user`,
`_thread_db_rtld_global__dl_tls_dtv_slotinfo_list`, `_thread_db_sizeof_dtv_slotinfo`,
`_thread_db_sizeof_dtv_slotinfo_list`, `_thread_db_sizeof_list_t`, `_thread_db_sizeof_pthread`,
`_thread_db_sizeof_pthread_key_data`, `_thread_db_sizeof_pthread_key_data_level2`,
`_thread_db_sizeof_pthread_key_struct`, `_thread_db_sizeof_td_eventbuf_t`,
`_thread_db_sizeof_td_thr_events_t`, `_thread_db_td_eventbuf_t_eventdata`,
`_thread_db_td_eventbuf_t_eventnum`, `_thread_db_td_thr_events_t_event_bits`
```

### misc (558 symbols, 7 referenced)

```
`canonicalize_file_name`(6)`rpmatch`(5), `close_range`(2), `closefrom`(2),
`posix_spawn_file_actions_addclosefrom_np`(2), `strerrorname_np`(2), `arc4random`(1), `Name`, `Name`,
`__abort_msg`, `__adjtimex`, `__arch_prctl`, `__argz_count`, `__argz_next`, `__argz_stringify`, `__assert`,
`__assert_perror_fail`, `__backtrace`, `__backtrace_symbols`, `__backtrace_symbols_fd`, `__bsd_getpgrp`,
`__bzero`, `__call_tls_dtors`, `__check_rhosts_file`, `__clock_gettime`, `__clone`, `__close_nocancel`,
`__connect`, `__copy_grp`, `__curbrk`, `__cyg_profile_func_enter`, `__cyg_profile_func_exit`, `__dup2`,
`__endmntent`, `__fcntl`, `__fentry__`, `__ffs`, `__file_change_detection_for_fp`,
`__file_change_detection_for_path`, `__file_change_detection_for_stat`, `__file_is_unchanged`, `__fork`,
`__fpu_control`, `__getmntent_r`, `__getpid`, `__getrlimit`, `__gettimeofday`, `__gmtime_r`,
`__idna_from_dns_encoding`, `__idna_to_dns_encoding`, `__inet6_scopeid_pton`, `__inet_aton_exact`,
`__inet_pton_length`, `__internal_endnetgrent`, `__internal_getnetgrent_r`, `__internal_setnetgrent`,
`__isascii_l`, `__isnanf128`, `__iswctype`, `__ivaliduser`, `__key_decryptsession_pk_LOCAL`,
`__key_encryptsession_pk_LOCAL`, `__key_gendes_LOCAL`, `__libc_alloc_buffer_alloc_array`,
`__libc_alloc_buffer_allocate`, `__libc_alloc_buffer_copy_bytes`, `__libc_alloc_buffer_copy_string`,
`__libc_alloc_buffer_create_failure`, `__libc_alloca_cutoff`, `__libc_allocate_once_slow`,
`__libc_allocate_rtsig`, `__libc_clntudp_bufcreate`, `__libc_dn_expand`, `__libc_dn_skipname`,
`__libc_dynarray_at_failure`, `__libc_dynarray_emplace_enlarge`, `__libc_dynarray_finalize`,
`__libc_dynarray_resize`, `__libc_dynarray_resize_clear`, `__libc_early_init`, `__libc_fatal`, `__libc_fork`,
`__libc_freeres`, `__libc_ifunc_impl_list`, `__libc_init_first`, `__libc_mallinfo`, `__libc_mallopt`,
`__libc_msgrcv`, `__libc_msgsnd`, `__libc_ns_makecanon`, `__libc_ns_samename`, `__libc_pread`,
`__libc_pvalloc`, `__libc_pwrite`, `__libc_reallocarray`, `__libc_sa_len`, `__libc_scratch_buffer_grow`,
`__libc_scratch_buffer_grow_preserve`, `__libc_scratch_buffer_set_array_size`, `__libc_secure_getenv`,
`__libc_sigaction`, `__libc_system`, `__libc_unwind_link_get`, `__libc_valloc`, `__lll_lock_wait_private`,
`__lll_lock_wake_private`, `__lseek`, `__madvise`, `__memcmpeq`, `__mempcpy_small`, `__merge_grp`,
`__mktemp`, `__mmap`, `__monstartup`, `__mprotect`, `__mq_open_2`, `__munmap`, `__nanosleep`,
`__netlink_assert_response`, `__open`, `__open64_nocancel`, `__open_catalog`, `__open_nocancel`,
`__openat64_2`, `__pipe`, `__poll`, `__pread64_nocancel`, `__profile_frequency`, `__rcmd_errstr`, `__read`,
`__read_nocancel`, `__recv`, `__rseq_flags`, `__rseq_offset`, `__rseq_size`, `__rtld_version_placeholder`,
`__sched_get_priority_max`, `__sched_get_priority_min`, `__sched_getparam`, `__sched_getscheduler`,
`__sched_setscheduler`, `__sched_yield`, `__select`, `__send`, `__sendmmsg`, `__setmntent`, `__setpgid`,
`__shm_get_name`, `__sigaction`, `__sigaddset`, `__sigdelset`, `__sigismember`, `__sigpause`, `__sigsuspend`,
`__sigtimedwait`, `__socket`, `__statfs`, `__stpcpy`, `__stpcpy_small`, `__stpncpy`, `__strcasecmp`,
`__strcasestr`, `__strcpy_small`, `__strcspn_c1`, `__strcspn_c3`, `__strerror_r`, `__strpbrk_c2`,
`__strpbrk_c3`, `__strsep_1c`, `__strsep_2c`, `__strsep_3c`, `__strspn_c1`, `__strspn_c2`, `__strspn_c3`,
`__strtod_nan`, `__strtof128_internal`, `__strtof128_nan`, `__strtof_nan`, `__strtok_r_1c`, `__strtol_l`,
`__strtold_nan`, `__strtoll_l`, `__strtoul_l`, `__strtoull_l`, `__strverscmp`, `__sysctl`, `__tdelete`,
`__tfind`, `__toascii_l`, `__towctrans`, `__tsearch`, `__tunable_get_val`, `__tunable_is_initialized`,
`__twalk`, `__twalk_r`, `__vfork`, `__vfscanf`, `__vsscanf`, `__wait`, `__waitpid`, `__woverflow`, `__write`,
`__write_nocancel`, `__wuflow`, `__wunderflow`, `__x86_get_cpuid_feature_leaf`, `_authenticate`,
`_itoa_lower_digits`, `_libc_intl_domainname`, `_mcleanup`, `_mcount`, `_null_auth`, `_obstack`,
`_res_hconf`, `_rpc_dtablesize`, `_rtld_global`, `_rtld_global_ro`, `_seterr_reply`, `_sys_errlist`,
`_sys_nerr`, `_sys_siglist`, `addseverity`, `advance`, `aio_init`, `arc4random_buf`, `arc4random_uniform`,
`argp_err_exit_status`, `argp_error`, `argp_failure`, `argp_help`, `argp_parse`, `argp_program_bug_address`,
`argp_program_version`, `argp_program_version_hook`, `argp_state_help`, `argp_usage`, `argz_add`,
`argz_add_sep`, `argz_append`, `argz_count`, `argz_create`, `argz_create_sep`, `argz_delete`, `argz_extract`,
`argz_insert`, `argz_next`, `argz_replace`, `argz_stringify`, `authnone_create`, `authunix_create`,
`authunix_create_default`, `bdflush`, `bindresvport`, `c8rtomb`, `callrpc`, `cbc_crypt`, `cfree`, `chflags`,
`clntraw_create`, `clnttcp_create`, `clntudp_bufcreate`, `clntudp_create`, `clntunix_create`,
`create_module`, `des_setparity`, `dladdr1`, `drand48_r`, `dysize`, `ecb_crypt`, `ecvt_r`, `endaliasent`,
`endfsent`, `endnetgrent`, `endrpcent`, `endsgent`, `endttyent`, `envz_add`, `envz_entry`, `envz_get`,
`envz_merge`, `envz_remove`, `envz_strip`, `epoll_pwait2`, `erand48_r`, `errno`, `error_at_line`,
`error_message_count`, `error_one_per_line`, `error_print_progname`, `execveat`, `fattach`, `fchflags`,
`fcloseall`, `fcvt_r`, `fdetach`, `fgetsgent`, `fgetsgent_r`, `fgetspent_r`, `fsconfig`, `fsmount`, `fsopen`,
`fspick`, `fts64_children`, `fts64_close`, `fts64_open`, `fts64_read`, `fts64_set`, `fts_children`,
`fts_close`, `fts_open`, `fts_read`, `fts_set`, `get_kernel_syms`, `get_myaddress`, `getaliasbyname`,
`getaliasbyname_r`, `getaliasent`, `getaliasent_r`, `getcpu`, `getdate_r`, `getdirentries`, `getfsent`,
`getfsfile`, `getfsspec`, `gethostent_r`, `getipv4sourcefilter`, `getmsg`, `getnetent_r`, `getnetgrent`,
`getnetgrent_r`, `getnetname`, `getpmsg`, `getpt`, `getpw`, `getrpcbyname`, `getrpcbyname_r`,
`getrpcbynumber`, `getrpcbynumber_r`, `getrpcent`, `getrpcent_r`, `getrpcport`, `getsgent`, `getsgent_r`,
`getsgnam`, `getsgnam_r`, `getsourcefilter`, `getspent_r`, `getttyent`, `getttynam`, `getutid_r`,
`getutline_r`, `getutmp`, `getutmpx`, `getwd`, `glob_pattern_p`, `gsignal`, `gtty`, `h_errlist`, `h_nerr`,
`host2netname`, `inet6_opt_append`, `inet6_opt_find`, `inet6_opt_finish`, `inet6_opt_get_val`,
`inet6_opt_init`, `inet6_opt_next`, `inet6_opt_set_val`, `inet6_option_alloc`, `inet6_option_append`,
`inet6_option_find`, `inet6_option_init`, `inet6_option_next`, `inet6_option_space`, `inet6_rth_add`,
`inet6_rth_getaddr`, `inet6_rth_init`, `inet6_rth_reverse`, `inet6_rth_segments`, `inet6_rth_space`,
`inet_nsap_addr`, `inet_nsap_ntoa`, `innetgr`, `isctype`, `isfdtype`, `jrand48_r`, `lcong48_r`, `llseek`,
`loc1`, `loc2`, `locs`, `login`, `logout`, `logwtmp`, `lrand48_r`, `makecontext`, `mallinfo2`, `mallwatch`,
`mbrtoc8`, `mcount`, `modify_ldt`, `moncontrol`, `monstartup`, `mount_setattr`, `move_mount`, `mprobe`,
`mrand48_r`, `netname2host`, `netname2user`, `nfsservctl`, `nrand48_r`, `on_exit`, `open_tree`,
`parse_printf_format`, `passwd2des`, `pidfd_getfd`, `pidfd_getpid`, `pidfd_open`, `pidfd_send_signal`,
`pidfd_spawn`, `pidfd_spawnp`, `pkey_alloc`, `pkey_free`, `pkey_get`, `pkey_mprotect`, `pkey_set`,
`posix_spawn_file_actions_addtcsetpgrp_np`, `posix_spawnattr_getcgroup_np`, `posix_spawnattr_setcgroup_np`,
`printf_size`, `printf_size_info`, `process_madvise`, `process_mrelease`, `profil`, `putmsg`, `putpmsg`,
`putsgent`, `qecvt`, `qecvt_r`, `qfcvt`, `qfcvt_r`, `qgcvt`, `query_module`, `rcmd`, `rcmd_af`,
`readdir64_r`, `register_printf_function`, `register_printf_modifier`, `register_printf_specifier`,
`register_printf_type`, `revoke`, `rexec`, `rexec_af`, `rexecoptions`, `rpc_createerr`, `rresvport`,
`rresvport_af`, `rtime`, `ruserpass`, `scandirat`, `sched_getattr`, `sched_setattr`, `seed48_r`,
`setaliasent`, `setcontext`, `setfsent`, `sethostid`, `setipv4sourcefilter`, `setlogin`, `setnetgrent`,
`setrpcent`, `setsgent`, `setsourcefilter`, `setttyent`, `sgetsgent`, `sgetsgent_r`, `sgetspent`,
`sgetspent_r`, `sigabbrev_np`, `sigblock`, `sigdescr_np`, `siggetmask`, `sigreturn`, `sigsetmask`,
`sigstack`, `sigvec`, `sprofil`, `srand48_r`, `ssignal`, `sstk`, `step`, `strerrordesc_np`, `strfromd`,
`strfromf`, `strfromf128`, `strfromf32`, `strfromf32x`, `strfromf64x`, `strfroml`, `strptime_l`, `strtof128`,
`strtof128_l`, `strtof32`, `strtof32_l`, `strtof32x`, `strtof32x_l`, `strtof64_l`, `strtof64x`,
`strtof64x_l`, `strtol_l`, `strtoul_l`, `stty`, `svcfd_create`, `svcraw_create`, `svctcp_create`,
`svcunix_create`, `svcunixfd_create`, `swapcontext`, `sys_errlist`, `sys_nerr`, `sys_sigabbrev`,
`sys_siglist`, `sysv_signal`, `tgkill`, `timelocal`, `timespec_getres`, `tr_break`, `ttyslot`, `twalk_r`,
`uselib`, `user2netname`, `ustat`, `vlimit`, `vtimes`, `wcschrnul`, `wcslcat`, `wcslcpy`, `wcstof128`,
`wcstof128_l`, `wcstof32`, `wcstof32_l`, `wcstof32x`, `wcstof32x_l`, `wcstof64_l`, `wcstof64x`,
`wcstof64x_l`, `wcstof_l`, `wcstold_l`, `wcstoll_l`, `wcstoq`, `wcstoull_l`, `wcstouq`, `wmempcpy`,
`xdrmem_create`, `xdrrec_create`, `xdrrec_endofrecord`, `xdrrec_eof`, `xdrrec_skiprecord`, `xdrstdio_create`
```

### ld-linux-x86-64.so.2 gap list (30 symbols)

All are absent from musl+gcompat; `@GLIBC_PRIVATE` marks the private loader
interface.

```
`Name`@`__libc_enable_secure`@GLIBC_PRIVATE, `__nptl_initial_report_events`@GLIBC_PRIVATE,
`__rseq_flags`@GLIBC_2.35, `__rseq_offset`@GLIBC_2.35, `__rseq_size`@GLIBC_2.35,
`__rtld_version_placeholder`@GLIBC_2.34, `__tunable_get_val`@GLIBC_PRIVATE,
`__tunable_is_initialized`@GLIBC_PRIVATE, `_dl_allocate_tls`@GLIBC_PRIVATE,
`_dl_allocate_tls_init`@GLIBC_PRIVATE, `_dl_argv`@GLIBC_PRIVATE, `_dl_audit_preinit`@GLIBC_PRIVATE,
`_dl_audit_symbind_alt`@GLIBC_PRIVATE, `_dl_catch_exception`@GLIBC_PRIVATE,
`_dl_deallocate_tls`@GLIBC_PRIVATE, `_dl_exception_create`@GLIBC_PRIVATE,
`_dl_exception_create_format`@GLIBC_PRIVATE, `_dl_exception_free`@GLIBC_PRIVATE,
`_dl_fatal_printf`@GLIBC_PRIVATE, `_dl_find_dso_for_object`@GLIBC_PRIVATE,
`_dl_get_tls_static_info`@GLIBC_PRIVATE, `_dl_mcount`@GLIBC_2.2.5, `_dl_rtld_di_serinfo`@GLIBC_PRIVATE,
`_dl_signal_error`@GLIBC_PRIVATE, `_dl_signal_exception`@GLIBC_PRIVATE,
`_dl_x86_get_cpu_features`@GLIBC_PRIVATE, `_r_debug`@GLIBC_2.2.5, `_rtld_global`@GLIBC_PRIVATE,
`_rtld_global_ro`@GLIBC_PRIVATE
```
