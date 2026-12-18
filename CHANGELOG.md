# Changelog

## 0.3.0 (2026-12-18)

- Added i386 (32-bit) support: the loader and shim build for i386 musl
  with per-architecture glibc ABI layouts, 32-bit time bridging and i386
  clone/ucontext assembly, plus a reproducible i386 toolchain bootstrap.
  x86-64 remains the default and is unchanged. Fixed i386 ucontext
  signal-mask and fpstate offsets and the makecontext trampoline.
- Added an in-memory IRELATIVE/IFUNC rewriter for dlopen'd glibc DSOs
  (G2M_IRELATIVE=0 disables it), hardened it, matched glibc's
  dlsym(RTLD_NEXT) scope and fixed ASan startup.
- Added policy-driven auto-preload to the loader for libraries that need
  initial-exec TLS, composed the loader stub with preloader-style
  start-ups, hardened /proc/self/maps parsing and fixed SSE stack
  alignment in __cpu_indicator_init.
- Extended the glibc compatibility surface: opt-in glibc constructor
  arguments (G2M_INIT_ARRAY_ARGS), a glibc-shaped robust mutex list, true
  __libc_argv and __res_search, the fenv family, i386
  strtof128/strfromf128 without tf helpers, AT_EXECFN virtualization,
  nftw/ftw with glibc FTW_* semantics and __strndup.
- Security and ABI fixes from the audit sweeps: loader, RPC, XDR, NSS,
  resolver and exec-path hardening; memory-safety, race and ABI bugs
  including integer overflows, out-of-bounds accesses, leaks,
  use-after-free, data races and fork deadlocks; corrected
  IDNA/getdate/spawn behavior, alias/regex/uchar ABI and argp semantics.
- Performance work from the audits: optimized regex, glob, argp,
  obstack, fnmatch, math, fts, mutex and dl hot paths.
- Hardened build flags and launcher scripts, fixed a locale fork race, a
  sgetspent overflow hang, pthread alias classification at -O0 and argp
  help layout, and fixed netrc/default handling, rwlock attribute layout,
  argp ARGP_PARSE_ARGV0 numbering and GLOB_MAGCHAR bookkeeping.
- Added differential and coverage test suites, hardened
  secure-execution environment reads and argz/envz length handling, and
  improved Steam and Wine: added Steam-needed glibc entry points, fixed
  the i386 `mmap` offset ABI (FreeType mapped fonts 4 GiB past EOF,
  SIGBUS in Steam's UI; added `tests/mmap_offset.c`) and virtualized
  realpath of /proc/self/exe so Wine can locate its own directory.

## 0.2.0 (2026-12-10)

- Relicensed the project from GPL-3.0-or-later to LGPL-3.0-or-later; v0.1.0
  remains GPL-3.0-or-later.
- Added the experimental Type 2 AppImage path for `--shim`, plus `--native`,
  `--lib-path`, read-only `--bind` mounts and the `--check` preflight.
- Added companion names for `libcrypt`, `libtirpc`, `libselinux`,
  `libutempter` and `libsigsegv`, and a baseline SSE `libmvec.so.1`. Some are
  partial implementations or name shims.
- Added or extended wrappers for selected stdio, pthread, locale, resolver,
  NSS, XDR/RPC, regex, glob, execinfo and C23 entry points. `_Float128` math
  uses lower precision where it converts through `long double`.
- Added a dependency checker, a corpus scanner and glibc-linked fixtures,
  along with x86-64 LP64 build guards, staged man pages and `make dist`.
- `make install` includes `glibc2musl-check`; shim AppImages keep extra
  library paths without Bubblewrap.
- Fixed the loader stub's TLS setup when it runs as an interpreter, plus
  spawn error reporting, fortify checks, and a set of errno and fd
  handling bugs found by static analysis. Bounded fnmatch and glob work on
  hostile input, and the caller-classification cache no longer collapses
  under many call sites.
- Fixed memory-safety and concurrency defects found by static analysis,
  sanitizers and fuzzing across the shim, loader and companion shims:
  integer overflows, out-of-bounds accesses, leaks, use-after-free, data
  races and fork deadlocks. Added allocation-failure, hostile-ELF and
  big-application tests, and cut strict compiler warnings from 227 to 22.
