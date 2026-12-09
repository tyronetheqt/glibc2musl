# Design notes

The [launcher](../scripts/glibc2musl-run) has two different ways to start a
program. Both are for x86-64 Linux. The ABI limits below apply to `--shim`
unless noted.

## Real glibc

The default path uses Bubblewrap to mount the runtime directory over
`/usr/lib/x86_64-linux-gnu`. It also arranges for
`/lib64/ld-linux-x86-64.so.2` to reach the matching glibc loader. If the
multiarch directory is missing, it makes the mount point in a temporary
overlay over `/usr/lib`. There is no patching of the host interpreter.

Glibc does the loading, including child ELF execs through the mounted
interpreter. The rest of the filesystem is largely the host's. In
particular, `DT_NEEDED` entries, plugins and data files can still resolve
outside the runtime. The launcher can warn about a missing direct
dependency it finds in a few host library directories. It doesn't walk the
dependency tree, model the loader's search, or supply a full Debian root.

The [setup script](../scripts/glibc2musl-setup) extracts Debian packages
and publishes the multiarch library directory only. In `--desktop` mode
it puts the extracted Vulkan manifests in the runtime. The launcher
points `VK_DRIVER_FILES` at that directory if it exists and the caller
hasn't set either Vulkan driver variable.

## Musl and the preload

The shim uses stock musl. The [stub](../src/loader/loader.c) is a static
PIE with two entry paths:
direct command-line invocation and kernel invocation as an ELF
interpreter. It execs musl's loader with an absolute or relative path to the
shim in `--preload`, plus `--library-path`. This is the plain `--shim`
path. It changes the kernel's `/proc/self/exe` to the musl loader. Some
`readlink` and `exec` calls from glibc-classified code are redirected by
[exec_path.c](../src/lib/exec_path.c); raw syscalls and other processes
still see the kernel's result.

`--shim --native` needs Bubblewrap. It points the usual GNU interpreter
path at musl and sets `LD_PRELOAD` and `LD_LIBRARY_PATH` inside Bubblewrap.
There is no stub re-exec, so the kernel still sees the program as the main
executable. The same preload environment can reach musl-native children.
For a normal executable `--bind` by itself uses Bubblewrap around the stub;
it doesn't select the native interpreter path.

For Type 2 AppImages, the real-glibc launcher asks the embedded runtime to
extract its own payload. The shim uses a static embedded runtime if it
finds the extraction option, then falls back to `unsquashfs`. Recognized
glibc `AppRun` payloads use the Bubblewrap interpreter path when available;
for scripts the automatic check only recognizes a glibc ELF named
`AppRun.wrapped`. Otherwise a glibc ELF `AppRun` uses the stub and a script
runs through its own interpreter. `--native` opts into the preload
environment even for scripts.

## Gaps with names attached

- [stdio](../src/lib/stdio_io.c) uses musl streams. `_IO_fopen` is a
  wrapper, `_IO_link_in` is a no-op, and `_IO_file_attach` returns
  `ENOTSUP`. The shim doesn't supply glibc's standard-stream objects or
  libio vtables. A wrapper can't intercept direct reads of `FILE` fields
  compiled into the caller.
- [Pthread wrappers](PTHREAD-OBJECT-MODEL.md) handle some mutex and rwlock
  layouts. Condition waits pass the mutex's backing object to musl.
  `pthread_attr_setaffinity_np` rejects nonempty sets. The 16-byte
  `__atomic_*_16` operations use locks.
- The [locale bridge](../src/lib/locale_compat.c) fills selected
  glibc-shaped ctype pointers. [Numeric conversions](../src/lib/locale_ext.c)
  such as `strtol_l` ignore their locale argument.
  [iconvctl](../src/lib/iconv_compat.c) reports `ENOTSUP` for every GNU
  libiconv control (transliteration, discard, surfaces, hooks, fallbacks)
  because musl's opaque descriptor exposes no state to query or change;
  unknown requests report `EINVAL`. The `__gconv_*` database getters
  return `NULL`; loading glibc gconv modules isn't supported.
- [NSS internals](../src/lib/nss_internal.c) parse part of
  `/etc/nsswitch.conf` for shim-owned `files` and `dns` backends. They
  don't make musl use glibc's pluggable NSS or nscd.
  [Resolver wrappers](../src/lib/resolv.c) such as `res_nquery` and
  `res_nsend` use musl without the caller's `res_state`, while packet
  construction (`res_nmkquery`) honors its flags and ID; `res_ninit`
  provides defaults but no nameservers.
- [Loader wrappers](../src/lib/misc.c) ignore the version in `dlvsym`.
  `dlmopen` supports only `LM_ID_BASE` (plain `dlopen`) and rejects
  `LM_ID_NEWLM` with `ENOSYS` and other namespace IDs with `EINVAL` in
  `errno`; musl has no supported way to set `dlerror`, and no namespace
  isolation is provided. [dlinfo](../src/lib/dl.c) reports only the base
  namespace; its search-info result has one origin entry, and its TLS
  queries fail for objects with TLS. `dladdr1(RTLD_DL_LINKMAP)` returns an
  immutable per-object snapshot of the public `link_map` prefix, keyed by
  program headers; `l_next`/`l_prev` are not a loader traversal. Musl
  handles `dlopen` and symbol relocation without enforcing the caller's
  `GLIBC_*` versions. Glibc's private loader and thread state are absent.
- [Allocator wrappers](../src/lib/malloc.c) return zeroed `mallinfo` data.
  `mtrace` does nothing and `mcheck` fails with `ENOSYS`. The exported
  legacy hook variables aren't called by musl's allocator.
- [Regex wrappers](../src/lib/regex_compat.c) translate glibc POSIX objects
  to musl's engine; [GNU `re_*`](../src/lib/regex_gnu.c) is partial.
  `REG_STARTEND` ranges crossing a NUL are rejected. `re_match_2` and
  `re_search_2` truncate at `stop`, which can change anchor matching.
  `RE_NO_POSIX_BACKTRACKING` is accepted and ignored because glibc
  defines but never reads it; ambiguous capture choices can still differ
  from glibc.
- [glob](../src/lib/glob_compat.c) bridges GNU glob flags around musl's
  matcher: `GLOB_BRACE` (nested and escaped, with bounded expansion),
  `GLOB_NOMAGIC`, `GLOB_ONLYDIR`, `GLOB_MARK`, `GLOB_DOOFFS`/`GLOB_APPEND`
  and the `GLOB_MAGCHAR` output flag. `GLOB_ALTDIRFUNC` returns
  `GLOB_NOSYS`. It also interposes `globfree` because its result storage is
  glibc-`globfree`-shaped; `glob64` routes through it. Differences from
  glibc: `GLOB_ONLYDIR` filters literal patterns too, sorting is musl's
  `strcmp` order per alternative rather than `strcoll`, `GLOB_MAGCHAR` is
  approximated from the pattern, and `GLOB_TILDE` gets musl's handling.
- [GNU basename](../src/lib/gnu_util.c) is exported. Glibc-classified
  callers get glibc's read-only semantics, musl-classified callers forward
  to musl's POSIX `basename`, and unknown callers get the GNU form. The
  caller classifier is a heuristic, and `basename` is no longer
  async-signal-safe.
- [execinfo](../src/lib/execinfo.c) provides `backtrace` and the symbol
  formatters. `backtrace` lazily loads `libgcc_s.so.1` when the program
  did not link the unwinder; without one the frame-pointer fallback is
  best effort and returns only verifiable frames.
- [Vector math](../src/libmvec/libmvec.c) covers ten baseline unmasked SSE
  entries for `exp`, `log`, `sin`, `cos` and `pow`, using scalar math in
  each lane. AVX, masked and `_finite` variants are absent.
  [_Float128 math](../src/lib/float128_math.c) usually goes through x86
  `long double`, so it's not full binary128 precision.

`libresolv.so.2` and `libtirpc.so.3` are companion names that depend on the
preload. `libcrypt.so.1` tries a host `libcrypt.so.2` or `libxcrypt.so.2`;
it needs a compatible implementation. The
[SELinux companion](../src/shims/selinux.c) reports disabled regardless of
host state; it covers the `libselinux` imports found in the local corpus
with honest failures and values, but provides no policy, labels, AVC or
netlink support. The preload reports glibc `2.36` unless
`G2M_GLIBC_VERSION` overrides it. That string doesn't select an ABI.

Tests check individual calls and a few loader paths.
See [checking symbols and libraries](RESEARCH-SYMBOLS.md) for what the loader
can report before launch.
