# Changelog

## 0.2.0 (unreleased)

- Added the experimental Type 2 AppImage path for `--shim`. Added
  `--native`, `--lib-path`, read-only `--bind` mounts and the `--check`
  preflight.
- Added companion names for `libcrypt`, `libtirpc`, `libselinux`,
  `libutempter` and `libsigsegv`, and a baseline SSE `libmvec.so.1`.
  Some of these are partial implementations or name shims.
- Added or extended wrappers for selected stdio, pthread, locale, resolver,
  NSS, XDR/RPC, regex and C23 entry points. `_Float128` math uses lower
  precision where it converts through `long double`. See the
  [design notes](docs/DESIGN.md) for what's missing or stubbed.
- Added a dependency checker, a corpus scanner for missing symbols and
  libraries, and glibc-linked fixtures. Added x86-64 LP64 build guards,
  staged man pages and `make dist`.
- `make install` includes `glibc2musl-check`. Shim AppImages keep extra
  library paths without Bubblewrap.
- `dlmopen` rejects unsupported namespaces. `dladdr1` returns a stable map
  snapshot per object. Musl handles the stdio buffer and error helpers.
- `pidfd_spawn` and `pidfd_spawnp` get the pidfd at child creation.
- `iconvctl` reports unsupported controls. `res_nmkquery` uses the caller’s
  options, accepts 16-bit class/type values and handles NOTIFY.
- Added GNU `glob()` flag bridging (`GLOB_BRACE`, `GLOB_NOMAGIC`,
  `GLOB_ONLYDIR`, `GLOB_MARK`, `GLOB_DOOFFS`/`GLOB_APPEND` and
  `GLOB_MAGCHAR`), with `GLOB_ALTDIRFUNC` returning `GLOB_NOSYS` and an
  interposed `globfree()` for glibc-shaped results; `glob64` routes through
  it.
- Exported GNU `basename`, with glibc, musl and unknown callers classified
  heuristically. `backtrace()` loads `libgcc_s.so.1` on demand and falls
  back to a best-effort frame-pointer walk without an unwinder.
- The GNU regex wrapper accepts and ignores `RE_NO_POSIX_BACKTRACKING`.
  The SELinux companion covers more `libselinux` imports while still
  reporting SELinux disabled.
