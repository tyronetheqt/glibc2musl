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
