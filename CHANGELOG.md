# Changelog

## 0.2.0 (unreleased)

- Added the experimental Type 2 AppImage path for `--shim`. Added
  `--native`, `--lib-path`, read-only `--bind` mounts and the checkout-only
  `--check` preflight.
- Added companion names for `libcrypt`, `libtirpc`, `libselinux`,
  `libutempter` and `libsigsegv`, and a baseline SSE `libmvec.so.1`.
  Some of these are partial implementations or name shims.
- Added or extended wrappers for selected stdio, pthread, locale, resolver,
  NSS, XDR/RPC, regex and C23 entry points. `_Float128` math uses lower
  precision where it converts through `long double`. See the
  [design notes](docs/DESIGN.md) for what's missing or stubbed.
- Added a dependency checker, a corpus scanner for missing symbols and
  libraries, and more glibc-linked fixtures. Added x86-64 LP64 build guards,
  staged man pages and `make dist`.
- Fixed a missing field-array terminator in `gethostent_r`. Removed the
  build's requirement for `linux/netlink.h` and `libintl.h`.

## 0.1.0 (2026-12-06)

- Added the Bubblewrap launcher for a Debian-style glibc runtime and Type 2
  AppImage extraction without FUSE.
- Added user-local Debian runtime setup and the first experimental
  musl loader stub and preload.
- Added `DESTDIR` installs and the initial shim and install tests.
