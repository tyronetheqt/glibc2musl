# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Native shim coverage for glibc's `_IO_*` stdio entry points, C23
  `<stdbit.h>`, locale `_l` variants and `strfrom*`/`strtof32*` families,
  argz/envz internals, IPv6 option and source-filter helpers, legacy signal
  descriptions and BSD signal APIs, utmp/utmpx iteration, `_nss_files_*`
  parsers and backend entry points, GNU `re_*`, XDR primitives, Sun RPC
  client/service entry points, `dlinfo`, malloc introspection and hooks,
  `__ctype32_*`/`_tolower`/`_toupper`, libc-internal `__*` aliases, and
  additional pthread, fortify and LFS `*64` entry points.
- A `libcrypt.so.1` companion shim that forwards to a host libxcrypt at run
  time without linking against it.
- Expanded `_Float128` string, classification, math and complex bridges, and
  an iconv/gconv compatibility surface.
- New glibc-linked tests for each area; `make check` now runs 65 shim tests.
- Second expansion round: pthread internal lock entry points, NSS internal
  dispatch and netgroup/ethers/shadow backends, netgroup iteration and
  Secure RPC netname conversion, obsolete syscall/BSD APIs (`llseek`,
  `getdirentries`, `pidfd_spawn`, `ntp_*`, `sysv_signal`, ...), glibc
  buffer/dynarray/scratch-buffer helpers, remaining RPC/XDR/auth encoders,
  more `_IO_*` entry points, legacy regex globals, `rcmd`/`rexec`/`rtime`
  and IDNA/inet helpers. Most of the remaining glibc surface is now only
  layout-coupled internals such as `_IO_*` FILE objects, `thread_db` and
  loader/TLS state.

### Fixed

- `gethostent_r` read past the field array because the line splitter did not
  NUL-terminate it (found by the UBSan suite).

## [0.2.0] - Unreleased

This release expands the experimental native musl shim and the paths that
exercise it. It does not make the shim a complete glibc implementation, and
individual application observations are not compatibility guarantees.

### Added

- Native shim modules under `src/lib`: `fd_compat`, `glibc_extras`,
  `gnu_misc2`, `gnu_util`, `float128_math`, `linux_compat`, `locale_compat`
  and `regex_compat`.
- `libmvec.so.1` companion library. It exports the ten unmasked SSE baseline
  functions for `exp`, `log`, `sin`, `cos` and `pow` in `float` and `double`;
  each lane dispatches to musl's scalar function. AVX, masked and `_finite`
  variants are intentionally absent.
- `_Float128` math entry points used by glibc ABI consumers such as
  `libgfortran.so.5`. They convert through x86 80-bit `long double`, so the
  result is at most long-double precision, not correctly rounded binary128.
- A glibc `locale_t` ctype bridge: `locale_compat.c` keeps a glibc-shaped
  wrapper for each musl locale handle so `__ctype_b`, `__ctype_tolower` and
  `__ctype_toupper` reads by glibc code stay valid. Only the ctype fields are
  bridged.
- Linux-specific ABI additions: the new mount API (`open_tree`,
  `move_mount`, `mount_setattr`), `epoll_pwait2`, CPU-set allocation, the
  glibc cancellation-cleanup bridge and 16-byte `__atomic_*_16` entry points
  (lock-based, not lock-free).
- C23 integer parsing: `__isoc23_strto*` and `__isoc23_wcsto*` accept the
  `0b`/`0B` prefix with glibc-compatible `endptr`, sign, overflow and `errno`
  behavior. C23 `scanf`/`wscanf` still delegate to musl.
- A POSIX regex bridge that translates between glibc's `regex_t`/`regmatch_t`
  layouts and musl's engine. GNU `re_*` entry points are not supplied.
- GNU aliases and descriptor wrappers, including `rawmemchr`, `rpmatch`,
  `strerrorname_np`, `__mbrlen`, `__strftime_l`, the `arc4random` family,
  `preadv64v2`/`pwritev64v2`, `close_range`, `closefrom`,
  `__sched_cpualloc`/`__sched_cpufree`, the `strto*_l` integer wrappers,
  `gnu_dev_*`, `jnl`/`ynl`, the `error` family, `getprotobyname_r`,
  `parse_printf_format`, the `random_r` state API and pre-C99 classifiers.
- Native shim AppImage support (experimental): `--shim` extracts Type 2
  AppImages without a glibc runtime or FUSE. The launcher validates the
  Type 2 ELF runtime and payload offset, and validates the SquashFS payload
  and entry names when host `unsquashfs` extracts it.
- Compile-time architecture guards in the loader and shim sources (Linux,
  x86-64, LP64). `glibc2musl-setup` also refuses to fetch an amd64 runtime on
  another architecture.
- `make dist`, which archives committed `HEAD` into
  `build/glibc2musl-$(VERSION).tar.gz` and refuses a dirty working tree.

### Changed

- Library search order: the shim directory now leads the path and a caller's
  `LD_LIBRARY_PATH` is appended after it, so companion shims resolve without
  shadowing the caller's order.
- In the Bubblewrap AppImage path, musl is bound over the GNU interpreter so
  the kernel loads the program directly through musl. Without Bubblewrap,
  child execs may still fall back to the system interpreter.
- `pthread_attr_setaffinity_np` returns `ENOTSUP` for a non-empty CPU set,
  because musl's `pthread_attr_t` has no CPU-set fields; clearing the set is
  accepted.
- `closefrom` uses `close_range`, then a `/proc/self/fd` scan, and aborts if
  it cannot guarantee that every descriptor is closed.
- `epoll_pwait2` falls back to `epoll_pwait` only when the timeout converts
  exactly to milliseconds.

## [0.1.0] - 2026-12-06

The first release, focused on the runtime launcher.

### Added

- Runtime launcher that mounts a Debian-style glibc runtime with Bubblewrap
  where the executable and glibc's own loader expect it. Glibc handles symbol
  versions, IFUNC, TLS, constructors and `dlopen` normally.
- Type 2 AppImage detection and extraction through the embedded runtime, with
  a private mount namespace and no FUSE mount.
- `glibc2musl-setup`, which downloads and extracts a user-local Debian runtime
  without administrator access.
- An experimental native musl shim: a static loader stub plus a preloaded
  `libglibc2musl.so.1` that supplies selected glibc symbols and aliases on top
  of musl.
- `make install` with a staged `DESTDIR` path, the initial native and shim
  test targets, and staged-install checks.

[Unreleased]: https://github.com/tyronetheqt/glibc2musl/compare/v0.1.0...HEAD
[0.2.0]: https://github.com/tyronetheqt/glibc2musl/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/tyronetheqt/glibc2musl/releases/tag/v0.1.0
