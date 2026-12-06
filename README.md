# glibc2musl 0.1.0

Run glibc-linked Linux programs on an x86-64 musl host.

> **Status:** 0.1.0, x86-64 Linux only. The runtime launcher is the supported,
> general-purpose path. The musl shim is **experimental**: it implements a
> selected subset of the glibc ABI and is not a replacement for the real
> glibc runtime. Development after the 0.1.0 tag is summarized under
> [Development after 0.1.0](#development-after-010).

## Two ways to run a program

| Mode | Status | Use it for |
|---|---|---|
| **Runtime launcher** | Supported | General glibc applications and Type 2 AppImages. Uses real glibc and its loader in a private mount namespace. |
| **Musl shim** | Experimental | Programs that fit the shim's supported ABI, including Type 2 AppImages extracted without a glibc runtime, or for development and ABI testing. Runs on musl's loader with a preloaded compatibility library. |

The runtime launcher does not translate glibc into musl. It mounts a real
Debian-style glibc runtime where the executable and glibc's own loader expect
it, so glibc handles symbol versions, IFUNC, TLS, constructors and `dlopen`
normally. The shim is the opposite approach: musl loads the program and the
shim supplies selected extra symbols and aliases.

Both modes were tested on x86-64 Gentoo with musl 1.2.6. Other architectures,
other libc versions, every glibc program, and arbitrary mixing of glibc and
musl shared objects inside one process are outside the verified scope.

## Requirements

Common:

- x86-64 Linux.
- Type 2 AppImages are detected automatically; no FUSE mount is required.
- `--shim` AppImage extraction needs either a statically linked embedded
  runtime that can extract its own payload, or host `unsquashfs`.

Runtime launcher:

- Bubblewrap (`bwrap`) and a kernel that permits its user/mount namespace
  setup.
- An existing `/lib64` directory.
- A glibc runtime directory containing a matched
  `ld-linux-x86-64.so.2` and `libc.so.6` plus the dependencies your
  application needs, all built for glibc.
- If `/usr/lib/x86_64-linux-gnu` does not exist, Bubblewrap needs its
  overlay options and kernel OverlayFS support.

Initial runtime setup (run in Debian or a Debian container):

- `apt-get`, `dpkg-deb` and the Debian archive keyring.
- No administrator access: the runtime is installed under your home
  directory.

Building the shim:

- A musl-targeted x86-64 C compiler and GNU Make.
- Optional test fixtures: a Debian glibc development sysroot for shim tests,
  and a glibc-targeting compiler plus the runtime for launcher tests.

## Quick start: user-local runtime

On a fresh checkout, create the runtime once from Debian (or a Debian
Distrobox that shares your home directory):

```sh
./scripts/glibc2musl-run --setup
# or, with desktop libraries (GTK, graphics, audio, Vulkan):
./scripts/glibc2musl-run --setup --desktop
```

Then run applications on the musl host:

```sh
./scripts/glibc2musl-run ./program arg
./scripts/glibc2musl-run ./program.AppImage arg
```

`program` may be a command on `PATH`, an executable path, or a Type 2
AppImage in the current directory. Setup downloads Debian packages and
extracts their libraries into
`${XDG_DATA_HOME:-$HOME/.local/share}/glibc2musl/runtime`. It refuses to
overwrite an existing runtime; use `--setup --runtime LIBDIR` to install a
second profile elsewhere.

After `make install`, use the shorter `glibc2musl` command instead of
`./scripts/glibc2musl-run`.

`glibc2musl-run --version` (or `glibc2musl --version`) and
`glibc2musl-setup --version` print the version of the standalone scripts,
currently 0.1.0. The compiled loader stub has its own `--version` output; the
release version is the one in the Makefile and scripts.

### Choosing a runtime

Pass `--runtime LIBDIR` or set `G2M_RUNTIME`. With no override, the launcher
checks, in order:

1. the checkout's `build/default-runtime`,
2. the per-user runtime,
3. the checkout's `build/runtime-libs`.

A checkout can point `build/default-runtime` at an already prepared set of
libraries. For a manual runtime, point `--runtime` at a directory containing a
matched Debian x86-64 `ld-linux-x86-64.so.2` and `libc.so.6` plus any other
libraries the application needs, all built for glibc. For example, extract a
Debian `libc6` package and its dependencies from the same Debian release into
one root:

```sh
dpkg-deb -x libc6_VERSION_amd64.deb ./runtime
dpkg-deb -x libgcc-s1_VERSION_amd64.deb ./runtime
RUNTIME="$PWD/runtime/usr/lib/x86_64-linux-gnu"
./scripts/glibc2musl-run --runtime "$RUNTIME" ./program arg
./scripts/glibc2musl-run --runtime "$RUNTIME" --appimage ./program.AppImage arg
```

Keep the full `libc6` library set (it includes `libm.so.6`) and add Debian's
`libgcc-s1` for programs that need `libgcc_s.so.1`. Add other glibc-built
dependencies your application needs (for example `libstdc++6` or `zlib1g`) to
the same runtime.

For library resolution, the launcher replaces only the multiarch library
directory (`/usr/lib/x86_64-linux-gnu`) and the ELF interpreter path. Every
other path remains the host's. If a glibc program or one of its libraries
needs something the runtime does not contain, the host copy can be loaded
instead; on a musl host that copy is a musl library and is not compatible
with a glibc program. The launcher warns (when `readelf` is available) when a
direct `NEEDED` library is missing from the runtime but exists in a common
host library directory. The warning is best-effort: it does not inspect the
program's dependencies recursively. Add every required glibc-built library to
the runtime explicitly.

AppImage mode extracts the payload to a temporary directory, runs `AppRun`
there with the AppImage environment variables set, and cleans up afterwards.
It uses the embedded runtime's extractor, so very old runtimes that cannot
extract their own payload, and applications that require a mounted image,
need a different launch path. Cleanup is handled by traps in the launcher. A
signal sent only to the launcher wrapper can therefore defer cleanup until the
application exits; terminal signals (Ctrl-C) and other process-group signals
reach the application itself.

In `--shim` mode the AppImage path is native to this project instead: no
glibc runtime or FUSE is used. The launcher validates the Type 2 runtime and
SquashFS payload, extracts to a temporary directory (with the embedded runtime
when it is statically linked, otherwise `unsquashfs`), and starts `AppRun`.
When `AppRun` requests GNU's loader, it is started through the shim. If
Bubblewrap is available, the launcher also puts the shim directory first on
the library path, preloads the shim, and binds musl over the interpreter path,
so the kernel loads the program directly through musl and child execs keep
the same interpreter. Without Bubblewrap, child execs may fall back to the
system interpreter. `AppRun` and its libraries must fit the shim's glibc ABI.
See [Development after 0.1.0](#development-after-010).

The mount namespace keeps the system loader unchanged. The application still
has access to host files with the invoking user's permissions; this is a
compatibility mechanism, not a sandbox. Linux can restrict access to
`/proc/<pid>/exe` for processes outside Bubblewrap's user namespace, such as
the host terminal.

## Build and use the shim (experimental)

Build on x86-64 with a musl-targeted C compiler and GNU Make, and run both
the build and the shim on the musl host:

```sh
make -j
./scripts/glibc2musl-run --shim ./program arg
```

If you keep a Debian development container on a musl Gentoo host for glibc
tooling, invoke the host toolchain from it (`distrobox-host-exec make -j`)
and run the shim on the host, not inside the container.

`G2M_MUSL_LOADER` overrides `/lib/ld-musl-x86_64.so.1`. To pass extra loader
options such as `--library-path`, invoke `build/ld-linux-x86-64.so.2` directly
with `G2M_LIBDIR="$PWD/build/lib"`:

```sh
G2M_LIBDIR="$PWD/build/lib" ./build/ld-linux-x86-64.so.2 \
    --library-path "$PWD/build/lib:/usr/lib" ./program arg
```

A Type 2 AppImage also runs through the shim without a glibc runtime:

```sh
./scripts/glibc2musl-run --shim ./application.AppImage
./scripts/glibc2musl-run --shim ./application.AppImage --appimage-extract
./scripts/glibc2musl-run --shim ./application.AppImage --appimage-offset
```

The shim covers selected glibc APIs, including large-file compatibility,
fortify entry points, `argp`, `obstack`, `fts`, backtraces, POSIX regex
bridging, and x86-64 `ucontext`. It cannot reproduce glibc's complete ABI. See
`docs/DESIGN.md` (installed as `DESIGN.md`) and the symbol analysis in
`docs/RESEARCH-SYMBOLS.md` (installed as `RESEARCH-SYMBOLS.md`).

## Development after 0.1.0

The following working-tree changes are not part of the 0.1.0 release. They are
narrow, tested additions; the shim remains experimental and incomplete. The
native shim is organized into focused modules under `src/lib` (`fd_compat`,
`glibc_extras`, `gnu_util`, `gnu_misc2`, `float128_math`, `linux_compat`,
`regex_compat`) plus `src/libmvec/libmvec.c` for the vector math companion.

- **Native shim AppImages.** `--shim` extracts Type 2 AppImages without a
  glibc runtime or FUSE. A statically linked embedded runtime is used when it
  can extract the payload; images with a classic dynamically linked runtime
  need host `unsquashfs`. When `AppRun` (or the `AppRun.wrapped` it execs)
  requests GNU's loader, it is started through the shim. With Bubblewrap the
  launcher puts the shim directory first on the library path, preloads the
  shim, and binds musl over the GNU interpreter path, so the kernel loads the
  program through musl directly: `/proc/self/exe` keeps the program's identity
  and child execs stay on musl. Without Bubblewrap the launcher warns that
  child execs may use the system interpreter. The glibc ABI still has to fit
  the shim.
- **`libmvec.so.1` companion.** The build and install include a real
  musl-linked vector math library. It exports only the ten unmasked SSE
  baseline functions for `exp`, `log`, `sin`, `cos` and `pow` in `float` and
  `double`; AVX variants, masked forms and `_finite` forms are absent, so
  unsupported callers fail at load time instead of getting wrong results.
  Each lane dispatches to musl's scalar function, so this is ABI
  compatibility rather than a full vector math implementation;
  `make check-mvec` checks lane order and results.
- **`_Float128` math bridge.** The binary128 entry points imported by glibc
  ABI consumers such as `libgfortran.so.5` are wrappers, not a quad-precision
  math library. Each call converts to x86 80-bit `long double`, calls musl's
  long-double routine and converts back, so delivered accuracy is at most
  long-double precision (a 64-bit significand), not correctly rounded
  binary128. `jnf128`/`ynf128` are weaker and use double precision;
  `copysignf128` is exact. `strtof128`/`strfromf128` round-trip only values
  representable in long double, and NaN payloads or signaling state are not
  preserved.
- **Linux-specific ABI additions.** The new mount API (`open_tree`,
  `move_mount`, `mount_setattr`), `epoll_pwait2`, CPU-set allocation and the
  glibc cancellation-cleanup bridge are supplied.
  `pthread_attr_setaffinity_np` returns `ENOTSUP` for a non-empty CPU set
  because musl's `pthread_attr_t` has no CPU-set fields; clearing the set is
  accepted. The 16-byte `__atomic_*_16` entry points are lock-based, not
  lock-free. `epoll_pwait2` falls back to `epoll_pwait` only when the timeout
  converts exactly to milliseconds. The cleanup bridge is not
  async-signal-safe and relies on glibc's x86-64 buffer layout.
- **C23 integer parsing.** `__isoc23_strto*` and `__isoc23_wcsto*` accept the
  `0b`/`0B` prefix for base 0 and 2 with glibc-compatible `endptr`, sign,
  overflow and `errno` behavior. The C23 `scanf`/`wscanf` entry points still
  delegate to musl.
- **POSIX regex bridge.** `regcomp`, `regexec`, `regerror` and `regfree`
  translate between glibc's `regex_t`/`regmatch_t` layouts and musl's engine
  through `RTLD_NEXT`. A caller is classified by the ELF object containing
  its return address: an object whose `DT_NEEDED` lists `libc.so.6` gets a
  private musl regex and translated match offsets, while musl callers are
  forwarded unchanged. Debian Bash 5.2.37 `[[ ... =~ ... ]]` matching works
  with `BASH_REMATCH` and `nocasematch`. GNU `re_*` entry points are not
  supplied; `REG_STARTEND` over a range containing or extending past a NUL
  returns `REG_BADPAT`; offsets above `INT_MAX` return `REG_ESPACE`; anchor
  handling in a narrow start range can fall back to a plain slice; only the
  x86-64 layouts are supported.
- **GNU aliases and descriptor wrappers.** Targeted additions include
  `rawmemchr`, `rpmatch`, `strerrorname_np`, `__mbrlen`, `__strftime_l`, the
  `arc4random` family, `preadv64v2`/`pwritev64v2`, `close_range`, `closefrom`,
  and `__sched_cpualloc`/`__sched_cpufree`, plus hardened `fcntl64` argument
  handling and fortified `__open*_2` checks. The same group covers the
  `strto*_l` integer wrappers (classic and C23), `gnu_dev_*` device macros,
  `jnl`/`ynl`, the `error` family, `getprotobyname_r`, `parse_printf_format`,
  the `random_r` state API and pre-C99 classifiers. `close_range` is a direct
  syscall wrapper, so kernels without it report `ENOSYS`; `closefrom` uses
  it, then a `/proc/self/fd` scan, and aborts if it cannot guarantee that
  every descriptor is closed.

Tested on Gentoo x86-64 with musl 1.2.6:

```sh
# Real-ESRGAN on Intel Iris Xe: 32x32 input to 64x64 output, using host musl
# libgomp/Vulkan and this tree's libmvec.
./scripts/glibc2musl-run --shim ./realesrgan-ncnn-vulkan \
    -i input.png -o output.png -s 2

# Debian Bash 5.2.37 with musl libtinfo: basic UTF-8 string length and SRANDOM.
./scripts/glibc2musl-run --shim ./bash -c \
    'text="héllo"; printf "%s %s\n" "${#text}" "$SRANDOM"'
```

Bash compatibility is not complete, but `[[ ... =~ ... ]]` regex matching
with `BASH_REMATCH` and `nocasematch` now works through the regex bridge.
Type 2 AppImages can also run through `--shim` when their payload fits the
shim ABI. Limusic 1.5.0 opened its window
under the native interpreter and shim on the Bubblewrap identity path, but it
segfaults on shutdown/SIGTERM, and its bundled `libgomp` uses initial-exec TLS
that can exceed the static TLS surplus. These runs are individual
observations, not a compatibility claim.

In the plain shim path the loader re-execs into musl, so `/proc/self/exe`
names musl's loader. For glibc AppRun payloads, the AppImage path with
Bubblewrap avoids that re-exec by making musl the actual interpreter, so the
program keeps its identity and child execs stay on musl; other identity paths
remain under research.

## Install

`make install` installs the launcher, setup command, and `glibc2musl` alias
under `$(PREFIX)/bin`, and the shim, `libmvec.so.1` and interpreter under
`$(LIBDIR)` (`/usr/lib/glibc2musl` by default). Use `DESTDIR` to stage a
package, or a user-writable prefix for a user-local install:

```sh
make install PREFIX="$HOME/.local"
```

## Verify

- `make check` runs 4 native selftests, the install/clean checks, the libmvec
  consumption test, and 22 glibc-linked shim tests (including `regex_posix`)
  when their glibc fixture is available.
- `make check-native` runs fixture-free unit tests for the shim sources.
- `make check-shim` runs shim smoke tests built against a glibc development
  sysroot. Override the fixture location with `G2M_GLIBC_SYSROOT`.
- `make check-mvec` runs glibc-linked libmvec consumption tests when the glibc
  fixture is available.
- `make check-runtime` uses a glibc-targeting compiler to test plugin
  loading, versioned symbol lookup and child `exec` with the runtime launcher.
  On a musl host, set `G2M_GLIBC_CC` to a glibc compiler command, for example:
  `G2M_GLIBC_CC='distrobox enter glibc -- gcc' make check-runtime`.
  The value is word-split, so it may contain arguments. If you run the test
  inside the Debian container instead, also set
  `G2M_TEST_HOST_EXEC=distrobox-host-exec` so the launcher executes on the
  musl host. Set `G2M_CLASSIC_APPIMAGE` and `G2M_MODERN_APPIMAGE` to test the
  AppImage fixtures.
- `make check-install` stages an install under `DESTDIR` and verifies the
  payload.

## Supported scope and release constraints

- **Platform:** x86-64 Linux only. Tested on Gentoo musl 1.2.6. Other
  architectures, other musl versions, and other kernels are unverified.
- **One libc per process:** every shared object in a process must agree on the
  process ABI. Do not mix glibc and musl shared objects in one process. The
  shim matches symbol names but does not enforce glibc's versioned-symbol ABI.
- **Runtime consistency:** the glibc loader and libraries must come from the
  same runtime, and remaining dependencies must also be glibc builds. The
  runtime replaces only the multiarch library directory and the ELF
  interpreter; libraries it does not contain can be taken from the host, so
  add required glibc-built dependencies to the runtime explicitly.
- **Shim limits:** experimental and incomplete. Structures such as glibc
  `FILE`, POSIX AIO control blocks and loader internals are not interchangeable
  even when names match. Glibc companion DSOs such as `libpthread.so.0` must
  not be loaded into a musl process. `libmvec.so.1` covers only the baseline
  SSE unmasked vector math ABI, and the C23 `scanf` entry points still use
  musl's parser.
- **AppImages:** Type 2 only, and the extracted payload must provide `AppRun`.
  Type 1 AppImages are unsupported. In `--shim` mode the payload runs on the
  shim, so `AppRun` and its libraries must fit the shim ABI. A signal sent only
  to the launcher wrapper can defer temporary-directory cleanup; terminal and
  process-group signals reach the application.
- **Not a sandbox:** programs keep the invoking user's access to host files
  and devices.
- **Release contents:** `build/` and `vendor/` are local artifacts and are not
  part of a source release. Machine-specific helpers
  (`scripts/yapfast-desktop`, `scripts/mullvad-daemon-glibc.openrc`) are also
  excluded from the initial general-purpose release. See `docs/RELEASE.md`
  in the source tree for the release checklist.
- **Stability:** 0.1.0 is a pre-1.0 release; command-line interfaces and the
  shim's exported surface may change. The version is written literally in the
  `Makefile` and in the standalone launcher/setup scripts; keep them in sync.

## Documentation

- `docs/DESIGN.md` - how the two modes work and where they stop.
- `docs/RESEARCH-SYMBOLS.md` - glibc versus musl + gcompat symbol research.
- [Third-party notices](THIRD_PARTY_NOTICES.md) - provenance and licenses of
  incorporated material.
- `docs/RELEASE.md` (source tree) - 0.1.0 scope, contents and checklist.

## License

Copyright (C) 2026 glibc2musl contributors.

Project-developed code is free software: you can redistribute it and/or
modify it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or (at your
option) any later version. It is distributed in the hope that it will be
useful, but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
[GNU General Public License](LICENSE) for details.

Some files incorporate or adapt third-party material under other compatible
licenses. Their provenance and required notices are recorded in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). `src/loader/loader.c` is
dual-licensed GPL-3.0-or-later OR MIT; it can be used under the project
license, and its MIT grant is preserved.
