# glibc2musl 0.1.0

Run glibc-linked Linux programs on an x86-64 musl host.

> **Status:** 0.1.0, x86-64 Linux only. The runtime launcher is the supported,
> general-purpose path. The musl shim is **experimental**: it implements a
> selected subset of the glibc ABI and is not a replacement for the real
> glibc runtime.

## Two ways to run a program

| Mode | Status | Use it for |
|---|---|---|
| **Runtime launcher** | Supported | General glibc applications and Type 2 AppImages. Uses real glibc and its loader in a private mount namespace. |
| **Musl shim** | Experimental | Programs that fit the shim's supported ABI, or for development and ABI testing. Runs on musl's loader with a preloaded compatibility library. |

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

The mount namespace keeps the system loader unchanged. The application still
has access to host files with the invoking user's permissions; this is a
compatibility mechanism, not a sandbox. Linux can restrict access to
`/proc/<pid>/exe` for processes outside Bubblewrap's user namespace, such as
the host terminal.

## Build and use the shim (experimental)

Build on x86-64 with a musl-targeted C compiler and GNU Make:

```sh
make -j
./scripts/glibc2musl-run --shim ./program arg
```

Inside a Debian Distrobox on a musl Gentoo host, use
`distrobox-host-exec make -j`, and run the loader on the host as well.

`G2M_MUSL_LOADER` overrides `/lib/ld-musl-x86_64.so.1`. To pass extra loader
options such as `--library-path`, invoke `build/ld-linux-x86-64.so.2` directly
with `G2M_LIBDIR="$PWD/build/lib"`.

The shim covers selected glibc APIs, including large-file compatibility,
fortify entry points, `argp`, `obstack`, `fts`, backtraces, and x86-64
`ucontext`. It cannot reproduce glibc's complete ABI. See
`docs/DESIGN.md` (installed as `DESIGN.md`) and the symbol analysis in
`docs/RESEARCH-SYMBOLS.md` (installed as `RESEARCH-SYMBOLS.md`).

## Install

`make install` installs the launcher, setup command, and `glibc2musl` alias
under `$(PREFIX)/bin`, and the shim and interpreter under `$(LIBDIR)`
(`/usr/lib/glibc2musl` by default). Use `DESTDIR` to stage a package, or a
user-writable prefix for a user-local install:

```sh
make install PREFIX="$HOME/.local"
```

## Verify

- `make check` runs native tests, clean/install checks, and the shim tests
  when their glibc fixture is available.
- `make check-native` runs fixture-free unit tests for the shim sources.
- `make check-shim` runs shim smoke tests built against a glibc development
  sysroot. Override the fixture location with `G2M_GLIBC_SYSROOT`.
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
  not be loaded into a musl process.
- **AppImages:** Type 2 only, and the extracted payload must provide `AppRun`.
  Type 1 AppImages are unsupported. A signal sent only to the launcher wrapper
  can defer temporary-directory cleanup; terminal and process-group signals
  reach the application.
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
