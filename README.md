# glibc2musl

> **AI-generated software, not fully human-audited.** This project is largely
> AI-generated. It has not been fully audited by a human and may contain
> plausible-looking but incorrect code, incomplete ABIs and bugs. Do not use
> it for security-sensitive or production-critical work without independent
> human review.

glibc2musl runs glibc-linked Linux programs on an x86-64 musl system. It has
two modes with different trust levels:

- **Runtime launcher (reliable path).** It mounts a real glibc runtime and
  glibc's own loader where the program expects them, inside a private
  Bubblewrap namespace. Glibc handles symbol versions, IFUNC, TLS,
  constructors and `dlopen`. Use this for general applications and Type 2
  AppImages.
- **Native musl shim (experimental).** Musl loads the program, and a
  preloaded compatibility library supplies a subset of glibc's symbols. It is
  useful only for programs that fit the implemented ABI. It is not a full
  glibc.

## Quick start

Create a glibc runtime first. Setup downloads Debian packages and unpacks
them under your home directory, so run it on Debian or in a Debian container
that shares your home directory:

```sh
./scripts/glibc2musl-run --setup
# With desktop libraries (GTK, Vulkan, audio):
./scripts/glibc2musl-run --setup --desktop
```

Then run programs on the musl host:

```sh
./scripts/glibc2musl-run ./program arg
./scripts/glibc2musl-run ./something.AppImage
```

After `make install`, `glibc2musl` is a shorter alias for the launcher. The
runtime normally lives in
`${XDG_DATA_HOME:-$HOME/.local/share}/glibc2musl/runtime`; use
`--runtime LIBDIR` for another location. Setup does not overwrite an existing
runtime. `glibc2musl-run --version` and `glibc2musl-setup --version` print the
script versions; the compiled loader has its own version string.

## Requirements

- x86-64 Linux with musl. Tested on Gentoo with musl 1.2.6; other
  architectures, musl versions, compilers and kernels are unverified.
- Runtime mode: Bubblewrap (`bwrap`), a kernel that permits its namespace
  setup, an existing `/lib64`, and a glibc runtime with a matched loader and
  libraries. If `/usr/lib/x86_64-linux-gnu` is absent, Bubblewrap's overlay
  options and kernel OverlayFS support are also needed.
- Setup: `apt-get`, `dpkg-deb` and the Debian archive keyring. No root access
  is required.
- Shim build: an x86-64 musl-targeted C compiler and GNU Make.
- Shim-mode AppImage extraction: a statically linked embedded runtime that
  can extract itself, or host `unsquashfs`.
- Tests: a Debian glibc development sysroot; runtime tests also need a
  glibc-targeting compiler and a runtime.

## Build and use the shim

```sh
make -j
./scripts/glibc2musl-run --shim ./program arg
```

From a Debian development container on a musl host, invoke the host
toolchain with `distrobox-host-exec make -j` and run the shim on the host.

`G2M_MUSL_LOADER` overrides the musl loader. `G2M_LIBDIR` selects a shim
directory. The shim directory is first on the library search path;
`LD_LIBRARY_PATH` follows it.

A Type 2 AppImage can run through the shim without a glibc runtime:

```sh
./scripts/glibc2musl-run --shim ./application.AppImage
./scripts/glibc2musl-run --shim ./application.AppImage --appimage-offset
```

## Testing

`make check` runs the native selftests, install and clean checks, the libmvec
test, and the glibc-linked shim tests when a glibc fixture is available. At
the time of writing: 65 glibc-linked shim tests and 4 native runs from 3
sources.

```sh
make check-native     # fixture-free selftests
make check-shim       # glibc-linked shim tests (needs G2M_GLIBC_SYSROOT)
make check-mvec       # libmvec consumption test
make check-install    # staged install under DESTDIR
make check-runtime    # launcher integration tests
```

Runtime tests need a glibc compiler. From a musl host:

```sh
G2M_GLIBC_CC='distrobox enter glibc -- gcc' make check-runtime
```

The value is word-split, so it may contain arguments. When running the tests
inside the Debian container, set `G2M_TEST_HOST_EXEC=distrobox-host-exec` so
the launcher executes on the musl host.

Opt-in scripts not wired into `make check`: `tests/release.sh`,
`tests/arch-guards.sh`, `tests/sanitize.sh` and `tests/shim-appimage.sh`.
Their headers list the required fixtures.

`make dist` creates `build/glibc2musl-$(VERSION).tar.gz` from committed `HEAD`
with `git archive`. It refuses a dirty tree, so `build/`, `vendor/` and
uncommitted files are not included.

## Limits

- x86-64 Linux with musl only. Other platforms are untested.
- The native shim is incomplete. It is not the full glibc ABI, does not
  enforce glibc symbol versions, and matching names do not make incompatible
  structures compatible.
- Do not mix glibc and musl shared objects in one process. Glibc `FILE`,
  POSIX AIO blocks and loader internals are not interchangeable; glibc
  companion DSOs such as `libpthread.so.0` must not be loaded into a musl
  process.
- `/proc/self/exe` preserves the program's identity only in the Bubblewrap
  native-interpreter path. In the plain shim path the loader re-execs into
  musl, so it names musl's loader.
- Some applications open a window and then crash on shutdown or SIGTERM.
  Limusic 1.5.0 was observed doing this, and its bundled `libgomp` uses
  initial-exec TLS that can exceed the static TLS surplus. These are
  individual observations, not compatibility claims.
- `libmvec.so.1` provides only the ten unmasked SSE baseline symbols for
  `exp`, `log`, `sin`, `cos` and `pow`. AVX variants, masked forms and
  `_finite` forms are absent.
- `_Float128` math bridges through x87 `long double`: at most long-double
  precision, not correctly rounded binary128. `jnf128`/`ynf128` are weaker,
  and NaN payloads are not preserved.
- The regex bridge supplies the POSIX API and a best-effort GNU `re_*` API
  on top of musl's engine. `REG_STARTEND` over a range that
  contains or extends past a NUL returns `REG_BADPAT`; only x86-64 layouts
  are supported. GNU `re_match_2`/`re_search_2` truncate at `stop`, so an
  anchor exactly at the boundary can differ from glibc.
- `pthread_attr_setaffinity_np` returns `ENOTSUP` for a non-empty CPU set.
  The 16-byte atomic operations are lock-based, not lock-free.
- The runtime replaces only the multiarch library directory and the ELF
  interpreter. Missing glibc dependencies can fall back to host libraries,
  which are musl libraries on a musl host and incompatible with glibc. Add
  every required glibc-built dependency to the runtime explicitly; the
  launcher's warning is best-effort and non-recursive.
- The shim advertises glibc 2.36 by default, a conservative floor rather than
  the 2.41 test fixture. `G2M_GLIBC_VERSION` overrides it.
- Secure execution is refused: for setuid or file-capability programs
  (`AT_SECURE`), the shim loader exits 127 instead of re-executing into musl.
  Do not install the shim or its loader setuid.
- The runtime launcher is a compatibility mechanism, not a sandbox. Programs
  retain the invoking user's access to host files and devices.
- Type 2 AppImages only, and the payload must provide `AppRun`. A signal sent
  only to the launcher wrapper can defer cleanup of the extraction directory;
  terminal and process-group signals reach the application.
- `glibc2musl-setup`'s download and extraction path has no automated
  end-to-end test.
- There is no universal compatibility guarantee. A working program is one
  data point.

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md) - how the modes work and where they stop.
- [docs/RELEASE.md](docs/RELEASE.md) - release scope, test inventory and
  0.1.0 history.
- [docs/RESEARCH-SYMBOLS.md](docs/RESEARCH-SYMBOLS.md) - glibc versus musl +
  gcompat symbol research.
- [docs/glibc2musl-run.1](docs/glibc2musl-run.1) and
  [docs/glibc2musl-setup.1](docs/glibc2musl-setup.1) - man pages, not installed
  yet (requires a Makefile change).
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) - provenance and licenses of
  incorporated material.

## License

glibc2musl is free software under the GNU General Public License, version 3
or later. See [LICENSE](LICENSE).

Some files adapt glibc, BSD or MIT-licensed material. Their notices are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); `src/loader/loader.c` is
dual-licensed GPL-3.0-or-later OR MIT.
