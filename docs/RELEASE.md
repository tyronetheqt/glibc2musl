# Release notes

This file records release scope and constraints. It is a project governance
document, not a guarantee of API stability. The 0.2.0 section describes the
current tree; the 0.1.0 section is kept as released history.

## 0.2.0 (current)

### Versioning

- Version: `0.2.0` (pre-1.0).
- `0.2.0` is written literally in the `Makefile` (`VERSION`) and in
  `scripts/glibc2musl-run` and `scripts/glibc2musl-setup` (`version=`). It is
  not generated from a single source, so all three must be updated together.
  The Makefile value also names the installed documentation directory, and
  `tests/install.sh` receives it from the Makefile.
- The compiled loader stub has its own version string
  (`glibc2musl loader 0.2`); it is separate from the release version reported
  by the scripts.
- The shim's exported surface and the launcher's command-line options may
  change before 1.0. There is no stable ABI promise for the shim.

### Supported configuration

The verified configuration is x86-64 Linux on Gentoo with musl 1.2.6, using
Bubblewrap for the runtime launcher. x86-64 is the only architecture with a
working build and test path. Other architectures, other musl versions and
non-Linux hosts are not supported in this release.

The runtime launcher is the supported, general-purpose path. The native musl
shim is experimental and implements only the APIs described in
`docs/DESIGN.md` and the source tree.

The target is guarded at build time: loader and shim sources reject non-Linux,
non-x86-64 and non-LP64 targets, and `glibc2musl-setup` refuses to download an
amd64 runtime on another architecture.

### What 0.2.0 adds since 0.1.0

0.2.0 is a substantially expanded native-shim release on top of the
runtime-focused 0.1.0. The additions are narrow and tested, but they do not
make the shim a complete glibc implementation.

- Native shim modules under `src/lib`: `fd_compat`, `glibc_extras`,
  `gnu_misc2`, `gnu_util`, `float128_math`, `linux_compat`, `locale_compat`
  and `regex_compat`, plus the `src/libmvec/libmvec.c` vector math companion.
- glibc `locale_t` ctype bridge: `locale_compat.c` gives glibc-compiled code
  valid `__ctype_b`/`__ctype_tolower`/`__ctype_toupper` pointers for musl
  locale handles. Only those ctype fields are bridged.
- Compile-time x86-64/LP64 guards in the loader and shim sources, and an
  architecture guard in `glibc2musl-setup`.
- A native interpreter path for glibc AppRun payloads: with Bubblewrap, musl
  is bound over the resolved GNU interpreter so the kernel loads the program
  through musl without a re-exec. `/proc/self/exe` keeps the program's
  identity and child execs stay on musl. Without Bubblewrap the launcher warns
  that child execs may use the system interpreter.
- Library-path ordering fix: the shim directory leads the search path and a
  caller's `LD_LIBRARY_PATH` follows it, so companion shims resolve without
  discarding the caller's order.
- `libmvec.so.1` companion, the `_Float128` long-double bridge, Linux-specific
  ABI additions, C23 integer parsing, the POSIX regex bridge, GNU aliases and
  descriptor wrappers. See `README.md` and `docs/DESIGN.md` for their limits.
- `make dist`, which creates `build/glibc2musl-0.2.0.tar.gz` with
  `git archive` from `HEAD` and refuses a dirty working tree.

### Release contents

Intended for publication:

- `Makefile`, `README.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `.gitignore`
- `src/` (including `src/libmvec/`), `include/`
- `scripts/glibc2musl-run`, `scripts/glibc2musl-setup`,
  `scripts/build-glibc-test.sh`, `scripts/validate-build-dir.sh`
- `scripts/categorize_symbols.py`, `scripts/build_report_fragments.py`,
  `scripts/patch_interp.py` (research tooling)
- `tests/`
- `docs/` (including this file, `docs/RELEASE-AUDIT.md` and the man pages
  `docs/glibc2musl-run.1` / `docs/glibc2musl-setup.1`)

Deliberately excluded from the source release:

- `build/` - generated binaries, downloaded runtimes, extracted AppImages and
  test output. Reproduce with `make` or `glibc2musl-run --setup`.
- `vendor/` - downloaded glibc, musl, gcompat, Debian packages, corpus
  binaries, AppImage fixtures and analysis data. Re-fetch as needed.
- `scripts/yapfast-desktop` - a local desktop-integration wrapper for one
  application.
- `scripts/mullvad-daemon-glibc.openrc` - an OpenRC service with
  machine-specific paths and a Mullvad installation.

The two local scripts are preserved in the working tree but are ignored by
`.gitignore`. `build/` and `vendor/` are also ignored. `make dist` archives
committed `HEAD` only, so ignored and uncommitted files cannot leak into the
release archive.

### Test inventory (at the time of writing)

- **23 glibc-linked shim tests** in `tests/run.sh`: `argp`, `backtrace`,
  `ctype`, `dl`, `fd_compat`, `float128_math`, `fortify`, `fts`,
  `glibc_extras`, `gnu_misc2`, `gnu_util`, `isoc23`, `largefile`,
  `linux_compat`, `locale_compat`, `malloc`, `misc`, `obstack`,
  `pthread_clock`, `regex_posix`, `resolv`, `strerror`, `ucontext`.
- **4 native runs** in `tests/native.sh` from 3 unique sources:
  `execinfo_selftest`, `obstack_selftest`, `obstack_selftest_nomacros`,
  `ucontext_selftest`.
- **libmvec consumption** via `make check-mvec` / `tests/libmvec/run.sh`.
- **Install and clean checks**: `make check-install`, `make check-clean`.
- **Runtime integration**: `make check-runtime` / `tests/runtime.sh` when a
  glibc runtime and Bubblewrap are available.
- **Opt-in checks not wired into `make check`**: `tests/release.sh`,
  `tests/arch-guards.sh`, `tests/sanitize.sh`, `tests/shim-appimage.sh`.

### Quality gates

Before tagging a release:

1. `make check` passes, including `check-native`, `check-clean`,
   `check-install` and `check-mvec`; shim tests either pass or are explicitly
   skipped for a missing fixture.
2. The version in the `Makefile` and both standalone scripts agrees, and
   `glibc2musl-run --version` / `glibc2musl-setup --version` print it. The
   loader's separate version string is checked too.
3. `make check-runtime` passes with a real glibc runtime and Bubblewrap, or
   the reason for skipping is recorded.
4. The opt-in suites (`tests/release.sh`, `tests/arch-guards.sh`,
   `tests/sanitize.sh`, `tests/shim-appimage.sh`) pass where their fixtures
   exist, or their skips are recorded.
5. `docs/` links resolve, code fences are balanced, and no published file
   contains a machine-specific home directory path. The man pages render
   without warnings (`man --warnings -l` or `groff -man -z`).
6. `LICENSE` and `THIRD_PARTY_NOTICES.md` agree with the actual provenance of
   shipped files. Re-audit source headers; do not assume notices were added.
7. A staged install (`make install DESTDIR=...`) contains the launcher, shim,
   `libmvec`, loader, README, LICENSE and third-party notices.
8. From a clean tree, `make dist` succeeds and the archive contains no
   `build/`, `vendor/` or machine-specific scripts.

### Known limitations in 0.2.0

- The native shim is experimental. It is not a full glibc ABI and there is no
  universal application compatibility claim.
- x86-64 Linux only; tested with musl 1.2.6. Other architectures, musl
  versions, compilers and kernels are unverified.
- No GNU `re_*` API is supplied. `REG_STARTEND` over a range that contains or
  extends past a NUL returns `REG_BADPAT`; offsets above `INT_MAX` return
  `REG_ESPACE`.
- `_Float128` is a long-double bridge: at most 64-bit significand accuracy,
  not correctly rounded binary128. `jnf128`/`ynf128` use double precision;
  NaN payloads and signaling state are not preserved.
- `libmvec.so.1` provides only the ten unmasked SSE baseline symbols for
  `exp`, `log`, `sin`, `cos` and `pow`. AVX variants, masked forms and
  `_finite` forms are absent.
- `pthread_attr_setaffinity_np` returns `ENOTSUP` for a non-empty CPU set.
  The 16-byte `__atomic_*_16` entry points are lock-based, not lock-free.
- Mixed glibc/musl DSOs in one process are unsupported. Glibc `FILE`, POSIX
  AIO blocks and loader internals are not interchangeable even when names
  match; glibc companion DSOs such as `libpthread.so.0` must not be loaded.
- `/proc/self/exe` identity is preserved only in the Bubblewrap
  native-interpreter path. In the plain shim path the loader re-execs into
  musl and the identity names musl's loader.
- The shim does not enforce glibc's versioned-symbol ABI. C23
  `scanf`/`wscanf` still use musl's parser.
- Limusic 1.5.0 opened its window through the native interpreter and shim on
  the Bubblewrap identity path, but it crashes on shutdown/SIGTERM, and its
  bundled `libgomp` uses initial-exec TLS that can exceed the static TLS
  surplus. These are individual observations, not a compatibility claim.
- For library resolution, the runtime launcher replaces only the multiarch
  library directory (`/usr/lib/x86_64-linux-gnu`) and the ELF interpreter
  path. Libraries the runtime does not provide can be resolved from the host;
  on a musl host that is incompatible with glibc. Every required glibc-built
  dependency must be added to the runtime explicitly. The launcher's warning
  is best-effort and does not inspect dependencies recursively.
- For AppImages, a signal sent only to the launcher wrapper can defer cleanup
  of the temporary directory until the application exits. Terminal signals
  and process-group signals reach the application.
- The runtime launcher needs a glibc runtime, Bubblewrap and a compatible
  kernel; it is not a sandbox. Type 1 AppImages and AppImages without an
  `AppRun` entry point are not supported.
- The shim advertises glibc 2.36 by default. This is a conservative floor,
  not the 2.41 version of the development fixture, and it does not mean glibc
  2.36 is fully implemented. `G2M_GLIBC_VERSION` overrides the reported value
  at runtime.
- Secure execution is refused: for setuid or file-capability programs
  (`AT_SECURE`), the shim loader exits 127 rather than re-executing into musl.
  Do not install the shim or its loader setuid.
- `glibc2musl-setup`'s download/extract path has no automated end-to-end test.
- The man pages are not installed because the Makefile does not install them
  yet; installation needs a Makefile change owned by the build agent.
- Notices are a recorded audit, not a permanent guarantee. The source headers
  carry the notices listed in `THIRD_PARTY_NOTICES.md`; re-audit before
  release. `src/loader/loader.c` is dual-licensed GPL-3.0-or-later OR MIT.

## 0.1.0 (historical, tag `v0.1.0`)

The following is the 0.1.0 release note kept as history. It describes the
tree at `v0.1.0`, not 0.2.0, and its version numbers and limitations are
historical.

### Versioning (0.1.0)

- Version: `0.1.0` (pre-1.0).
- `0.1.0` is written literally in the `Makefile` (`VERSION`) and in
  `scripts/glibc2musl-run` and `scripts/glibc2musl-setup` (`version=`). It is
  not generated from a single source, so all three must be updated together.
  The Makefile value also names the installed documentation directory.
- The compiled loader stub has its own version string (`glibc2musl loader
  0.1`); it is separate from the release version reported by the scripts.
- The shim's exported surface and the launcher's command-line options may
  change before 1.0. There is no stable ABI promise for the shim.

### Supported configuration (0.1.0)

The verified configuration is x86-64 Linux on Gentoo with musl 1.2.6, using
Bubblewrap for the runtime launcher. x86-64 is the only architecture with a
working build and test path. Other architectures, other musl versions and
non-Linux hosts are not supported in this release.

The runtime launcher is the general-purpose path. The musl shim is
experimental and implements only the APIs listed in `docs/DESIGN.md` and the
source tree.

### Release contents (0.1.0)

Intended for publication:

- `Makefile`, `README.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `.gitignore`
- `src/`, `include/`
- `scripts/glibc2musl-run`, `scripts/glibc2musl-setup`,
  `scripts/build-glibc-test.sh`, `scripts/validate-build-dir.sh`
- `scripts/categorize_symbols.py`, `scripts/build_report_fragments.py`,
  `scripts/patch_interp.py` (research tooling)
- `tests/`
- `docs/` (including this file)

Deliberately excluded from the source release:

- `build/` - generated binaries, downloaded runtimes, extracted AppImages and
  test output. Reproduce with `make` or `glibc2musl-run --setup`.
- `vendor/` - downloaded glibc, musl, gcompat, Debian packages, corpus
  binaries, AppImage fixtures and analysis data. Re-fetch as needed.
- `scripts/yapfast-desktop` - a local desktop-integration wrapper for one
  application.
- `scripts/mullvad-daemon-glibc.openrc` - an OpenRC service with
  machine-specific paths and a Mullvad installation.

The two local scripts are preserved in the working tree but are ignored by
`.gitignore`. `build/` and `vendor/` are also ignored.

### Quality gates (0.1.0)

Before tagging a release:

1. `make check` passes, including `check-native`, `check-clean` and
   `check-install`; shim tests either pass or are explicitly skipped for a
   missing fixture.
2. The version in the `Makefile` and both standalone scripts agrees, and
   `glibc2musl-run --version` / `glibc2musl-setup --version` print it.
3. `make check-runtime` passes with a real glibc runtime and Bubblewrap, or
   the reason for skipping is recorded.
4. `docs/` links resolve, code fences are balanced, and no published file
   contains a machine-specific home directory path.
5. `LICENSE` and `THIRD_PARTY_NOTICES.md` agree with the actual provenance of
   shipped files. Re-audit source headers; do not assume pending notices were
   added.
6. A staged install (`make install DESTDIR=...`) contains the launcher, shim,
   loader, README, LICENSE and third-party notices.

### Known limitations in 0.1.0

- For library resolution, the runtime launcher replaces only the multiarch
  library directory (`/usr/lib/x86_64-linux-gnu`) and the ELF interpreter
  path. Libraries the runtime does not provide can be resolved from the host;
  on a musl host that is incompatible with glibc. Every required glibc-built
  dependency must be added to the runtime explicitly. The launcher's warning
  is best-effort and does not inspect dependencies recursively.
- For AppImages, a signal sent only to the launcher wrapper can defer cleanup
  of the temporary directory until the application exits. Terminal signals
  and process-group signals reach the application.
- The shim is incomplete and cannot reproduce glibc's full ABI. It does not
  implement glibc symbol versioning.
- Mixing glibc and musl shared objects in one process is unsupported.
- The runtime launcher needs a glibc runtime, Bubblewrap and a compatible
  kernel; it is not a sandbox.
- Type 1 AppImages and AppImages without an `AppRun` entry point are not
  supported.
- Notices are present in the audited source headers as of 2026-12-06. Their
  status is tracked in `THIRD_PARTY_NOTICES.md`; re-audit before release.
- `src/loader/loader.c` is dual-licensed GPL-3.0-or-later OR MIT. The MIT
  grant remains available, and the file can also be distributed under the
  project's GPL-3.0-or-later license.
