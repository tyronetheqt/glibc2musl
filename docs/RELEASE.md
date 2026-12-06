# Release notes: glibc2musl 0.1.0

This file records the scope and constraints of the 0.1.0 source release. It
is a project governance document, not a guarantee of API stability.

## Versioning

- Version: `0.1.0` (pre-1.0).
- `0.1.0` is written literally in the `Makefile` (`VERSION`) and in
  `scripts/glibc2musl-run` and `scripts/glibc2musl-setup` (`version=`). It is
  not generated from a single source, so all three must be updated together.
  The Makefile value also names the installed documentation directory.
- The compiled loader stub has its own version string (`glibc2musl loader
  0.1`); it is separate from the release version reported by the scripts.
- The shim's exported surface and the launcher's command-line options may
  change before 1.0. There is no stable ABI promise for the shim.

## Supported configuration

The verified configuration is x86-64 Linux on Gentoo with musl 1.2.6, using
Bubblewrap for the runtime launcher. x86-64 is the only architecture with a
working build and test path. Other architectures, other musl versions and
non-Linux hosts are not supported in this release.

The runtime launcher is the general-purpose path. The musl shim is
experimental and implements only the APIs listed in `docs/DESIGN.md` and the
source tree.

## Release contents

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

## Quality gates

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

## Known limitations in 0.1.0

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
