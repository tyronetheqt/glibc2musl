# Contributing to glibc2musl

Thanks for helping. This project runs glibc-linked Linux programs on an
x86-64 musl host, and it depends on behavior differences between glibc and
musl, so changes should be built and tested on musl first.

## Platform and build prerequisites

The supported development target is x86-64 Linux with a musl-targeted C
compiler and GNU Make.

Required:

- x86-64 Linux.
- A musl-targeting C compiler (`gcc` or `clang`) and GNU Make.
- POSIX shell utilities (`sh`, `sed`, `grep`, `realpath`, `mktemp`).

Optional, for the fixture-dependent tests:

- A Debian glibc development sysroot (headers, crt objects and `libc.so.6`)
  for the shim tests. Set `G2M_GLIBC_SYSROOT` to it.
- Bubblewrap (`bwrap`), a glibc runtime directory and a glibc-targeting
  compiler for the runtime launcher tests.
- `unsquashfs` and AppImage fixtures for the AppImage tests.

On Alpine, a minimal build environment is:

```sh
apk add build-base make binutils coreutils
make -j
```

On a musl host that keeps a Debian container for glibc tooling, run the build
and the musl-side tests on the host, not inside the glibc container. The
container can supply glibc test fixtures or a glibc compiler, but it cannot
validate the musl build.

## Build and test on musl

Build first, then run the fixture-free checks:

```sh
make all
make check-native
make check-clean
make check-install
```

`make check-native` builds the selftests directly against the shim sources,
so it needs no glibc sysroot. `make check-clean` and `make check-install`
exercise build-directory validation, cleanup and a staged install.

With fixtures available, the full and focused suites are:

```sh
make check                 # everything that can run with the available fixtures
make check-shim            # glibc-linked shim tests (needs G2M_GLIBC_SYSROOT)
make check-mvec            # libmvec consumption tests (needs the glibc fixture)
make check-runtime         # launcher integration (needs bwrap + a glibc runtime)
```

Opt-in suites that are not part of `make check` include `tests/release.sh`,
`tests/arch-guards.sh`, `tests/sanitize.sh` and `tests/shim-appimage.sh`.
Each header lists the fixtures it needs.

CI builds in an Alpine (musl) container and runs the fixture-free checks plus
`sh -n` syntax checks. A Debian (glibc) container only runs POSIX shell syntax
checks and documentation checks; it does not replace musl testing.

## Style

The repository's `.editorconfig` records the basics.

- **C:** tabs for indentation, 8-column tab width, 80-column lines. Follow the
  surrounding file: `/* ... */` comments, braces on the next line for function
  definitions, and the `G2M_EXPORT`/`g2m_` naming used by the shim. Keep
  platform assumptions explicit and guarded; the build target is Linux,
  x86-64 and LP64 only.
- **Shell:** POSIX `sh`, not bash. Start scripts with `#!/bin/sh` and
  `set -eu`, quote expansions, use `case` for option parsing, and keep the
  existing tab indentation. Test with `sh -n` and, when possible, both
  dash and busybox ash.
- **Markdown and docs:** hard-wrap near 80 columns, keep code fences
  balanced, use relative links for repository files, and do not add
  machine-specific paths.
- **Commits:** short imperative subject, then a body explaining behavior and
  tests run.

## Submitting changes

- Keep changes focused and include a test when behavior changes.
- Run the musl checks above before opening a pull request.
- Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
- Do not commit secrets, credentials, downloaded runtimes, AppImages,
  `vendor/` corpora, `build/` output, or machine-specific scripts and paths.
  Use environment variables or `$HOME`-relative examples in documentation.
- Keep the version strings in `Makefile`, `scripts/glibc2musl-run` and
  `scripts/glibc2musl-setup` in sync when preparing a release.

## Licensing

The project is licensed under GPL-3.0-or-later (see `LICENSE`).
Contributions are accepted under the same license: by submitting a change you
agree that it may be distributed under GPL-3.0-or-later.

If you incorporate third-party material, keep its license headers intact and
record the provenance and required notices in `THIRD_PARTY_NOTICES.md`. Do not
add code you cannot license compatibly. `src/loader/loader.c` is additionally
available under MIT; preserve that dual-license notice when editing it.
