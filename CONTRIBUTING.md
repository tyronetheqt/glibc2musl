# Contributing

> This is a vibecoded project. AI wrote most of it, and I haven't audited it.
> It may be unsafe or break your system. Don't use it in production, on
> security-sensitive machines, or for important work. No ABI or compatibility
> guarantees.

Use the [bug report form](https://github.com/tyronetheqt/glibc2musl/issues/new?template=bug_report.yml)
with the commit, the exact command and the error. For shim bugs, include the
host musl version, where the binary came from and any extra library paths; a
small test that fails the same way helps. See [SECURITY.md](SECURITY.md) for
private vulnerability reports.

## Governance

The project is maintainer-led. See [GOVERNANCE.md](GOVERNANCE.md) for how
decisions, reviews, releases and maintainer roles work.

## Build and test

Build on x86-64 Linux with a musl-targeting compiler and GNU Make. On the
Alpine image used by [CI](.github/workflows/ci.yml), the packages are
`build-base make binutils coreutils`.

```sh
make -j
make check
```

`make check-native` runs the fixture-free C selftests. `make check` also runs
the architecture guards, install checks and companion library tests, skipping
glibc-linked checks when their fixture is missing. `make check-shim` fails if
the fixture is missing; give it a Debian amd64 development sysroot:

```sh
make check-shim G2M_GLIBC_SYSROOT=/path/to/sysroot
make check-mvec G2M_GLIBC_SYSROOT=/path/to/sysroot
```

The scripts also look in `vendor/glibc-deb/root`. To rerun one shim test, use
`tests/run.sh TESTNAME` with `G2M_GLIBC_SYSROOT` set. The runtime, AppImage,
sanitizer and release checks are opt-in (`make check-runtime`,
`check-shim-appimage`, `check-sanitize` and `check-release` respectively).
A glibc container can supply fixtures, but build and run the shim with musl.
`make check-userland` boots a Debian-ish userland in bwrap and runs journald,
systemd clients, a glibc bash ticker, coreutils, git and sqlite3 through the
shim; it needs `G2M_ROOTFS`, `G2M_APP_LIBS`, `G2M_GLIBC_RUNTIME` and skips otherwise.
`tests/bigapp-workflows.sh` does the same for complete applications (chromium,
ffmpeg, ghostscript, gimp, vlc and language runtimes) and compares every case
with a real glibc runtime; it takes the same three fixtures and skips without them.

## Patches

Keep the change small enough to review. For a new wrapper, point to the glibc
declaration or ABI you matched and say where the behavior differs. If you
change behavior, include a test that catches the bug and say what you ran or
skipped; a matching symbol name only shows that it can link.

Follow the surrounding C and POSIX `sh` style and the
[editor defaults](.editorconfig). Update [CHANGELOG.md](CHANGELOG.md) for
user-visible changes, and keep build output, downloaded fixtures and local
machine paths out of patches.

Contributions are accepted under LGPL-3.0-or-later. Sign off every commit
with `git commit -s` (Developer Certificate of Origin); the sign-off certifies
that you wrote the change or have the right to submit it under the project
license. If you adapt code, preserve the license headers and record the source
and required notices in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Keep
the loader's dual LGPL/MIT grant.
