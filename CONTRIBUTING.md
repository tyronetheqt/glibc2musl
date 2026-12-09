# Contributing

> This is a vibecoded project. AI wrote most of it, and I haven't audited it.
> It may be unsafe or break your system. Don't use it in production, on
> security-sensitive machines, or for important work. No ABI or compatibility
> guarantees.

Use the [bug report form](https://github.com/tyronetheqt/glibc2musl/issues/new?template=bug_report.yml).
Include the commit, the exact command and the error. For shim bugs, include
the host musl version, where the binary came from and any extra library
paths. A small test that fails the same way helps.
See [SECURITY.md](SECURITY.md) for private vulnerability reports.

## Build and test

Build on x86-64 Linux with a musl-targeting compiler and GNU Make. On the
Alpine image used by [CI](.github/workflows/ci.yml), the packages are
`build-base make binutils coreutils`.

```sh
make -j
make check
```

`make check-native` runs the fixture-free C selftests. `make check` also
runs the architecture guards, clean and staged install checks, and
companion library tests. It skips glibc-linked checks when their fixture is
missing. `make check-shim` fails if the fixture is missing; give it a Debian
amd64 development sysroot with headers, startup objects and libraries:

```sh
make check-shim G2M_GLIBC_SYSROOT=/path/to/sysroot
make check-mvec G2M_GLIBC_SYSROOT=/path/to/sysroot
```

The scripts also look in `vendor/glibc-deb/root`. To rerun a single shim
test after building, use `tests/run.sh TESTNAME` with `G2M_GLIBC_SYSROOT`
in the environment. The runtime, shim AppImage, sanitizer and release checks
are opt-in; see [docs/RELEASE.md](docs/RELEASE.md). A glibc container can
supply fixtures, but use musl for the shim build and execution.

## Patches

Keep the change small enough to review. For a new wrapper, point to the
glibc declaration or ABI you matched, and say where the behavior differs.
If you change behavior, include a test that can catch the bug and say what
you ran or skipped. A matching symbol name only shows that it can link.

Follow the surrounding C and POSIX `sh` style and the
[editor defaults](.editorconfig). Update [CHANGELOG.md](CHANGELOG.md) for
user-visible changes. Keep build output, downloaded fixtures and local
machine paths out of patches.

Contributions can be distributed under GPL-3.0-or-later. If you adapt code,
preserve the license headers and record the source and required notices in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Keep the loader's dual
GPL/MIT grant.
