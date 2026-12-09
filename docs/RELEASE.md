# Release notes

The checkout reports `0.2.0`. It is unreleased; `v0.1.0` is the release tag
in the repository history. See the [changelog](../CHANGELOG.md) for what
changed. There are no ABI or compatibility guarantees.

x86-64 is the only architecture this tree targets. The build needs Linux,
musl and LP64. The runtime launcher needs Bubblewrap and a matching
glibc runtime. Gentoo musl smoke tests and the Alpine build job tell us
about those runs, not which applications a release can support.

## Packaging

When bumping the version, check `Makefile`, both launcher scripts and their
man-page headers. The loader has its own string (`glibc2musl loader 0.2`
in this tree). The dependency checker still prints `0.1.0` in its text
report.

`make dist` creates `build/glibc2musl-0.2.0.tar.gz` by default. It packages
committed `HEAD`, refuses a dirty checkout, and doesn't include ignored
local fixtures or output. The archive is source code; it doesn't bundle a
glibc runtime. Check [third-party notices](../THIRD_PARTY_NOTICES.md) when
packaging.

`make install DESTDIR=/path/to/stage` stages under `/usr` by default.
`PREFIX` must be absolute. The install includes `glibc2musl-run`,
`glibc2musl-setup`, the `glibc2musl` symlink, the stub and libraries under
`lib/glibc2musl`, both man pages and selected docs. It doesn't install the
dependency checker or the corpus scanner. The build doesn't replace the
system ELF interpreter.

## Checks

`make check` covers architecture guards, native and glibc-linked fixtures,
the companion libraries, cleanup and staged install. The glibc-linked
shim and vector math checks need the Debian development sysroot described
in [CONTRIBUTING.md](../CONTRIBUTING.md). Check the log for skips.

The following are separate:

| Target | What it needs |
|---|---|
| `make check-runtime` | `bwrap`, a glibc-targeting compiler (`G2M_GLIBC_CC`) and a matching runtime (`G2M_TEST_RUNTIME`). Optional AppImages: `G2M_CLASSIC_APPIMAGE`, `G2M_MODERN_APPIMAGE`. |
| `make check-shim-appimage` | Built shim, `unsquashfs` and the fixtures described in [the test script](../tests/shim-appimage.sh). |
| `make check-sanitize` | A toolchain with sanitizer runtimes. See [the test script](../tests/sanitize.sh) for fixture and sanitizer settings. |
| `make check-release` | Musl toolchain and glibc development fixture. See [the test script](../tests/release.sh) for the runtime and archive checks. |

`G2M_GLIBC_CC` can be a command with arguments. The test splits it on
whitespace. `G2M_TEST_HOST_EXEC` can name a host-exec wrapper when the
runtime test is started from a development container. The APT download and
extraction path doesn't have a checked-in end-to-end test.

[GitHub CI](../.github/workflows/ci.yml) builds in Alpine 3.20 and runs
native, clean and staged install checks there. The Debian job checks
syntax and Markdown. Passing CI doesn't imply that fixture-dependent tests
or desktop applications passed.
