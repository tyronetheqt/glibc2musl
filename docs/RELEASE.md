# Packaging and checks

The checkout reports `0.2.0` (unreleased). See the [changelog](../CHANGELOG.md).

x86-64 is the only architecture this tree targets. The build needs Linux,
musl and LP64. The runtime launcher needs Bubblewrap and a matching
glibc runtime.

## Packaging

When bumping the version, check `Makefile`, both launcher scripts and their
man-page headers. Check the version strings in the loader and dependency
checker too.

`make dist` creates `build/glibc2musl-0.2.0.tar.gz` by default. It packages
committed `HEAD`, refuses a dirty checkout, and doesn't include ignored
local fixtures or output. The archive is source code; it doesn't bundle a
glibc runtime. Check [third-party notices](../THIRD_PARTY_NOTICES.md) when
packaging.

`make install DESTDIR=/path/to/stage` stages under `/usr` by default.
`PREFIX` must be absolute. The install includes `glibc2musl-run`,
`glibc2musl-setup`, `glibc2musl-check`, the `glibc2musl` symlink, the stub
and libraries under `lib/glibc2musl`, both man pages and selected docs. It
doesn't install the corpus scanner. The build doesn't replace the system
ELF interpreter.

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

### Application workflows

`tests/app-workflows.sh` is an opt-in, tracked test for real applications;
it is not part of `make check`. It runs Debian-built `sqlite3`, `git`,
`vim.tiny` and `openssl` through the shim build in `$BUILD` (default
`build/`) and through a matching glibc runtime, then compares both against
fixed expected output. It exercises plain shim mode only (no Bubblewrap,
`--native` or runtime launcher) and needs no network. The shim entry point is
`$BUILD/ld-linux-x86-64.so.2` with `G2M_LIBDIR=$BUILD/lib`, so the host's
installed GNU interpreter stub is never used.

```sh
G2M_APP_BIN=/path/to/apps/bin \
G2M_APP_LIBS=/path/to/glibc-app-libs \
G2M_GLIBC_RUNTIME=/path/to/glibc-runtime \
	sh tests/app-workflows.sh [sqlite] [git] [vim] [openssl]
```

`G2M_APP_BIN` must contain those four executables. `G2M_APP_LIBS` must hold
their glibc-built DSOs (for example libsqlite3, libreadline, libtinfo, libz,
libpcre2-8, libssl, libcrypto, libacl and libselinux). `G2M_GLIBC_RUNTIME`
must be a flat runtime directory with `ld-linux-x86-64.so.2`, `libc.so.6`,
`libm.so.6` and the other DSOs from one glibc version. With no case
arguments all four run. `G2M_KEEP=1` keeps the private `mktemp` workspace.
The exit status is 0 on success, 1 on failure and 77 when a fixture is
missing.

`G2M_GLIBC_CC` can be a command with arguments. The test splits it on
whitespace. `G2M_TEST_HOST_EXEC` can name a host-exec wrapper when the
runtime test is started from a development container. The APT download and
extraction path doesn't have a checked-in end-to-end test.

[GitHub CI](../.github/workflows/ci.yml) builds in Alpine 3.20 and runs
native, clean and staged install checks there. The Debian job checks
syntax and Markdown. Passing CI doesn't imply that fixture-dependent tests
or desktop applications passed.

### sed regex

`tests/sed-regex.sh` is an opt-in check for sed's GNU regex use. It runs a
Debian-built `sed` through the shim build in `$BUILD` and through a matching
glibc runtime, then compares the results. sed sets
`RE_NO_POSIX_BACKTRACKING` for every regex; the shim accepts and ignores it,
as glibc's engine does. Set `G2M_SED_BIN`, `G2M_APP_LIBS` and
`G2M_GLIBC_RUNTIME` (and optionally `BUILD`); a missing fixture exits 77.
Two known ambiguous-capture cases report XFAIL, or XPASS when they start
matching.
