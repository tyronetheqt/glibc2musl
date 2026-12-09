# glibc2musl

> [!WARNING]
> This project is vibecoded: AI wrote most of it, and I haven't thoroughly
> reviewed or audited it. It may be buggy or insecure, and it could break your
> system. Don't use it in production, on security-sensitive machines, or for
> anything important. I make no ABI or compatibility guarantees.

glibc2musl is an experimental shim for running some glibc-linked Linux
binaries on musl. The same checkout has a launcher that can use real glibc
instead. The shim is opt-in; the launcher defaults to real glibc.

## Try it from a checkout

### Shim mode

The shim targets x86-64 Linux with musl. Build it with a musl-targeting
compiler and GNU Make:

```sh
make -j
./scripts/glibc2musl-run --shim ./program arg
```

No glibc runtime or Bubblewrap is needed for that command. If the program
needs extra application libraries, `--lib-path DIR` adds them after the
shim directory. `G2M_MUSL_LOADER` overrides `/lib/ld-musl-x86_64.so.1`.
To try the dependency check, add `--check` before the program. It can spot
some missing or mismatched libraries; a clean report doesn't tell you
whether the program will work.

### Real-glibc mode

For the real-glibc path, run setup on x86-64 Debian or in a Debian container
that shares the destination directory. It needs `apt-get`, `dpkg-deb` and
the Debian archive keyring. It downloads Debian trixie amd64 packages
without sudo and won't overwrite an existing runtime.

```sh
# On Debian, or in the Debian container:
./scripts/glibc2musl-setup --runtime "$HOME/.local/share/glibc2musl/runtime"

# On the musl host:
./scripts/glibc2musl-run --runtime "$HOME/.local/share/glibc2musl/runtime" \
  ./program arg
```

The host needs `bwrap`, working mount namespaces and an existing `/lib64`.
If `/usr/lib/x86_64-linux-gnu` is absent, it also needs Bubblewrap's overlay
options and kernel support for that overlay. Setup's `--desktop` adds some
desktop libraries.

Both modes handle Type 2 AppImages without FUSE. `--shim` needs an embedded
runtime that can extract itself without glibc, or `unsquashfs`. The extracted
payload needs an executable `AppRun`. See the [launcher man
page](docs/glibc2musl-run.1) for the differences between the modes.

## How it works

With `--shim`, a small loader stub execs musl's loader with
`--preload libglibc2musl.so.1` (using the shim's path) and a library path
that puts the shim directory first. Musl does the loading. The shim supplies
selected glibc names and translates some calls and object layouts.
`--shim --native` instead points the GNU interpreter path at musl inside
Bubblewrap and sets `LD_PRELOAD` there. Some AppImage launches also take
that path.

The default launcher mounts a matching glibc loader and library directory
inside Bubblewrap. Glibc then handles its own relocations, versioned symbols,
TLS and `dlopen`. The launcher gives the program access to the host's files
and devices. It does not sandbox the app.

## Status / Known limitations

- **Symbol versions and loading:** `dlvsym` ignores the requested version;
  `dlmopen` ignores the namespace and calls `dlopen`. The shim does not add
  glibc's IFUNC handling, loader internals or TLS layout. A library using
  initial-exec TLS can fail if it is loaded late. A glibc-only library or
  plugin can still fail to load or crash even if its imports resolve.
- **Objects:** the `_IO_*` wrappers take musl `FILE *` objects. Glibc's
  `_IO_2_1_*` stream objects and libio vtables aren't implemented.
  `_IO_file_init` is a no-op; `__fseterr` doesn't set the error flag.
  Some pthread objects have bridges, but glibc process-shared mutexes and
  sharing one lock between the two ABIs aren't supported.
- **NSS and locales:** some `files` and `dns` NSS entry points exist.
  There's no support for loading arbitrary glibc NSS modules. `res_nquery`
  and `res_nsend` ignore the supplied resolver state. Locale wrappers cover
  some ctype fields; they don't implement glibc's locale internals.
  Some numeric `_l` calls ignore the locale, and `__gconv_open` reports no
  conversion.
- **Other stand-ins:** `mallinfo` and `mallinfo2` return zeros. The SELinux
  companion always reports SELinux disabled. `libresolv.so.2` and
  `libtirpc.so.3` are name shims; the preload supplies selected functions.
  `libmvec.so.1` has ten baseline SSE functions, and `_Float128` math
  generally goes through x86 `long double` at lower precision.
- **Execution:** the stub refuses `AT_SECURE` with exit 127. In plain shim
  mode the kernel's `/proc/self/exe` points to musl's loader; the shim has
  workarounds for some libc calls. Child execs can still hit the host
  interpreter. Don't install the loader setuid or replace a system loader.
- **Real-glibc mode:** missing dependencies can fall through to incompatible
  host libraries. The warning only checks direct dependencies when
  `readelf` is available. The runtime mount isn't a whole glibc userspace.

The build requires the LP64 ABI. Other architectures are rejected and
unverified. The repo has Gentoo musl run notes and an Alpine 3.20 build job.
Void-musl and other distro setups are unverified. The
[application notes](docs/SHIM-APPS.md) are old smoke tests, not a support list.

## What I'd try first

Use a native musl build if one is available. If you need a shim, try your
distro's [gcompat](https://git.adelielinux.org/adelie/gcompat) package first.
It uses the same general loader-and-preload approach. I don't have results
that show this shim is a better replacement.

For apps that need glibc itself, I'd use a glibc chroot or container, or a
Flatpak if the app comes that way. A full glibc userspace avoids the shim's
ABI guesses. This project's Bubblewrap launcher can be handy for a quick
test with real glibc, but it still shares most of the host.

## Working on it

`make check` runs builds and fixture-free checks; it also runs the
glibc-linked tests if a development sysroot is available. See
[CONTRIBUTING.md](CONTRIBUTING.md) for fixtures and the opt-in tests.

For packaging, `make install DESTDIR="$PWD/build/stage"` stages the shim,
launcher, setup script and man pages. The install includes `glibc2musl`
as an alias for `glibc2musl-run`. See the [release notes](docs/RELEASE.md)
for details and the [design notes](docs/DESIGN.md) for source references.

GPL-3.0-or-later. See [LICENSE](LICENSE) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for file-specific notices.
