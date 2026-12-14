# glibc2musl

glibc2musl is an independent project. It is not affiliated with or endorsed
by the GNU Project, the glibc developers or the musl project. The names
describe interoperability only; trademarks belong to their owners.

> [!WARNING]
> This project is vibecoded: AI wrote most of it, and I haven't thoroughly
> reviewed or audited it. It may be buggy or insecure, and it could break your
> system. Don't use it in production, on security-sensitive machines, or for
> anything important. I make no ABI or compatibility guarantees.

glibc2musl is an experimental shim that runs some glibc-linked Linux
binaries on musl. The same checkout includes a launcher that can use a real
glibc runtime instead; the shim is opt-in.

## Requirements

The default build needs x86-64 Linux with musl, a musl-targeting C compiler,
GNU Make and a shell. The real-glibc launcher also needs Bubblewrap (`bwrap`),
working mount namespaces and an existing `/lib64`.

## Build

```sh
make -j
```

For the i386 loader and shim, use an i386 musl toolchain and a separate build
directory:

```sh
make -j TARGET=i386 CC=i386-musl-gcc BUILD=build-i386
```

The launcher scripts and the glibc-linked test suite still target x86-64.

## Usage

Run a program through the shim:

```sh
./scripts/glibc2musl-run --shim ./program arg
```

To use real glibc, download a runtime with setup (on Debian or in a Debian
container), then launch against it:

```sh
./scripts/glibc2musl-setup --runtime "$HOME/.local/share/glibc2musl/runtime"
./scripts/glibc2musl-run --runtime "$HOME/.local/share/glibc2musl/runtime" \
  ./program arg
```

`glibc2musl-run --setup --desktop` forwards setup options, including the
desktop libraries. Type 2 AppImages are handled without FUSE.

## Limits

The shim covers a subset of glibc and makes no ABI guarantees. See the
[launcher man page](docs/glibc2musl-run.1).

## Tests

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for fixtures and opt-in checks.

## License

LGPL-3.0-or-later. See [LICENSE](LICENSE), [COPYING](COPYING) and
[COPYING.LESSER](COPYING.LESSER), plus
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party code.
