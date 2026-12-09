# Where the shim can help

The normal build uses stock musl. Changes in scope here are wrappers,
preload hooks and musl-linked companion libraries. The small
[IRELATIVE experiment](../src/loader/irelative/README.md) is outside the
build and isn't a plan to ship a patched loader.

## What makes a wrapper worth trying

Start with a specific binary and the call that's failing. A separate name,
such as a `*64` alias with the same types on x86-64, may need very little
code. If an API takes a caller-owned object, check who reads the bytes and
how. The installed headers and a glibc-linked fixture are useful here.
Passing a test linked against musl alone won't catch a glibc layout error.

Some bridges already handle differences at that boundary, including POSIX
regex and selected pthread objects. Read the [design notes](DESIGN.md) for
the current behavior. A preflight that resolves all the symbol names
doesn't establish the behavior of any of those calls.

Use real glibc for cases that require private loader state, IFUNC
relocations, glibc TLS or thread control blocks, arbitrary NSS/gconv
modules, or glibc `FILE` field access. Adding a name to the preload
doesn't supply those ABIs. A musl rebuild may also be an option if the
application or library has source available.

The earlier roadmap compared glibc 2.41 with musl 1.2.6. For its layout
measurements, subsystem notes and old work list, see the
[archived roadmap](https://github.com/tyronetheqt/glibc2musl/blob/d740c5a/docs/GLIBC-BRIDGE-ROADMAP.md)
or `git show d740c5a:docs/GLIBC-BRIDGE-ROADMAP.md`. Its milestones were
proposals; use the current source for implementation status.
