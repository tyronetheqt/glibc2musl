# Symbol versions

Glibc can ship two definitions of the same symbol under different versions.
An executable or library records the version it expects, and glibc's
loader selects a matching definition. On the musl 1.2.6 baseline, musl uses
the definition's hidden bit but doesn't match a caller's requested glibc
version. A name can resolve to an implementation with different behavior
or a different layout.

The shim relies on musl for relocation. Its [dlvsym
wrapper](../src/lib/misc.c) calls `dlsym` and discards the version argument.
Separate names such as `__isoc23_strtol` can have separate wrappers.
Caller checks in some object bridges are about libc layout, and don't
select a `GLIBC_*` version. The version reported by `gnu_get_libc_version`
doesn't change the loader's behavior.

The December 8, 2026 notes compared glibc 2.41 DSOs and the then-local
Debian corpus. They found examples of changed contracts under the same name,
including old condition-variable and `glob` variants. The absence of those
imports in that corpus says nothing about another binary. Use real glibc
when the binary needs version-specific behavior.

See the [archived research](https://github.com/tyronetheqt/glibc2musl/blob/d740c5a/docs/SYMBOL-VERSIONS.md)
for the version census and the dispatch approaches considered, or run
`git show d740c5a:docs/SYMBOL-VERSIONS.md`.
