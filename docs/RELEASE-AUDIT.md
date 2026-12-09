# Old release audit

The December 7, 2026 audit looked at `1158e77` on x86-64 Gentoo musl
1.2.6. It covered a staged install, a source archive, local test runs and
the then-current docs. It predates the 0.2.0 version bump and much of the
shim code.

The audit found that the version in the tree didn't distinguish it from
the `v0.1.0` tag, and it couldn't fetch the GitHub remote anonymously.
Fixture coverage was thin, especially for runtime setup. Those findings
describe that checkout. CI, `make dist` and man-page installation are in
the current tree; see [RELEASE.md](RELEASE.md) for the current checks.

This is a release-process record. It doesn't establish that any revision
has had a security audit. For the original findings, test logs and
follow-up notes, see the [archived audit](https://github.com/tyronetheqt/glibc2musl/blob/d740c5a/docs/RELEASE-AUDIT.md)
or `git show d740c5a:docs/RELEASE-AUDIT.md`.
