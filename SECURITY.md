# Security

This is mostly AI-generated hobby code. I haven't audited it. No version
has a security support commitment, and fixes are best effort.

## Report a problem

Use GitHub's [private vulnerability report
form](https://github.com/tyronetheqt/glibc2musl/security/advisories/new) if
it's enabled on the repo. If it isn't available, contact me through GitHub
to arrange a private channel. Please keep vulnerability details out of
public issues.

Include the commit or version, the launch mode or component involved, and
what can go wrong. A short reproduction is useful if you can share it
privately. There is no promised response or fix time.

## What the launcher trusts

Bubblewrap is used for mounts. The launcher uses a writable bind of the
host root and rebinds `/dev`; the program still has the user's access to
host files and devices. A read-only `--bind` changes one mount.

An AppImage is executable code. Extraction may run its embedded runtime,
and the launcher then runs `AppRun`. The shim's SquashFS checks are
format checks. The launcher doesn't verify AppImage signatures. A custom
glibc runtime also supplies executable code and is used as given. Setup
uses APT and the Debian archive keyring for its downloads.

The shim loader stub exits if it receives `AT_SECURE`. That check only
applies when the kernel starts the stub in secure mode. Don't run the tools
with elevated privileges or use them for setuid, setgid or file-capability
launches. The preload and library path settings choose code to load; keep
them under your control.

Use this process for security bugs in the launcher, extraction, setup,
build/install code or shim. For a bug confined to an upstream dependency
or to the app itself, use that project's reporting channel.
