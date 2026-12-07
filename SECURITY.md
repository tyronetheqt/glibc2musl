# Security policy

## Supported versions

glibc2musl is pre-1.0. Only the latest 0.2.x release line is supported.

| Version | Supported |
|---|---|
| 0.2.x | Yes (current) |
| 0.1.x | No |

## Reporting a vulnerability

Please report security issues privately through GitHub's vulnerability
reporting for this repository:

<https://github.com/tyronetheqt/glibc2musl/security/advisories/new>

Do not open a public issue for a suspected vulnerability. A personal email
address is not listed as a contact; use the advisory form or contact a
repository maintainer through GitHub.

Include as much as you can:

- Affected version or commit.
- The command or mode involved (runtime launcher, `--shim`, AppImage, setup,
  build or install).
- A minimal reproducer, if one is safe to share.
- Impact and any known mitigations.

Reports are handled on a best-effort basis. Please allow time for a fix and
coordinate disclosure before publishing details.

## Trust model

- **AppImages are untrusted inputs.** Running one extracts and executes its
  payload with your user privileges. The launcher validates Type 2 structure,
  the ELF runtime and payload offset (and SquashFS names when host
  `unsquashfs` extracts), but it does not verify signatures or decide whether
  the payload is trustworthy. Only run AppImages you trust.
- **Runtime directories are executable code.** A glibc runtime supplies the
  loader and libraries that the application executes. `glibc2musl-setup`
  obtains Debian packages through `apt-get`, whose archive signatures are
  checked by the Debian keyring, but a runtime passed with `--runtime` or
  `G2M_RUNTIME` is trusted as-is. Do not point the launcher at a directory
  you do not trust.
- **The launcher is not a sandbox.** Bubblewrap is used to build a mount
  namespace that places the glibc runtime where the program expects it. It
  does not restrict filesystem, network, device or process access. The
  application keeps the invoking user's access to host files and devices.
- **The shim is not an isolation boundary.** It preloads a compatibility
  library and an interpreter into the process. It does not enforce glibc's
  versioned-symbol ABI, and mixing glibc and musl shared objects in one
  process is unsupported. Environment variables such as `LD_PRELOAD`,
  `LD_LIBRARY_PATH` and the `G2M_*` settings are code-execution controls;
  treat them as such.
- **Secure execution is refused.** The loader stub deliberately exits when
  `AT_SECURE` is set. Do not install the launcher, loader or shim setuid or
  setgid; that configuration is unsupported.

## Scope

In scope:

- `scripts/glibc2musl-run`, `scripts/glibc2musl-setup` and the build/install
  helpers.
- The loader stub, `libglibc2musl.so.1`, `libmvec.so.1` and companion shims.
- Unsafe extraction, path traversal, symlink races, temporary-file handling,
  command injection and library-path hijacking.
- Crashes or memory corruption while parsing an AppImage, runtime or other
  untrusted input.

Out of scope:

- Bugs in a glibc runtime, musl, Bubblewrap, the kernel, or an AppImage's own
  application and bundled libraries.
- The expected fact that running a malicious AppImage or pointing at a
  malicious runtime executes code.
- The documented absence of sandboxing, and host or kernel misconfiguration.
- Anything that requires an unsupported setuid/setgid installation.
