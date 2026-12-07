# Release readiness audit: glibc2musl 0.1.0+

- **Audit date:** 2026-12-07
- **Repository:** `/home/drybreakfast/Projects/glibc2musl`
- **Audited revision:** `1158e77` (`Extend native shim compatibility`), branch `main`
- **Environment:** Gentoo Linux x86-64, musl 1.2.6, kernel `6.18.65-gentoo-dist-bin`,
  GCC 16.2.1, GNU Make, Bubblewrap, `unsquashfs`, `mksquashfs`
- **Primary focus:** the native musl shim (`src/lib`, `src/libmvec`, loader stub).
  The runtime launcher is audited as the project's supported path, as labelled
  in `README.md`.
- **Method:** source and documentation inspection, git history/tag/remote
  inspection, `git archive` inspection, staged install, builds and test runs on
  the target environment.
- **Concurrent-work note:** the audit started from a clean tree at `1158e77`.
  While it was running, unrelated uncommitted work appeared in the working
  tree (`include/g2m.h`, `scripts/glibc2musl-setup`,
  `src/loader/loader.c` and new untracked `tests/{arch-guards,release,sanitize}.sh`).
  That work is not part of this audit, is not included in any finding below,
  and must be reviewed and re-tested before release. All line references are
  to `HEAD` (`1158e77`) unless explicitly said otherwise.

> **Status update (2026-12-07, after this audit):** this audit was run at
> `1158e77` while every version string still said 0.1.0. It is kept as the
> historical record and is not re-run here. In the current 0.2.0
> documentation: the version is 0.2.0 in the Makefile and both standalone
> scripts (the loader reports `glibc2musl loader 0.2`), `tests/install.sh`
> takes the version from the Makefile, `make dist` exists, the shim inventory
> is 23 glibc-linked tests plus 4 native runs and libmvec, and the opt-in
> `tests/{release,arch-guards,sanitize,shim-appimage}.sh` scripts exist. The
> private project remote still cannot be read anonymously; setup testing,
> the coverage gaps, the lack of CI and the other findings below still need
> re-checking. Version numbers and test counts in the body describe the
> audited revision, not the current tree.
>
> **Documentation follow-up:** REL-07 (the shim's glibc 2.36 default is now
> explained as a conservative floor with `G2M_GLIBC_VERSION` override),
> REL-12 (secure-exec refusal with exit 127 is documented in README and
> DESIGN) and REL-13 (the notices wording no longer implies every file has an
> SPDX header) have been addressed in documentation. Man pages
> `docs/glibc2musl-run.1` and `docs/glibc2musl-setup.1` were added; installing
> them still needs a Makefile change. These are documentation changes only;
> the audit's test and code findings are unchanged.

Status words used below:

- **Verified** - reproduced in this audit, with the evidence shown.
- **Risk** - a real concern that has not been shown to break a release.
- **Unverified** - could not be checked in this environment.
- **Blocker** - should be resolved before a public release.

> The repository labels the native shim **experimental** and the runtime
> launcher **supported** (`README.md:5-6`). This audit keeps those labels. The
> requested "native shim primary" framing does not match the repository's own
> status language; if the shim is now meant to be the primary path, the status
> text is itself out of date.

## 1. Executive summary

The tree is technically release-quality on the tested platform. All in-tree
test entry points pass, the source archive builds, installs and tests cleanly,
and no personal paths, hostnames or secrets were found in tracked content or
history.

The release is **not ready to be published as-is** because of two process
blockers:

1. **The release identity is ambiguous.** `HEAD` is three commits and 8,325
   inserted lines past the annotated `v0.1.0` tag, but every version string
   still says `0.1.0`. Publishing `HEAD` as `0.1.0` would mislabel a
   substantially different tree; publishing the tag is coherent but does not
   include the current native-shim work.
2. **The public destination is not reachable anonymously.** The documented
   GitHub remote returns 404 without credentials and `git ls-remote` asks for
   a username, so the repository is private or does not exist at that URL, and
   the presence of the release tag on the remote cannot be verified.

Secondary issues are documentation and release engineering: `docs/RELEASE.md`
describes only the `0.1.0` tag tree, the version literal is duplicated in more
places than the docs claim (including `tests/install.sh`), and there is no
enforced archive target, so a naive `tar` of the working tree would ship
`build/`, `vendor/`, machine-specific helper scripts and binaries containing
local debug paths.

## 2. Prioritized findings

| ID | Severity | Finding | Evidence |
|---|---|---|---|
| REL-01 | **P0 Blocker** | `HEAD` is not the `v0.1.0` release commit and has not been version-bumped. | `git describe --tags` = `v0.1.0-3-g1158e77`; `git diff --shortstat v0.1.0..HEAD` = `28 files changed, 8325 insertions(+), 144 deletions(-)`; `Makefile:8`, both scripts, README and docs all still say `0.1.0`. |
| REL-02 | **P0 Blocker** | The public remote cannot be read anonymously; the release tag's presence there is unverified. | Anonymous fetch of `https://github.com/tyronetheqt/glibc2musl` returned HTTP 404; `git ls-remote origin` prompted for credentials; no `gh` CLI is installed. |
| REL-03 | **P1** | `docs/RELEASE.md` is a `0.1.0`-only document and is stale relative to `HEAD`. | `docs/RELEASE.md:1-3,75`; post-tag features (libmvec, regex bridge, `_Float128`, fd/linux compat) have no release-note entry there; README instead has a separate "Development after 0.1.0" section (`README.md:197`). |
| REL-04 | **P1** | The version literal is duplicated beyond the three places the release notes name; a version bump breaks `check-install` unless `tests/install.sh` is also edited. | `docs/RELEASE.md:9-11` names `Makefile` and two scripts; `tests/install.sh:46-47,72` hardcode `glibc2musl-0.1.0`; README, DESIGN and RELEASE also contain the literal. |
| REL-05 | **P1** | There is no enforced source-archive target. `.gitignore` protects only git-aware commands. | No `dist`/`tarball` target in `Makefile`; a naive `tar` of the working tree would include ignored `build/` and `vendor/`; `strings build/lib/libglibc2musl.so.1` contains `/home/drybreakfast/Projects/glibc2musl` debug paths. |
| REL-06 | **P2** | The loader reports `0.1` while everything else reports `0.1.0`. | `src/loader/loader.c:188` prints `glibc2musl loader 0.1`; `Makefile:8` and both scripts say `0.1.0`. The difference is documented at `docs/RELEASE.md:13-14`, but remains a consistency trap. |
| REL-07 | **P2** | The shim advertises glibc `2.36` to applications, which is undocumented and differs from the `2.41` test fixture. | `include/g2m.h:17-19` (HEAD); `src/lib/version.c:8-12`; the test sysroot is Debian trixie glibc `2.41` (`tests/run.sh:18`). |
| REL-08 | **P2** | Native-shim AppImage coverage exists but is not wired into any Make target. | `tests/shim-appimage.sh:1-14` ("not wired into make check"); no Makefile target invokes it. It passes when run manually (section 10). |
| REL-09 | **P2** | `glibc2musl-setup` has no automated test. | No Make target or test file exercises it; only `--version`/`--help` were checked manually. The download/extract path is central to runtime mode. |
| REL-10 | **P2** | Several shim surfaces have no direct test. | `libresolv.so.2` is not loaded by any test binary (`readelf -d build/tests/resolv` shows only `libc.so.6`); `src/lib/stdio.c` and `src/lib/version.c` have no dedicated test; the regex bridge's musl-caller path and the AppImage bwrap `/proc/self/exe` identity claim are not asserted in-tree. |
| REL-11 | **P2** | No continuous integration or hosted test configuration. | No `.github/`, `.gitlab-ci.yml` or equivalent among tracked files. |
| REL-12 | **P2** | Secure-exec (setuid/file-capability) programs are refused by the loader, but this is only documented in a code comment. | `src/loader/loader.c:144-154` returns 127 when `AT_SECURE` is set; no README/DESIGN mention. |
| REL-13 | **P3** | `THIRD_PARTY_NOTICES.md`'s status sentence can be read as claiming SPDX headers on every audited file; only nine files carry one. | `THIRD_PARTY_NOTICES.md:11-12`; SPDX hits are limited to `include/{argp,fts,obstack}.h`, `src/lib/{fts,obstack,ucontext}.c`, `src/loader/loader.c`, `src/libmvec/libmvec.c`, `tests/libmvec/consumer.c`. |
| REL-14 | **P3** | Minor Makefile/doc inconsistencies. | `Makefile:169-175` describes `check` without `check-mvec` although `Makefile:86` runs it; `Makefile:19-20` says the musl loader is "discovered from ldd" but the value is hardcoded. |
| REL-15 | **P3** | The `v0.1.0` release tag is annotated but unsigned. | `git cat-file -p v0.1.0` has a tagger and message but no PGP signature. |
| REL-16 | **P3** | Public-project polish is incomplete. | No `CHANGELOG`, `CONTRIBUTING`, `SECURITY` or code of conduct; `scripts/build_report_fragments.py` and `scripts/categorize_symbols.py` are mode 0644 while `scripts/patch_interp.py` is 0755; installed shared libraries are mode 0755. |
| REL-17 | **P3** | The SquashFS path check validates entry names but not symlink targets. | `scripts/glibc2musl-run:315-337` rejects names outside `squashfs-root` and `..` components, but a payload symlink with an absolute target is not inspected. Treat AppImages as trusted input unless this is hardened. |

## 3. Repository, git state, history, tag and remote

**Repository state at audit time:**

| Item | Value |
|---|---|
| Working tree | Clean at the start and end of the main test runs; concurrent uncommitted edits appeared during the audit (see the concurrent-work note) |
| Branch | `main`, tracking `origin/main`, `+0 -0` against the last known tracking ref |
| `HEAD` | `1158e77 Extend native shim compatibility` |
| Commits | 5 total: `2385371`, `5878a3d` (`Release 0.1.0`), `f25a0b8`, `b8727df`, `1158e77` |
| Tags | `v0.1.0` (annotated, unsigned) on `5878a3d` |
| Other refs | `refs/remotes/origin/main` only; no other branches, tags or stashes |
| Remote | `origin https://github.com/tyronetheqt/glibc2musl.git` (fetch and push) |
| Author identity in history | `usomi <50047354+tyronetheqt@users.noreply.github.com>` for every commit and the tag |
| `git fsck` | Clean; no dangling or corrupt objects reported |
| Largest object in history | 54,747-byte `docs/RESEARCH-SYMBOLS.md`; no accidentally committed binaries |

- **Verified:** history contains no `build/` or `vendor/` entries in any commit.
- **Verified:** no merge commits, no signed commits, no co-author or personal
  email addresses in commit metadata.
- **Blocker (REL-01):** the tag is three commits behind `HEAD`. The tag tree is
  green (section 11), so publishing `v0.1.0` itself is viable; publishing
  `HEAD` under the same version is not.
- **Blocker (REL-02):** `git ls-remote origin` fails with
  `could not read Username for 'https://github.com'`, and an anonymous HTTP
  fetch of the repository URL returns 404. This is consistent with a private
  repository (privacy-positive) or a renamed/absent one. It also means tag
  presence on the remote and the correctness of `origin/main` cannot be
  confirmed live.
- **Risk:** the remote URL exposes the GitHub account name `tyronetheqt`.
  That is normal for a public project, but it should be a deliberate choice.

## 4. Version consistency

| Source | Value | Evidence |
|---|---|---|
| `Makefile` `VERSION` | `0.1.0` | `Makefile:8`; also used for `DOCDIR` (`Makefile:12`) |
| `scripts/glibc2musl-run --version` | `glibc2musl-run 0.1.0` | `scripts/glibc2musl-run:4,74`; command output |
| `scripts/glibc2musl-setup --version` | `glibc2musl-setup 0.1.0` | `scripts/glibc2musl-setup:4,35`; command output |
| Loader `--version` | `glibc2musl loader 0.1` | `src/loader/loader.c:188`; `build/ld-linux-x86-64.so.2 --version` |
| README | `glibc2musl 0.1.0` | `README.md:1,5,90` |
| DESIGN / RELEASE | `0.1.0` | `docs/DESIGN.md:3`; `docs/RELEASE.md:1,8` |
| Install test expected doc dir | `glibc2musl-0.1.0` | `tests/install.sh:46-47,72` |
| Git tag | `v0.1.0` | `git describe --tags --always` = `v0.1.0-3-g1158e77` |

**Verified:** the three runtime-visible version strings agree at `0.1.0`
(apart from the loader's documented `0.1`).

**Risk (REL-01/REL-04):** there is no single source of truth. A bump to
`0.2.0` requires coordinated edits in at least `Makefile`, both scripts,
`tests/install.sh`, README, DESIGN and RELEASE; missing `tests/install.sh`
makes `make check-install` fail.

**Risk (REL-06):** the loader version is not derived from the release version,
so it can silently drift.

## 5. Licensing and provenance

- **Verified:** `LICENSE` is the complete 674-line GNU GPL version 3 text
  (ends with the "How to Apply" section). `README.md:374-381` declares
  GPL-3.0-or-later, and `THIRD_PARTY_NOTICES.md:1-7` states the same for the
  project as a whole.
- **Verified:** `THIRD_PARTY_NOTICES.md` includes the full LGPL-2.1 appendix
  and the MIT text for the loader.
- **Verified against source headers:** every entry in the notices summary
  table is present as claimed:
  - `include/fts.h`, `src/lib/fts.c` - FSF/Regents notices and
    `SPDX-License-Identifier: LGPL-2.1-or-later AND BSD-3-Clause`
  - `include/argp.h`, `include/obstack.h`, `src/lib/obstack.c`,
    `src/lib/ucontext.c` - LGPL-2.1-or-later
  - `src/loader/loader.c` - `GPL-3.0-or-later OR MIT`, with MIT text
- **Verified:** the glibc-derived files carry modification notices with a
  date ("Modified for glibc2musl on 2026-12-06"), which the LGPL expects.
- **Verified:** the BSD notice is reproduced in both FTS files and in the
  notices appendix. It retains an upstream-style clause-numbering quirk
  ("1., 2., 4."), which does not change the terms.
- **Verified:** `THIRD_PARTY_NOTICES.md` is installed with the docs
  (section 7).
- **Risk:** this is a self-audit. `THIRD_PARTY_NOTICES.md:33-56` says only
  vendored glibc, musl and gcompat trees were compared, and that token
  similarity is not legal clearance. No independent legal review exists in
  this repository.
- **Risk (REL-13):** the status sentence at `THIRD_PARTY_NOTICES.md:11-12`
  overstates SPDX coverage if read as applying to every source file. Most
  project files have no per-file SPDX line and rely on the top-level LICENSE.
- **No verified license blocker** was found for the shipped source set.

## 6. Source archive and packaging

`git archive` of `HEAD` was inspected:

- **89 files, 737,280 bytes** (about 720 KiB), all regular files.
- Modes: 67 x `100644`, 12 x `100755`; no symlinks, no submodules.
- Contains: `Makefile`, `README.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`,
  `.gitignore`, `docs/` (including `RELEASE.md`), `include/`, `scripts/`,
  `src/` (including `libmvec`), `tests/`.
- Does **not** contain: `build/`, `vendor/`, `scripts/yapfast-desktop`,
  `scripts/mullvad-daemon-glibc.openrc`.
- Archive tar metadata is `root/root` with the commit timestamp - no local
  user or host metadata.

**Verified:** extracting that archive into an empty directory and running
`make check` exits 0. Fixture-dependent tests skip cleanly:
`make check-mvec: skipped`, `make check: shim tests skipped (glibc test
fixture not available)`.

**Verified:** the same archive with `G2M_GLIBC_SYSROOT` pointed at the
repository's vendored sysroot runs the full suite: `22 passed, 0 failed`
shim tests, plus the native, libmvec, install and clean checks.

**Risk (REL-05):** `.gitignore` only protects git-aware packaging. There is no
`make dist`, no `export-ignore` attributes and no archive verification target.
A plain `tar czf` of the checkout would include `build/` and `vendor/`
(gigabytes of third-party binaries, AppImage fixtures and a nested git
repository) and compiled objects whose debug info embeds the local checkout
path (`/home/drybreakfast/Projects/glibc2musl`).

## 7. Install manifest and file modes

A staged `make install DESTDIR=/tmp/opencode/g2m-audit-stage PREFIX=/usr` was
inspected:

| Path | Mode |
|---|---|
| `usr/bin/glibc2musl-run`, `usr/bin/glibc2musl-setup` | 0755 regular |
| `usr/bin/glibc2musl` -> `glibc2musl-run` | 0777 symlink |
| `usr/lib/glibc2musl/ld-linux-x86-64.so.2` | 0755 |
| `usr/lib/glibc2musl/libglibc2musl.so.1` | 0755 |
| `usr/lib/glibc2musl/libmvec.so.1` | 0755 |
| `usr/lib/glibc2musl/libresolv.so.2` | 0755 |
| `usr/share/doc/glibc2musl-0.1.0/{README.md,LICENSE,DESIGN.md,RESEARCH-SYMBOLS.md,THIRD_PARTY_NOTICES.md}` | 0644 |

- **Verified:** `make check-install` passes, including reinstall idempotence,
  spaces in `DESTDIR`/`PREFIX`, relative-`PREFIX` rejection, and a staged
  `--shim` argp probe.
- **Verified:** the installed `glibc2musl` symlink reports
  `glibc2musl-run 0.1.0`, and `glibc2musl --setup --version` delegates to
  `glibc2musl-setup 0.1.0`.
- **Note:** `docs/RELEASE.md` is deliberately not installed; README calls it a
  source-tree document (`README.md:370`).
- **Note (REL-16):** shared libraries are installed executable (0755). This is
  conventional for some distros but not required.

## 8. Privacy, secrets and machine-specific data

Searches covered the tracked tree, every commit's patch, and the source
archive:

- `git grep` for `drybreakfast`, `tsuvie` (hostname), `usomi`, `tyrone`,
  `/home/`, `/Users/`, `/run/host`, `/tmp/opencode` and
  `Projects/glibc2musl`: the only hit is a generic comment
  `# /home/user would put tests in /home/user/tests` in
  `scripts/validate-build-dir.sh:36`.
- `git log -p --all` for home-directory paths, personal mail domains, private
  key markers, GitHub/Stripe/AWS token shapes and `api_key`/`password`
  assignments: no hits.
- Current tree scan for private-key blocks, `ghp_`, `github_pat_`, `AKIA`,
  `xox[baprs]-`, `sk-` and `password =`: no hits.
- High-entropy long-token scan produced only symbol names, documented paths
  and prose.
- Commit and tag identity use GitHub's noreply address for `tyronetheqt`.

**Verified:** no personal path, hostname or secret was found in tracked
content or published history.

**Caveat:** absence of findings is not a proof of absence; the ignored
`build/` and `vendor/` trees were not scanned for secrets because they are not
part of a source release. Compiled artifacts under `build/` do contain the
local checkout path in debug info (REL-05).

## 9. README claims versus implementation and tests

| Claim (`README.md`) | Verdict | Evidence |
|---|---|---|
| Runtime launcher is supported/general-purpose; shim experimental | **Verified as the project's stated posture** | `README.md:5-6`; runtime tests and shim tests both pass |
| Type 2 AppImages auto-detected, no FUSE | **Verified** | `scripts/glibc2musl-run:91-103`; shim AppImage script and runtime AppImage test pass |
| `--shim` AppImage extraction uses static embedded runtime or `unsquashfs` | **Verified** | `scripts/glibc2musl-run:339-437`; `tests/shim-appimage.sh` passes |
| `--appimage-offset` / `--appimage-extract` in shim mode | **Verified** | `tests/shim-appimage.sh` output offset checks and extraction-refusal check |
| libmvec exports exactly ten baseline SSE symbols | **Verified** | `nm -D build/lib/libmvec.so.1` lists exactly the ten `_ZGVbN{2,4}v{v,}_*` names plus `_init`/`_fini`; `tests/libmvec/run.sh` passes |
| `make check` runs 4 native selftests, libmvec, install/clean and 22 shim tests | **Verified** | `make check` exit 0; output `4 passed, 0 failed`, `PASS libmvec`, `PASS install`, `PASS clean`, `22 passed, 0 failed` |
| `make check-native` is fixture-free | **Verified** | Passes in a fresh archive with no `vendor/` |
| `make check-shim` requires a glibc sysroot | **Verified** | Fails with `FAIL: glibc test fixture not found` when run in the archive; passes in the checkout |
| `make check-runtime` tests plugin loading, versioned lookup, child exec | **Verified** | Exit 0 with a glibc 2.41 compiler: three PASS lines |
| Runtime AppImage fixtures are optional | **Verified** | Modern AppImage autodetect passes; classic AppImage passes when `libz.so.1` is added to a temporary runtime copy |
| `glibc2musl-run --version`, `glibc2musl-setup --version` print 0.1.0 | **Verified** | Command output |
| Loader has its own `--version` | **Verified, but inconsistent** | Prints `glibc2musl loader 0.1` (REL-06) |
| Both modes tested on x86-64 Gentoo musl 1.2.6 | **Verified on this machine** | `musl libc 1.2.6`, Gentoo, x86-64; all suites pass |
| Runtime replaces only the multiarch dir and interpreter | **Verified in code** | `scripts/glibc2musl-run:507-535` |
| Missing-library warning is direct-NEEDED-only | **Verified in code** | `scripts/glibc2musl-run:539-566` |
| `/lib64` must exist for runtime mode | **Verified in code** | `scripts/glibc2musl-run:508,512-523` |
| Setup runs on Debian/container with apt-get, dpkg-deb, keyring | **Implemented, Unverified end-to-end** | `scripts/glibc2musl-setup:59-132`; only CLI output was checked (REL-09) |
| "working-tree changes" after 0.1.0 | **Inaccurate wording** | They are committed (`f25a0b8`, `b8727df`, `1158e77`), not working-tree changes (`README.md:197-199`) |
| "validates ... the SquashFS payload" in shim AppImage mode | **Partially accurate** | `squashfs_payload_ok` is called before `unsquashfs`, but not when the embedded runtime extracts (`scripts/glibc2musl-run:364,399` vs `385-395`) |

## 10. Test coverage inventory

### Native shim (experimental)

`make check` on the checkout (and on a fresh `HEAD` archive with the
vendored sysroot): `22 passed, 0 failed` shim tests plus
`4 passed, 0 failed` native runs, exit 0.

- **22 glibc-linked shim tests** (`tests/run.sh` enumerates every
  `tests/*.c` except `*_selftest`):
  `argp`, `backtrace`, `ctype`, `dl`, `fd_compat`, `float128_math`, `fortify`,
  `fts`, `glibc_extras`, `gnu_misc2`, `gnu_util`, `isoc23`, `largefile`,
  `linux_compat`, `malloc`, `misc`, `obstack`, `pthread_clock`, `regex_posix`,
  `resolv`, `strerror`, `ucontext`.
- **4 native runs** (`tests/native.sh`): `execinfo_selftest`,
  `obstack_selftest`, `obstack_selftest_nomacros`, `ucontext_selftest`
  (three unique sources; obstack runs twice).
- **Module mapping:** every `src/lib/*.c` module has a matching shim test
  except `stdio.c` and `version.c`. `misc.c` has two tests (`misc`,
  `strerror`); `execinfo.c`, `obstack.c` and `ucontext.c` also have selftests.
- **Loader stub:** no dedicated test, but it is the interpreter for all 22
  shim tests and the staged install probe.

### libmvec

`make check-mvec` (part of `make check`) passes. `tests/libmvec/run.sh`
checks the SONAME, that the companion is musl-linked rather than glibc-linked,
that all ten symbols are exported, that the glibc-built consumer carries
`libmvec.so.1` and `GLIBC_2.22` imports, and numeric/lane parity with musl
scalar math.

### Runtime launcher (supported)

`make check-runtime` with `G2M_GLIBC_CC='distrobox enter --no-tty glibc -- gcc'`:
exit 0, three mandatory checks pass:

1. `/dev/null` opens for reading and writing;
2. glibc plugin `dlopen`, `GLIBC_2.14` `dlvsym`, argv preservation and child
   `exec` (with `/proc/self/exe` canonical identity);
3. per-user runtime discovery and PATH command execution.

Optional AppImage checks also pass when fixtures are supplied:

- modern/static AppImage autodetection (`appimagetool --version`) - exit 0;
- classic Type 2 AppImage and runtime option passthrough, bare-filename
  handling - exit 0 when `libz.so.1` is added to a temporary copy of the
  vendored runtime.

### Opt-in native-shim AppImage script

`tests/shim-appimage.sh` (not wired into Make) exits 0 with seven passes:
glibc AppRun through the shim (static and classic runtimes), static offset,
native musl AppRun runs directly, bare AppImage filename, classic offset, and
explicit extraction refusing an existing `squashfs-root`.

### Tagged release

`git archive v0.1.0` with the vendored sysroot: `make check` exit 0,
`15 passed, 0 failed` shim tests. The tag is internally green; it simply
predates the current work.

### Coverage gaps (Risk)

- `libresolv.so.2` companion: no test binary has a `NEEDED` entry for it;
  only install/clean file-presence checks cover it.
- `src/lib/stdio.c`, `src/lib/version.c`: no dedicated tests.
- Regex bridge: the glibc-caller path is tested; the musl-caller forwarding
  path is not in the tracked tree.
- AppImage bwrap path: tests assert argv/env and cleanup, but not the claimed
  `/proc/self/exe` identity preservation.
- `glibc2musl-setup`: no automated test.
- Only GCC 16.2.1 and musl 1.2.6 were exercised; other compilers, musl
  versions and architectures are unverified.

## 11. Known limits

### Documented in README/DESIGN/RELEASE

- x86-64 Linux only; tested with musl 1.2.6.
- Runtime replaces only `/usr/lib/x86_64-linux-gnu` and the ELF interpreter;
  host fallback libraries are incompatible on a musl host; the warning is
  best-effort and non-recursive.
- Runtime mode needs Bubblewrap, a compatible kernel and an existing `/lib64`;
  it is a compatibility mechanism, not a sandbox.
- Type 2 AppImages only; extracted payload must provide `AppRun`.
- AppImage cleanup can be deferred by a signal sent only to the wrapper.
- The shim is incomplete and does not enforce glibc symbol versioning.
- Mixing glibc and musl shared objects in one process is unsupported.
- Glibc `FILE`, POSIX AIO blocks and loader internals are not interchangeable;
  glibc companion DSOs such as `libpthread.so.0` must not be loaded.
- `libmvec.so.1` covers only ten baseline SSE unmasked symbols.
- C23 `scanf`/`wscanf` still use musl's parser.
- `_Float128` is a long-double bridge: at most 64-bit significand accuracy;
  `jnf128`/`ynf128` use double; NaN payloads are not preserved.
- Regex limits: `REG_STARTEND` over NUL ranges returns `REG_BADPAT`, offsets
  above `INT_MAX` return `REG_ESPACE`, only x86-64 layouts, no GNU `re_*`.
- `pthread_attr_setaffinity_np` returns `ENOTSUP` for non-empty CPU sets.
- 16-byte atomics are lock-based, not lock-free.
- `epoll_pwait2` falls back only for exact-millisecond timeouts.
- The cancellation-cleanup bridge is not async-signal-safe.
- `close_range` reports `ENOSYS` on old kernels.
- Plain shim mode makes `/proc/self/exe` name musl's loader; the AppImage
  bwrap path is the identity-preserving path.
- Notices are a recorded audit, not a permanent guarantee.

### Not documented, or only weakly documented (Risk)

- **REL-12:** setuid/file-capability programs are refused (`AT_SECURE`).
- **REL-07:** applications see glibc version `2.36`, not the `2.41` fixture.
- **REL-06:** loader `--version` says `0.1`.
- The launcher assumes GNU/coreutils-style tools (`realpath -e/-m`, `od`,
  `dd`, `mktemp`); only `mktemp`/`realpath` are checked by setup.
- Native-shim AppImage behavior is tested only by an opt-in script.
- The setup download path has no automated test.

## 12. Mode status summary

| Mode | Repository label | Audit result |
|---|---|---|
| Runtime launcher (`glibc2musl-run`, `glibc2musl-setup`) | Supported | Core runtime integration, per-user discovery, child exec, and both AppImage fixture types pass when fixtures are supplied. The setup download path is unverified. |
| Native musl shim (`src/lib`, `src/libmvec`, loader stub) | Experimental | 22 shim tests + 4 native runs + libmvec pass; the shim remains a partial ABI by design and has the coverage gaps in section 10. |

## 13. Verified facts versus open risks

**Verified in this audit**

- `make check` exits 0 on the checkout and on a source archive. A fresh
  `HEAD` archive with the vendored glibc sysroot passes all 22 shim tests; the
  archive without `vendor/` skips fixture-dependent tests cleanly.
- The `v0.1.0` tag tree also passes its own `make check` with the fixture.
- `make check-runtime` exits 0 for the core checks; both AppImage fixture
  types pass when their optional fixtures are provided.
- `tests/shim-appimage.sh` exits 0.
- The staged install contains the expected 12 entries with sane modes and a
  working launcher/symlink.
- Version outputs are `0.1.0` for both scripts and `0.1` for the loader.
- `git archive HEAD` contains 89 files, no `build/`, `vendor/` or
  machine-specific scripts.
- No personal paths, hostnames, personal emails or secret-shaped strings were
  found in tracked content or history.
- Third-party notices in source headers match the notices document's table.
- `HEAD` is three commits past `v0.1.0`; the tag is annotated and unsigned;
  the public remote is not anonymously readable.

**Open risks / unverified**

- Which tree is the release: `v0.1.0` or `HEAD`, and under what version.
- Whether the GitHub repository is private, renamed or absent, and whether
  the tag is pushed there.
- Legal clearance of the third-party provenance (self-audit only).
- `glibc2musl-setup` download/extract behavior on a real Debian system.
- Long-tail shim ABI compatibility beyond the 22 tests; untested `stdio.c`,
  `version.c`, `libresolv.so.2`, regex musl-caller path.
- Other architectures, musl versions, compilers and kernels.
- Packaging discipline if a release tarball is produced by anything other
  than `git archive`.

## 14. Recommended release procedure

1. **Choose the release identity.** To publish the tested 0.1.0, use the
   `v0.1.0` tree. To publish current work, bump to a new version (for example
   `0.2.0`) in `Makefile`, both scripts and `tests/install.sh`, update
   README/DESIGN/RELEASE, and create a new annotated tag at the release commit.
2. **Publish the remote** (or correct the URL in `.git/config` and docs),
   push `main` and the tag, and verify with an anonymous
   `git ls-remote --tags <url>`.
3. **Update `docs/RELEASE.md`** for the chosen tree, including the post-0.1.0
   features if `HEAD` is released, and correct the "three places" version
   claim.
4. **Add an enforced archive target** (for example `make dist` using
   `git archive`) and verify the archive contains no `build/`, `vendor/` or
   machine-specific scripts.
5. **Run the full gates** on the release commit: `make check`,
   `make check-runtime` with a glibc compiler and both AppImage fixtures,
   `tests/shim-appimage.sh`, and a fresh-archive `make check`.
6. **Re-audit headers and notices** (or state explicitly that the 2026-12-06
   audit was not redone), then stage an install and inspect its manifest.
7. **Sign the release tag** if the project has a signing identity.
8. **Wire the opt-in tests into Make** and consider CI before announcing.

## Appendix: commands run (abridged)

```text
git status --porcelain=v2 --branch
git describe --tags --always --dirty        # v0.1.0-3-g1158e77
git log --oneline v0.1.0..HEAD              # 3 commits
git diff --shortstat v0.1.0..HEAD           # 28 files, +8325/-144
git cat-file -p v0.1.0                      # annotated, unsigned
git ls-remote --heads --tags origin         # credential prompt; no anonymous access
make check                                 # exit 0
make check-runtime (G2M_GLIBC_CC=distrobox ...)  # exit 0
tests/shim-appimage.sh                     # exit 0
git archive HEAD | tar -t | wc -l           # 89
git archive HEAD | wc -c                    # 737280
make check                                 # in extracted archive; exit 0 with skips
make check                                 # in v0.1.0 archive with fixture; exit 0
make install DESTDIR=/tmp/opencode/g2m-audit-stage PREFIX=/usr
./scripts/glibc2musl-run --version          # glibc2musl-run 0.1.0
./scripts/glibc2musl-setup --version        # glibc2musl-setup 0.1.0
./build/ld-linux-x86-64.so.2 --version      # glibc2musl loader 0.1
nm -D --defined-only build/lib/libmvec.so.1 # ten _ZGV* symbols
git grep ... (privacy/secret patterns)      # no findings
```
