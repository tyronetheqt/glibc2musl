# Old application smoke tests

These notes are from December 7, 2026 on x86-64 Gentoo musl 1.2.6.
The tests ran Debian binaries from a local `vendor/corpus` through
`glibc2musl-run --shim`. They did not mount a glibc runtime. Where a
dependency wasn't in the corpus, the loader could use host musl libraries.
I haven't rerun this matrix for the current tree.

| What the old run tried | What happened |
|---|---|
| Debian `bash` arithmetic, pipes and a child `cat`; a few file operations with coreutils; a local Git commit; `xxd` round trip | Those operations ran. |
| `less` with a pipe and a simple `jq` filter | Those inputs ran. `jq` used a host library. |
| `curl --version` / `--help`; `htop --version` / `--help` | Those paths ran. Curl used the host's libcurl; no network or interactive TUI was tested. |
| `ls`, `cp`, `mkdir`, `find`, `vim.tiny`, `tmux`, `gawk`, `wget`, Python 3.13, mostly early version probes | Missing libraries or symbols stopped them. Several of the names have since been added. That doesn't show whether the programs now run. |
| `sqlite3` | Refused to run with a SQLite source version mismatch. The Debian executable picked up the host's `libsqlite3.so.0`. |

For individual commands and diagnostics, see the [original
matrix](https://github.com/tyronetheqt/glibc2musl/blob/d740c5a/docs/SHIM-APPS.md)
or `git show d740c5a:docs/SHIM-APPS.md`. A version banner is an early code
path. It says little about plugins, a desktop session or a clean shutdown.
