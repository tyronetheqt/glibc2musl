# Native shim against real Debian applications

Observed **2026-12-07** on x86-64 Gentoo musl (musl 1.2.6), using the native
shim built in `build/` and the Debian binaries unpacked under
`vendor/corpus/`. Every run was:

```sh
scripts/glibc2musl-run --shim BINARY ARG...
```

with `G2M_RUNTIME` unset; no glibc runtime was mounted or used. Simple
operations ran in temporary directories, with no network and no GUI.

`--version` and `--help` only prove that the program loads and an early code
path runs. A PASS below is one data point, **not** a compatibility claim.

## Matrix

| Binary | Invocation | Result |
| --- | --- | --- |
| bash | `--version`; `-c` arithmetic/loop/pipe; child exec of Debian `cat` | works |
| coreutils `cat sort head wc rm date seq sha256sum mktemp touch ln` | `--version`; sort/head/wc and touch/rm in a temp dir | works |
| coreutils `ls cp mkdir` | `--version` | fails (shown for `ls`): `Error loading shared library libselinux.so.1: No such file or directory (needed by vendor/corpus/coreutils_9.7-3_amd64/usr/bin/ls)` |
| git | `--version`; `init`, `add`, `commit`, `log` in a temp repo | works |
| curl | `--version`; `--help` | partial: runs, but `libcurl.so.4` resolves to host `/lib/libcurl.so.4` (musl libcurl 8.23.0), not the corpus Debian 8.14.1; no network was attempted |
| jq | `--version`; `-c '[(.a\|add), .b]'` on JSON | works (host `libjq.so.1`) |
| htop | `--version`; `--help` | partial: non-interactive only; the real TUI needs a TTY |
| less | `--version`; piping a file through it | works |
| xxd | `--version`; encode and `-r` decode | works (round trip identical) |
| vim.tiny | `--version` | fails: `Error loading shared library libselinux.so.1: No such file or directory (needed by vendor/corpus/vim-tiny_2%3a9.0.1378-2+deb12u2_amd64/usr/bin/vim.tiny)` |
| find | `--version` | fails: `Error loading shared library libselinux.so.1: No such file or directory (needed by vendor/corpus/findutils_4.9.0-4_amd64/usr/bin/find)` |
| tmux | `-V` | fails: `Error loading shared library libutempter.so.0: No such file or directory (needed by vendor/corpus/tmux_3.3a-3_amd64/usr/bin/tmux)` (also needs `libevent_core-2.1.so.7`) |
| gawk | `--version` | fails: `Error loading shared library libsigsegv.so.2: No such file or directory (needed by vendor/corpus/gawk_1%3a5.2.1-2_amd64/usr/bin/gawk)` |
| sqlite3 | `--version`; `:memory: 'select 1;'` | fails: `SQLite header and source version mismatch` |
| wget | `--version` | fails: `Error relocating vendor/corpus/wget_1.21.3-1+deb12u1_amd64/usr/bin/wget: group_member: symbol not found` |
| python3.13 | `--version` | fails: `Error relocating vendor/corpus/python3.13-minimal_3.13.5-2+deb13u5_amd64/usr/bin/python3.13: posix_spawn_file_actions_addclosefrom_np: symbol not found` |

Unless a row says otherwise, dependencies not shipped in the corpus were
resolved from the host's musl libraries; the shim supplies the glibc ABI that
the main binaries need.

## Reading the failures

- **`libselinux.so.1`** (vim.tiny, find, coreutils ls/cp/mkdir): no SELinux
  companion DSO is present. Other agents are adding minimal companion shims.
  Status on 2026-12-07: `build/lib` contains only `libglibc2musl.so.1`,
  `libresolv.so.2` and `libmvec.so.1`; this may change.
- **`libsigsegv.so.2`** (gawk): companion shim being added (same date caveat).
- **`libutempter.so.0`** (tmux): companion shim being added. tmux also needs
  `libevent_core-2.1.so.7`, which is in neither the corpus nor the host.
- **`group_member`** (wget): neither the shim nor musl exports it; it is being
  added to the shim.
- **`posix_spawn_file_actions_addclosefrom_np`** (python3.13): not provided by
  the shim or musl. The corpus also ships only the interpreter binary, with no
  Python 3.13 standard library, so real Python programs cannot run even after
  that symbol is added.

## sqlite3: library mismatch, not a shim bug

`readelf -dW` shows the Debian shell needs `libsqlite3.so.0`, and the musl
loader `--list` resolves it to the host library:

```
libsqlite3.so.0 => /lib/libsqlite3.so.0
```

That file is SQLite **3.53.4**, while the Debian shell was built from
**3.40.1**. The error prints both source IDs: the loaded library's
`2026-07-24 ...alt1` and the shell's own `2022-12-28 ...alt1`. The shim exports
no SQLite symbols, so it is not involved beyond enabling the load.

Correct fix: put the matching glibc-built `libsqlite3.so.0` (3.40.1) ahead of
the host one in the shim search path (`G2M_LIBDIR` or `LD_LIBRARY_PATH`), or use
runtime mode with the full glibc runtime. Runtime mode is the reliable choice,
because mixing glibc and musl DSOs in one process is fragile.

## Known shim limits

- x86-64 musl only. The shim is an incomplete glibc ABI, does not enforce glibc
  symbol versions, and matching names do not make incompatible structures
  compatible.
- Do not mix glibc and musl shared objects in one process; glibc companion
  DSOs such as `libpthread.so.0` must not be loaded into a musl process.
- `/proc/self/exe` names musl's loader in the plain shim path.
- `libmvec.so.1` has only SSE baseline symbols; `_Float128` math bridges through
  long double; `pthread_attr_setaffinity_np` returns `ENOTSUP` for a non-empty
  set; 16-byte atomics are lock-based.
- The shim advertises glibc 2.36 by default (`G2M_GLIBC_VERSION` overrides it).
- `AT_SECURE` programs (setuid or file capabilities) are refused with exit 127.
