#!/bin/sh
# Release verification from a clean copy of the working tree.
#
# The script copies this checkout (including uncommitted changes) into a
# fresh temporary directory, excluding .git, build and vendor, and then
# verifies the copy as a release candidate:
#
#   1. make check in the clean copy
#   2. scripts/glibc2musl-run --version/--help and the README quick-start
#      claims against the actual CLI
#   3. make install DESTDIR=... PREFIX=/usr
#   4. the installed launcher with an explicit --runtime
#   5. tracked and shipped files for machine-specific home/hostname paths
#
# The glibc test fixture is read from the original checkout; the copy never
# needs vendor/.  The real checkout is only read, never written.
#
# Overrides (all optional):
#   G2M_GLIBC_SYSROOT    glibc development sysroot for the tests
#                        (default: vendor/glibc-deb/root)
#   G2M_RELEASE_RUNTIME  runtime for the installed-launcher probe
#                        (default: build/default-runtime)
#   G2M_RELEASE_KEEP=1   keep the temporary directory for debugging
#   TMPDIR               parent directory for the temporary copy
#
# Exits 0 on success, 1 on failure, and 77 (skip) when the musl toolchain or
# the glibc test fixture is unavailable.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
MAKE=${MAKE:-make}
CC=${CC:-cc}
SYS=${G2M_GLIBC_SYSROOT:-$ROOT/vendor/glibc-deb/root}
RUNTIME=${G2M_RELEASE_RUNTIME:-$ROOT/build/default-runtime}

# A relative override would resolve differently inside the copied tree.
case $SYS in
	/*) ;;
	*) SYS=$PWD/$SYS ;;
esac
case $RUNTIME in
	/*) ;;
	*) RUNTIME=$PWD/$RUNTIME ;;
esac

failures=0
work=

cleanup() {
	if [ -n "${work:-}" ] && [ -d "$work" ]; then
		if [ "${G2M_RELEASE_KEEP:-0}" = 1 ]; then
			printf 'Kept temporary directory: %s\n' "$work" >&2
		else
			rm -rf -- "$work" || :
		fi
	fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

step() { printf '\n==> %s\n' "$*"; }
pass() { printf 'PASS: %s\n' "$*"; }
skip() { printf 'SKIP: %s\n' "$*"; }
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	failures=$((failures + 1))
}
die() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}
skip_exit() {
	printf 'SKIP: %s\n' "$*"
	exit 77
}

# --- preflight ------------------------------------------------------------

step 'Checking the musl toolchain and the glibc test fixture'
command -v mktemp >/dev/null 2>&1 || skip_exit 'mktemp not found'
make_cmd=${MAKE%% *}
command -v "$make_cmd" >/dev/null 2>&1 ||
	skip_exit "make not found ($make_cmd); cannot build"
cc_cmd=${CC%% *}
command -v "$cc_cmd" >/dev/null 2>&1 ||
	skip_exit "C compiler not found ($cc_cmd)"

# Same probe as the Makefile's validate-toolchain target.
if ! printf '%s\n' \
	'#include <features.h>' \
	'#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__) || defined(__GLIBC__) || defined(__BIONIC__) || defined(__UCLIBC__)' \
	'#error not an x86-64 musl toolchain' \
	'#endif' | $CC -E -x c - >/dev/null 2>&1; then
	skip_exit "x86-64 musl C toolchain not available (CC=$CC)"
fi

LIB=$SYS/usr/lib/x86_64-linux-gnu
if [ ! -f "$LIB/libc.so.6" ] || [ ! -d "$SYS/usr/include" ]; then
	skip_exit "glibc test fixture not found: $SYS (set G2M_GLIBC_SYSROOT)"
fi
pass "musl toolchain and glibc fixture available"

# --- clean copy -----------------------------------------------------------

step 'Copying the working tree to a clean directory'
work=$(mktemp -d "${TMPDIR:-/tmp}/g2m-release-test.XXXXXXXX") ||
	skip_exit 'cannot create a temporary directory'
tree=$work/tree
mkdir -p "$tree"

if command -v rsync >/dev/null 2>&1; then
	rsync -a --exclude='/.git' --exclude='/build' --exclude='/vendor' \
		"$ROOT/" "$tree/"
else
	cp -a "$ROOT/." "$tree/"
	rm -rf -- "$tree/.git" "$tree/build" "$tree/vendor"
fi
for d in .git build vendor; do
	if [ -e "$tree/$d" ] || [ -L "$tree/$d" ]; then
		die "clean copy unexpectedly contains $d"
	fi
done
[ -f "$tree/Makefile" ] || die 'clean copy is missing Makefile'

if command -v diff >/dev/null 2>&1; then
	if diff -r --exclude=.git --exclude=build --exclude=vendor \
		"$ROOT" "$tree" >"$work/copy.diff" 2>&1; then
		pass 'copy matches the working tree (uncommitted changes included)'
	else
		sed -n '1,20p' "$work/copy.diff" >&2
		fail 'copy differs from the working tree'
	fi
else
	skip 'copy verification (diff not available)'
fi

# --- make check -----------------------------------------------------------

step 'Running make check in the clean copy'
check_log=$work/make-check.log
if (cd "$tree" && G2M_GLIBC_SYSROOT="$SYS" "$MAKE" check) \
	>"$check_log" 2>&1; then
	pass 'make check'
	grep -E '^(PASS|SKIP|[0-9]+ passed)' "$check_log" | tail -n 15 || :
else
	status=$?
	printf 'FAIL: make check exited %s; last lines of the log:\n' \
		"$status" >&2
	tail -n 80 "$check_log" >&2
	exit 1
fi

# --- launcher CLI and README quick start -----------------------------------

step 'Checking the launcher CLI against the README quick start'
cli_failures=$failures
launcher=$tree/scripts/glibc2musl-run
setup=$tree/scripts/glibc2musl-setup
version=$(sed -n 's/^VERSION := //p' "$tree/Makefile")
[ -n "$version" ] || fail 'cannot read VERSION from the Makefile'

if run_version=$("$launcher" --version 2>"$work/version.err"); then
	[ "$run_version" = "glibc2musl-run $version" ] ||
		fail "glibc2musl-run --version prints '$run_version', expected '$version'"
else
	sed -n '1,10p' "$work/version.err" >&2
	fail 'glibc2musl-run --version failed'
fi

if setup_version=$("$setup" --version 2>"$work/setup-version.err"); then
	[ "$setup_version" = "glibc2musl-setup $version" ] ||
		fail "glibc2musl-setup --version prints '$setup_version', expected '$version'"
else
	sed -n '1,10p' "$work/setup-version.err" >&2
	fail 'glibc2musl-setup --version failed'
fi

if help=$("$launcher" --help 2>"$work/help.err"); then
	for option in --runtime --appimage --shim --setup --desktop --version; do
		printf '%s\n' "$help" | grep -q -- "$option" ||
			fail "glibc2musl-run --help does not mention $option"
	done
else
	sed -n '1,10p' "$work/help.err" >&2
	fail 'glibc2musl-run --help failed'
fi

# The README's quick-start forms must be accepted by the actual CLI.
"$launcher" --setup --help >/dev/null 2>&1 ||
	fail 'forwarded "--setup" form is rejected'
"$launcher" --setup --desktop --help >/dev/null 2>&1 ||
	fail 'forwarded "--setup --desktop" form is rejected'
grep -q -- 'glibc2musl-setup --runtime' "$tree/README.md" ||
	fail 'README no longer documents "glibc2musl-setup --runtime"'
grep -q -- 'glibc2musl-run --runtime' "$tree/README.md" ||
	fail 'README no longer documents "glibc2musl-run --runtime"'
grep -q -- '--desktop' "$tree/README.md" ||
	fail 'README no longer describes "--desktop"'
if [ "$failures" -eq "$cli_failures" ]; then
	pass 'launcher CLI and README quick-start claims agree'
fi

# --- staged install -------------------------------------------------------

step 'Staging make install'
stage=$work/stage
install_log=$work/make-install.log
if (cd "$tree" && "$MAKE" install DESTDIR="$stage" PREFIX=/usr) \
	>"$install_log" 2>&1; then
	installed_ok=true
	for f in \
		"$stage/usr/bin/glibc2musl-run" \
		"$stage/usr/bin/glibc2musl-setup" \
		"$stage/usr/bin/glibc2musl-check" \
		"$stage/usr/lib/glibc2musl/ld-linux-x86-64.so.2" \
		"$stage/usr/lib/glibc2musl/libglibc2musl.so.1" \
		"$stage/usr/lib/glibc2musl/libresolv.so.2" \
		"$stage/usr/lib/glibc2musl/libmvec.so.1" \
		"$stage/usr/share/doc/glibc2musl-$version/README.md" \
		"$stage/usr/share/doc/glibc2musl-$version/LICENSE"; do
		[ -f "$f" ] || { fail "missing staged file: $f"; installed_ok=false; }
	done
	for f in \
		"$stage/usr/bin/glibc2musl-run" \
		"$stage/usr/bin/glibc2musl-setup" \
		"$stage/usr/bin/glibc2musl-check" \
		"$stage/usr/lib/glibc2musl/ld-linux-x86-64.so.2" \
		"$stage/usr/lib/glibc2musl/libglibc2musl.so.1"; do
		[ -x "$f" ] || { fail "staged file is not executable: $f"; installed_ok=false; }
	done
	if [ ! -L "$stage/usr/bin/glibc2musl" ]; then
		fail 'missing glibc2musl symlink'
		installed_ok=false
	elif [ "$(readlink "$stage/usr/bin/glibc2musl")" != glibc2musl-run ]; then
		fail "glibc2musl points at $(readlink "$stage/usr/bin/glibc2musl"), not glibc2musl-run"
		installed_ok=false
	fi
	if [ "$installed_ok" = true ]; then
		pass 'staged install payload is complete'
	fi
else
	tail -n 40 "$install_log" >&2
	die 'make install failed'
fi

installed_run=$stage/usr/bin/glibc2musl-run
if [ -x "$installed_run" ]; then
	if installed_version=$("$installed_run" --version 2>"$work/installed-version.err"); then
		[ "$installed_version" = "glibc2musl-run $version" ] ||
			fail "installed launcher --version prints '$installed_version'"
	else
		sed -n '1,10p' "$work/installed-version.err" >&2
		fail 'installed launcher --version failed'
	fi
	if short_version=$("$stage/usr/bin/glibc2musl" --version 2>"$work/short-version.err"); then
		[ "$short_version" = "glibc2musl-run $version" ] ||
			fail "glibc2musl --version prints '$short_version'"
	else
		sed -n '1,10p' "$work/short-version.err" >&2
		fail 'glibc2musl --version failed'
	fi
else
	fail "installed launcher is missing: $installed_run"
fi

# --- installed launcher with an explicit runtime ---------------------------

step 'Running the installed launcher with an explicit runtime'
if [ ! -f "$RUNTIME/libc.so.6" ] ||
	[ ! -x "$RUNTIME/ld-linux-x86-64.so.2" ]; then
	skip "runtime probe: no usable runtime at $RUNTIME (set G2M_RELEASE_RUNTIME)"
elif ! command -v bwrap >/dev/null 2>&1; then
	skip 'runtime probe: bubblewrap (bwrap) is not available'
elif [ ! -d /lib64 ]; then
	skip 'runtime probe: the runtime launcher requires an existing /lib64'
elif [ ! -x "$installed_run" ]; then
	fail 'runtime probe: installed launcher is missing'
else
	probe=$work/argp-probe
	if G2M_GLIBC_SYSROOT="$SYS" G2M_TEST_INTERP=/lib64/ld-linux-x86-64.so.2 \
		BUILD="$tree/build" "$tree/scripts/build-glibc-test.sh" \
		"$tree/tests/argp.c" "$probe" >"$work/probe-build.log" 2>&1; then
		if probe_out=$("$installed_run" --runtime "$RUNTIME" "$probe" \
			2>"$work/probe.err"); then
			case $probe_out in
				*'argp OK'*)
					pass "installed launcher ran a glibc probe with --runtime $RUNTIME"
					;;
				*)
					fail "runtime probe: unexpected output: $probe_out"
					;;
			esac
		else
			status=$?
			fail "runtime probe: launcher exited $status"
			sed -n '1,20p' "$work/probe.err" >&2
		fi
	else
		tail -n 30 "$work/probe-build.log" >&2
		fail 'runtime probe: could not build the glibc test program'
	fi
fi

# --- machine-specific references ------------------------------------------

step 'Scanning tracked and shipped files for machine-specific references'
patterns=$work/machine-patterns
# Derived at runtime so this script does not embed a machine-specific path.
: >"$patterns"
if [ -n "${HOME:-}" ]; then
	printf '%s\n' "$HOME" >>"$patterns"
fi
host=$(uname -n 2>/dev/null || :)
[ -z "$host" ] || printf '%s\n' "$host" >>"$patterns"

tracked=$work/tracked.list
if command -v git >/dev/null 2>&1 &&
	git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
	git -C "$ROOT" ls-files |
		while IFS= read -r f; do printf '%s\n' "$ROOT/$f"; done >"$tracked"
else
	find "$tree" -type f >"$tracked"
fi

scan_files() { # LABEL FILE-LIST
	label=$1
	list=$2
	hits=$work/scan-hits
	: >"$hits"
	count=0
	while IFS= read -r f; do
		[ -f "$f" ] || continue
		count=$((count + 1))
		grep -a -H -n -F -f "$patterns" -- "$f" >>"$hits" 2>/dev/null || :
	done <"$list"
	if [ -s "$hits" ]; then
		fail "$label contain machine-specific references:"
		sed -n '1,20p' "$hits" >&2
	else
		pass "$label have no machine-specific references ($count files)"
	fi
}
scan_files 'tracked files' "$tracked"

find "$stage" -type f >"$work/staged.list" 2>/dev/null || :
scan_files 'staged install files' "$work/staged.list"

# --- summary --------------------------------------------------------------

step 'Summary'
if [ "$failures" -ne 0 ]; then
	printf 'FAILED: %s check(s) failed\n' "$failures" >&2
	exit 1
fi
printf 'PASS: release verification from a clean copy\n'
