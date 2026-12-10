#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Staged install test: install into a temporary DESTDIR and verify the
# payload, including a launcher probe from the staged tree.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
MAKE=${MAKE:-make}
SYS=${G2M_GLIBC_SYSROOT:-$ROOT/vendor/glibc-deb/root}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/g2m-install-test.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
stage=$tmp/stage
stage_spaces="$tmp/stage with spaces"

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

# make check-install passes VERSION; for direct runs, read it from the Makefile.
VERSION=${VERSION:-$(sed -n 's/^VERSION[[:space:]]*:=[[:space:]]*//p' "$ROOT/Makefile" | head -n 1)}
[ -n "$VERSION" ] || fail "cannot determine VERSION; pass VERSION=x.y.z"

run_make() {
	if [ -n "${BUILD:-}" ]; then
		MAKEFLAGS= "$MAKE" -s -C "$ROOT" "$@" BUILD="$BUILD" VERSION="$VERSION"
	else
		MAKEFLAGS= "$MAKE" -s -C "$ROOT" "$@" VERSION="$VERSION"
	fi
}

# A relative PREFIX would install into the caller's working directory.
if run_make install DESTDIR="$stage" PREFIX=relative >/dev/null 2>&1; then
	fail "install accepted a relative PREFIX"
fi

run_make install DESTDIR="$stage" PREFIX=/usr
# Reinstalling over the same stage must be idempotent.
run_make install DESTDIR="$stage" PREFIX=/usr

for f in \
	"$stage/usr/bin/glibc2musl-run" \
	"$stage/usr/bin/glibc2musl-setup" \
	"$stage/usr/bin/glibc2musl-check" \
	"$stage/usr/lib/glibc2musl/ld-linux-x86-64.so.2" \
	"$stage/usr/lib/glibc2musl/libglibc2musl.so.1" \
	"$stage/usr/lib/glibc2musl/libcrypt.so.1" \
	"$stage/usr/lib/glibc2musl/libresolv.so.2" \
	"$stage/usr/lib/glibc2musl/libtirpc.so.3" \
	"$stage/usr/lib/glibc2musl/libmvec.so.1" \
	"$stage/usr/share/doc/glibc2musl-$VERSION/README.md" \
	"$stage/usr/share/doc/glibc2musl-$VERSION/LICENSE" \
	"$stage/usr/share/doc/glibc2musl-$VERSION/COPYING" \
	"$stage/usr/share/doc/glibc2musl-$VERSION/COPYING.LESSER"
do
	[ -f "$f" ] || fail "missing staged file: $f"
done
for f in \
	"$stage/usr/bin/glibc2musl-run" \
	"$stage/usr/bin/glibc2musl-setup" \
	"$stage/usr/bin/glibc2musl-check" \
	"$stage/usr/lib/glibc2musl/ld-linux-x86-64.so.2" \
	"$stage/usr/lib/glibc2musl/libglibc2musl.so.1" \
	"$stage/usr/lib/glibc2musl/libcrypt.so.1" \
	"$stage/usr/lib/glibc2musl/libresolv.so.2" \
	"$stage/usr/lib/glibc2musl/libtirpc.so.3" \
	"$stage/usr/lib/glibc2musl/libmvec.so.1"
do
	[ -x "$f" ] || fail "staged file is not executable: $f"
done
[ -L "$stage/usr/bin/glibc2musl" ] ||
	fail "missing glibc2musl symlink"
[ "$(readlink "$stage/usr/bin/glibc2musl")" = glibc2musl-run ] ||
	fail "glibc2musl points at $(readlink "$stage/usr/bin/glibc2musl")"

for page in glibc2musl-run.1 glibc2musl-setup.1; do
	man=$stage/usr/share/man/man1/$page
	[ -f "$man" ] || fail "missing staged man page: $page"
	[ -s "$man" ] || fail "empty staged man page: $page"
	grep -q '^\.TH ' "$man" || fail "man page has no .TH header: $page"
	grep -q '^\.SH NAME' "$man" || fail "man page has no NAME section: $page"
	[ -r "$man" ] || fail "man page is not readable: $page"
	[ ! -x "$man" ] || fail "man page must not be executable: $page"
done

# Launcher and setup CLI validation from the staged tree.  These reject
# before any runtime, network or glibc fixture is needed.
run=$stage/usr/bin/glibc2musl-run
setup=$stage/usr/bin/glibc2musl-setup
expect_cli_failure() { # DESCRIPTION COMMAND...
	desc=$1
	shift
	if "$@" >"$tmp/cli.out" 2>"$tmp/cli.err"; then
		fail "$desc unexpectedly succeeded"
	fi
}
expect_cli_failure '--bind with a newline' "$run" --bind "a
b" true
expect_cli_failure '--bind with a relative destination' \
	"$run" --bind 'src:relative' true
expect_cli_failure '--lib-path without --shim' "$run" --lib-path /tmp true
expect_cli_failure '--native without --shim' "$run" --native true
expect_cli_failure '--check without --shim' "$run" --check true
expect_cli_failure '--check-strict without --check' "$run" --check-strict true
expect_cli_failure 'an unknown launcher option' "$run" --no-such-option true
expect_cli_failure '--runtime without a value' "$run" --runtime
mkdir -p "$tmp/existing-runtime"
expect_cli_failure 'setup with an existing runtime' \
	"$setup" --runtime "$tmp/existing-runtime"
[ -d "$tmp/existing-runtime" ] || fail 'setup removed an existing runtime'
expect_cli_failure 'setup with an option-like runtime' \
	"$setup" --runtime -x
[ "$("$setup" --version)" = "glibc2musl-setup $VERSION" ] ||
	fail 'glibc2musl-setup --version does not report the release version'
case $("$run" --setup --version) in
	'glibc2musl-setup '*) ;;
	*) fail 'glibc2musl-run --setup did not dispatch to glibc2musl-setup' ;;
esac
echo 'PASS install: launcher and setup CLI validation'

for notice in \
	"$ROOT/NOTICE" "$ROOT/NOTICE.md" "$ROOT/NOTICE.txt" \
	"$ROOT/THIRD_PARTY_NOTICES" "$ROOT/THIRD_PARTY_NOTICES.md" \
	"$ROOT/THIRD_PARTY_NOTICES.txt"
do
	[ -f "$notice" ] || continue
	[ -f "$stage/usr/share/doc/glibc2musl-$VERSION/$(basename "$notice")" ] ||
		fail "third-party notice not staged: $(basename "$notice")"
done

# Quoting must survive spaces in both DESTDIR and PREFIX.
run_make install DESTDIR="$stage_spaces" PREFIX="/opt/g2m test"
for f in \
	"$stage_spaces/opt/g2m test/bin/glibc2musl-run" \
	"$stage_spaces/opt/g2m test/lib/glibc2musl/libglibc2musl.so.1"
do
	[ -f "$f" ] || fail "missing staged file: $f"
done

# Exercise the staged launcher with a real glibc-linked binary when the
# development sysroot is available.
if [ -f "$SYS/usr/lib/x86_64-linux-gnu/libc.so.6" ] &&
	[ -d "$SYS/usr/include" ]; then
	probe=$tmp/argp-probe
	G2M_GLIBC_SYSROOT="$SYS" \
		G2M_TEST_INTERP="$stage/usr/lib/glibc2musl/ld-linux-x86-64.so.2" \
		"$ROOT/scripts/build-glibc-test.sh" "$ROOT/tests/argp.c" "$probe"
	"$stage/usr/bin/glibc2musl-run" --shim "$probe" >"$tmp/argp.out"
	grep -q 'argp OK' "$tmp/argp.out" ||
		fail "staged --shim probe did not run: $(cat "$tmp/argp.out")"
	# The installed launcher must find the installed checker and run the
	# preflight against the staged payload.
	"$stage/usr/bin/glibc2musl-run" --shim --check "$probe" \
		>"$tmp/check.out" 2>"$tmp/check.err" ||
		fail "staged --check preflight failed: $(cat "$tmp/check.err")"
	grep -q 'argp OK' "$tmp/check.out" ||
		fail "staged --check probe did not run: $(cat "$tmp/check.out")"
	# The checker's JSON mode is machine readable and must stay parseable.
	if ! "$stage/usr/bin/glibc2musl-check" \
		--shim-dir "$stage/usr/lib/glibc2musl" --json "$probe" \
		>"$tmp/check.json"; then
		fail "staged checker --json reported a problem: $(head -n 5 "$tmp/check.json")"
	fi
	if command -v python3 >/dev/null 2>&1; then
		python3 -c 'import json, sys; json.load(open(sys.argv[1]))' \
			"$tmp/check.json" ||
			fail 'staged checker JSON does not parse'
	fi
else
	echo "SKIP: staged --shim probe (glibc development sysroot not found)"
fi

echo "PASS install: staged payload, symlink, quoting and launcher probe"
