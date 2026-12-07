#!/bin/sh
# Tests for scripts/shim-gap-scan.
#
# Builds a small synthetic corpus containing one glibc-linked binary that
# imports a deliberately missing shim symbol, one non-ELF file, and one
# symlink, then checks the scanner's table and JSON output.  The binary is
# built with scripts/build-glibc-test.sh against a stub library; a second
# stub with the same SONAME but without the symbol is placed on the loader's
# library path so the scan sees "symbol not found" rather than a missing
# library.
#
# Exits 77 when the glibc sysroot, loader, shim, or compiler is unavailable.
# Set G2M_REQUIRE_FIXTURE=1 to turn the skip into a failure.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=${BUILD:-$ROOT/build}
case $BUILD in
	/*) ;;
	*) BUILD=$PWD/$BUILD ;;
esac
SYS=${G2M_GLIBC_SYSROOT:-$ROOT/vendor/glibc-deb/root}
SCAN=$ROOT/scripts/shim-gap-scan
REQUIRE=${G2M_REQUIRE_FIXTURE:-0}
CC=${CC:-cc}

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

skip() {
	echo "SKIP: $*" >&2
	if [ "$REQUIRE" = 1 ]; then
		exit 1
	else
		exit 77
	fi
}

pass() {
	echo "PASS: $*"
}

[ "$(uname -m)" = x86_64 ] || skip "the loader supports x86-64 only"
[ -x "$SCAN" ] || fail "scanner missing or not executable: $SCAN"
[ -x "$BUILD/ld-linux-x86-64.so.2" ] &&
	[ -f "$BUILD/lib/libglibc2musl.so.1" ] ||
	skip "build the loader and shim first (make -j)"
[ -f "$SYS/usr/lib/x86_64-linux-gnu/libc.so.6" ] &&
	[ -d "$SYS/usr/include" ] ||
	skip "glibc development sysroot not found: $SYS"
command -v "$CC" >/dev/null 2>&1 || skip "C compiler not found: $CC"
[ -x "$ROOT/scripts/build-glibc-test.sh" ] ||
	fail "missing: $ROOT/scripts/build-glibc-test.sh"

work=$(mktemp -d "${TMPDIR:-/tmp}/g2m-gap-scan-test.XXXXXX") ||
	fail "cannot create a temporary directory"
trap 'rm -rf -- "$work"' 0
trap 'exit 130' 1 2 15

corpus="$work/corpus with space"
libdir="$work/lib"
realdir="$work/lib-real"
mkdir -p "$corpus" "$libdir" "$realdir"

cat >"$work/probe.c" <<'EOF'
#include <stdio.h>

extern int g2m_gap_scan_missing_symbol(void);

int main(void)
{
	printf("%d\n", g2m_gap_scan_missing_symbol());
	return 0;
}
EOF

cat >"$work/stub.c" <<'EOF'
int g2m_gap_scan_missing_symbol(void)
{
	return 42;
}
EOF

cat >"$work/fake.c" <<'EOF'
int g2m_gap_scan_unrelated_symbol(void)
{
	return 0;
}
EOF

if ! $CC -shared -fPIC -Wl,-soname,libg2m-gap-probe.so \
	-o "$realdir/libg2m-gap-probe.so" "$work/stub.c" 2>"$work/stub.log"; then
	cat "$work/stub.log" >&2
	fail "cannot build the probe stub library"
fi
if ! $CC -shared -fPIC -Wl,-soname,libg2m-gap-probe.so \
	-o "$libdir/libg2m-gap-probe.so" "$work/fake.c" 2>"$work/fake.log"; then
	cat "$work/fake.log" >&2
	fail "cannot build the decoy library"
fi
if ! G2M_GLIBC_SYSROOT="$SYS" BUILD="$BUILD" \
	"$ROOT/scripts/build-glibc-test.sh" "$work/probe.c" \
	"$corpus/gap probe" -L"$realdir" -lg2m-gap-probe \
	2>"$work/probe.log"; then
	cat "$work/probe.log" >&2
	fail "cannot build the glibc probe binary"
fi
printf 'this is not an ELF file\n' >"$corpus/notes.txt"
ln -s "gap probe" "$corpus/link to probe"

if ! table=$("$SCAN" --corpus "$corpus" --lib-path "$libdir" --top 10); then
	fail "the scanner failed on the synthetic corpus"
fi
printf '%s\n' "$table" |
	awk '$1 == 1 && $2 == "g2m_gap_scan_missing_symbol" { found = 1 }
		END { exit !found }' ||
	fail "the missing symbol was not ranked with count 1"
if printf '%s\n' "$table" | grep -Fq 'notes.txt'; then
	fail "the non-ELF file was scanned"
fi
if printf '%s\n' "$table" | grep -Fq 'link to probe'; then
	fail "the symlink was scanned"
fi
pass "table ranking"

if ! json=$("$SCAN" --corpus "$corpus" --lib-path "$libdir" --json); then
	fail "the scanner failed with --json"
fi
printf '%s\n' "$json" | grep -Fq '"name": "g2m_gap_scan_missing_symbol"' ||
	fail "the missing symbol is absent from the JSON output"
printf '%s\n' "$json" | grep -Fq '"count": 1' ||
	fail "the JSON symbol count is not 1"
if command -v python3 >/dev/null 2>&1; then
	printf '%s\n' "$json" |
		python3 -c 'import json, sys; json.load(sys.stdin)' ||
		fail "the JSON output does not parse"
fi
pass "JSON output"

if ! no_path=$("$SCAN" --corpus "$corpus" --top 5); then
	fail "the scanner failed without --lib-path"
fi
printf '%s\n' "$no_path" | grep -Fq 'libg2m-gap-probe.so' ||
	fail "the missing library was not ranked"
pass "library ranking"

echo "gap-scan tests passed"
