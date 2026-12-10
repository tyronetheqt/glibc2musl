#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# End-to-end shim tests: every test is a real glibc-linked binary built from
# the glibc development sysroot and executed through the musl loader stub.
#
# Exits 77 when the glibc fixture is missing (the caller may treat that as a
# skip).  Set G2M_REQUIRE_FIXTURE=1 to turn the skip into a failure.  Pass test
# names (for example "argp fts") to run a subset.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=${BUILD:-$ROOT/build}
case $BUILD in
	/*) ;;
	*) BUILD=$PWD/$BUILD ;;
esac
OUT=$BUILD/tests
CFLAGS=${CFLAGS:--O2 -g}
SYS=${G2M_GLIBC_SYSROOT:-$ROOT/vendor/glibc-deb/root}
INTERP=${G2M_TEST_INTERP:-$BUILD/ld-linux-x86-64.so.2}
SHIM=$BUILD/lib/libglibc2musl.so.1
REQUIRE=${G2M_REQUIRE_FIXTURE:-0}

if [ ! -f "$SYS/usr/lib/x86_64-linux-gnu/libc.so.6" ] ||
	[ ! -d "$SYS/usr/include" ]; then
	if [ "$REQUIRE" = 1 ]; then
		echo "FAIL: glibc test fixture not found: $SYS" >&2
	else
		echo "SKIP: glibc test fixture not found: $SYS" >&2
	fi
	echo "      The shim tests need a Debian glibc development sysroot" >&2
	echo "      (headers, crt objects and libc).  Set G2M_GLIBC_SYSROOT" >&2
	echo "      to one, or run 'make check-native' for fixture-free tests." >&2
	if [ "$REQUIRE" = 1 ]; then exit 1; else exit 77; fi
fi

if [ ! -x "$INTERP" ] || [ ! -f "$SHIM" ]; then
	echo "FAIL: build the loader and shim in $BUILD before running the shim tests" >&2
	echo "      (make all BUILD=$BUILD)" >&2
	exit 1
fi

mkdir -p "$OUT"
: >"$OUT/.g2m-test-output"

pass=0
fail=0
skip=0
failed=
skipped=

run_one() {
	name=$1
	src=$ROOT/tests/$name.c
	bin=$OUT/$name
	extra=
	set --
	case $name in
		fortify) extra="-D_FORTIFY_SOURCE=2" ;;
		backtrace) set -- -rdynamic ;;
	esac
	if ! G2M_GLIBC_SYSROOT="$SYS" G2M_TEST_INTERP="$INTERP" \
		CFLAGS="$CFLAGS $extra" \
		"$ROOT/scripts/build-glibc-test.sh" "$src" "$bin" "$@" \
		2>"$OUT/$name.build.log"; then
		echo "FAIL $name (build)"
		sed -n '1,20p' "$OUT/$name.build.log"
		fail=$((fail + 1))
		failed="$failed $name"
		return
	fi
	if G2M_LIBDIR="$BUILD/lib" "$bin" >"$OUT/$name.out" 2>"$OUT/$name.err"; then
		echo "PASS $name"
		pass=$((pass + 1))
	else
		status=$?
		if [ "$status" -eq 77 ]; then
			if [ "$REQUIRE" = 1 ]; then
				echo "FAIL $name (skip not allowed: G2M_REQUIRE_FIXTURE=1)"
				sed -n '1,20p' "$OUT/$name.out" "$OUT/$name.err"
				fail=$((fail + 1))
				failed="$failed $name"
			else
				echo "SKIP $name"
				sed -n '1,5p' "$OUT/$name.out"
				skip=$((skip + 1))
				skipped="$skipped $name"
			fi
		else
			echo "FAIL $name (exit $status)"
			sed -n '1,20p' "$OUT/$name.out" "$OUT/$name.err"
			fail=$((fail + 1))
			failed="$failed $name"
		fi
	fi
}

names=
if [ "$#" -gt 0 ]; then
	for name in "$@"; do
		case $name in
			*_selftest)
				echo "FAIL: $name is a native selftest; run 'make check-native'" >&2
				exit 1
				;;
		esac
		[ -f "$ROOT/tests/$name.c" ] || {
			echo "FAIL: unknown test: $name" >&2
			exit 1
		}
		names="$names $name"
	done
else
	for src in "$ROOT"/tests/*.c; do
		[ -f "$src" ] || continue
		name=$(basename "$src" .c)
		case $name in
			*_selftest) continue ;; # covered by make check-native
		esac
		names="$names $name"
	done
fi
[ -n "$names" ] || { echo "FAIL: no tests found" >&2; exit 1; }

for name in $names; do
	run_one "$name"
done

echo
echo "$pass passed, $fail failed, $skip skipped"
if [ -n "$failed" ]; then
	echo "failed:$failed"
fi
if [ -n "$skipped" ]; then
	echo "skipped:$skipped"
fi
[ "$fail" -eq 0 ]
