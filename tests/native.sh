#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Fixture-free unit tests for the shim sources.
#
# Builds the *_selftest programs directly against src/lib objects, so these
# checks need a musl-targeting compiler but no glibc sysroot and no prebuilt
# shim.  Output goes to $BUILD/tests-native.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=${BUILD:-$ROOT/build}
case $BUILD in
	/*) ;;
	*) BUILD=$PWD/$BUILD ;;
esac
OUT=$BUILD/tests-native
CC=${CC:-cc}
CFLAGS=${CFLAGS:--O2 -g}

mkdir -p "$OUT"
: >"$OUT/.g2m-test-output"

pass=0
fail=0
failed=

build_run() {
	name=$1
	shift
	log=$OUT/$name.log
	if ! $CC $CFLAGS -I"$ROOT/include" "$@" -o "$OUT/$name" >"$log" 2>&1; then
		echo "FAIL $name (build)"
		sed -n '1,20p' "$log"
		fail=$((fail + 1))
		failed="$failed $name"
		return
	fi
	if "$OUT/$name" >>"$log" 2>&1; then
		echo "PASS $name"
		pass=$((pass + 1))
	else
		status=$?
		echo "FAIL $name (exit $status)"
		sed -n '1,40p' "$log"
		fail=$((fail + 1))
		failed="$failed $name"
	fi
}

# Prefer the unwinder path when libgcc_s is available; execinfo.c falls back
# to frame-pointer walking when it is not.
gcc_s=$($CC -print-file-name=libgcc_s.so)
case $gcc_s in
	/*) execinfo_libs=-lgcc_s ;;
	*) execinfo_libs= ;;
esac

build_run execinfo_selftest \
	"$ROOT/tests/execinfo_selftest.c" "$ROOT/src/lib/execinfo.c" \
	-rdynamic -fno-omit-frame-pointer $execinfo_libs

build_run obstack_selftest \
	"$ROOT/tests/obstack_selftest.c" "$ROOT/src/lib/obstack.c"

build_run obstack_selftest_nomacros -DG2M_OBSTACK_NO_MACROS \
	"$ROOT/tests/obstack_selftest.c" "$ROOT/src/lib/obstack.c"

build_run ucontext_selftest \
	"$ROOT/tests/ucontext_selftest.c" "$ROOT/src/lib/ucontext.c" \
	"$ROOT/src/lib/ucontext_x86_64.S"

echo
echo "$pass passed, $fail failed"
if [ -n "$failed" ]; then
	echo "failed:$failed"
fi
[ "$fail" -eq 0 ]
