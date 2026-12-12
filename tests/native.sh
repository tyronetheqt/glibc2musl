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

# make exports command-line variables, so TARGET=i386 reaches us from
# `make TARGET=i386 check-native`.  When run directly, infer it from the
# compiler's predefined macros.
case ${TARGET:-} in
x86_64|i386) ;;
*)
	if printf '' | $CC -dM -E - 2>/dev/null | grep -q '^#define __i386__'; then
		TARGET=i386
	else
		TARGET=x86_64
	fi
	;;
esac

mkdir -p "$OUT"
: >"$OUT/.g2m-test-output"

pass=0
fail=0
skip=0
failed=
skipped=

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

skip_test() {
	echo "SKIP $1 ($2)"
	skip=$((skip + 1))
	skipped="$skipped $1"
}

# Prefer the unwinder path when libgcc_s is available; execinfo.c falls back
# to frame-pointer walking when it is not.
execinfo_skip=
if [ "$TARGET" = i386 ]; then
	# -print-file-name may report the host's 64-bit libgcc_s, which cannot
	# be linked into a 32-bit program.  Only use a candidate that links.
	gcc_s=$($CC -print-file-name=libgcc_s.so)
	execinfo_libs=
	printf 'int main(void){return 0;}\n' >"$OUT/.gcc_s-probe.c"
	for lib in "$gcc_s" -lgcc_s; do
		[ -n "$lib" ] || continue
		if $CC "$OUT/.gcc_s-probe.c" "$lib" \
		   -o "$OUT/.gcc_s-probe" >/dev/null 2>&1; then
			execinfo_libs=$lib
			break
		fi
	done
	rm -f "$OUT/.gcc_s-probe" "$OUT/.gcc_s-probe.c"
	if [ -z "$execinfo_libs" ]; then
		execinfo_skip="no 32-bit libgcc_s for the i386 target"
	fi
else
	gcc_s=$($CC -print-file-name=libgcc_s.so)
	case $gcc_s in
		/*) execinfo_libs=-lgcc_s ;;
		*) execinfo_libs= ;;
	esac
fi

if [ -n "$execinfo_skip" ]; then
	skip_test execinfo_selftest "$execinfo_skip"
else
	build_run execinfo_selftest \
		"$ROOT/tests/execinfo_selftest.c" "$ROOT/src/lib/execinfo.c" \
		-rdynamic -fno-omit-frame-pointer $execinfo_libs
fi

build_run obstack_selftest \
	"$ROOT/tests/obstack_selftest.c" "$ROOT/src/lib/obstack.c"

build_run obstack_selftest_nomacros -DG2M_OBSTACK_NO_MACROS \
	"$ROOT/tests/obstack_selftest.c" "$ROOT/src/lib/obstack.c"

case $TARGET in
i386) ucontext_asm=$ROOT/src/lib/ucontext_i386.S ;;
*) ucontext_asm=$ROOT/src/lib/ucontext_x86_64.S ;;
esac

build_run ucontext_selftest \
	"$ROOT/tests/ucontext_selftest.c" "$ROOT/src/lib/ucontext.c" \
	"$ucontext_asm"

echo
if [ "$skip" -gt 0 ]; then
	echo "$pass passed, $fail failed, $skip skipped"
else
	echo "$pass passed, $fail failed"
fi
if [ -n "$failed" ]; then
	echo "failed:$failed"
fi
if [ -n "$skipped" ]; then
	echo "skipped:$skipped"
fi
[ "$fail" -eq 0 ]
