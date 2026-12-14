#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Sanitizer runs for the shim.
#
# Probes which sanitizer runtimes work on this host, then rebuilds the shim
# with -fsanitize=... in a separate BUILD tree and runs the shim tests:
#
#   ubsan    glibc-linked suite (tests/run.sh) and native selftests
#            (tests/native.sh)
#   address  native selftests, plus the glibc-linked suite when the ASan
#            runtime can preload into the test process
#
# In the glibc-linked suite, only the shim is instrumented.
# scripts/build-glibc-test.sh links the test programs with -nostdlib against
# the glibc sysroot, so passing -fsanitize in CFLAGS to tests/run.sh breaks
# their link. Sanitizer reports come from the preloaded shim instead.
#
# Exits 77 when no sanitizer runtime works on this host.  Set
# G2M_REQUIRE_SANITIZER=1 to turn that skip into a failure.
# G2M_SANITIZERS selects a subset ("ubsan address" by default);
# G2M_SANITIZE_ROOT overrides the build root (default $BUILD/sanitize).
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=${BUILD:-$ROOT/build}
case $BUILD in
	/*) ;;
	*) BUILD=$PWD/$BUILD ;;
esac
SAN_ROOT=${G2M_SANITIZE_ROOT:-$BUILD/sanitize}
case $SAN_ROOT in
	/*) ;;
	*) SAN_ROOT=$PWD/$SAN_ROOT ;;
esac
CC=${CC:-cc}
MAKE=${MAKE:-make}
REQUIRE=${G2M_REQUIRE_SANITIZER:-0}
SANITIZERS=${G2M_SANITIZERS:-"ubsan address"}
PROBE=$SAN_ROOT/probe

BASE_CFLAGS="-O1 -g -fno-omit-frame-pointer"
UBSAN_CFLAGS="$BASE_CFLAGS -fsanitize=undefined -fno-sanitize-recover=all"
ASAN_CFLAGS="$BASE_CFLAGS -fsanitize=address -fno-sanitize-recover=all"

fail=0
ran=0

mkdir -p "$PROBE" || exit 1

# Only reuse a directory previously created by this script.
prepare_dir() {
	dir=$1
	if [ -L "$dir" ] || { [ -e "$dir" ] && [ ! -f "$dir/.g2m-sanitize-output" ]; }; then
		printf 'sanitize: refusing to use unmarked build directory: %s\n' "$dir" >&2
		return 1
	fi
	if [ -d "$dir" ]; then
		rm -rf -- "$dir" || return 1
	fi
	mkdir -- "$dir" || return 1
	: >"$dir/.g2m-sanitize-output"
}

# Probe a sanitizer runtime with a small standalone program.  Returns 0 only
# when the runtime links, runs and actually reports the planted bug.
probe_ubsan() {
	cat >"$PROBE/ubsan.c" <<-'EOF'
		#include <stdio.h>
		int main(void)
		{
			volatile int shift = 31;
			int x = 1 << shift; /* signed overflow is undefined */
			printf("%d\n", x);
			return 0;
		}
	EOF
	if ! $CC $UBSAN_CFLAGS "$PROBE/ubsan.c" -o "$PROBE/ubsan" \
		>"$PROBE/ubsan.build.log" 2>&1; then
		echo "SKIP ubsan: runtime does not link on this host"
		sed -n '1,4p' "$PROBE/ubsan.build.log"
		return 1
	fi
	"$PROBE/ubsan" >"$PROBE/ubsan.out" 2>&1
	if ! grep -q 'runtime error' "$PROBE/ubsan.out"; then
		echo "SKIP ubsan: runtime ran but did not report the signed-shift probe"
		sed -n '1,4p' "$PROBE/ubsan.out"
		return 1
	fi
	echo "ubsan: runtime works ($(sed -n '1p' "$PROBE/ubsan.out"))"
	return 0
}

probe_asan() {
	cat >"$PROBE/asan.c" <<-'EOF'
		#include <stdio.h>
		#include <stdlib.h>
		int main(void)
		{
			char *p = malloc(8);
			volatile char *q;
			free(p);
			q = p;     /* heap-use-after-free */
			*q = 'x';
			printf("%c\n", *q);
			return 0;
		}
	EOF
	if ! $CC $ASAN_CFLAGS "$PROBE/asan.c" -o "$PROBE/asan" \
		>"$PROBE/asan.build.log" 2>&1; then
		echo "SKIP address: runtime does not link on this host"
		sed -n '1,4p' "$PROBE/asan.build.log"
		return 1
	fi
	ASAN_OPTIONS=detect_leaks=0 "$PROBE/asan" >"$PROBE/asan.out" 2>&1
	if ! grep -q 'AddressSanitizer' "$PROBE/asan.out"; then
		echo "SKIP address: runtime ran but did not report the heap-use-after-free probe"
		sed -n '1,4p' "$PROBE/asan.out"
		return 1
	fi
	echo "address: runtime works ($(grep -m1 'SUMMARY: AddressSanitizer' "$PROBE/asan.out"))"
	return 0
}

# Build the loader uninstrumented and the shim with the sanitizer flags.
build_sanitized() {
	dir=$1
	cflags=$2

	prepare_dir "$dir" || return 1
	# The loader stub is not under test; build it first without
	# instrumentation.  -o below keeps `make all` from remaking it with the
	# sanitizer flags, so the sanitizer runtime belongs to the shim.
	if ! "$MAKE" -C "$ROOT" BUILD="$dir" CC="$CC" CFLAGS="$BASE_CFLAGS" \
		"$dir/ld-linux-x86-64.so.2" >"$dir/build.log" 2>&1; then
		return 1
	fi
	# `all` also builds the companion shims (EXTRA_SHIMS) that tests such as
	# shimlibs dlopen by name.  They must live in this lib directory next to
	# the sanitized shim: G2M_LIBDIR is the loader's first library path, and
	# each companion has -rpath $ORIGIN, so the preloaded sanitized
	# libglibc2musl.so.1 wins symbol resolution over any other copy.
	if ! "$MAKE" -C "$ROOT" BUILD="$dir" CC="$CC" CFLAGS="$cflags" \
		-o "$dir/ld-linux-x86-64.so.2" all >>"$dir/build.log" 2>&1; then
		return 1
	fi
	return 0
}

# Run tests/run.sh against a sanitized build.  Extra arguments are prefixed
# with env(1), for example: run_suite DIR ubsan env UBSAN_OPTIONS=...
run_suite() {
	dir=$1
	name=$2
	shift 2
	log=$dir/suite.log

	BUILD="$dir" CC="$CC" CFLAGS="$BASE_CFLAGS" "$@" \
		"$ROOT/tests/run.sh" >"$log" 2>&1
	status=$?
	case $status in
	0)
		echo "PASS $name: glibc-linked shim suite"
		ran=1
		;;
	77)
		echo "SKIP $name: glibc-linked shim suite (glibc test fixture not available)"
		;;
	*)
		echo "FAIL $name: glibc-linked shim suite (exit $status)"
		fail=1
		ran=1
		;;
	esac
	cat "$log"
	summarize "$dir/tests" "$name"
}

# Run tests/native.sh with the shim sources compiled under the sanitizer.
run_native() {
	dir=$1
	cflags=$2
	name=$3
	shift 3
	log=$dir/native.log

	BUILD="$dir" CC="$CC" CFLAGS="$cflags" "$@" \
		"$ROOT/tests/native.sh" >"$log" 2>&1
	status=$?
	case $status in
	0)
		echo "PASS $name: native selftests"
		ran=1
		;;
	*)
		echo "FAIL $name: native selftests (exit $status)"
		fail=1
		ran=1
		;;
	esac
	cat "$log"
}

# Print the sanitizer diagnostics per test from tests/run.sh output files.
summarize() {
	sdir=$1
	name=$2
	found=0
	for err in "$sdir"/*.err; do
		[ -f "$err" ] || continue
		if grep -Eq 'runtime error|AddressSanitizer|UndefinedBehaviorSanitizer' "$err"; then
			found=1
			echo "-- $name diagnostics: $(basename "$err" .err) --"
			sed -n '1,12p' "$err"
		fi
	done
	if [ "$found" -eq 0 ]; then
		echo "-- $name: no sanitizer diagnostics --"
	fi
}

# Verify UBSan is active inside the glibc-test + preloaded-shim process by
# preloading an extra UBSan library whose constructor plants a shift
# overflow.  Without this control a silent runtime would look like a pass.
ubsan_control() {
	dir=$1
	bin=$dir/tests/misc
	[ -x "$bin" ] || return 0

	cat >"$PROBE/ubsan-control.c" <<-'EOF'
		#include <stdlib.h>
		static volatile int shift = 31;
		__attribute__((constructor)) static void probe(void)
		{
			int x = 1;
			if (!getenv("G2M_UBSAN_PROBE"))
				return;
			x <<= shift;
			if (x == 12345)
				abort();
		}
	EOF
	if ! $CC $UBSAN_CFLAGS -fPIC -shared "$PROBE/ubsan-control.c" \
		-o "$PROBE/ubsan-control.so" >"$PROBE/ubsan-control.build.log" 2>&1; then
		echo "FAIL ubsan: cannot build the preload control"
		sed -n '1,4p' "$PROBE/ubsan-control.build.log"
		fail=1
		return 1
	fi
	G2M_LIBDIR="$dir/lib" LD_PRELOAD="$PROBE/ubsan-control.so" \
		G2M_UBSAN_PROBE=1 UBSAN_OPTIONS=print_stacktrace=1 \
		"$bin" >"$PROBE/ubsan-control.log" 2>&1
	if ! grep -q 'runtime error' "$PROBE/ubsan-control.log"; then
		echo "FAIL ubsan: instrumentation did not report inside the shim test process"
		sed -n '1,6p' "$PROBE/ubsan-control.log"
		fail=1
		return 1
	fi
	echo "ubsan: instrumentation confirmed in the shim test process ($(grep -m1 'runtime error' "$PROBE/ubsan-control.log"))"
	return 0
}

run_ubsan() {
	udir=$SAN_ROOT/ubsan

	if ! build_sanitized "$udir" "$UBSAN_CFLAGS"; then
		echo "FAIL ubsan: shim build"
		[ ! -f "$udir/build.log" ] || sed -n '1,20p' "$udir/build.log"
		fail=1
		return
	fi
	run_suite "$udir" ubsan env UBSAN_OPTIONS=print_stacktrace=1
	ubsan_control "$udir"
	run_native "$udir" "$UBSAN_CFLAGS" ubsan env UBSAN_OPTIONS=print_stacktrace=1
}

run_asan() {
	adir=$SAN_ROOT/address

	if ! build_sanitized "$adir" "$ASAN_CFLAGS"; then
		echo "FAIL address: shim build"
		[ ! -f "$adir/build.log" ] || sed -n '1,20p' "$adir/build.log"
		fail=1
		return
	fi
	# verify_asan_link_order=0: the shim is preloaded into a process whose
	# main program is glibc-linked, so the ASan runtime is never first in
	# the initial library list.  detect_leaks=0: LeakSanitizer is not
	# reliable on musl and leak checking is not the goal here.
	#
	# The glibc-linked suite runs too: the shim is instrumented, the test
	# programs are not.  A failure there is reported like any other test
	# failure, not hidden.
	run_suite "$adir" address env \
		ASAN_OPTIONS=detect_leaks=0:verify_asan_link_order=0
	# detect_stack_use_after_return=0: ASan's fake stack breaks the
	# ucontext selftest's on-stack assertions, not the shim itself.
	run_native "$adir" "$ASAN_CFLAGS" address env \
		ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=0
}

probed=
for san in $SANITIZERS; do
	case $san in
	ubsan)
		if probe_ubsan; then
			probed="$probed ubsan"
		fi
		;;
	address)
		if probe_asan; then
			probed="$probed address"
		fi
		;;
	*)
		echo "sanitize: unknown sanitizer '$san' (known: ubsan address)" >&2
		exit 2
		;;
	esac
done

if [ -z "$probed" ]; then
	if [ "$REQUIRE" = 1 ]; then
		echo "FAIL: no sanitizer runtime works on this host"
		exit 1
	fi
	echo "SKIP: no sanitizer runtime works on this host"
	exit 77
fi

for san in $probed; do
	echo
	echo "===== $san ====="
	case $san in
	ubsan) run_ubsan ;;
	address) run_asan ;;
	esac
done

echo
if [ "$fail" -ne 0 ]; then
	echo "sanitizers: FAILED"
	exit 1
fi
if [ "$ran" -eq 0 ]; then
	# Runtimes work but no suite could run (for example a missing glibc
	# fixture and no native build).
	if [ "$REQUIRE" = 1 ]; then
		echo "FAIL: no sanitizer test could run"
		exit 1
	fi
	echo "SKIP: no sanitizer test could run"
	exit 77
fi
echo "sanitizers: OK"
exit 0
