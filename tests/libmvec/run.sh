#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Glibc-linked libmvec consumption and numeric parity test.
#
# Builds tests/libmvec/consumer.c against the glibc development sysroot and
# the sysroot's real libmvec.so.1, then runs it through the musl loader with
# build/lib first in the library path.  The binary therefore carries real
# _ZGV*@GLIBC_2.22 imports, while the implementation it executes is the
# musl-linked libmvec.so.1 built from src/libmvec/libmvec.c.
#
# Exits 77 when the glibc fixture is missing.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BUILD=${BUILD:-$ROOT/build}
case $BUILD in
	/*) ;;
	*) BUILD=$PWD/$BUILD ;;
esac
OUT=$BUILD/tests-mvec
CFLAGS=${CFLAGS:--O2 -g}
SYS=${G2M_GLIBC_SYSROOT:-$ROOT/vendor/glibc-deb/root}
LIB=$SYS/usr/lib/x86_64-linux-gnu
INTERP=${G2M_TEST_INTERP:-$BUILD/ld-linux-x86-64.so.2}
SHIM=$BUILD/lib/libglibc2musl.so.1
MVEC=$BUILD/lib/libmvec.so.1

if [ ! -f "$LIB/libc.so.6" ] || [ ! -d "$SYS/usr/include" ] ||
	[ ! -f "$LIB/libmvec.so.1" ]; then
	echo "SKIP: glibc test fixture not found: $SYS" >&2
	exit 77
fi

if [ ! -x "$INTERP" ] || [ ! -f "$SHIM" ] || [ ! -f "$MVEC" ]; then
	echo "FAIL: build the loader, shim and libmvec in $BUILD first" >&2
	echo "      (make all BUILD=$BUILD)" >&2
	exit 1
fi

mkdir -p "$OUT"
: >"$OUT/.g2m-test-output"

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

# The companion must be a real musl-linked library with the glibc soname,
# not an empty name shim and not a copy of the glibc binary.
soname=$(readelf -d "$MVEC" | sed -n 's/.*SONAME.*\[\(.*\)\].*/\1/p')
[ "$soname" = libmvec.so.1 ] || fail "SONAME is '$soname', want libmvec.so.1"
if readelf -d "$MVEC" | grep -Eq 'Shared library: \[(libc|libm)\.so\.6\]'; then
	fail "libmvec depends on a glibc runtime library"
fi
readelf -d "$MVEC" | grep -q 'Shared library: \[libc\.so\]' ||
	fail "libmvec is not linked against musl libc"

for sym in _ZGVbN4v_expf _ZGVbN4v_logf _ZGVbN4v_sinf _ZGVbN4v_cosf \
	_ZGVbN4vv_powf _ZGVbN2v_exp _ZGVbN2v_log _ZGVbN2v_sin _ZGVbN2v_cos \
	_ZGVbN2vv_pow
do
	nm -D --defined-only "$MVEC" | grep -q " $sym\$" ||
		fail "libmvec does not export $sym"
done

bin=$OUT/libmvec-consumer
if ! G2M_GLIBC_SYSROOT="$SYS" G2M_TEST_INTERP="$INTERP" CFLAGS="$CFLAGS" \
	"$ROOT/scripts/build-glibc-test.sh" "$ROOT/tests/libmvec/consumer.c" \
	"$bin" "$LIB/libmvec.so.1" 2>"$OUT/build.log"; then
	echo "FAIL: libmvec consumer build" >&2
	sed -n '1,20p' "$OUT/build.log" >&2
	exit 1
fi

# The consumer must really depend on libmvec and carry the glibc version.
readelf -d "$bin" | grep -q 'Shared library: \[libmvec\.so\.1\]' ||
	fail "consumer has no libmvec.so.1 NEEDED entry"
readelf -V "$bin" | grep -q 'GLIBC_2\.22' ||
	fail "consumer has no GLIBC_2.22 version requirement"

if G2M_LIBDIR="$BUILD/lib" G2M_GLIBC_SYSROOT="$SYS" \
	"$bin" >"$OUT/run.out" 2>"$OUT/run.err"; then
	cat "$OUT/run.out"
	echo "PASS libmvec"
else
	status=$?
	echo "FAIL: libmvec consumer (exit $status)" >&2
	sed -n '1,40p' "$OUT/run.out" "$OUT/run.err" >&2
	exit 1
fi
