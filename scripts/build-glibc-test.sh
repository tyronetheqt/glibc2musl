#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Build a test program against a real glibc sysroot, without linking the shim.
# Usage: build-glibc-test.sh SOURCE OUTPUT [extra linker flags...]
#
# G2M_GLIBC_SYSROOT selects the sysroot (default vendor/glibc-deb/root).
# G2M_TEST_INTERP selects the interpreter recorded in the test binary.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)

if [ "$#" -lt 2 ]; then
	echo "usage: $0 SOURCE OUTPUT [extra linker flags...]" >&2
	exit 2
fi

SYS=${G2M_GLIBC_SYSROOT:-$ROOT/vendor/glibc-deb/root}
LIB=$SYS/usr/lib/x86_64-linux-gnu
missing=
for f in libc.so.6 crt1.o crti.o crtn.o libc_nonshared.a; do
	[ -e "$LIB/$f" ] || missing="$missing $f"
done
if [ -n "$missing" ] || [ ! -d "$SYS/usr/include" ]; then
	echo "build-glibc-test: glibc development sysroot not found: $SYS" >&2
	[ -z "$missing" ] || echo "  missing from $LIB:$missing" >&2
	[ -d "$SYS/usr/include" ] || echo "  missing headers: $SYS/usr/include" >&2
	echo "  Set G2M_GLIBC_SYSROOT to a sysroot with usr/include and" >&2
	echo "  usr/lib/x86_64-linux-gnu/{libc.so.6,crt1.o,...}." >&2
	exit 2
fi

BUILD=${BUILD:-$ROOT/build}
case $BUILD in
	/*) ;;
	*) BUILD=$PWD/$BUILD ;;
esac
CC=${CC:-gcc}
GCCINC=$($CC -print-file-name=include)
if [ ! -d "$GCCINC" ]; then
	echo "build-glibc-test: cannot find the compiler include directory for $CC" >&2
	exit 2
fi
CFLAGS=${CFLAGS:--O0 -g}
INTERP=${G2M_TEST_INTERP:-$BUILD/ld-linux-x86-64.so.2}

src=$1
out=$2
shift 2

[ -f "$src" ] || {
	echo "build-glibc-test: source not found: $src" >&2
	exit 2
}
mkdir -p "$(dirname "$out")"
obj=$out.o
trap 'rm -f -- "$obj"' 0
trap 'exit 130' 1 2 15

# Use the host UAPI headers if the sysroot lacks them. Gentoo's GCC enables
# fortification by default; tests opt into it explicitly through CFLAGS.
$CC -nostdinc \
	-isystem "$SYS/usr/include" \
	-isystem "$SYS/usr/include/x86_64-linux-gnu" \
	-isystem "$GCCINC" \
	-idirafter /usr/include \
	-idirafter /usr/include/x86_64-linux-gnu \
	-U_FORTIFY_SOURCE $CFLAGS -fno-pie -c "$src" -o "$obj"

$CC -nostdlib -no-pie -o "$out" \
	"$LIB/crt1.o" "$LIB/crti.o" "$($CC -print-file-name=crtbegin.o)" \
	"$obj" \
	"$LIB/libc_nonshared.a" "$LIB/libc.so.6" \
	"$($CC -print-libgcc-file-name)" \
	"$($CC -print-file-name=crtend.o)" "$LIB/crtn.o" \
	-Wl,--dynamic-linker="$INTERP" -Wl,-rpath-link,"$LIB" \
	"$@"
