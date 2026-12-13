#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Build a durable i386 musl toolchain for TARGET=i386 builds.
#
# Usage: build-i386-toolchain.sh [--prefix DIR]
#
# The prefix defaults to
#   ${XDG_DATA_HOME:-$HOME/.local/share}/glibc2musl/i386-toolchain
# and receives:
#   include/             musl 1.2.6 i386 headers
#   lib/libc.a libc.so   static and shared musl (ld-musl-i386.so.1)
#   lib/libgcc32.a      minimal 32-bit compiler runtime
#   bin/i386-musl-gcc   wrapper for TARGET=i386 CC=...
#
# Requires the vendored musl source and a host compiler that can emit
# 32-bit objects (x86_64-pc-linux-musl-gcc -m32 by default, or clang).
# Set HOSTCC to override, JOBS to change make parallelism.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
MUSL_SRC=$ROOT/vendor/musl-1.2.6
MUSL_VER=1.2.6
PREFIX=${XDG_DATA_HOME:-$HOME/.local/share}/glibc2musl/i386-toolchain
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}

usage() {
	cat <<EOF
Usage: build-i386-toolchain.sh [--prefix DIR]

Build musl $MUSL_VER for i386 (static and shared), the minimal 32-bit
compiler runtime and the i386-musl-gcc wrapper into DIR.

DIR defaults to
  \${XDG_DATA_HOME:-\$HOME/.local/share}/glibc2musl/i386-toolchain

Environment: HOSTCC (default x86_64-pc-linux-musl-gcc or clang), JOBS.
EOF
}

die() {
	printf 'build-i386-toolchain: %s\n' "$*" >&2
	exit 1
}

while [ "$#" -gt 0 ]; do
	case $1 in
	--prefix)
		[ "$#" -ge 2 ] && [ -n "$2" ] || die '--prefix requires a directory'
		PREFIX=$2
		shift 2
		;;
	--prefix=*)
		PREFIX=${1#--prefix=}
		[ -n "$PREFIX" ] || die '--prefix requires a directory'
		shift
		;;
	-h|--help)
		usage
		exit 0
		;;
	*)
		die "unknown argument: $1"
		;;
	esac
done

case $PREFIX in
/*) ;;
*) PREFIX=$PWD/$PREFIX ;;
esac

[ -f "$MUSL_SRC/configure" ] || die "musl $MUSL_VER source not found: $MUSL_SRC"
VERSION=$(cat "$MUSL_SRC/VERSION" 2>/dev/null || :)
[ "$VERSION" = "$MUSL_VER" ] ||
	die "expected musl $MUSL_VER in $MUSL_SRC (found '${VERSION:-unknown}')"

if [ -n "${HOSTCC:-}" ]; then
	:
elif command -v x86_64-pc-linux-musl-gcc >/dev/null 2>&1; then
	HOSTCC=x86_64-pc-linux-musl-gcc
elif command -v clang >/dev/null 2>&1; then
	HOSTCC=clang
else
	die 'no -m32 capable host compiler found (tried x86_64-pc-linux-musl-gcc, clang)'
fi
command -v "$HOSTCC" >/dev/null 2>&1 || die "host compiler not found: $HOSTCC"
HOSTCC=$(command -v "$HOSTCC")
command -v ar >/dev/null 2>&1 || die 'ar not found'
command -v ranlib >/dev/null 2>&1 || die 'ranlib not found'
command -v make >/dev/null 2>&1 || die 'make not found'

printf 'i386 toolchain: musl %s -> %s (host compiler: %s)\n' \
	"$MUSL_VER" "$PREFIX" "$HOSTCC"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/g2m-i386-toolchain.XXXXXXXX") ||
	die 'cannot create a scratch directory'
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# The host x86_64 toolchain has no 32-bit libgcc, so provide the 64-bit
# helper routines i386 code generation emits.
cat >"$tmp/libgcc32.c" <<'EOF'
/*
 * Minimal 32-bit compiler runtime for the i386 musl toolchain.
 * The host x86_64 gcc has no 32-bit libgcc, so the 64-bit helper routines
 * it emits for i386 are provided here.  Every implementation uses 32-bit
 * arithmetic only, so it never recurses into another helper.
 */
typedef unsigned int u32;
typedef int s32;

union di {
	unsigned long long ll;
	struct {
		u32 lo;
		u32 hi;
	} w;
};

static union di mk(unsigned long long x)
{
	union di v;

	v.ll = x;
	return v;
}

static u32 mulhi32(u32 a, u32 b)
{
	u32 a0 = a & 0xffff, a1 = a >> 16;
	u32 b0 = b & 0xffff, b1 = b >> 16;
	u32 p0 = a0 * b0, p1 = a0 * b1, p2 = a1 * b0, p3 = a1 * b1;
	u32 mid = (p0 >> 16) + (p1 & 0xffff) + (p2 & 0xffff);

	return p3 + (p1 >> 16) + (p2 >> 16) + (mid >> 16);
}

unsigned long long __muldi3(unsigned long long a, unsigned long long b)
{
	union di x = mk(a), y = mk(b), r;

	r.w.lo = x.w.lo * y.w.lo;
	r.w.hi = x.w.hi * y.w.hi + mulhi32(x.w.lo, y.w.hi) +
		 mulhi32(x.w.hi, y.w.lo) + mulhi32(x.w.lo, y.w.lo);
	return r.ll;
}

unsigned long long __ashldi3(unsigned long long x, int c)
{
	union di v = mk(x);

	c &= 63;
	if (c == 0)
		return v.ll;
	if (c >= 32) {
		v.w.hi = v.w.lo << (c - 32);
		v.w.lo = 0;
	} else {
		v.w.hi = (v.w.hi << c) | (v.w.lo >> (32 - c));
		v.w.lo <<= c;
	}
	return v.ll;
}

unsigned long long __lshrdi3(unsigned long long x, int c)
{
	union di v = mk(x);

	c &= 63;
	if (c == 0)
		return v.ll;
	if (c >= 32) {
		v.w.lo = v.w.hi >> (c - 32);
		v.w.hi = 0;
	} else {
		v.w.lo = (v.w.lo >> c) | (v.w.hi << (32 - c));
		v.w.hi >>= c;
	}
	return v.ll;
}

unsigned long long __ashrdi3(unsigned long long x, int c)
{
	union di v = mk(x);

	c &= 63;
	if (c == 0)
		return v.ll;
	if (c >= 32) {
		v.w.lo = (u32)((s32)v.w.hi >> (c - 32));
		v.w.hi = (u32)((s32)v.w.hi >> 31);
	} else {
		v.w.lo = (v.w.lo >> c) | (v.w.hi << (32 - c));
		v.w.hi = (u32)((s32)v.w.hi >> c);
	}
	return v.ll;
}

int __popcountdi2(unsigned long long x)
{
	union di v = mk(x);
	u32 lo = v.w.lo, hi = v.w.hi;

	lo = lo - ((lo >> 1) & 0x55555555);
	lo = (lo & 0x33333333) + ((lo >> 2) & 0x33333333);
	hi = hi - ((hi >> 1) & 0x55555555);
	hi = (hi & 0x33333333) + ((hi >> 2) & 0x33333333);
	lo = (lo + (lo >> 4)) & 0x0f0f0f0f;
	hi = (hi + (hi >> 4)) & 0x0f0f0f0f;

	return (int)(((lo * 0x01010101) >> 24) +
		     ((hi * 0x01010101) >> 24));
}

static void neg64(union di *v)
{
	u32 lo = v->w.lo;

	v->w.lo = 0 - lo;
	v->w.hi = 0 - v->w.hi - (lo != 0);
}

unsigned long long __udivmoddi4(unsigned long long a, unsigned long long b,
			       unsigned long long *rem)
{
	union di n = mk(a), d = mk(b);
	union di q, r;
	int i;

	q.ll = 0;
	r.ll = 0;
	if (d.w.hi == 0 && d.w.lo == 0) {
		/* Division by zero: mimic the hardware trap. */
		__asm__ volatile ("divl %0" : : "r"(d.w.lo));
	}
	for (i = 63; i >= 0; i--) {
		u32 bit, carry, borrow, t;

		if (i >= 32)
			bit = (n.w.hi >> (i - 32)) & 1;
		else
			bit = (n.w.lo >> i) & 1;
		carry = r.w.hi >> 31;
		r.w.hi = (r.w.hi << 1) | (r.w.lo >> 31);
		r.w.lo = (r.w.lo << 1) | bit;
		q.w.hi = (q.w.hi << 1) | (q.w.lo >> 31);
		q.w.lo <<= 1;
		if (carry || r.w.hi > d.w.hi ||
		    (r.w.hi == d.w.hi && r.w.lo >= d.w.lo)) {
			t = r.w.lo - d.w.lo;
			borrow = r.w.lo < d.w.lo;
			r.w.lo = t;
			r.w.hi = r.w.hi - d.w.hi - borrow;
			q.w.lo |= 1;
		}
	}
	if (rem)
		*rem = r.ll;
	return q.ll;
}

unsigned long long __udivdi3(unsigned long long a, unsigned long long b)
{
	return __udivmoddi4(a, b, 0);
}

unsigned long long __umoddi3(unsigned long long a, unsigned long long b)
{
	unsigned long long r;

	__udivmoddi4(a, b, &r);
	return r;
}

long long __divdi3(long long a, long long b)
{
	union di x = mk(a), y = mk(b), q;
	int neg = (x.w.hi >> 31) != (y.w.hi >> 31);

	if (x.w.hi >> 31)
		neg64(&x);
	if (y.w.hi >> 31)
		neg64(&y);
	q = mk(__udivmoddi4(x.ll, y.ll, 0));
	if (neg)
		neg64(&q);
	return q.ll;
}

long long __moddi3(long long a, long long b)
{
	union di x = mk(a), y = mk(b), r;
	int neg = x.w.hi >> 31;

	if (neg)
		neg64(&x);
	if (y.w.hi >> 31)
		neg64(&y);
	__udivmoddi4(x.ll, y.ll, &r.ll);
	if (neg)
		neg64(&r);
	return r.ll;
}

long long __divmoddi4(long long a, long long b, long long *rem)
{
	union di x = mk(a), y = mk(b), q, r;
	int qneg = (x.w.hi >> 31) != (y.w.hi >> 31);
	int rneg = x.w.hi >> 31;

	if (x.w.hi >> 31)
		neg64(&x);
	if (y.w.hi >> 31)
		neg64(&y);
	q = mk(__udivmoddi4(x.ll, y.ll, &r.ll));
	if (rneg)
		neg64(&r);
	if (qneg)
		neg64(&q);
	if (rem)
		*rem = r.ll;
	return q.ll;
}

/*
 * Complex long double multiply.  The scalar multiplies go through a
 * noinline helper so the compiler cannot turn the formula back into a
 * call to __mulxc3.
 */
static long double ldmul(long double x, long double y)
	__attribute__((noinline));

static long double ldmul(long double x, long double y)
{
	return x * y;
}

long double _Complex __mulxc3(long double a, long double b,
			     long double c, long double d)
{
	long double ac = ldmul(a, c), bd = ldmul(b, d);
	long double ad = ldmul(a, d), bc = ldmul(b, c);
	long double _Complex r;

	__real__ r = ac - bd;
	__imag__ r = ad + bc;
	return r;
}
EOF

printf '  compiling the 32-bit compiler runtime...\n'
"$HOSTCC" -m32 -O2 -fPIC -fno-stack-protector -c "$tmp/libgcc32.c" \
	-o "$tmp/libgcc32.o" ||
	die "$HOSTCC cannot compile 32-bit code (-m32); install 32-bit binutils support"
ar rcs "$tmp/libgcc32.a" "$tmp/libgcc32.o" || die 'ar failed'

printf '  building musl %s for i386 (static and shared)...\n' "$MUSL_VER"
cp -a "$MUSL_SRC" "$tmp/musl" || die 'cannot copy the musl source tree'
(
	cd "$tmp/musl"
	CC="$HOSTCC -m32" ./configure \
		--target=i386-linux-musl \
		--prefix="$PREFIX" \
		--syslibdir="$PREFIX/lib" \
		--enable-shared \
		AR=ar RANLIB=ranlib \
		LIBCC="$tmp/libgcc32.a" >"$tmp/configure.log" 2>&1 ||
		{ tail -20 "$tmp/configure.log" >&2; exit 1; }
	make -j"$JOBS" >"$tmp/make.log" 2>&1 ||
		{ tail -40 "$tmp/make.log" >&2; exit 1; }
	rm -f "$PREFIX/lib/ld-musl-i386.so.1"
	make install >>"$tmp/make.log" 2>&1 ||
		{ tail -40 "$tmp/make.log" >&2; exit 1; }
) || die "musl $MUSL_VER build failed"

install -d "$PREFIX/lib" "$PREFIX/bin" || die "cannot create $PREFIX"
install -m 0644 "$tmp/libgcc32.a" "$PREFIX/lib/libgcc32.a" ||
	die 'cannot install libgcc32.a'
install -m 0644 "$tmp/libgcc32.c" "$PREFIX/lib/libgcc32.c" ||
	die 'cannot install libgcc32.c'

[ -f "$PREFIX/lib/libc.a" ] || die "missing $PREFIX/lib/libc.a after install"
[ -f "$PREFIX/lib/libc.so" ] || die "missing $PREFIX/lib/libc.so after install"
[ -e "$PREFIX/lib/ld-musl-i386.so.1" ] ||
	die "missing $PREFIX/lib/ld-musl-i386.so.1 after install"

cat >"$PREFIX/bin/i386-musl-gcc" <<'WRAPPER'
#!/bin/sh
# i386 musl gcc wrapper, generated by build-i386-toolchain.sh.
# Usage: i386-musl-gcc [compiler options] (-c FILE | FILES...)
# Handles compile-only (-c/-E/-S), -shared, -static-pie, -pie and the
# default static executable.  PREFIX is substituted at generation time.
set -eu
PREFIX=@PREFIX@
HOSTCC=${G2M_I386_HOSTCC:-@HOSTCC@}
GCCINC=$("$HOSTCC" -print-file-name=include 2>/dev/null || :)

compile_only=false
shared=false
static_pie=false
pie=false
for arg do
	case $arg in
	-c|-E|-S) compile_only=true ;;
	-shared) shared=true ;;
	-static-pie) static_pie=true ;;
	-pie) pie=true ;;
	esac
done

set -- -m32 -nostdinc -isystem "$PREFIX/include" "$@"
case $GCCINC in
/*) set -- "$@" -isystem "$GCCINC" ;;
esac
if $compile_only; then
	exec "$HOSTCC" "$@"
fi

CRT=$PREFIX/lib
RUNTIME=$CRT/libgcc32.a
if $shared; then
	exec "$HOSTCC" -nostdlib "$CRT/crti.o" "$@" -L"$CRT" -lc "$RUNTIME" \
		"$CRT/crtn.o"
fi
if $static_pie; then
	# Static PIE is self-relocating: no -Wl,-dynamic-linker.
	exec "$HOSTCC" -nostdlib -static-pie "$CRT/rcrt1.o" "$CRT/crti.o" "$@" \
		-L"$CRT" -lc "$RUNTIME" "$CRT/crtn.o"
fi
if $pie; then
	exec "$HOSTCC" -nostdlib -pie "$CRT/Scrt1.o" "$CRT/crti.o" "$@" \
		-L"$CRT" -lc "$RUNTIME" "$CRT/crtn.o" \
		-Wl,-dynamic-linker,"$CRT/ld-musl-i386.so.1"
fi
exec "$HOSTCC" -nostdlib -static "$CRT/crt1.o" "$CRT/crti.o" "$@" \
	-L"$CRT" -lc "$RUNTIME" "$CRT/crtn.o"
WRAPPER

# Escape the sed replacement so a PREFIX containing '|', '&' or '\'
# cannot break the generated wrapper.
sed_escape() {
	printf '%s' "$1" | sed 's/[\\|&]/\\&/g'
}
sed -i "s|@PREFIX@|$(sed_escape "$PREFIX")|g; s|@HOSTCC@|$(sed_escape "$HOSTCC")|g" \
	"$PREFIX/bin/i386-musl-gcc" || die 'cannot substitute wrapper paths'
chmod 0755 "$PREFIX/bin/i386-musl-gcc" || die 'cannot make the wrapper executable'

# Fail early if the wrapper cannot compile or link a trivial program.
printf 'int main(void){return 0;}\n' >"$tmp/probe.c"
"$PREFIX/bin/i386-musl-gcc" "$tmp/probe.c" -o "$tmp/probe" ||
	die 'the generated wrapper cannot link a 32-bit program'
"$tmp/probe" || die 'the generated 32-bit probe program does not run'
"$PREFIX/bin/i386-musl-gcc" -c "$tmp/probe.c" -o "$tmp/probe.o" ||
	die 'the generated wrapper cannot compile a 32-bit object'

printf 'i386 toolchain ready: %s\n' "$PREFIX"
printf '  use: make TARGET=i386 CC=%s/bin/i386-musl-gcc BUILD=<dir> all\n' \
	"$PREFIX"
