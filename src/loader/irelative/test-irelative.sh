#!/bin/sh
# test-irelative.sh -- prototype test for R_X86_64_IRELATIVE support in musl 1.2.6
#
# Builds two copies of musl 1.2.6 from vendor/musl-1.2.6:
#   stock   -- unmodified
#   patched -- with irelative.patch applied to a throw-away copy
# Then builds a tiny IFUNC DSO and a consumer, and checks that:
#   * the stock loader rejects the DSO ("unsupported relocation type 37")
#   * the patched loader resolves the IFUNC and the program prints 42
#
# Everything is written under build/irelative/ (git-ignored); the vendor
# tree is never modified. Requires: a musl-targeting C compiler, make,
# patch and readelf.
#
# Environment overrides: CC, MUSL_SRC, WORK, JOBS.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$script_dir/../../.." && pwd)
musl_src=${MUSL_SRC:-"$root/vendor/musl-1.2.6"}
work=${WORK:-"$root/build/irelative"}
cc=${CC:-cc}
jobs=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}

need() {
	command -v "$1" >/dev/null 2>&1 ||
		{ echo "missing required tool: $1" >&2; exit 1; }
}
need make
need patch
need readelf

[ -f "$musl_src/ldso/dynlink.c" ] ||
	{ echo "musl 1.2.6 source not found at $musl_src (set MUSL_SRC)" >&2; exit 1; }
case $($cc -dumpmachine 2>/dev/null) in
*musl*) ;;
*) echo "CC must target musl (got '$($cc -dumpmachine)'); set CC=musl-gcc" >&2
   exit 1 ;;
esac

mkdir -p "$work"

build_musl() {
	tag=$1 src=$2
	if [ -x "$work/$tag-prefix/lib/libc.so" ]; then
		echo "== reusing $tag musl build in $work/$tag-build"
		return 0
	fi
	echo "== building $tag musl from $src"
	rm -rf "$work/$tag-build" "$work/$tag-prefix"
	mkdir -p "$work/$tag-build"
	(
		cd "$work/$tag-build" &&
		"$src/configure" --prefix="$work/$tag-prefix" \
			--syslibdir="$work/$tag-prefix/lib" &&
		make -j"$jobs" &&
		make install
	) >"$work/$tag-build.log" 2>&1 || {
		echo "FAIL: $tag musl build failed; last log lines:" >&2
		tail -n 20 "$work/$tag-build.log" >&2
		exit 1
	}
}

# Re-copy and re-patch only when the patch file changed, so repeated runs
# are cheap while a stale patched tree is never used.
patch_id=$(cksum "$script_dir/irelative.patch" | awk '{print $1 "-" $2}')
if [ "$(cat "$work/.patched-id" 2>/dev/null || :)" != "$patch_id" ]; then
	rm -rf "$work/musl-patched-src" "$work/patched-build" "$work/patched-prefix"
	cp -a "$musl_src" "$work/musl-patched-src"
	(
		cd "$work/musl-patched-src" &&
		patch -p1 --quiet < "$script_dir/irelative.patch"
	)
	echo "$patch_id" > "$work/.patched-id"
fi
build_musl patched "$work/musl-patched-src"
build_musl stock "$musl_src"

testdir="$work/test"
rm -rf "$testdir"
mkdir -p "$testdir"

# The IFUNC is described at the ELF level rather than with GCC's
# __attribute__((ifunc(...))): GCC on musl targets commonly rejects the
# attribute with "'ifunc' is not supported on this target", while a local
# STT_GNU_IFUNC symbol is exactly what makes the linker emit
# R_X86_64_IRELATIVE relocations for references to it.
cat > "$testdir/ifunc_dso.c" <<'EOF'
static int impl_value(void) __attribute__((used));
static int impl_value(void) { return 42; }

__asm__(
".type local_value, @gnu_indirect_function\n"
"local_value:\n"
"	lea impl_value(%rip), %rax\n"
"	ret\n"
);

extern int local_value(void);

/* Data pointer: the linker emits R_X86_64_IRELATIVE in .rela.dyn. */
int (*volatile saved_value)(void) = local_value;

/* PLT call: the linker emits R_X86_64_IRELATIVE in .rela.plt. */
int call_get_value(void) { return local_value(); }
int call_saved_value(void) { return saved_value(); }
EOF

cat > "$testdir/ifunc_consumer.c" <<'EOF'
#include <stdio.h>

extern int call_get_value(void);
extern int call_saved_value(void);

int main(void)
{
	int a = call_get_value();
	int b = call_saved_value();
	printf("call_get_value() = %d, call_saved_value() = %d\n", a, b);
	return a == 42 && b == 42 ? 0 : 1;
}
EOF

echo "== building IFUNC DSO and consumer"
$cc -O2 -fPIC -shared -o "$testdir/libifunc.so" "$testdir/ifunc_dso.c"
$cc -O2 -o "$testdir/consumer" "$testdir/ifunc_consumer.c" \
	-L"$testdir" -lifunc -Wl,-rpath,'$ORIGIN'

echo "== relocations in the test DSO"
readelf -rW "$testdir/libifunc.so" | grep -E 'IRELATIVE|JUMP_SLOT' || :
irelative_cnt=$(readelf -rW "$testdir/libifunc.so" | grep -c 'R_X86_64_IRELATIVE' || :)
[ "$irelative_cnt" -ge 2 ] ||
	{ echo "FAIL: expected IRELATIVE in both .rela.dyn and .rela.plt, got $irelative_cnt" >&2; exit 1; }

echo "== running consumer under stock musl 1.2.6 loader"
stock_out=$("$work/stock-prefix/lib/libc.so" "$testdir/consumer" 2>&1) && stock_rc=0 || stock_rc=$?
echo "   exit=$stock_rc output: $(printf '%s' "$stock_out" | tr '\n' ' ')"
[ "$stock_rc" -eq 127 ] ||
	{ echo "FAIL: stock loader did not reject the DSO (exit $stock_rc)" >&2; exit 1; }
case $stock_out in
*"unsupported relocation type 37"*) ;;
*) echo "FAIL: unexpected stock-loader error" >&2; exit 1 ;;
esac

echo "== running consumer under patched musl 1.2.6 loader"
patched_out=$("$work/patched-prefix/lib/libc.so" "$testdir/consumer" 2>&1) && patched_rc=0 || patched_rc=$?
echo "   exit=$patched_rc output: $patched_out"
[ "$patched_rc" -eq 0 ] &&
[ "$patched_out" = "call_get_value() = 42, call_saved_value() = 42" ] ||
	{ echo "FAIL: patched loader did not resolve the IFUNC" >&2; exit 1; }

echo
echo "PASS: stock loader rejected R_X86_64_IRELATIVE; patched loader resolved it"
