#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Opt-in shim AppImage tests (not wired into make check).
#
# Builds a glibc-linked AppRun and a native-musl AppRun, packs them with
# mksquashfs, and appends the payloads to supplied Type 2 runtimes:
#
#   G2M_STATIC_APPIMAGE  Type 2 AppImage with a statically linked runtime
#                        (default: vendor/appimage-samples/appimagetool-x86_64.AppImage)
#   G2M_CLASSIC_APPIMAGE Type 2 AppImage with a glibc-linked runtime
#                        (default: vendor/appimage-samples/test-classic.AppImage)
#
# The classic fixture also needs readelf to find the runtime size.  Exits 77
# when the shim, glibc sysroot, mksquashfs, compiler, or both runtimes are
# unavailable; G2M_REQUIRE_FIXTURE=1 turns that skip into a failure.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
build=${BUILD:-$root/build}
case $build in
	/*) ;;
	*) build=$PWD/$build ;;
esac
sys=${G2M_GLIBC_SYSROOT:-$root/vendor/glibc-deb/root}
static=${G2M_STATIC_APPIMAGE:-$root/vendor/appimage-samples/appimagetool-x86_64.AppImage}
classic=${G2M_CLASSIC_APPIMAGE:-$root/vendor/appimage-samples/test-classic.AppImage}
require=${G2M_REQUIRE_FIXTURE:-0}
cc=${CC:-cc}
launcher=$root/scripts/glibc2musl-run

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

skip() {
	echo "SKIP: $*" >&2
	if [ "$require" = 1 ]; then
		exit 1
	else
		exit 77
	fi
}

pass() {
	echo "PASS: $*"
}

[ "$(uname -m)" = x86_64 ] || skip "the launcher supports x86-64 only"
[ -x "$launcher" ] || fail "launcher missing: $launcher"
[ -x "$build/ld-linux-x86-64.so.2" ] &&
	[ -f "$build/lib/libglibc2musl.so.1" ] ||
	skip "build the shim first (make -j)"
[ -f "$sys/usr/lib/x86_64-linux-gnu/libc.so.6" ] &&
	[ -d "$sys/usr/include" ] ||
	skip "glibc development sysroot not found: $sys"
command -v mksquashfs >/dev/null 2>&1 || skip "mksquashfs is not installed"
command -v "$cc" >/dev/null 2>&1 || skip "C compiler not found: $cc"

static_ok=false
classic_ok=false
if [ -x "$static" ] && [ -f "$static" ]; then
	if static_size=$("$static" --appimage-offset 2>/dev/null); then
		static_ok=true
	else
		echo "note: cannot execute static fixture: $static" >&2
	fi
fi
if [ -x "$classic" ] && [ -f "$classic" ] && command -v readelf >/dev/null 2>&1; then
	classic_ok=true
fi
"$static_ok" || "$classic_ok" ||
	skip "no usable AppImage runtime fixture (set G2M_STATIC_APPIMAGE or G2M_CLASSIC_APPIMAGE)"

work=$(mktemp -d "${TMPDIR:-/tmp}/g2m-shim-appimage.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$work/tmp" "$work/images"

# The same payload offset algorithm as the AppImage runtime, for the
# classic fixture where the runtime cannot execute on a musl host.
elf_size() {
	t_h=$(readelf -hW "$1") || return 1
	t_shoff=$(printf '%s\n' "$t_h" |
		sed -n 's/.*Start of section headers: *\([0-9][0-9]*\).*/\1/p')
	t_shentsize=$(printf '%s\n' "$t_h" |
		sed -n 's/.*Size of section headers: *\([0-9][0-9]*\).*/\1/p')
	t_shnum=$(printf '%s\n' "$t_h" |
		sed -n 's/.*Number of section headers: *\([0-9][0-9]*\).*/\1/p')
	[ -n "$t_shoff" ] && [ -n "$t_shentsize" ] && [ -n "$t_shnum" ] ||
		return 1
	t_sht_end=$((t_shoff + t_shentsize * t_shnum))
	set -- $(readelf -SW "$1" |
		awk '/^ *\[[ 0-9]+\]/ {
			if ($1 == "[") { o = $6; s = $7 } else { o = $5; s = $6 }
			n++
		}
		END { if (!n) exit 1; print o, s }')
	[ "$#" -eq 2 ] || return 1
	# readelf prints section offsets and sizes in hexadecimal.
	t_last_end=$((0x$1 + 0x$2))
	[ "$t_last_end" -le "$t_sht_end" ] && echo "$t_sht_end" || echo "$t_last_end"
}

# make_image RUNTIME OFFSET PAYLOAD OUTPUT
make_image() {
	head -c "$2" "$1" >"$work/runtime.part"
	cat "$work/runtime.part" "$3" >"$4"
	chmod +x "$4"
}

cat >"$work/apprun-glibc.c" <<'EOF'
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

static const char *env(const char *name)
{
	const char *value = getenv(name);
	return value ? value : "";
}

int main(int argc, char **argv)
{
	int i;
	const char *probe = getenv("G2M_APPLIB_PROBE");
	printf("glibc-argc=%d", argc);
	for (i = 0; i < argc; i++)
		printf(" argv[%d]=<%s>", i, argv[i]);
	printf("\nAPPIMAGE=<%s> APPDIR=<%s> ARGV0=<%s> OWD=<%s>\n",
		env("APPIMAGE"), env("APPDIR"), env("ARGV0"), env("OWD"));
	if (probe && *probe) {
		void *handle = dlopen(probe, RTLD_NOW);
		if (!handle) {
			printf("dlopen failed: %s\n", dlerror());
		} else {
			int (*value)(void) = (int (*)(void))dlsym(handle, "g2m_probe_value");
			printf("dlopen ok: %d\n", value ? value() : -1);
			dlclose(handle);
		}
	}
	return 0;
}
EOF

cat >"$work/apprun-musl.c" <<'EOF'
#include <stdio.h>
int main(int argc, char **argv)
{
	printf("musl-argc=%d\n", argc);
	return 0;
}
EOF

mkdir -p "$work/glibc/AppDir" "$work/musl/AppDir"
G2M_GLIBC_SYSROOT="$sys" G2M_TEST_INTERP="$build/ld-linux-x86-64.so.2" \
	BUILD="$build" "$root/scripts/build-glibc-test.sh" \
	"$work/apprun-glibc.c" "$work/glibc/AppDir/AppRun" ||
	fail "cannot build the glibc AppRun"
$cc -O2 -o "$work/musl/AppDir/AppRun" "$work/apprun-musl.c" ||
	fail "cannot build the musl AppRun"
mksquashfs "$work/glibc/AppDir" "$work/glibc.squashfs" \
	-noappend -quiet -comp gzip >/dev/null || fail "mksquashfs failed"
mksquashfs "$work/musl/AppDir" "$work/musl.squashfs" \
	-noappend -quiet -comp gzip >/dev/null || fail "mksquashfs failed"

if "$static_ok"; then
	make_image "$static" "$static_size" "$work/glibc.squashfs" \
		"$work/images/glibc-static.AppImage"
	make_image "$static" "$static_size" "$work/musl.squashfs" \
		"$work/images/musl-static.AppImage"
fi
if "$classic_ok"; then
	classic_size=$(elf_size "$classic") || fail "cannot find the classic runtime size"
	[ "$(od -An -tx1 -j "$classic_size" -N4 "$classic" | tr -d '[:space:]')" = 68737173 ] ||
		fail "classic runtime size does not point at a SquashFS payload"
	make_image "$classic" "$classic_size" "$work/glibc.squashfs" \
		"$work/images/glibc-classic.AppImage"
fi

# run_glibc IMAGE: glibc AppRun goes through the shim and keeps argv/env.
run_glibc() {
	t_log=$work/run.log
	if ! TMPDIR="$work/tmp" G2M_LIBDIR="$build/lib" \
		"$launcher" --shim "$1" --flag "two words" >"$t_log" 2>&1; then
		cat "$t_log" >&2
		fail "shim run failed: $1"
	fi
	grep -Fq 'glibc-argc=3' "$t_log" || fail "argc not preserved: $1"
	grep -Fq 'argv[1]=<--flag>' "$t_log" || fail "flag not preserved: $1"
	grep -Fq 'argv[2]=<two words>' "$t_log" || fail "spaced arg not preserved: $1"
	grep -Fq 'APPIMAGE=<' "$t_log" || fail "APPIMAGE not set: $1"
	grep -Fq 'APPDIR=<' "$t_log" || fail "APPDIR not set: $1"
	grep -Fq 'ARGV0=<' "$t_log" || fail "ARGV0 not set: $1"
	grep -Fq 'OWD=<' "$t_log" || fail "OWD not set: $1"
	[ -z "$(ls -A "$work/tmp")" ] || fail "temporary directory not cleaned: $1"
	pass "glibc AppRun through the shim: $(basename "$1")"
}

if "$static_ok"; then
	run_glibc "$work/images/glibc-static.AppImage"
	[ "$("$launcher" --shim "$work/images/glibc-static.AppImage" --appimage-offset)" = "$static_size" ] ||
		fail "static --appimage-offset disagrees with the runtime"
	pass "static runtime offset"

	# A native musl AppRun must keep its own loader, not the GNU preload ABI.
	t_log=$work/musl.log
	if ! G2M_LIBDIR=/nonexistent TMPDIR="$work/tmp" \
		"$launcher" --shim "$work/images/musl-static.AppImage" \
		>"$t_log" 2>&1; then
		cat "$t_log" >&2
		fail "native musl AppRun did not run directly"
	fi
	grep -Fq 'musl-argc=1' "$t_log" || fail "native musl AppRun output missing"
	[ -z "$(ls -A "$work/tmp")" ] || fail "temporary directory not cleaned after musl run"
	pass "native musl AppRun runs directly"

	# A bare AppImage filename in the current directory is accepted.
	(
		cd "$work/images"
		TMPDIR="$work/tmp" G2M_LIBDIR="$build/lib" \
			"$launcher" --shim glibc-static.AppImage bare-name >/dev/null
	) || fail "bare AppImage filename failed"
	pass "bare AppImage filename"
fi

if "$classic_ok"; then
	run_glibc "$work/images/glibc-classic.AppImage"
	[ "$("$launcher" --shim "$work/images/glibc-classic.AppImage" --appimage-offset)" = "$classic_size" ] ||
		fail "classic --appimage-offset disagrees with the ELF size"
	pass "classic runtime offset"

	# Explicit extraction must not overwrite an existing squashfs-root.
	mkdir -p "$work/refuse/squashfs-root"
	echo keep >"$work/refuse/squashfs-root/marker"
	if (cd "$work/refuse" && "$launcher" --shim \
		"$work/images/glibc-classic.AppImage" --appimage-extract) \
		>"$work/refuse.log" 2>&1; then
		fail "explicit extraction overwrote an existing squashfs-root"
	fi
	[ "$(cat "$work/refuse/squashfs-root/marker")" = keep ] ||
		fail "explicit extraction modified an existing squashfs-root"
	pass "explicit extraction refuses an existing squashfs-root"
fi

# The no-Bubblewrap fallback for a recognized glibc ELF AppRun must keep
# the shim first, then --lib-path/G2M_APP_LIBS, then LD_LIBRARY_PATH.
applib_image=$work/images/glibc-classic.AppImage
if "$static_ok"; then
	applib_image=$work/images/glibc-static.AppImage
fi
mkdir -p "$work/applib" "$work/inherited"
cat >"$work/applib.c" <<'EOF'
int g2m_probe_value(void) { return G2M_PROBE_VALUE; }
EOF
$cc -O2 -fPIC -shared -DG2M_PROBE_VALUE=42 \
	-Wl,-soname,libg2m-applib-probe.so.1 \
	-o "$work/applib/libg2m-applib-probe.so.1" "$work/applib.c" ||
	fail "cannot build the app library probe"
$cc -O2 -fPIC -shared -DG2M_PROBE_VALUE=7 \
	-Wl,-soname,libg2m-applib-probe.so.1 \
	-o "$work/inherited/libg2m-applib-probe.so.1" "$work/applib.c" ||
	fail "cannot build the inherited library probe"

# A PATH without bwrap selects the loader fallback even when bwrap exists.
no_bwrap_bin=$work/no-bwrap-bin
mkdir -p "$no_bwrap_bin"
for t_tool in cat dd dirname grep head mktemp od realpath rm tr uname wc; do
	t_path=$(command -v "$t_tool" 2>/dev/null) || continue
	ln -s "$t_path" "$no_bwrap_bin/$t_tool"
done
if command -v unsquashfs >/dev/null 2>&1; then
	ln -s "$(command -v unsquashfs)" "$no_bwrap_bin/unsquashfs"
fi

run_applib_probe() { # EXPECTED LIBPATH APP_LIBS LD_PATH
	t_expected=$1
	t_libpath=$2
	t_applibs=$3
	t_ldpath=$4
	t_log=$work/applib.log
	set -- --shim
	[ -z "$t_libpath" ] || set -- "$@" --lib-path "$t_libpath"
	if ! PATH="$no_bwrap_bin" TMPDIR="$work/tmp" G2M_LIBDIR="$build/lib" \
		G2M_APP_LIBS="$t_applibs" LD_LIBRARY_PATH="$t_ldpath" \
		G2M_APPLIB_PROBE=libg2m-applib-probe.so.1 \
		"$launcher" "$@" "$applib_image" >"$t_log" 2>&1; then
		cat "$t_log" >&2
		fail "no-bwrap shim AppRun failed: expected $t_expected"
	fi
	grep -Fq "$t_expected" "$t_log" ||
		fail "no-bwrap shim AppRun: expected '$t_expected', got: $(cat "$t_log")"
	[ -z "$(ls -A "$work/tmp")" ] ||
		fail "temporary directory not cleaned after no-bwrap run"
}

run_applib_probe 'dlopen ok: 42' "$work/applib" '' ''
run_applib_probe 'dlopen ok: 42' '' "$work/applib" ''
run_applib_probe 'dlopen ok: 42' "$work/applib" '' "$work/inherited"
run_applib_probe 'dlopen ok: 7' '' '' "$work/inherited"
run_applib_probe 'dlopen failed' '' '' ''
pass "no-bwrap AppRun keeps --lib-path, G2M_APP_LIBS and LD_LIBRARY_PATH"

echo "shim AppImage tests passed"
