#!/bin/sh
# Architecture guard tests.
#
# Pins the supported target (x86-64 Linux, musl, LP64) and probes what
# happens when the tree is pointed at something else: the Makefile gate must
# reject it, and architecture-specific sources must fail loudly instead of
# compiling into a shim with the wrong ABI.  Nothing outside a temporary
# directory is modified and no packages are installed.
#
# Cross-compiler and multilib probes are skipped when the toolchain for them
# is absent.  Exits 77 when no check could run, 1 when a check failed.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
MAKE=${MAKE:-make}
CC=${CC:-cc}
cc_cmd=${CC%% *}

tmpbase=${TMPDIR:-/tmp}
if [ -z "${TMPDIR:-}" ] && [ -d /tmp/opencode ] && [ -w /tmp/opencode ]; then
	tmpbase=/tmp/opencode
fi
tmp=$(mktemp -d "$tmpbase/g2m-arch.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

pass=0
fail=0
skip=0
notes=0

ok() { pass=$((pass + 1)); printf 'PASS: %s\n' "$*"; }
no() { fail=$((fail + 1)); printf 'FAIL: %s\n' "$*"; }
sk() { skip=$((skip + 1)); printf 'SKIP: %s\n' "$*"; }
note() { notes=$((notes + 1)); printf 'NOTE: %s\n' "$*"; }

have() { command -v "$1" >/dev/null 2>&1; }

host_arch=$(uname -m 2>/dev/null || echo unknown)
host_musl=no
if ldd --version 2>&1 | grep -q musl; then
	host_musl=yes
fi
host_lp64=no
if [ "$(getconf LONG_BIT 2>/dev/null || echo 0)" = 64 ]; then
	host_lp64=yes
fi
host_ok=no
if [ "$host_arch" = x86_64 ] && [ "$host_musl" = yes ] && [ "$host_lp64" = yes ]; then
	host_ok=yes
fi

# ---------------------------------------------------------------------------
# 1. The documented support boundary
# ---------------------------------------------------------------------------
if grep -Eq 'x86-64 Linux with musl' "$ROOT/README.md"; then
	ok 'README declares x86-64 Linux with musl as the platform'
else
	no 'README no longer declares x86-64 Linux with musl as the platform'
fi
readme_flat=$(tr '\n' ' ' <"$ROOT/README.md")
if printf '%s\n' "$readme_flat" |
	grep -Eqi 'other architectures.*unverified|other platforms are untested'; then
	ok 'README marks other architectures as unverified/untested'
else
	no 'README does not mark other architectures as unverified/untested'
fi
if grep -q 'x86-64 is the only architecture' "$ROOT/docs/RELEASE.md"; then
	ok 'docs/RELEASE.md says x86-64 is the only architecture'
else
	no 'docs/RELEASE.md does not state that x86-64 is the only architecture'
fi
if grep -Eiq 'aarch64|arm64|riscv|powerpc|ppc64|s390x?|i[3-6]86' \
	"$ROOT/README.md" "$ROOT/docs/RELEASE.md"; then
	no 'README/RELEASE mention an architecture other than x86-64'
else
	ok 'README/RELEASE claim no architecture other than x86-64'
fi

# The gate must test every property the tree relies on.
guard=$(sed -n '/#if !defined(__linux__)/p' "$ROOT/Makefile")
if [ -n "$guard" ]; then
	for token in __linux__ __x86_64__ __LP64__ __GLIBC__ __BIONIC__ __UCLIBC__; do
		case $guard in
			*"$token"*) ok "toolchain gate tests $token" ;;
			*) no "toolchain gate does not test $token" ;;
		esac
	done
else
	no 'Makefile validate-toolchain guard not found'
fi
if grep -q 'MUSL_LOADER ?= /lib/ld-musl-x86_64.so.1' "$ROOT/Makefile"; then
	ok 'Makefile defaults MUSL_LOADER to the x86-64 musl loader'
else
	no 'Makefile no longer defaults MUSL_LOADER to /lib/ld-musl-x86_64.so.1'
fi
if grep -q 'G2M_MUSL_LOADER "/lib/ld-musl-x86_64.so.1"' "$ROOT/src/loader/loader.c"; then
	ok 'loader.c defaults to the x86-64 musl loader'
else
	no 'loader.c no longer defaults to /lib/ld-musl-x86_64.so.1'
fi

# ---------------------------------------------------------------------------
# 2. Makefile validate-toolchain rejects unsupported toolchains
# ---------------------------------------------------------------------------
if have make; then
	if [ "$host_ok" = yes ]; then
		if "$MAKE" -s -C "$ROOT" validate-toolchain >/dev/null 2>&1; then
			ok 'validate-toolchain accepts the current x86-64 musl LP64 compiler'
		else
			no 'validate-toolchain rejects the current x86-64 musl LP64 compiler'
		fi
	else
		sk "current host is not x86-64 musl LP64 ($host_arch, musl=$host_musl, lp64=$host_lp64)"
	fi
	if [ "$host_arch" = x86_64 ]; then
		for flag in -U__x86_64__ -U__LP64__ -D__GLIBC__ -D__BIONIC__ -D__UCLIBC__ -U__linux__; do
			if "$MAKE" -s -C "$ROOT" validate-toolchain CC="$CC $flag" >/dev/null 2>&1; then
				no "validate-toolchain accepts CC='$CC $flag'"
			else
				ok "validate-toolchain rejects CC='$CC $flag'"
			fi
		done
	else
		sk 'cannot simulate non-x86-64 predefines without an x86-64 compiler'
	fi
else
	sk 'make not found'
fi

# ---------------------------------------------------------------------------
# 3. 32-bit (non-LP64) compile probes
# ---------------------------------------------------------------------------
m32=no
if have "$cc_cmd" &&
	printf '#include <features.h>\n#include <stdio.h>\n#include <signal.h>\n' |
		$CC -m32 -E -x c - >/dev/null 2>&1; then
	m32=yes
fi

# Every shim source must be rejected by include/g2m.h before any
# architecture-specific code is compiled.  -m32 removes __x86_64__ (and
# __LP64__); -U__LP64__ keeps x86-64 but drops the data model.
lib_reject() { # FLAGS EXPECTED MESSAGE FRAGMENT
	lib_flags=$1
	lib_want=$2
	lib_count=0
	for lib_src in "$ROOT"/src/lib/*.c; do
		[ -f "$lib_src" ] || continue
		lib_count=$((lib_count + 1))
		lib_rel=${lib_src#"$ROOT"/}
		if $CC $lib_flags -fsyntax-only -I"$ROOT/include" "$lib_src" \
			>"$tmp/reject.log" 2>&1; then
			no "$lib_rel compiles with $lib_flags"
		elif grep -q 'g2m.h' "$tmp/reject.log" &&
			grep -q "$lib_want" "$tmp/reject.log"; then
			ok "$lib_rel is rejected early by include/g2m.h with $lib_flags"
		else
			no "$lib_rel fails with $lib_flags but not through the g2m.h guard: $(grep -m1 'error:' "$tmp/reject.log" | cut -c1-160 || :)"
		fi
	done
	[ "$lib_count" -gt 0 ] || no 'no src/lib/*.c sources found'
}

if [ "$m32" = yes ]; then
	if have make; then
		if "$MAKE" -s -C "$ROOT" validate-toolchain CC="$CC -m32" >/dev/null 2>&1; then
			no 'validate-toolchain accepts a 32-bit compiler'
		else
			ok 'validate-toolchain rejects a 32-bit compiler'
		fi
		if "$MAKE" -s -C "$ROOT" all BUILD="$tmp/build32" CC="$CC -m32" \
			>/dev/null 2>&1; then
			no 'make all accepts CC="-m32"'
		elif [ -e "$tmp/build32/lib/libglibc2musl.so.1" ] ||
			[ -e "$tmp/build32/ld-linux-x86-64.so.2" ]; then
			no 'a rejected 32-bit build still produced artifacts'
		else
			ok 'a 32-bit build is rejected before producing artifacts'
		fi
	else
		sk 'make not found for the 32-bit build rejection'
	fi

	lib_reject -m32 'supports only x86-64 targets'

	if $CC -m32 -c "$ROOT/src/lib/ucontext_x86_64.S" -o "$tmp/ucontext32.o" \
		>"$tmp/m32asm.log" 2>&1; then
		no 'ucontext_x86_64.S assembles for -m32'
	else
		ok 'ucontext_x86_64.S is rejected at assembly time for -m32'
	fi
	if $CC -m32 -fsyntax-only -I"$ROOT/include" "$ROOT/src/loader/loader.c" \
		>"$tmp/loader.log" 2>&1; then
		no 'src/loader/loader.c compiles with -m32'
	elif grep -q 'loader.c' "$tmp/loader.log" &&
		grep -q 'glibc2musl loader supports only x86-64 targets' "$tmp/loader.log"; then
		ok 'src/loader/loader.c is rejected by its own guard with -m32'
	else
		no "src/loader/loader.c fails with -m32 outside its guard: $(grep -m1 'error:' "$tmp/loader.log" | cut -c1-160 || :)"
	fi

	if printf 'int main(void){return 0;}\n' |
		$CC -m32 -x c - -o "$tmp/m32probe" >/dev/null 2>&1; then
		note 'a 32-bit runtime links on this host; the Makefile still rejects -m32'
	else
		sk 'no 32-bit link/runtime (multilib headers may exist, the runtime does not)'
	fi
else
	sk 'gcc -m32 headers are not available'
fi

lib_reject -U__LP64__ 'supports only the LP64 data model'

# loader.c does not include g2m.h, so it must keep its own self-contained guard.
loader_reject() { # FLAGS EXPECTED MESSAGE FRAGMENT
	if $CC $1 -fsyntax-only -I"$ROOT/include" "$ROOT/src/loader/loader.c" \
		>"$tmp/loader.log" 2>&1; then
		no "src/loader/loader.c compiles with $1"
	elif grep -q 'loader.c' "$tmp/loader.log" &&
		grep -q "glibc2musl loader supports only $2" "$tmp/loader.log"; then
		ok "src/loader/loader.c is rejected by its own guard with $1"
	else
		no "src/loader/loader.c fails with $1 outside its guard: $(grep -m1 'error:' "$tmp/loader.log" | cut -c1-160 || :)"
	fi
}
loader_reject -U__LP64__ 'the LP64 data model'
loader_reject -U__x86_64__ 'x86-64 targets'
loader_reject -U__linux__ 'Linux targets'

# ---------------------------------------------------------------------------
# 4. Cross-architecture compile probes
# ---------------------------------------------------------------------------
cross=
for candidate in aarch64-linux-musl-gcc aarch64-linux-gnu-gcc; do
	if have "$candidate"; then
		cross=$candidate
		break
	fi
done
if [ -n "$cross" ] &&
	printf '#include <features.h>\n' | "$cross" -E -x c - >/dev/null 2>&1; then
	cross_lib=0
	for cross_src in "$ROOT"/src/lib/*.c; do
		[ -f "$cross_src" ] || continue
		cross_lib=$((cross_lib + 1))
		cross_rel=${cross_src#"$ROOT"/}
		if "$cross" -fsyntax-only -I"$ROOT/include" "$cross_src" \
			>"$tmp/cross.log" 2>&1; then
			no "$cross_rel compiles for aarch64"
		elif grep -q 'g2m.h' "$tmp/cross.log" &&
			grep -q 'supports only x86-64 targets' "$tmp/cross.log"; then
			ok "$cross_rel is rejected early by include/g2m.h for aarch64"
		else
			no "$cross_rel fails for aarch64 outside the g2m.h guard: $(grep -m1 'error:' "$tmp/cross.log" | cut -c1-160 || :)"
		fi
	done
	[ "$cross_lib" -gt 0 ] || no 'no src/lib/*.c sources found'
	if "$cross" -fsyntax-only -I"$ROOT/include" "$ROOT/src/loader/loader.c" \
		>"$tmp/cross.log" 2>&1; then
		no 'src/loader/loader.c compiles for aarch64'
	elif grep -q 'loader.c' "$tmp/cross.log" &&
		grep -q 'glibc2musl loader supports only x86-64 targets' "$tmp/cross.log"; then
		ok 'src/loader/loader.c is rejected by its own guard for aarch64'
	else
		no "src/loader/loader.c fails for aarch64 outside its guard: $(grep -m1 'error:' "$tmp/cross.log" | cut -c1-160 || :)"
	fi
	if "$cross" -c "$ROOT/src/lib/ucontext_x86_64.S" -o "$tmp/ucontext-cross.o" \
		>"$tmp/cross.log" 2>&1; then
		no 'ucontext_x86_64.S assembles for aarch64'
	else
		ok 'ucontext_x86_64.S is rejected at assembly time for aarch64'
	fi
else
	sk 'no usable aarch64 cross compiler (aarch64-linux-musl-gcc/aarch64-linux-gnu-gcc)'
fi

# ---------------------------------------------------------------------------
# 5. The launcher's x86-64 ELF parsing
# ---------------------------------------------------------------------------
helpers=$tmp/image-helpers.sh
sed -n '/^# --- shim AppImage helpers/,/^case \$1 in/p' \
	"$ROOT/scripts/glibc2musl-run" | sed '$d' >"$helpers"
if grep -q '^elf_x86_64()' "$helpers" &&
	grep -q '^elf_program_interp()' "$helpers"; then
	# shellcheck disable=SC1090
	. "$helpers"

	make_elf_prefix() { # PATH CLASS DATA MACHINE
		{
			printf '\177ELF'
			printf "\\$(printf '%03o' "$2")"
			printf "\\$(printf '%03o' "$3")"
			printf '\001'
			dd if=/dev/zero bs=1 count=9 2>/dev/null
			dd if=/dev/zero bs=1 count=2 2>/dev/null
			printf "\\$(printf '%03o' $(($4 % 256)))"
			printf "\\$(printf '%03o' $(($4 / 256)))"
		} >"$1"
	}

	make_elf_prefix "$tmp/elf-x86_64" 2 1 62
	if elf_x86_64 "$tmp/elf-x86_64"; then
		ok 'ELF parser accepts a 64-bit little-endian x86-64 header'
	else
		no 'ELF parser rejects a 64-bit little-endian x86-64 header'
	fi
	make_elf_prefix "$tmp/elf-aarch64" 2 1 183
	if elf_x86_64 "$tmp/elf-aarch64"; then
		no 'ELF parser accepts an aarch64 header'
	else
		ok 'ELF parser rejects an aarch64 header'
	fi
	make_elf_prefix "$tmp/elf-i386" 1 1 3
	if elf_x86_64 "$tmp/elf-i386"; then
		no 'ELF parser accepts a 32-bit i386 header'
	else
		ok 'ELF parser rejects a 32-bit i386 header'
	fi
	make_elf_prefix "$tmp/elf-be" 2 2 62
	if elf_x86_64 "$tmp/elf-be"; then
		no 'ELF parser accepts a big-endian header'
	else
		ok 'ELF parser rejects a big-endian header'
	fi
	printf '\177ELF' >"$tmp/elf-truncated"
	if elf_x86_64 "$tmp/elf-truncated"; then
		no 'ELF parser accepts a truncated header'
	else
		ok 'ELF parser rejects a truncated header'
	fi
	if elf_uses_gnu_loader "$tmp/elf-aarch64"; then
		no 'aarch64 ELF is treated as a GNU-loader program'
	else
		ok 'aarch64 ELF is not treated as a GNU-loader program'
	fi

	if [ "$host_arch" = x86_64 ] && [ -x /bin/true ]; then
		if elf_x86_64 /bin/true; then
			ok 'ELF parser accepts the native /bin/true'
		else
			no 'ELF parser rejects the native /bin/true'
		fi
		if elf_program_interp /bin/true &&
			[ "$g2m_elf_interp" = yes ] && [ -n "$g2m_elf_interp_path" ]; then
			ok "PT_INTERP is parsed from /bin/true ($g2m_elf_interp_path)"
		else
			no 'PT_INTERP could not be parsed from /bin/true'
		fi
	fi

	if [ "$host_arch" = x86_64 ]; then
		printf 'int main(void){return 0;}\n' >"$tmp/interp.c"
		if $CC "$tmp/interp.c" \
			-Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2 \
			-o "$tmp/gnu-interp" >"$tmp/interp.log" 2>&1; then
			if elf_uses_gnu_loader "$tmp/gnu-interp"; then
				ok 'GNU ld-linux-x86-64.so.2 PT_INTERP is recognised'
			else
				no 'GNU ld-linux-x86-64.so.2 PT_INTERP is not recognised'
			fi
		else
			sk "cannot link a probe with a GNU interpreter: $(head -n1 "$tmp/interp.log")"
		fi
	fi
else
	sk 'could not extract the ELF helpers from scripts/glibc2musl-run'
fi

# ---------------------------------------------------------------------------
# 6. Installed entry points on a non-x86-64 host (fake uname)
# ---------------------------------------------------------------------------
mkdir -p "$tmp/fakebin"
cat >"$tmp/fakebin/uname" <<'EOF'
#!/bin/sh
case ${1-} in
	-m|--machine) echo aarch64 ;;
	*) echo Linux ;;
esac
EOF
chmod +x "$tmp/fakebin/uname"

if PATH="$tmp/fakebin:$PATH" "$ROOT/scripts/glibc2musl-run" --shim /nonexistent \
	>"$tmp/run.out" 2>"$tmp/run.err"; then
	no 'glibc2musl-run accepted a fake aarch64 uname'
elif grep -q 'x86-64 only' "$tmp/run.err"; then
	ok 'glibc2musl-run rejects a fake aarch64 uname before doing shim work'
else
	no "glibc2musl-run failed for the wrong reason: $(cat "$tmp/run.err")"
fi
if PATH="$tmp/fakebin:$PATH" "$ROOT/scripts/glibc2musl-run" --version \
	>"$tmp/ver.out" 2>&1; then
	ok 'glibc2musl-run --version still works on a non-x86-64 host'
else
	no 'glibc2musl-run --version fails on a non-x86-64 host'
fi

cat >"$tmp/fakebin/apt-get" <<EOF
#!/bin/sh
: >"$tmp/apt-was-invoked"
exit 1
EOF
cat >"$tmp/fakebin/dpkg-deb" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod +x "$tmp/fakebin/apt-get" "$tmp/fakebin/dpkg-deb"

if PATH="$tmp/fakebin:$PATH" "$ROOT/scripts/glibc2musl-setup" \
	--runtime "$tmp/setup-runtime" >"$tmp/setup.out" 2>"$tmp/setup.err"; then
	no 'glibc2musl-setup accepted a fake aarch64 uname'
elif [ -e "$tmp/apt-was-invoked" ]; then
	no 'glibc2musl-setup invoked APT on a fake aarch64 host (no architecture guard)'
elif grep -q 'unsupported architecture: aarch64' "$tmp/setup.err"; then
	if [ -e "$tmp/setup-runtime" ]; then
		no 'glibc2musl-setup created a runtime directory on a rejected architecture'
	else
		ok 'glibc2musl-setup rejects a fake aarch64 uname before creating a runtime'
	fi
else
	no "glibc2musl-setup failed for the wrong reason: $(cat "$tmp/setup.err")"
fi

printf '\n%d passed, %d failed, %d skipped' "$pass" "$fail" "$skip"
if [ "$notes" -gt 0 ]; then
	printf ', %d notes' "$notes"
fi
printf '\n'
if [ "$fail" -gt 0 ]; then
	exit 1
fi
if [ "$pass" -eq 0 ]; then
	exit 77
fi
exit 0
