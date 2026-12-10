#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Whole-userland session test: boot a Debian-ish rootfs in bwrap with the
# fresh loader stub and shim, then run systemd-journald, a glibc bash ticker
# and ordinary clients in one session.
# Fixtures: G2M_ROOTFS (rootfs at /), G2M_APP_LIBS (glibc-built DSOs),
# G2M_GLIBC_RUNTIME (flat glibc runtime, mounted at /opt/glibc-runtime but
# never on LD_LIBRARY_PATH), BUILD, G2M_KEEP=1; missing fixtures exit 77.
# glibc's ld-linux must stay off the path: musl maps it as a DSO and cannot
# relocate it (IRELATIVE).  G2M_REQUIRE_FIXTURE=1 fails instead of skipping.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=${BUILD:-$ROOT/build}
case $BUILD in /*) ;; *) BUILD=$PWD/$BUILD ;; esac
G2M_KEEP=${G2M_KEEP:-0}
MUSL=${G2M_MUSL_LOADER:-/lib/ld-musl-x86_64.so.1}

skip() {
	printf 'SKIP: %s\n' "$*" >&2
	if [ "${G2M_REQUIRE_FIXTURE:-0}" = 1 ]; then exit 1; else exit 77; fi
}
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

for v in G2M_ROOTFS G2M_APP_LIBS G2M_GLIBC_RUNTIME; do
	eval "val=\${$v:-}"; [ -n "$val" ] || skip "$v is not set"
done
[ -d "$G2M_ROOTFS" ] || skip "G2M_ROOTFS is not a directory: $G2M_ROOTFS"
[ -f "$G2M_GLIBC_RUNTIME/libc.so.6" ] || skip "G2M_GLIBC_RUNTIME has no libc.so.6: $G2M_GLIBC_RUNTIME"
old_ifs=$IFS; IFS=:
for d in $G2M_APP_LIBS; do [ -d "$d" ] || skip "G2M_APP_LIBS entry is not a directory: $d"; done
IFS=$old_ifs
[ -x "$BUILD/ld-linux-x86-64.so.2" ] && [ -f "$BUILD/lib/libglibc2musl.so.1" ] || fail "loader/shim not built in $BUILD (run make all)"
command -v bwrap >/dev/null 2>&1 || skip 'bubblewrap (bwrap) is not installed'
[ -e "$MUSL" ] || skip "musl loader not found: $MUSL (set G2M_MUSL_LOADER)"
MUSL=$(readlink -f "$MUSL" 2>/dev/null || printf '%s' "$MUSL")
[ -d /sys ] || skip '/sys is not available (needed by systemd-journald)'
BASH=
for b in /bin/bash /usr/bin/bash; do [ -x "$G2M_ROOTFS$b" ] && { BASH=$b; break; }; done
[ -n "$BASH" ] || skip "bash not found in G2M_ROOTFS: $G2M_ROOTFS"

work=$(mktemp -d "${TMPDIR:-/tmp}/g2m-userland.XXXXXXXX") || skip 'cannot create a temporary directory'
cleanup() {
	status=$?; trap - EXIT INT TERM HUP
	[ "$G2M_KEEP" = 1 ] && printf 'Kept workspace: %s\n' "$work" >&2 ||
		rm -rf -- "$work"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP

mkdir -p "$work/etc" "$work/home" "$work/tmp" "$work/shim" "$work/xdg/data" "$work/xdg/config" "$work/xdg/cache" "$work/xdg/state" "$work/xdg/run"
chmod 700 "$work/xdg/run"
cp -a "$G2M_ROOTFS/etc/." "$work/etc/" 2>/dev/null || :
[ -s "$work/etc/machine-id" ] || od -An -tx1 -N16 /dev/urandom | tr -d ' \n' >"$work/etc/machine-id"
# Mirror the fresh shim build; the ld-linux alias keeps glibc DSOs with
# DT_NEEDED ld-linux from pulling in glibc's own loader.
cp -a "$BUILD/lib/." "$work/shim/"
ln -sf /opt/glibc2musl/ld-musl-x86_64.so.1 "$work/shim/ld-linux-x86-64.so.2"

cat >"$work/session.sh" <<'INNER'
set -u
fail=0
ok() { printf 'PASS: %s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*"; fail=1; }
t() { timeout 15 "$@"; }

missing=
for c in timeout cat ls sort head wc md5sum cut tr grep sed git sqlite3 \
	systemd-cat journalctl systemctl busctl networkctl mkdir rm sleep; do
	command -v "$c" >/dev/null 2>&1 || missing="$missing $c"
done
journald=/lib/systemd/systemd-journald
[ -x "$journald" ] || journald=/usr/lib/systemd/systemd-journald
[ -x "$journald" ] || missing="$missing systemd-journald"
[ -z "$missing" ] || { printf 'SKIP: rootfs lacks:%s\n' "$missing" >&2; exit 77; }

[ "$$" -eq 1 ] && ok 'bash runs as init (pid 1)' || bad "bash is pid $$, not init"
printf 'hello\n' >/work/hello
[ "$(t cat /work/hello)" = hello ] && t ls /work >/dev/null 2>&1 && ok 'cat/ls' || bad 'cat/ls'
[ "$(printf 'b\na\n' | t sort | t head -n 1)" = a ] && ok 'sort/head' || bad 'sort/head'
[ "$(printf abc | t md5sum | t cut -d' ' -f1)" = 900150983cd24fb0d6963f7d28e17f72 ] && ok md5sum || bad md5sum
printf 'alpha\nbeta\n' >/work/text
t grep -qx beta /work/text && [ "$(t sed -n 's/^alpha$/ALPHA/p' /work/text)" = ALPHA ] &&
	ok 'grep/sed' || bad 'grep/sed'

mkdir -p /work/repo
( cd /work/repo && t git init -q && t git config user.email t@example.invalid &&
	t git config user.name T && echo one >a && t git add a && t git commit -qm one &&
	echo two >>a && t git commit -qam two &&
	[ "$(t git log --oneline | t wc -l | t tr -d ' ')" = 2 ] ) && ok git || bad git
[ "$(t sqlite3 :memory: 'create table t(x); insert into t values(41); select x+1 from t;')" = 42 ] &&
	ok 'sqlite3 memory' || bad 'sqlite3 memory'
rm -f /work/test.db
t sqlite3 /work/test.db 'create table t(x); insert into t values(7);'
[ "$(t sqlite3 /work/test.db 'select x from t;')" = 7 ] && ok 'sqlite3 file' || bad 'sqlite3 file'

# A glibc bash ticker must outlive the client runs.
bash -c 'trap "exit 0" TERM; i=0; while :; do i=$((i+1)); echo "$i" >>/work/ticks; sleep 0.2; done' &
tpid=$!; sleep 0.6

mkdir -p /run/systemd/journal /run/log/journal /var/log/journal
"$journald" >/work/journald.out 2>/work/journald.err & jpid=$!
sock=0 n=0
while [ "$n" -lt 50 ] && [ "$sock" = 0 ] && kill -0 "$jpid" 2>/dev/null; do
	[ -S /run/systemd/journal/socket ] && sock=1
	sleep 0.1; n=$((n + 1))
done
[ "$sock" = 1 ] && kill -0 "$jpid" 2>/dev/null && ok "systemd-journald starts and stays up (pid $jpid)" || bad "systemd-journald starts and stays up (socket=$sock)"
if [ "$sock" = 1 ]; then
	t systemd-cat -t g2m-marker printf 'userland-marker\n' && ok 'systemd-cat wrote marker' || bad 'systemd-cat wrote marker'
	sleep 0.3
	t journalctl -t g2m-marker --no-pager -o cat >/work/readback
	t grep -qx userland-marker /work/readback && ok 'journalctl read marker back' || bad 'journalctl read marker back'
fi
t journalctl --verify >/work/verify 2>&1
vrc=$?
[ "$vrc" -eq 0 ] && t grep -q '^PASS' /work/verify && ok 'journalctl --verify' || bad "journalctl --verify (rc=$vrc)"

# Clients must fail on the missing bus, not on the shim or a signal.
for spec in 'systemctl status' 'busctl list' 'networkctl list'; do
	set -- $spec; name=$1; shift; out=/work/client-$name
	t "$name" "$@" >"$out" 2>&1; rc=$?
	if [ "$rc" -gt 0 ] && [ "$rc" -lt 124 ] &&
		t grep -qiE 'bus|manager|not running|no such file|connection refused|not been booted' "$out" &&
		! t grep -qE 'Error relocating|symbol not found|glibc2musl:' "$out"; then
		ok "$name fails cleanly without a bus (rc=$rc)"
	else
		bad "$name without a bus (rc=$rc): $(t head -n 1 "$out")"
	fi
done

sleep 0.3
ticks=$(t wc -l </work/ticks | t tr -d ' ')
kill -0 "$tpid" 2>/dev/null && [ "$ticks" -gt 1 ] && ok "glibc bash ticker survived the client runs ($ticks ticks)" || bad "glibc bash ticker survived the client runs (ticks=$ticks)"
kill -0 "$jpid" 2>/dev/null && ok 'systemd-journald survived the client runs' || bad 'systemd-journald survived the client runs'
kill "$tpid" "$jpid" 2>/dev/null; wait 2>/dev/null || :
exit "$fail"
INNER

# Bind each top-level rootfs entry read-only at /; bwrap then creates the
# fresh mounts below without writing to the fixture.
set -- --unshare-user --uid 0 --gid 0 --unshare-pid --unshare-uts --unshare-ipc \
	--unshare-net --die-with-parent --as-pid-1 --hostname g2m-session
for d in "$G2M_ROOTFS"/* "$G2M_ROOTFS"/.[!.]*; do
	[ -e "$d" ] && set -- "$@" --ro-bind "$d" "/${d##*/}"
done
libpath=/opt/shim:/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu:/opt/glibc-libs
i=0
old_ifs=$IFS; IFS=:
for d in $G2M_APP_LIBS; do
	i=$((i + 1)); set -- "$@" --ro-bind "$d" "/opt/glibc-libs-$i"
	libpath=$libpath:/opt/glibc-libs-$i
done
IFS=$old_ifs
set -- "$@" --proc /proc --dev /dev --tmpfs /run --tmpfs /tmp --tmpfs /var \
	--ro-bind /sys /sys --bind "$work/etc" /etc --dir /lib64 \
	--ro-bind "$BUILD/ld-linux-x86-64.so.2" /lib64/ld-linux-x86-64.so.2 \
	--dir /opt --dir /opt/glibc2musl \
	--ro-bind "$MUSL" /opt/glibc2musl/ld-musl-x86_64.so.1 --ro-bind "$work/shim" /opt/shim \
	--ro-bind "$G2M_GLIBC_RUNTIME" /opt/glibc-runtime --bind "$work" /work --clearenv \
	--setenv HOME /work/home --setenv TMPDIR /work/tmp \
	--setenv XDG_DATA_HOME /work/xdg/data --setenv XDG_CONFIG_HOME /work/xdg/config \
	--setenv XDG_CACHE_HOME /work/xdg/cache --setenv XDG_STATE_HOME /work/xdg/state \
	--setenv XDG_RUNTIME_DIR /work/xdg/run \
	--setenv PATH /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
	--setenv LD_LIBRARY_PATH "$libpath" --setenv G2M_LIBDIR /opt/shim \
	--setenv G2M_MUSL_LOADER /opt/glibc2musl/ld-musl-x86_64.so.1 \
	--setenv TERM dumb --setenv LANG C --setenv LC_ALL C \
	--setenv USER root --setenv LOGNAME root \
	--chdir /work -- "$BASH" /work/session.sh

rc=0; timeout "${G2M_SESSION_TIMEOUT:-240}" bwrap "$@" >"$work/session.log" 2>&1 || rc=$?
cat "$work/session.log"
case $rc in
	0) printf 'PASS: userland session\n' ;;
	77) skip 'userland session skipped by the sandbox script' ;;
	124) fail 'userland session timed out' ;;
	*) fail "userland session failed (exit $rc)" ;;
esac
