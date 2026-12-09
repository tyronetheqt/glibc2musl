#!/bin/sh
# sed regex workflows for shim mode.
#
# Runs a Debian-built sed through the musl shim and through a real glibc
# runtime, then compares the results.  sed sets RE_NO_POSIX_BACKTRACKING for
# every regex; glibc's engine accepts the bit but ignores it, so the shim must
# do the same.  This is an opt-in test: the tree does not ship the fixtures.
#
# Required environment:
#   G2M_SED_BIN        path to a glibc-built sed executable
#   G2M_APP_LIBS       directory holding sed's glibc-built DSOs
#   G2M_GLIBC_RUNTIME  flat glibc runtime: ld-linux-x86-64.so.2, libc.so.6
#                      and the other DSOs of the same glibc version
#
# Optional environment:
#   BUILD              shim build directory (default: <checkout>/build)
#   G2M_KEEP=1         keep the private workspace for debugging
#   G2M_TIMEOUT        seconds per sed invocation (default: 30)
#
# Usage: tests/sed-regex.sh [case ...]
# With no arguments every case runs.
#
# Exit status: 0 all selected cases passed (known differences may XFAIL),
# 1 a case failed, 77 a fixture was missing.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd) || exit 1
BUILD=${BUILD:-$ROOT/build}
SED=${G2M_SED_BIN:-}
APP_LIBS=${G2M_APP_LIBS:-}
GLIBC_RUNTIME=${G2M_GLIBC_RUNTIME:-}
TIMEOUT=${G2M_TIMEOUT:-30}

passes=0
failures=0
xfails=0
xpasses=0

pass() { printf 'PASS %s\n' "$*"; passes=$((passes + 1)); }
fail() { printf 'FAIL %s\n' "$*" >&2; failures=$((failures + 1)); }
xfail() { printf 'XFAIL %s\n' "$*"; xfails=$((xfails + 1)); }
xpass() { printf 'XPASS %s\n' "$*"; xpasses=$((xpasses + 1)); }

missing=
[ -n "$SED" ] || missing="$missing G2M_SED_BIN"
[ -n "$APP_LIBS" ] || missing="$missing G2M_APP_LIBS"
[ -n "$GLIBC_RUNTIME" ] || missing="$missing G2M_GLIBC_RUNTIME"
if [ -n "$missing" ]; then
	printf 'sed-regex: missing fixture:%s\n' "$missing" >&2
	printf 'sed-regex: see docs/RELEASE.md\n' >&2
	exit 77
fi
[ -x "$SED" ] || {
	printf 'sed-regex: G2M_SED_BIN is not executable: %s\n' "$SED" >&2
	exit 77
}
[ -d "$APP_LIBS" ] || {
	printf 'sed-regex: G2M_APP_LIBS is not a directory: %s\n' "$APP_LIBS" >&2
	exit 77
}
if [ ! -f "$GLIBC_RUNTIME/libc.so.6" ] ||
	[ ! -x "$GLIBC_RUNTIME/ld-linux-x86-64.so.2" ]; then
	printf 'sed-regex: G2M_GLIBC_RUNTIME needs libc.so.6 and an executable ld-linux-x86-64.so.2\n' >&2
	exit 77
fi
if [ ! -x "$BUILD/ld-linux-x86-64.so.2" ] ||
	[ ! -r "$BUILD/lib/libglibc2musl.so.1" ]; then
	printf 'sed-regex: no shim build in %s; run make or set BUILD\n' "$BUILD" >&2
	exit 77
fi
command -v timeout >/dev/null 2>&1 || {
	printf 'sed-regex: timeout(1) is required\n' >&2
	exit 77
}

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/g2m-sed-regex.XXXXXXXX") || exit 1
cleanup() {
	status=$?
	trap - EXIT HUP INT TERM
	if [ "${G2M_KEEP:-0}" = 1 ]; then
		printf 'sed-regex: kept %s\n' "$work"
	else
		rm -rf -- "$work"
	fi
	exit "$status"
}
trap cleanup EXIT HUP INT TERM

HOME=$work/home
mkdir -p "$HOME"
export HOME
export LC_ALL=C LANG=C TZ=UTC TERM=dumb
export PATH=/usr/bin:/bin
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT

# Never use the host's GNU interpreter stub: name the build's stub explicitly
# and point it at the build's shim libraries.
shim() {
	timeout "$TIMEOUT" env G2M_LIBDIR="$BUILD/lib" \
		"$BUILD/ld-linux-x86-64.so.2" --library-path "$APP_LIBS" -- "$@"
}

glibc() {
	timeout "$TIMEOUT" "$GLIBC_RUNTIME/ld-linux-x86-64.so.2" \
		--library-path "$GLIBC_RUNTIME:$APP_LIBS" -- "$@"
}

show() {
	[ -f "$1" ] || return 0
	sed -n '1,5p' "$1" | sed 's/^/    /' >&2
}

# run_case NAME KIND INPUT SED-ARGS...
# KIND is "required" (the shim must match glibc and succeed) or "known" (an
# ambiguous capture case where musl and glibc may assign subexpressions
# differently while agreeing on the whole match).
run_case() {
	name=$1 kind=$2 input=$3
	shift 3
	d=$work/$name
	mkdir -p "$d"
	printf '%s\n' "$input" >"$d/input"
	shim "$SED" "$@" <"$d/input" >"$d/shim.out" 2>"$d/shim.err"
	s=$?
	glibc "$SED" "$@" <"$d/input" >"$d/glibc.out" 2>"$d/glibc.err"
	g=$?
	if [ "$s" -eq 124 ] || [ "$g" -eq 124 ]; then
		fail "$name: timed out after ${TIMEOUT}s"
		return
	fi
	same=1
	[ "$s" -eq "$g" ] || same=0
	cmp -s "$d/shim.out" "$d/glibc.out" || same=0
	case $kind in
	required)
		if [ "$same" -eq 1 ] && [ "$s" -eq 0 ]; then
			pass "$name"
		else
			fail "$name: shim (exit $s) and glibc (exit $g) disagree"
			show "$d/shim.out"
			show "$d/shim.err"
		fi
		;;
	known)
		if [ "$s" -ne 0 ] || [ "$g" -ne 0 ]; then
			fail "$name: sed failed (shim=$s glibc=$g)"
			show "$d/shim.err"
		elif [ "$same" -eq 1 ]; then
			xpass "$name: known ambiguous capture now matches"
		else
			xfail "$name: known ambiguous capture"
		fi
		;;
	esac
}

# ------------------------------------------------------- required cases ----
case_bre_backrefs() {
	run_case bre_backrefs required 'abab' 's/\(a\)\(b\)/\2\1/'
}
case_bre_alternation() {
	run_case bre_alternation required 'foo bar foobar' 's/foo\|bar/baz/g'
}
case_ere_groups() {
	run_case ere_groups required 'aabbb' -E 's/(a+)(b+)/[\2\1]/'
}
case_bracket_class() {
	run_case bracket_class required 'a1b22c333' 's/[[:digit:]]\+/N/g'
}
case_anchors() {
	run_case anchors required 'foo
foobar
foo' 's/^foo$/bar/'
}
case_intervals() {
	run_case intervals required 'a aa aaa aaaa' 's/a\{2,3\}/X/g'
}
case_longest_match() {
	run_case longest_match required 'abcb' 's/.*b/X/'
}
case_empty_match() {
	run_case empty_match required 'axbxx' 's/x*/Y/g'
}
case_negated_bracket() {
	run_case negated_bracket required 'a1 B!c' 's/[^a-z]//g'
}
case_pattern_backref() {
	run_case pattern_backref required 'abab ab' 's/\(ab\)\1/X/'
}
case_icase() {
	run_case icase required 'Foo foo FOO' 's/foo/bar/I'
}
case_ere_alternation() {
	run_case ere_alternation required 'ab' -E 's/(a|ab)/X/g'
}

# ------------------------------------------- known ambiguous captures -----
# Whole matches agree, but musl and glibc distribute captures differently.
case_capture_alt_question() {
	run_case capture_alt_question known 'ab' -E 's/(a|ab)(b?)/[\1][\2]/'
}
case_capture_repeat_alt() {
	run_case capture_repeat_alt known 'aaa' -E 's/(a|aa)+/[\1]/'
}

# ------------------------------------------------------------------ main ----
[ "$#" -gt 0 ] || set -- bre_backrefs bre_alternation ere_groups \
	bracket_class anchors intervals longest_match empty_match \
	negated_bracket pattern_backref icase ere_alternation \
	capture_alt_question capture_repeat_alt
for case_name in "$@"; do
	case $case_name in
		bre_backrefs) case_bre_backrefs ;;
		bre_alternation) case_bre_alternation ;;
		ere_groups) case_ere_groups ;;
		bracket_class) case_bracket_class ;;
		anchors) case_anchors ;;
		intervals) case_intervals ;;
		longest_match) case_longest_match ;;
		empty_match) case_empty_match ;;
		negated_bracket) case_negated_bracket ;;
		pattern_backref) case_pattern_backref ;;
		icase) case_icase ;;
		ere_alternation) case_ere_alternation ;;
		capture_alt_question) case_capture_alt_question ;;
		capture_repeat_alt) case_capture_repeat_alt ;;
		*) fail "unknown case: $case_name" ;;
	esac
done

if [ "$failures" -ne 0 ]; then
	printf 'sed-regex: %d failed, %d passed, %d xfailed, %d xpassed\n' \
		"$failures" "$passes" "$xfails" "$xpasses" >&2
	exit 1
fi
printf 'sed-regex: %d passed, %d xfailed, %d xpassed\n' \
	"$passes" "$xfails" "$xpasses"
