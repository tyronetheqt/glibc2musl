#!/bin/sh
# Application workflows for shim mode.
#
# Runs Debian-built applications through the musl shim and through a real
# glibc runtime, then compares both results with fixed expected values.
# This is an opt-in test: the tree does not ship the application fixtures.
#
# Required environment:
#   G2M_APP_BIN        directory holding sqlite3, git, vim.tiny and openssl
#   G2M_APP_LIBS       directory holding those programs' glibc-built DSOs
#   G2M_GLIBC_RUNTIME  flat glibc runtime: ld-linux-x86-64.so.2, libc.so.6,
#                      libm.so.6 and the other DSOs of the same glibc version
#
# Optional environment:
#   BUILD              shim build directory (default: <checkout>/build)
#   G2M_KEEP=1         keep the private workspace for debugging
#   G2M_MUSL_LOADER    musl loader for the shim stub, if not its built-in path
#
# Usage: tests/app-workflows.sh [sqlite] [git] [vim] [openssl]
# With no arguments every case runs.
#
# Exit status: 0 all selected cases passed, 1 a case failed, 77 a fixture was
# missing (the affected case is reported as SKIP).
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd) || exit 1
BUILD=${BUILD:-$ROOT/build}
APP_BIN=${G2M_APP_BIN:-}
APP_LIBS=${G2M_APP_LIBS:-}
GLIBC_RUNTIME=${G2M_GLIBC_RUNTIME:-}

failures=0
skips=0

pass() { printf 'PASS %s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*" >&2; failures=$((failures + 1)); }
skip() { printf 'SKIP %s\n' "$*"; skips=$((skips + 1)); }

missing=
[ -n "$APP_BIN" ] || missing="$missing G2M_APP_BIN"
[ -n "$APP_LIBS" ] || missing="$missing G2M_APP_LIBS"
[ -n "$GLIBC_RUNTIME" ] || missing="$missing G2M_GLIBC_RUNTIME"
if [ -n "$missing" ]; then
	printf 'app-workflows: missing fixture:%s\n' "$missing" >&2
	printf 'app-workflows: see docs/RELEASE.md\n' >&2
	exit 77
fi
[ -d "$APP_BIN" ] || {
	printf 'app-workflows: G2M_APP_BIN is not a directory: %s\n' "$APP_BIN" >&2
	exit 77
}
[ -d "$APP_LIBS" ] || {
	printf 'app-workflows: G2M_APP_LIBS is not a directory: %s\n' "$APP_LIBS" >&2
	exit 77
}
if [ ! -f "$GLIBC_RUNTIME/libc.so.6" ] ||
	[ ! -x "$GLIBC_RUNTIME/ld-linux-x86-64.so.2" ]; then
	printf 'app-workflows: G2M_GLIBC_RUNTIME needs libc.so.6 and an executable ld-linux-x86-64.so.2\n' >&2
	exit 77
fi
if [ ! -x "$BUILD/ld-linux-x86-64.so.2" ] ||
	[ ! -r "$BUILD/lib/libglibc2musl.so.1" ]; then
	printf 'app-workflows: no shim build in %s; run make or set BUILD\n' "$BUILD" >&2
	exit 77
fi

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/g2m-app-workflows.XXXXXXXX") || exit 1
cleanup() {
	status=$?
	trap - EXIT HUP INT TERM
	if [ "${G2M_KEEP:-0}" = 1 ]; then
		printf 'app-workflows: kept %s\n' "$work"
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
unset LD_PRELOAD LD_LIBRARY_PATH
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY

# Never use the host's GNU interpreter stub: name the build's stub explicitly
# and point it at the build's shim libraries.
shim() {
	G2M_LIBDIR=$BUILD/lib "$BUILD/ld-linux-x86-64.so.2" \
		--library-path "$APP_LIBS" -- "$@"
}

glibc() {
	"$GLIBC_RUNTIME/ld-linux-x86-64.so.2" \
		--library-path "$GLIBC_RUNTIME:$APP_LIBS" -- "$@"
}

need_exe() {
	[ -x "$APP_BIN/$1" ] && return 0
	skip "$2: $APP_BIN/$1 is not executable"
	return 1
}

show() {
	[ -f "$1" ] || return 0
	sed -n '1,5p' "$1" | sed 's/^/    /' >&2
}

# ---------------------------------------------------------------- sqlite ----
case_sqlite() {
	need_exe sqlite3 sqlite || return 0
	d=$work/sqlite
	mkdir -p "$d"
	cat >"$d/query.sql" <<'EOF'
.bail on
PRAGMA user_version = 7;
CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT NOT NULL, qty INTEGER NOT NULL);
INSERT INTO items(name, qty) VALUES ('apple', 3), ('pear', 5), ('fig', 7);
SELECT printf('%s:%d', name, qty) FROM items ORDER BY id;
SELECT count(*), sum(qty), max(name) FROM items;
WITH RECURSIVE fib(n, a, b) AS (
  VALUES(1, 0, 1) UNION ALL SELECT n + 1, b, a + b FROM fib WHERE n < 10
) SELECT group_concat(a, ',') FROM fib;
SELECT json_group_array(name) FROM (SELECT name FROM items ORDER BY name);
SELECT hex(sha3('abc', 256));
EOF
	cat >"$d/expected" <<'EOF'
apple:3
pear:5
fig:7
3|15|pear
0,1,1,2,3,5,8,13,21,34
["apple","fig","pear"]
3A985DA74FE225B2045C172D6BD390BD855F086E3E9D525B46BFE24511431532
EOF
	shim "$APP_BIN/sqlite3" "$d/shim.db" <"$d/query.sql" >"$d/shim.out" 2>"$d/shim.err"
	s=$?
	glibc "$APP_BIN/sqlite3" "$d/glibc.db" <"$d/query.sql" >"$d/glibc.out" 2>"$d/glibc.err"
	g=$?
	if [ "$s" -ne 0 ] || [ "$g" -ne 0 ]; then
		fail "sqlite: exit status shim=$s glibc=$g"
		show "$d/shim.err"
	elif ! cmp -s "$d/shim.out" "$d/expected"; then
		fail "sqlite: shim output differs from expected"
	elif ! cmp -s "$d/shim.out" "$d/glibc.out"; then
		fail "sqlite: shim output differs from the glibc reference"
	else
		pass "sqlite: create/query output matches expected and glibc"
	fi
}

# ------------------------------------------------------------------- git ----
case_git() {
	need_exe git git || return 0
	d=$work/git
	mkdir -p "$d/templates"
	export GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
	export GIT_EXEC_PATH=$APP_BIN GIT_TEMPLATE_DIR=$d/templates
	export GIT_AUTHOR_DATE='2020-01-01T00:00:00 +0000'
	export GIT_COMMITTER_DATE=$GIT_AUTHOR_DATE

	git_flow() { # RUNNER REPO OUT
		runner=$1 repo=$2 out=$3
		(
			"$runner" "$APP_BIN/git" init -q --initial-branch=main "$repo" &&
			cd "$repo" &&
			"$runner" "$APP_BIN/git" config user.name 'G2M Test' &&
			"$runner" "$APP_BIN/git" config user.email 'g2m@example.invalid' &&
			"$runner" "$APP_BIN/git" config maintenance.auto false &&
			"$runner" "$APP_BIN/git" config gc.auto 0 &&
			printf 'one\n' >notes.txt &&
			"$runner" "$APP_BIN/git" add notes.txt &&
			"$runner" "$APP_BIN/git" commit -q -m 'first commit' &&
			printf 'two\n' >>notes.txt &&
			"$runner" "$APP_BIN/git" add notes.txt &&
			"$runner" "$APP_BIN/git" commit -q -m 'second commit' &&
			"$runner" "$APP_BIN/git" log --format='%s' --reverse &&
			printf 'count: %s\n' "$("$runner" "$APP_BIN/git" rev-list --count HEAD)" &&
			printf 'blob:\n' &&
			"$runner" "$APP_BIN/git" show HEAD:notes.txt &&
			printf 'head-type: %s\n' "$("$runner" "$APP_BIN/git" cat-file -t HEAD)" &&
			"$runner" "$APP_BIN/git" status --porcelain >"$repo.status" &&
			printf 'status-bytes: %s\n' "$(wc -c <"$repo.status")"
		) >"$out" 2>&1
	}

	cat >"$d/expected" <<'EOF'
first commit
second commit
count: 2
blob:
one
two
head-type: commit
status-bytes: 0
EOF
	git_flow shim "$d/shim-repo" "$d/shim.out"
	s=$?
	git_flow glibc "$d/glibc-repo" "$d/glibc.out"
	g=$?
	if [ "$s" -ne 0 ] || [ "$g" -ne 0 ]; then
		fail "git: exit status shim=$s glibc=$g"
		show "$d/shim.out"
	elif ! cmp -s "$d/shim.out" "$d/expected"; then
		fail "git: shim transcript differs from expected"
		show "$d/shim.out"
	elif ! cmp -s "$d/shim.out" "$d/glibc.out"; then
		fail "git: shim transcript differs from the glibc reference"
	else
		pass "git: init/add/commit/log/cat-file transcript matches expected and glibc"
	fi
	unset GIT_CONFIG_NOSYSTEM GIT_TERMINAL_PROMPT GIT_EXEC_PATH GIT_TEMPLATE_DIR
	unset GIT_AUTHOR_DATE GIT_COMMITTER_DATE
}

# ------------------------------------------------------------------- vim ----
case_vim() {
	need_exe vim.tiny vim || return 0
	d=$work/vim
	mkdir -p "$d"
	printf 'alpha 1\nbeta 2\nalpha 3\n' >"$d/input.txt"
	cat >"$d/expected" <<'EOF'
ALPHA 1
ALPHA 3
beta 2
EOF
	vim_edit() { # RUNNER OUT
		runner=$1 out=$2
		cp "$d/input.txt" "$out"
		"$runner" "$APP_BIN/vim.tiny" -Nu NONE -n -es \
			-c 'set nomore' -c '%s/alpha/ALPHA/g' -c 'sort' \
			-c 'wq' "$out"
	}
	vim_edit shim "$d/shim.txt"
	s=$?
	vim_edit glibc "$d/glibc.txt"
	g=$?
	if [ "$s" -ne 0 ] || [ "$g" -ne 0 ]; then
		fail "vim: exit status shim=$s glibc=$g"
	elif ! cmp -s "$d/shim.txt" "$d/expected"; then
		fail "vim: edited file differs from expected"
	elif ! cmp -s "$d/shim.txt" "$d/glibc.txt"; then
		fail "vim: edited file differs from the glibc reference"
	else
		pass "vim: batch substitution/sort/write matches expected and glibc"
	fi
}

# --------------------------------------------------------------- openssl ----
case_openssl() {
	need_exe openssl openssl || return 0
	d=$work/openssl
	mkdir -p "$d"
	OPENSSL_CONF=/dev/null
	export OPENSSL_CONF
	printf 'glibc2musl workflow\n' >"$d/msg.txt"
	printf 'tampered\n' >"$d/tampered.txt"
	if ! shim "$APP_BIN/openssl" genpkey -algorithm RSA \
		-pkeyopt rsa_keygen_bits:2048 -out "$d/key.pem" >/dev/null 2>&1 ||
		! shim "$APP_BIN/openssl" pkey -in "$d/key.pem" -pubout \
			-out "$d/pub.pem" >/dev/null 2>&1 ||
		! shim "$APP_BIN/openssl" pkeyutl -sign -inkey "$d/key.pem" \
			-rawin -in "$d/msg.txt" -out "$d/sig-shim.bin" >/dev/null 2>&1 ||
		! glibc "$APP_BIN/openssl" pkeyutl -sign -inkey "$d/key.pem" \
			-rawin -in "$d/msg.txt" -out "$d/sig-glibc.bin" >/dev/null 2>&1; then
		fail "openssl: key or signature generation failed"
		return
	fi
	verify() { # RUNNER SIG MESSAGE
		"$1" "$APP_BIN/openssl" pkeyutl -verify -pubin -inkey "$d/pub.pem" \
			-rawin -in "$3" -sigfile "$2" >/dev/null 2>&1
	}
	if ! verify shim "$d/sig-shim.bin" "$d/msg.txt"; then
		fail "openssl: shim cannot verify its own signature"
	elif ! verify glibc "$d/sig-shim.bin" "$d/msg.txt"; then
		fail "openssl: glibc cannot verify the shim signature"
	elif ! verify shim "$d/sig-glibc.bin" "$d/msg.txt"; then
		fail "openssl: shim cannot verify the glibc signature"
	elif verify shim "$d/sig-shim.bin" "$d/tampered.txt"; then
		fail "openssl: shim accepted a tampered message"
	elif verify glibc "$d/sig-shim.bin" "$d/tampered.txt"; then
		fail "openssl: glibc accepted a tampered message"
	else
		pass "openssl: RSA sign/verify interoperates with glibc and rejects tampering"
	fi
}

# ------------------------------------------------------------------ main ----
[ "$#" -gt 0 ] || set -- sqlite git vim openssl
for case_name in "$@"; do
	case $case_name in
		sqlite) case_sqlite ;;
		git) case_git ;;
		vim) case_vim ;;
		openssl) case_openssl ;;
		*) fail "unknown case: $case_name" ;;
	esac
done

if [ "$failures" -ne 0 ]; then
	printf 'app-workflows: %d failed, %d skipped\n' "$failures" "$skips" >&2
	exit 1
fi
if [ "$skips" -ne 0 ]; then
	printf 'app-workflows: %d skipped (missing fixtures)\n' "$skips" >&2
	exit 77
fi
printf 'app-workflows: all cases passed\n'
