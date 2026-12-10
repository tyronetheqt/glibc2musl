#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Runtime-launcher integration tests.
#
# Compiles glibc-linked helpers with G2M_GLIBC_CC (default: cc) and runs the
# launcher on this host.  On a musl host set G2M_GLIBC_CC to a glibc-targeting
# compiler command, for example:
#
#   G2M_GLIBC_CC='distrobox enter glibc -- gcc' make check-runtime
#
# Exits 77 when the runtime or bwrap is unavailable; G2M_REQUIRE_FIXTURE=1
# turns that skip into a failure.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
runtime=${G2M_TEST_RUNTIME:-$root/vendor/glibc-deb/root/usr/lib/x86_64-linux-gnu}
cc=${G2M_GLIBC_CC:-cc}
classic=${G2M_CLASSIC_APPIMAGE:-}
modern=${G2M_MODERN_APPIMAGE:-}
require=${G2M_REQUIRE_FIXTURE:-0}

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

[ -f "$runtime/libc.so.6" ] && [ -x "$runtime/ld-linux-x86-64.so.2" ] ||
	skip "glibc runtime not found: $runtime (set G2M_TEST_RUNTIME)"
command -v bwrap >/dev/null 2>&1 ||
	skip "bubblewrap (bwrap) is not installed"
[ -x "$root/scripts/glibc2musl-run" ] ||
	fail "runtime launcher missing: $root/scripts/glibc2musl-run"

work=$(mktemp -d "${TMPDIR:-/tmp}/g2m-runtime-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# G2M_GLIBC_CC may be a command with arguments (for example a distrobox
# invocation).  Word splitting is intentional; quoted paths are not supported.
run_cc() {
	set -f
	# shellcheck disable=SC2086
	set -- $cc "$@"
	set +f
	"$@"
}

if ! run_cc -dumpmachine >"$work/cc.machine" 2>"$work/cc.err"; then
	cat "$work/cc.err" >&2
	fail "cannot run glibc compiler '$cc' (set G2M_GLIBC_CC)"
fi
machine=$(tail -n 1 "$work/cc.machine")
case $machine in
	*musl*)
		echo "FAIL: G2M_GLIBC_CC targets musl ($machine); runtime tests need a glibc compiler" >&2
		echo "      Example: G2M_GLIBC_CC='distrobox enter glibc -- gcc' make check-runtime" >&2
		exit 1
		;;
esac
if ! printf '#include <gnu/libc-version.h>\n' |
	run_cc -E -x c - >/dev/null 2>"$work/cc.err"; then
	cat "$work/cc.err" >&2
	fail "glibc compiler '$cc' cannot find <gnu/libc-version.h>; set G2M_GLIBC_CC"
fi

cat >"$work/plugin.c" <<'EOF'
#define _GNU_SOURCE
#include <gnu/libc-version.h>

const char *plugin_version(void)
{
	return gnu_get_libc_version();
}
EOF

cat >"$work/main.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	char self[4096];
	ssize_t length = readlink("/proc/self/exe", self, sizeof self - 1);
	if (length < 0)
		return 1;
	self[length] = '\0';
	if (strcmp(self, argv[0]) != 0)
		return 2;
	if (argc == 2 && strcmp(argv[1], "--child") == 0) {
		puts("child: canonical interpreter and /proc/self/exe work");
		return 0;
	}
	if (argc != 3 || strcmp(argv[2], "two words") != 0)
		return 3;
	void *plugin = dlopen(argv[1], RTLD_NOW);
	if (!plugin) {
		fprintf(stderr, "%s\n", dlerror());
		return 4;
	}
	const char *(*version)(void) = dlsym(plugin, "plugin_version");
	if (!version || !dlvsym(RTLD_DEFAULT, "memcpy", "GLIBC_2.14"))
		return 5;
	printf("plugin: glibc %s, GLIBC_2.14 lookup succeeded\n", version());
	dlclose(plugin);
	fflush(stdout);
	execl(self, self, "--child", (char *)NULL);
	perror("execl");
	return 6;
}
EOF

run_cc -Wall -Wextra -Werror -fPIC -shared -o "$work/plugin.so" "$work/plugin.c"
run_cc -Wall -Wextra -Werror -o "$work/main" "$work/main.c" -ldl

launch() {
	if [ -n "${G2M_TEST_HOST_EXEC:-}" ]; then
		set -- "$G2M_TEST_HOST_EXEC" "$@"
	fi
	"$@"
}

runner=$root/scripts/glibc2musl-run
launch "$runner" --runtime "$runtime" /bin/sh -ec ': </dev/null >/dev/null 2>&1'
echo 'PASS runtime: /dev/null opens for reading and writing'

launch env G2M_RUNTIME="$runtime" "$runner" "$work/main" "$work/plugin.so" "two words"
echo 'PASS runtime: glibc plugin, versioned symbol, argv and child exec'

# Program paths are data: spaces, globs, newlines and a leading dash must
# reach Bubblewrap intact.
for name in 'name with spaces' 'name*glob' "name
with newline"; do
	cp "$work/main" "$work/$name"
	launch "$runner" --runtime "$runtime" "$work/$name" \
		"$work/plugin.so" "two words" >/dev/null
done
printf '#!/bin/sh\nprintf "leading dash ran\\n"\n' >"$work/-leading-dash"
chmod 0755 "$work/-leading-dash"
(
	cd "$work"
	PATH="$work:$PATH" launch "$runner" --runtime "$runtime" -- -leading-dash
) >"$work/leading-dash.log"
grep -q 'leading dash ran' "$work/leading-dash.log"
echo 'PASS runtime: program names with spaces, globs, newlines and a leading dash'

# --bind is read-only, and a missing destination is created in an overlay,
# never on the host filesystem.
mkdir -p "$work/bind-src"
printf 'bound payload\n' >"$work/bind-src/file"
bind_out=$(launch "$runner" --runtime "$runtime" \
	--bind "$work/bind-src:/opt/g2m-bind" /bin/sh -c 'cat /opt/g2m-bind/file')
[ "$bind_out" = 'bound payload' ] || fail '--bind did not mount the source'
launch "$runner" --runtime "$runtime" \
	--bind "$work/bind-src:$work/host-side/sub" /bin/true
[ ! -e "$work/host-side" ] || fail '--bind created its destination on the host'
echo 'PASS runtime: --bind mount and overlay destination'

expect_failure() { # DESCRIPTION COMMAND...
	desc=$1
	shift
	if "$@" >"$work/expected.out" 2>"$work/expected.err"; then
		fail "$desc unexpectedly succeeded"
	fi
}

expect_failure '--bind with a newline' \
	launch "$runner" --bind "a
b" --runtime "$runtime" true
expect_failure '--bind with a relative destination' \
	launch "$runner" --bind 'src:relative' --runtime "$runtime" true
expect_failure '--lib-path without --shim' \
	launch "$runner" --lib-path /tmp --runtime "$runtime" true
expect_failure '--native without --shim' \
	launch "$runner" --native --runtime "$runtime" true
expect_failure '--check without --shim' \
	launch "$runner" --check --runtime "$runtime" true
expect_failure '--check-strict without --check' \
	launch "$runner" --check-strict true
expect_failure 'an unknown option' \
	launch "$runner" --no-such-option true
expect_failure '--runtime without a value' launch "$runner" --runtime
expect_failure 'a runtime that is a file' \
	launch "$runner" --runtime "$work/plugin.so" true
echo 'PASS runtime: option and argument validation'

# Test runtime discovery outside the source checkout, as for an installed script.
mkdir -p "$work/bin" "$work/data/glibc2musl"
install -m 0755 "$runner" "$work/bin/glibc2musl-run"
ln -s "$(realpath -e -- "$runtime")" "$work/data/glibc2musl/runtime"
launch env G2M_RUNTIME= XDG_DATA_HOME="$work/data" "$work/bin/glibc2musl-run" true
echo 'PASS runtime: per-user runtime discovery and PATH command'

# --setup dispatches to the sibling setup script, which validates its
# destination before it touches APT.
case $(launch "$runner" --setup --version) in
	'glibc2musl-setup '*) ;;
	*) fail '--setup did not dispatch to glibc2musl-setup' ;;
esac
mkdir -p "$work/setup-runtime"
expect_failure 'setup with an existing runtime' \
	launch "$runner" --setup --runtime "$work/setup-runtime"
[ -d "$work/setup-runtime" ] || fail 'setup removed an existing runtime'
expect_failure 'setup with an option-like runtime' \
	launch "$runner" --setup --runtime -x
echo 'PASS runtime: --setup dispatch and destination validation'

if [ -n "$classic" ]; then
	if [ ! -e "$runtime/libz.so.1" ]; then
		echo "SKIP runtime: classic AppImage needs glibc libz.so.1 in $runtime"
	else
		offset=$(launch "$runner" --runtime "$runtime" "$classic" --appimage-offset)
		case $offset in
			''|*[!0-9]*) fail "invalid AppImage offset: $offset" ;;
		esac
		launch "$runner" --runtime "$runtime" --appimage "$classic" \
			"two words" second >"$work/classic.log"
		cat "$work/classic.log"
		grep -q 'args=two words second' "$work/classic.log"
		echo 'PASS runtime: classic Type 2 AppImage and runtime option passthrough'

		ln -s "$(realpath -e -- "$classic")" "$work/local-only-test.AppImage"
		(
			cd "$work"
			launch "$runner" --runtime "$runtime" local-only-test.AppImage "bare filename"
			launch "$runner" --runtime "$runtime" --appimage local-only-test.AppImage "explicit mode"
		) >"$work/local-appimage.log"
		grep -q 'args=bare filename' "$work/local-appimage.log"
		grep -q 'args=explicit mode' "$work/local-appimage.log"
		echo 'PASS runtime: bare AppImage filename in automatic and explicit modes'

		# The embedded runtime must extract the AppImage it was given,
		# not a TARGET_APPIMAGE from the caller's environment.
		launch env TARGET_APPIMAGE="$work/not-an-appimage" \
			"$runner" --runtime "$runtime" --appimage "$classic" \
			"target guard" >"$work/target-guard.log"
		grep -q 'args=target guard' "$work/target-guard.log"
		echo 'PASS runtime: TARGET_APPIMAGE does not redirect extraction'

		# Hostile TMPDIR values (space, leading dash) must not break
		# extraction or cleanup.
		mkdir -p "$work/tmp dir" "$work/-tmp"
		launch env TMPDIR="$work/tmp dir" \
			"$runner" --runtime "$runtime" --appimage "$classic" \
			"tmp space" >"$work/tmp-space.log"
		grep -q 'args=tmp space' "$work/tmp-space.log"
		(
			cd "$work"
			launch env TMPDIR=-tmp \
				"$runner" --runtime "$runtime" --appimage "$classic" \
				"tmp dash"
		) >"$work/tmp-dash.log"
		grep -q 'args=tmp dash' "$work/tmp-dash.log"
		echo 'PASS runtime: hostile TMPDIR values'
	fi
fi

if [ -n "$modern" ]; then
	ln -s "$(realpath -e -- "$modern")" "$work/bin/appimage-test"
	launch env PATH="$work/bin:$PATH" G2M_RUNTIME="$runtime" \
		"$runner" appimage-test --version >"$work/modern.log" 2>&1
	cat "$work/modern.log"
	grep -q 'appimagetool,' "$work/modern.log"
	echo 'PASS runtime: autodetected Type 2 AppImage (appimagetool)'
fi
