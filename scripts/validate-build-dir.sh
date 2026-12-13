#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-or-later
# Validate a build directory before the Makefile writes to or cleans it.
# Usage: validate-build-dir.sh SOURCE_ROOT BUILD_DIR
#
# Resolves "." / ".." components and symlinks, then rejects locations that
# could overwrite sources, glibc runtimes, or other user data.  Prints nothing
# and exits 0 when the build directory is safe.
set -eu

if [ "$#" -ne 2 ]; then
	echo "usage: $0 SOURCE_ROOT BUILD_DIR" >&2
	exit 2
fi

root=$(realpath -e -- "$1") || {
	echo "validate-build-dir: source root not found: $1" >&2
	exit 2
}
build_arg=$2
build=$(realpath -m -- "$2") || {
	echo "validate-build-dir: cannot resolve build directory: $2" >&2
	exit 2
}

reject() {
	printf 'validate-build-dir: refusing BUILD=%s: %s\n' "$build_arg" "$*" >&2
	printf '  Use a scratch directory outside the source tree, runtimes and installed data.\n' >&2
	exit 1
}

case $build in
	/) reject "it resolves to the filesystem root" ;;
	"$root") reject "it resolves to the source tree" ;;
esac

# /home/user would put tests in /home/user/tests, for example.
case $root in
	"$build"/*) reject "it is an ancestor of the source tree ($root)" ;;
esac

case $build in
	"$root"/src|"$root"/src/*|"$root"/include|"$root"/include/*| \
	"$root"/tests|"$root"/tests/*|"$root"/scripts|"$root"/scripts/*| \
	"$root"/docs|"$root"/docs/*|"$root"/vendor|"$root"/vendor/*)
		reject "it resolves inside a source directory" ;;
esac

if [ -e "$build" ] && [ ! -d "$build" ]; then
	reject "it exists and is not a directory"
fi

# A glibc runtime (or a symlink to one) must never become a build directory.
# Both supported targets are checked: a runtime root carries the multiarch
# library directory of its architecture.
for dir in "$build" \
	"$build/usr/lib/x86_64-linux-gnu" "$build/lib/x86_64-linux-gnu" \
	"$build/usr/lib/i386-linux-gnu" "$build/lib/i386-linux-gnu"; do
	if [ -f "$dir/libc.so.6" ]; then
		reject "it looks like an existing glibc runtime"
	fi
done

# The same applies when BUILD is nested inside a runtime (possibly through a
# symlinked parent): clean would delete files from the runtime.
ancestor=$(dirname -- "$build")
while :; do
	if [ -f "$ancestor/libc.so.6" ]; then
		reject "it is inside an existing glibc runtime ($ancestor)"
	fi
	[ "$ancestor" = / ] && break
	ancestor=$(dirname -- "$ancestor")
done
