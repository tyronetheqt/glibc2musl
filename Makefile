# SPDX-License-Identifier: LGPL-3.0-or-later
# glibc2musl
#
# Builds (TARGET=x86_64, the default):
#   build/ld-linux-x86-64.so.2   loader stub (static)
#   build/lib/libglibc2musl.so.1 compatibility shim (preloaded)
#   build/lib/lib*.so.*         extra library-name shims
#
# With TARGET=i386 the loader is build/ld-linux.so.2 instead; use a separate
# BUILD directory per target (e.g. BUILD=build-i386).

VERSION := 0.2.0

PREFIX  ?= /usr
LIBDIR  ?= $(PREFIX)/lib/glibc2musl
DOCDIR  ?= $(PREFIX)/share/doc/glibc2musl-$(VERSION)
BUILD   ?= build
CC      ?= cc
CFLAGS  ?= -O2 -g
CPPFLAGS += -Iinclude
LDFLAGS ?=

# Explicit build hardening so the result does not depend on the distro
# toolchain defaults.  Both groups are ordinary variables and are appended to
# CFLAGS/LDFLAGS: a command-line CFLAGS/LDFLAGS replaces them (as before),
# and HARDEN_CFLAGS= / HARDEN_LDFLAGS= disables them selectively.
#
# _FORTIFY_SOURCE is deliberately not set: the shim defines the __*_chk entry
# points itself, so fortifying its own calls could redirect them back into
# those definitions (self-interposition/recursion).  The musl headers used
# for the loader do not implement _FORTIFY_SOURCE either.
HARDEN_CFLAGS ?= -fstack-protector-strong -fstack-clash-protection \
	-Wformat -Wformat-security -Werror=format-security
HARDEN_LDFLAGS ?= -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,-z,defs
CFLAGS  += $(HARDEN_CFLAGS)
LDFLAGS += $(HARDEN_LDFLAGS)

# Target architecture: x86_64 (default) or i386.  It selects the loader
# output name, the default musl loader path and the architecture-specific
# assembly in the shim.  CC must match the target; for i386 that means a
# compiler that produces 32-bit ELF against an i386 musl sysroot (for
# example an -m32 wrapper), and validate-toolchain checks that it does.
TARGET ?= x86_64

# musl loader used by the shim; override for a non-standard installation.
ifeq ($(TARGET),x86_64)
G2M_ARCH    := x86_64
LOADER_NAME := ld-linux-x86-64.so.2
MUSL_LOADER ?= /lib/ld-musl-x86_64.so.1
# No extra linker flags: every shared recipe option is portable.
SHIM_LDFLAGS :=
else ifeq ($(TARGET),i386)
G2M_ARCH    := i386
LOADER_NAME := ld-linux.so.2
MUSL_LOADER ?= /lib/ld-musl-i386.so.1
# The minimal 32-bit compiler runtime (libgcc32) is not PIC, so shared
# links must permit text relocations.  The static-pie loader needs no
# such relaxation and keeps the default hardening.
SHIM_LDFLAGS := -Wl,-z,notext
else
$(error TARGET must be x86_64 or i386, not '$(TARGET)')
endif

LOADER_SRC := src/loader/loader.c
LOADER     := $(BUILD)/$(LOADER_NAME)

SHIM_SRC   := $(wildcard src/lib/*.c)
SHIM_ASM   := $(wildcard src/lib/*.S)
ifeq ($(G2M_ARCH),i386)
# ucontext_x86_64.S is 64-bit assembly.  The i386 implementation is
# ucontext_i386.S, which is empty on x86-64 via its own #if.
SHIM_ASM := $(filter-out src/lib/ucontext_x86_64.S,$(SHIM_ASM))
endif
SHIM       := $(BUILD)/lib/libglibc2musl.so.1

# Extra shims: glibc library names musl does not treat as itself.  Each is a
# musl-linked companion DSO built from the mapped source, not a copy of the
# glibc library.  Other library dependencies must be supplied by the user or
# handled by the glibc runtime.
EXTRA_SHIM_MAP := \
	libcrypt.so.1:src/shims/crypt.c \
	libresolv.so.2:src/shims/empty.c \
	libtirpc.so.3:src/shims/empty.c \
	libselinux.so.1:src/shims/selinux.c \
	libutempter.so.0:src/shims/utempter.c \
	libsigsegv.so.2:src/shims/sigsegv.c

# Extra shims that are not yet architecture-neutral.  sigsegv.c reads the
# x86-64 REG_RSP register name; it is left out of the i386 build until the
# source is ported (src/shims is outside the i386 port's scope).
ifeq ($(G2M_ARCH),i386)
EXTRA_SHIM_MAP := $(filter-out libsigsegv.so.2:%,$(EXTRA_SHIM_MAP))
endif

EXTRA_SHIMS := $(foreach m,$(EXTRA_SHIM_MAP),$(firstword $(subst :, ,$(m))))
EXTRA_SHIM_SRCS := $(foreach m,$(EXTRA_SHIM_MAP),$(lastword $(subst :, ,$(m))))
EXTRA_LIBS  := $(addprefix $(BUILD)/lib/,$(EXTRA_SHIMS))

# Source file for an extra shim soname.
shim_source = $(lastword $(subst :, ,$(filter $1:%,$(EXTRA_SHIM_MAP))))

# libmvec companion: a real musl-linked library implementing the baseline
# SSE vector math ABI, not an empty library-name shim.
LIBM_SRC := src/libmvec/libmvec.c
LIBM     := $(BUILD)/lib/libmvec.so.1

# Installed with the docs when the licensing agent supplies one of these.
THIRD_PARTY_NOTICES := $(wildcard NOTICE NOTICE.md NOTICE.txt \
	THIRD_PARTY_NOTICES THIRD_PARTY_NOTICES.md THIRD_PARTY_NOTICES.txt)

.PHONY: all clean check check-arch check-native check-shim check-shimlibs \
	check-shim-appimage check-runtime check-userland check-install check-clean \
	check-mvec check-release check-sanitize dist install help validate-build \
	validate-toolchain

all: $(LOADER) $(SHIM) $(EXTRA_LIBS) $(LIBM)

# BUILD must not alias the source tree, a source directory, a glibc runtime,
# or an ancestor of the checkout.  The helper resolves symlinks and "..".
validate-build:
	@scripts/validate-build-dir.sh '$(CURDIR)' '$(BUILD)'

validate-toolchain:
ifeq ($(G2M_ARCH),x86_64)
	@printf '%s\n' '#include <features.h>' \
		'#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__) || defined(__GLIBC__) || defined(__BIONIC__) || defined(__UCLIBC__)' \
		'#error Use an x86-64 musl toolchain (on Gentoo: distrobox-host-exec make).' \
		'#endif' | $(CC) $(CPPFLAGS) $(CFLAGS) -E -x c - >/dev/null
else
	@printf '%s\n' '#include <features.h>' \
		'#if !defined(__linux__) || !defined(__i386__) || defined(__LP64__) || defined(__GLIBC__) || defined(__BIONIC__) || defined(__UCLIBC__)' \
		'#error Use an i386 musl toolchain (32-bit ELF for the i386 musl sysroot).' \
		'#endif' | $(CC) $(CPPFLAGS) $(CFLAGS) -E -x c - >/dev/null
	@tmp=$$(mktemp -d "$${TMPDIR:-/tmp}/g2m-toolchain.XXXXXXXX") || exit 1; \
	trap 'rm -rf "$$tmp"' EXIT; \
	printf 'int main(void){return 0;}\n' >"$$tmp/probe.c"; \
	$(CC) $(CPPFLAGS) $(CFLAGS) "$$tmp/probe.c" -o "$$tmp/probe" >/dev/null 2>&1 || { \
		echo "validate-toolchain: $(CC) cannot link a 32-bit i386 musl program (need an i386 musl sysroot)" >&2; \
		exit 1; }; \
	set -- $$(od -An -tu1 -N20 "$$tmp/probe"); \
	if [ "$$1 $$2 $$3 $$4" != '127 69 76 70' ] || [ "$$5" != 1 ] || \
		[ "$${19}" != 3 ] || [ "$${20}" != 0 ]; then \
		echo "validate-toolchain: $(CC) does not produce 32-bit i386 ELF (want ELFCLASS32, EM_386)" >&2; \
		exit 1; \
	fi
endif

$(LOADER): $(LOADER_SRC) Makefile | validate-build validate-toolchain
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIE -fstack-protector-all -Wall -Wextra \
		-static-pie -DG2M_LIBDIR='"$(LIBDIR)"' \
		-DG2M_MUSL_LOADER='"$(MUSL_LOADER)"' -Wl,--wrap=__libc_start_main \
		$(LDFLAGS) -o $@ $<

$(SHIM): $(SHIM_SRC) $(SHIM_ASM) $(wildcard include/*.h) Makefile | validate-build validate-toolchain
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wall -Wextra -fPIC -shared \
		-Wl,-soname,libglibc2musl.so.1 -Wl,-z,defs \
		-o $@ $(SHIM_SRC) $(SHIM_ASM) $(LDFLAGS) $(SHIM_LDFLAGS)

$(EXTRA_LIBS): $(EXTRA_SHIM_SRCS) $(SHIM) Makefile
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIC -shared $(LDFLAGS) $(SHIM_LDFLAGS) \
		-Wl,-soname,$(notdir $@) -Wl,-z,defs -o $@ \
		$(call shim_source,$(notdir $@)) \
		-Wl,--no-as-needed $(SHIM) -Wl,-rpath,'$$ORIGIN'

$(LIBM): $(LIBM_SRC) $(wildcard include/*.h) Makefile | validate-build validate-toolchain
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wall -Wextra -fPIC -shared \
		-Wl,-soname,libmvec.so.1 -Wl,-z,defs \
		-o $@ $(LIBM_SRC) $(LDFLAGS) $(SHIM_LDFLAGS)

# Release entry points.  `check` runs everything that can run with the
# available fixtures; the explicit check-* targets report missing fixtures
# instead of silently passing.  The test scripts pin x86-64 glibc fixtures
# and interpreter names, so the full matrix is for the default target; with
# TARGET=i386 use all, install, clean and dist (the glibc-linked suites need
# an i386 glibc dev sysroot that does not exist yet).
ifeq ($(G2M_ARCH),x86_64)
check: all check-arch check-native check-clean check-install check-mvec check-shimlibs
	@status=0; \
	BUILD="$(abspath $(BUILD))" CC="$(CC)" CFLAGS="$(CFLAGS)" \
		tests/run.sh || status=$$?; \
	case $$status in \
		0) ;; \
		77) echo "make check: shim tests skipped (glibc test fixture not available)";; \
		*) exit $$status;; \
	esac
else
check: all
	@echo "make check: TARGET=i386: build verified (no i386 glibc test fixture yet)"
endif

check-native: | validate-build validate-toolchain
	@BUILD="$(abspath $(BUILD))" CC="$(CC)" CFLAGS="$(CFLAGS)" tests/native.sh

check-shim: all
	@G2M_REQUIRE_FIXTURE=1 BUILD="$(abspath $(BUILD))" CC="$(CC)" \
		CFLAGS="$(CFLAGS)" tests/run.sh

check-clean:
	@MAKE="$(MAKE)" tests/clean.sh

check-mvec: all
	@status=0; \
	BUILD="$(abspath $(BUILD))" CC="$(CC)" CFLAGS="$(CFLAGS)" \
	G2M_GLIBC_SYSROOT="$(G2M_GLIBC_SYSROOT)" \
		tests/libmvec/run.sh || status=$$?; \
	case $$status in \
		0) ;; \
		77) echo "make check-mvec: skipped (glibc test fixture not available)";; \
		*) exit $$status;; \
	esac

check-shimlibs: all | validate-build
	@mkdir -p '$(BUILD)/tests'
	@: >'$(BUILD)/tests/.g2m-test-output'
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wall -Wextra -o '$(BUILD)/tests/shimlibs' \
		tests/shimlibs.c -Wl,-rpath,'$$ORIGIN/../lib'
	@LD_LIBRARY_PATH='$(BUILD)/lib' '$(BUILD)/tests/shimlibs'

check-install: all
	@BUILD="$(abspath $(BUILD))" CC="$(CC)" MAKE="$(MAKE)" VERSION="$(VERSION)" \
		tests/install.sh

check-runtime:
	@status=0; \
	G2M_GLIBC_CC="$(G2M_GLIBC_CC)" G2M_TEST_RUNTIME="$(G2M_TEST_RUNTIME)" \
	G2M_TEST_HOST_EXEC="$(G2M_TEST_HOST_EXEC)" \
	G2M_CLASSIC_APPIMAGE="$(G2M_CLASSIC_APPIMAGE)" \
	G2M_MODERN_APPIMAGE="$(G2M_MODERN_APPIMAGE)" \
		sh tests/runtime.sh || status=$$?; \
	case $$status in \
		0) ;; \
		77) echo "make check-runtime: skipped (glibc runtime or bwrap unavailable)";; \
		*) exit $$status;; \
	esac

check-userland:
	@status=0; \
	BUILD="$(abspath $(BUILD))" \
	G2M_ROOTFS="$(G2M_ROOTFS)" \
	G2M_APP_LIBS="$(G2M_APP_LIBS)" \
	G2M_GLIBC_RUNTIME="$(G2M_GLIBC_RUNTIME)" \
	G2M_MUSL_LOADER="$(MUSL_LOADER)" \
	G2M_KEEP="$(G2M_KEEP)" \
		sh tests/userland-session.sh || status=$$?; \
	case $$status in \
		0) ;; \
		77) echo "make check-userland: skipped (userland fixtures, bwrap or musl unavailable)";; \
		*) exit $$status;; \
	esac

check-arch:
	@status=0; \
	MAKE="$(MAKE)" CC="$(CC)" sh tests/arch-guards.sh || status=$$?; \
	case $$status in \
		0) ;; \
		77) echo "make check-arch: skipped (no architecture probe could run)";; \
		*) exit $$status;; \
	esac

# Heavy, opt-in suites.  They exit 77 when their fixtures or toolchains are
# unavailable, which these targets report as a skip.
check-shim-appimage:
	@status=0; \
	BUILD="$(abspath $(BUILD))" CC="$(CC)" \
	G2M_GLIBC_SYSROOT="$(G2M_GLIBC_SYSROOT)" \
	G2M_STATIC_APPIMAGE="$(G2M_STATIC_APPIMAGE)" \
	G2M_CLASSIC_APPIMAGE="$(G2M_CLASSIC_APPIMAGE)" \
		sh tests/shim-appimage.sh || status=$$?; \
	case $$status in \
		0) ;; \
		77) echo "make check-shim-appimage: skipped (AppImage fixtures or tools unavailable)";; \
		*) exit $$status;; \
	esac

check-release:
	@status=0; \
	MAKE="$(MAKE)" CC="$(CC)" \
	G2M_GLIBC_SYSROOT="$(G2M_GLIBC_SYSROOT)" \
	G2M_RELEASE_RUNTIME="$(G2M_RELEASE_RUNTIME)" \
	G2M_RELEASE_KEEP="$(G2M_RELEASE_KEEP)" \
		sh tests/release.sh || status=$$?; \
	case $$status in \
		0) ;; \
		77) echo "make check-release: skipped (musl toolchain or glibc fixture unavailable)";; \
		*) exit $$status;; \
	esac

check-sanitize:
	@status=0; \
	BUILD="$(abspath $(BUILD))" CC="$(CC)" MAKE="$(MAKE)" \
	G2M_GLIBC_SYSROOT="$(G2M_GLIBC_SYSROOT)" \
	G2M_SANITIZERS="$(G2M_SANITIZERS)" \
	G2M_SANITIZE_ROOT="$(G2M_SANITIZE_ROOT)" \
		sh tests/sanitize.sh || status=$$?; \
	case $$status in \
		0) ;; \
		77) echo "make check-sanitize: skipped (no sanitizer runtime or test could run)";; \
		*) exit $$status;; \
	esac

# Release source archive.  git archive packages HEAD, not the working tree,
# so a dirty tree would silently omit changes: refuse it.
dist: | validate-build
	@git -C '$(CURDIR)' rev-parse --is-inside-work-tree >/dev/null 2>&1 || { \
		echo 'dist: not a git working tree' >&2; exit 1; }
	@dirty=$$(git -C '$(CURDIR)' status --porcelain --untracked-files=normal); \
	if [ -n "$$dirty" ]; then \
		echo 'dist: refusing to archive a dirty working tree' >&2; \
		printf '%s\n' "$$dirty" | sed -n '1,10p' >&2; \
		echo 'dist: commit or stash the changes first (git archive packages HEAD)' >&2; \
		exit 1; \
	fi
	@mkdir -p '$(BUILD)'
	@set -e; \
		tmp='$(BUILD)/glibc2musl-$(VERSION).tar.gz.tmp'; \
		out='$(BUILD)/glibc2musl-$(VERSION).tar.gz'; \
		trap 'rm -f -- "$$tmp"' EXIT; \
		git -C '$(CURDIR)' archive --format=tar.gz \
			--prefix=glibc2musl-$(VERSION)/ HEAD >"$$tmp"; \
		mv -- "$$tmp" "$$out"; \
		trap - EXIT; \
		echo "created $$out"

install: all
	@case '$(PREFIX)' in /*) ;; \
		*) echo "install: PREFIX must be an absolute path (got '$(PREFIX)')" >&2; exit 1;; \
	esac
	install -d "$(DESTDIR)$(LIBDIR)" "$(DESTDIR)$(PREFIX)/bin" \
		"$(DESTDIR)$(DOCDIR)" "$(DESTDIR)$(PREFIX)/share/man/man1"
	install -m0755 '$(LOADER)' '$(SHIM)' '$(LIBM)' "$(DESTDIR)$(LIBDIR)/"
	@for s in $(EXTRA_SHIMS); do \
		install -m0755 '$(BUILD)/lib/'"$$s" "$(DESTDIR)$(LIBDIR)/"; \
	done
	install -m0755 -t "$(DESTDIR)$(PREFIX)/bin" \
		scripts/glibc2musl-run scripts/glibc2musl-setup scripts/glibc2musl-check
	install -m0644 -t "$(DESTDIR)$(PREFIX)/share/man/man1" \
		docs/glibc2musl-run.1 docs/glibc2musl-setup.1
	install -m0644 -t "$(DESTDIR)$(DOCDIR)" \
		README.md LICENSE COPYING COPYING.LESSER
	@if [ -n '$(THIRD_PARTY_NOTICES)' ]; then \
		for f in $(THIRD_PARTY_NOTICES); do \
			install -m0644 "$$f" "$(DESTDIR)$(DOCDIR)/"; \
		done; \
	fi
	ln -sfn glibc2musl-run "$(DESTDIR)$(PREFIX)/bin/glibc2musl"

# build/ is shared with the runtime launcher: it can contain downloaded
# runtimes, extracted AppImages, and other session data.  validate-build
# rejects aliases of the source tree or of an existing glibc runtime; the
# marker check below keeps test output from being removed blindly.
clean: | validate-build
	@for f in '$(LOADER)' '$(SHIM)' '$(LIBM)'; do rm -f -- "$$f"; done
	@for s in $(EXTRA_SHIMS); do rm -f -- '$(BUILD)/lib/'"$$s"; done
	@for d in '$(BUILD)/tests' '$(BUILD)/tests-native' '$(BUILD)/tests-mvec'; do \
		if [ -f "$$d/.g2m-test-output" ]; then \
			rm -rf -- "$$d"; \
		elif [ -e "$$d" ]; then \
			echo "clean: leaving $$d (not generated by this Makefile)" >&2; \
		fi; \
	done

help:
	@printf '%s\n' \
		'Usage: make [VARIABLE=value] [target]' \
		'' \
		'Targets:' \
		'  all             build the loader and compatibility shims (default)' \
		'  check           build and run arch, native, clean, install, mvec and shim checks' \
		'  check-arch      run architecture guard probes (fast; included in check)' \
		'  check-native    run fixture-free unit tests for the shim sources' \
		'  check-shim      run glibc-linked shim tests (needs G2M_GLIBC_SYSROOT)' \
		'  check-mvec      run glibc-linked libmvec consumption tests (needs G2M_GLIBC_SYSROOT)' \
		'  check-shimlibs  test the companion shims (selinux, utempter, sigsegv)' \
		'  check-runtime   run runtime launcher integration tests (needs bwrap + runtime)' \
		'  check-userland  run a whole-userland session in bwrap (needs G2M_ROOTFS, G2M_APP_LIBS, G2M_GLIBC_RUNTIME)' \
		'  check-shim-appimage  run opt-in shim AppImage fixture tests' \
		'  check-release   verify a clean copy of the working tree as a release candidate' \
		'  check-sanitize  run shim tests under the available sanitizers' \
		'  check-install   stage an install under DESTDIR and verify the payload' \
		'  check-clean     verify clean preserves unrelated files under BUILD' \
		'  dist            create $(BUILD)/glibc2musl-$(VERSION).tar.gz from HEAD (clean tree only)' \
		'  install         install under PREFIX (default /usr); use DESTDIR to stage' \
		'  clean           remove only artifacts generated by this Makefile' \
		'  help            show this help' \
		'' \
		'Variables:' \
		'  TARGET                target architecture: x86_64 (default) or i386' \
		'  CC CFLAGS LDFLAGS BUILD PREFIX LIBDIR DOCDIR DESTDIR MUSL_LOADER' \
		'  G2M_GLIBC_SYSROOT     glibc development sysroot for shim tests' \
		'  G2M_GLIBC_CC          glibc-targeting compiler command for runtime tests' \
		'  G2M_TEST_RUNTIME      glibc runtime directory for runtime tests' \
		'  G2M_CLASSIC_APPIMAGE  classic Type 2 AppImage fixture' \
		'  G2M_MODERN_APPIMAGE   modern Type 2 AppImage fixture' \
		'  G2M_STATIC_APPIMAGE   static-runtime AppImage fixture for check-shim-appimage' \
		'  G2M_SANITIZERS        sanitizers for check-sanitize (default: ubsan address)' \
		'  G2M_SANITIZE_ROOT     build root for check-sanitize (default: BUILD/sanitize)' \
		'  G2M_RELEASE_RUNTIME   runtime for check-release (default: build/default-runtime)' \
		'  G2M_RELEASE_KEEP=1    keep the check-release temporary tree' \
		'  Third-party NOTICE files are installed with the docs when present.'
