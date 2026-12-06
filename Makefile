# glibc2musl
#
# Builds:
#   build/ld-linux-x86-64.so.2   loader stub (static)
#   build/lib/libglibc2musl.so.1 compatibility shim (preloaded)
#   build/lib/lib*.so.*         extra library-name shims

VERSION := 0.1.0

PREFIX  ?= /usr
LIBDIR  ?= $(PREFIX)/lib/glibc2musl
DOCDIR  ?= $(PREFIX)/share/doc/glibc2musl-$(VERSION)
BUILD   ?= build
CC      ?= cc
CFLAGS  ?= -O2 -g
CPPFLAGS += -Iinclude
LDFLAGS ?=

# Discover musl's loader name from ldd when possible.
MUSL_LOADER ?= /lib/ld-musl-x86_64.so.1

LOADER_SRC := src/loader/loader.c
LOADER     := $(BUILD)/ld-linux-x86-64.so.2

SHIM_SRC   := $(wildcard src/lib/*.c)
SHIM_ASM   := $(wildcard src/lib/*.S)
SHIM       := $(BUILD)/lib/libglibc2musl.so.1

# Extra shims: glibc library names musl does not treat as itself.
# The resolver API subset is implemented in the shim. Other library
# dependencies must be supplied by the user or handled by the glibc runtime.
EXTRA_SHIMS := libresolv.so.2
EXTRA_LIBS  := $(addprefix $(BUILD)/lib/,$(EXTRA_SHIMS))

# libmvec companion: a real musl-linked library implementing the baseline
# SSE vector math ABI, not an empty library-name shim.
LIBM_SRC := src/libmvec/libmvec.c
LIBM     := $(BUILD)/lib/libmvec.so.1

# Installed with the docs when the licensing agent supplies one of these.
THIRD_PARTY_NOTICES := $(wildcard NOTICE NOTICE.md NOTICE.txt \
	THIRD_PARTY_NOTICES THIRD_PARTY_NOTICES.md THIRD_PARTY_NOTICES.txt)

.PHONY: all clean check check-native check-shim check-runtime check-install \
	check-clean check-mvec install help validate-build validate-toolchain

all: $(LOADER) $(SHIM) $(EXTRA_LIBS) $(LIBM)

# BUILD must not alias the source tree, a source directory, a glibc runtime,
# or an ancestor of the checkout.  The helper resolves symlinks and "..".
validate-build:
	@scripts/validate-build-dir.sh '$(CURDIR)' '$(BUILD)'

validate-toolchain:
	@printf '%s\n' '#include <features.h>' \
		'#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__) || defined(__GLIBC__) || defined(__BIONIC__) || defined(__UCLIBC__)' \
		'#error Use an x86-64 musl toolchain (on Gentoo: distrobox-host-exec make).' \
		'#endif' | $(CC) $(CPPFLAGS) $(CFLAGS) -E -x c - >/dev/null

$(LOADER): $(LOADER_SRC) Makefile | validate-build validate-toolchain
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wall -Wextra -static-pie -DG2M_LIBDIR='"$(LIBDIR)"' \
		-DG2M_MUSL_LOADER='"$(MUSL_LOADER)"' $(LDFLAGS) -o $@ $<

$(SHIM): $(SHIM_SRC) $(SHIM_ASM) $(wildcard include/*.h) Makefile | validate-build validate-toolchain
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wall -Wextra -fPIC -shared \
		-Wl,-soname,libglibc2musl.so.1 -Wl,-z,defs \
		-o $@ $(SHIM_SRC) $(SHIM_ASM) $(LDFLAGS)

$(EXTRA_LIBS): src/shims/empty.c $(SHIM) Makefile
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIC -shared $(LDFLAGS) \
		-Wl,-soname,$(notdir $@) -o $@ $< \
		-Wl,--no-as-needed $(SHIM) -Wl,-rpath,'$$ORIGIN'

$(LIBM): $(LIBM_SRC) $(wildcard include/*.h) Makefile | validate-build validate-toolchain
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wall -Wextra -fPIC -shared \
		-Wl,-soname,libmvec.so.1 -Wl,-z,defs \
		-o $@ $(LIBM_SRC) $(LDFLAGS)

# Release entry points.  `check` runs everything that can run with the
# available fixtures; the explicit check-* targets report missing fixtures
# instead of silently passing.
check: all check-native check-clean check-install check-mvec
	@status=0; \
	BUILD="$(abspath $(BUILD))" CC="$(CC)" CFLAGS="$(CFLAGS)" \
		tests/run.sh || status=$$?; \
	case $$status in \
		0) ;; \
		77) echo "make check: shim tests skipped (glibc test fixture not available)";; \
		*) exit $$status;; \
	esac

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

check-install: all
	@BUILD="$(abspath $(BUILD))" CC="$(CC)" MAKE="$(MAKE)" tests/install.sh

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

install: all
	@case '$(PREFIX)' in /*) ;; \
		*) echo "install: PREFIX must be an absolute path (got '$(PREFIX)')" >&2; exit 1;; \
	esac
	install -d "$(DESTDIR)$(LIBDIR)" "$(DESTDIR)$(PREFIX)/bin" \
		"$(DESTDIR)$(DOCDIR)"
	install -m0755 '$(LOADER)' '$(SHIM)' '$(LIBM)' "$(DESTDIR)$(LIBDIR)/"
	@for s in $(EXTRA_SHIMS); do \
		install -m0755 '$(BUILD)/lib/'"$$s" "$(DESTDIR)$(LIBDIR)/"; \
	done
	install -m0755 -t "$(DESTDIR)$(PREFIX)/bin" \
		scripts/glibc2musl-run scripts/glibc2musl-setup
	install -m0644 -t "$(DESTDIR)$(DOCDIR)" \
		README.md LICENSE docs/DESIGN.md docs/RESEARCH-SYMBOLS.md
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
		'  check           build and run native, clean, install and shim checks' \
		'  check-native    run fixture-free unit tests for the shim sources' \
		'  check-shim      run glibc-linked shim tests (needs G2M_GLIBC_SYSROOT)' \
		'  check-mvec      run glibc-linked libmvec consumption tests (needs G2M_GLIBC_SYSROOT)' \
		'  check-runtime   run runtime launcher integration tests (needs bwrap + runtime)' \
		'  check-install   stage an install under DESTDIR and verify the payload' \
		'  check-clean     verify clean preserves unrelated files under BUILD' \
		'  install         install under PREFIX (default /usr); use DESTDIR to stage' \
		'  clean           remove only artifacts generated by this Makefile' \
		'  help            show this help' \
		'' \
		'Variables:' \
		'  CC CFLAGS LDFLAGS BUILD PREFIX LIBDIR DOCDIR DESTDIR MUSL_LOADER' \
		'  G2M_GLIBC_SYSROOT  glibc development sysroot for shim tests' \
		'  G2M_GLIBC_CC       glibc-targeting compiler command for runtime tests' \
		'  G2M_TEST_RUNTIME   glibc runtime directory for runtime tests' \
		'  Third-party NOTICE files are installed with the docs when present.'
