# Design and limits

> **Status (0.2.0):** the runtime launcher is the supported path. The native
> musl shim is experimental and covers only the APIs described below.
>
> The sections through "Musl shim" describe 0.1.0 as released. 0.2.0
> additions are recorded at the end of this file.

## Real glibc runtime

`scripts/glibc2musl-run` uses Bubblewrap to mount a Debian-style x86-64 glibc
runtime where the executable and glibc's loader already look for it. Linux
loads the program through its normal `PT_INTERP` path, including subsequent
`execve` calls. Glibc itself handles ELF symbol versions, IFUNC, TLS,
constructor execution, and `dlopen`. `/proc/self/exe` identifies the actual
program. The loader and its matching libraries must come from the same
runtime; remaining dependencies must also be available as glibc builds.

The Type 2 AppImage path asks the embedded runtime to extract its payload
inside the namespace and runs the extracted `AppRun` inside a namespace
with the same runtime mounts. This works with both dynamically linked and
statically linked extractors. Type 1 AppImages are outside this mode.

This mode supports ordinary Linux programs and their dlopened libraries. It
does not translate a glibc plugin for loading directly into an existing
musl process. Applications still need their OS services, device access and
dependencies, and may need a full glibc userland instead of this launcher.

For library resolution, the namespace replaces only the multiarch library
directory (`/usr/lib/x86_64-linux-gnu`) and the ELF interpreter path. The rest
of the filesystem remains the host's. A library missing from the runtime can
therefore be resolved from the host; on a musl host that library is
incompatible with glibc. Every required glibc-built dependency must be added
to the runtime explicitly, and the launcher's missing-library warning is
best-effort only.

For AppImage mode, cleanup is driven by traps in the launcher. A signal sent
only to the wrapper can defer cleanup until the application exits, while
terminal and process-group signals are delivered to the application as well.

## Musl shim

`build/ld-linux-x86-64.so.2` is a static interpreter or explicit launcher.
It forwards launch options to musl and preloads `libglibc2musl.so.1`. Musl
recognizes the standard glibc `libc`, `libm`, `libpthread` and related sonames
and resolves them to itself. It does not enforce glibc's versioned-symbol
ABI. The shim supplies selected extra symbols and aliases on top of musl.

The interpreter re-execs into musl, so `/proc/self/exe` then identifies
musl's loader. Some software uses that path to find bundled resources or
spawn children. Use the runtime launcher for those applications.

The shim reports glibc version 2.36 by default through
`gnu_get_libc_version()`. That is a conservative floor, not the version of the
glibc 2.41 development fixture, and it does not mean glibc 2.36 is fully
implemented. `G2M_GLIBC_VERSION` overrides the reported value at runtime; the
default can also be set at build time.

Secure execution is not supported. When `AT_SECURE` is set, as for a setuid
or file-capability program, the loader exits with status 127 instead of
re-executing into musl. `AT_SECURE` belongs to the loader's exec; the kernel
recomputes it for musl's loader (which is not setuid), so musl would run with
elevated credentials while honouring `LD_PRELOAD`/`LD_LIBRARY_PATH`. The shim
and its loader must not be installed setuid.

Shared-object dependencies must be compatible with the same process ABI.
A matching symbol name does not make incompatible structures such as glibc
`FILE`, POSIX AIO control blocks, or loader internals interchangeable.
Some shim APIs have only partial semantics, including fortified formatted
I/O, symbol-version lookup, alternate loader namespaces, C23 scans, locale
behavior, resolver state, and clock-specific waits. Use the real runtime
for applications that rely on those semantics.

The symbol counts and corpus results in
[RESEARCH-SYMBOLS.md](RESEARCH-SYMBOLS.md) describe the earlier musl/gcompat
baseline. They identify missing names and ABI mismatches; they don't
measure end-to-end app compatibility.

## 0.2.0 additions

These descriptions cover 0.2.0, not the 0.1.0 release scope above. They are
narrow ABI additions; the shim is still experimental. The native shim is
assembled from focused modules under `src/lib` (`fd_compat`, `glibc_extras`,
`gnu_misc2`, `gnu_util`, `float128_math`, `linux_compat`, `locale_compat`,
`regex_compat`) plus `src/libmvec/libmvec.c`; the sections below describe
behavior, not a promise of glibc compatibility.

### Native shim AppImages

Runtime mode delegates AppImage extraction to the embedded runtime inside a
Bubblewrap namespace. Shim mode has no glibc runtime, so
`scripts/glibc2musl-run` performs the extraction itself:

- It recognizes a Type 2 image from the ELF `EI_PAD` magic and validates the
  x86-64 runtime, its ELF section and program headers, and the payload offset.
  Before host `unsquashfs` extraction it also validates the SquashFS
  superblock and payload entry names.
- It extracts into a private temporary directory. When the embedded runtime
  is statically linked and advertises `--appimage-extract`, that runtime
  extracts the payload; otherwise host `unsquashfs` is required. Payload
  names are validated before `unsquashfs` runs so they cannot escape the
  destination.
- It sets `APPIMAGE`, `APPDIR`, `ARGV0` and `OWD`, then executes `AppRun`.
  An `AppRun` that requests GNU's loader is started through the shim;
  scripts, static executables and other interpreters run directly.
- When `AppRun` (or an `AppRun.wrapped` that a shell `AppRun` execs) requests
  GNU's `ld-linux-x86-64.so.2`, it is started through the shim. If Bubblewrap
  is available, the launcher runs it in a namespace with the shim directory
  first on `LD_LIBRARY_PATH`, `libglibc2musl.so.1` preloaded, and musl bound
  over the resolved interpreter path: the kernel then loads the program
  through musl itself, so there is no re-exec, `/proc/self/exe` keeps the
  program's identity, and child execs use the same interpreter. The shim
  directory leads `LD_LIBRARY_PATH`; the caller's entries follow it. Without
  Bubblewrap the launcher warns that child execs may use the system
  interpreter.

This path does not mount the image with FUSE and does not load a glibc
runtime. Bubblewrap is used only for the interpreter/identity binding above
when it is available. It is not a general AppImage compatibility guarantee:
`AppRun` and every library it loads must fit the shim ABI, and Type 1 images
are rejected.

### libmvec companion

`libmvec.so.1` is a real musl-linked shared library, not an empty library-name
shim. Glibc's vector math uses the x86-64 SysV vector ABI: a 128-bit argument
arrives in `xmm0` (a second in `xmm1`) and the result returns in `xmm0`. The
`_ZGVbN4v_*` names select the 128-bit SSE variant with four floats; `N2`
selects two doubles. The companion implements only the unmasked SSE baseline
for `exp`, `log`, `sin`, `cos` and `pow` (ten symbols total), dispatching each
lane to musl's scalar function. AVX/AVX2/AVX-512 variants, masked `vv` forms
and `_finite` entry points are intentionally omitted: a caller that needs one
fails at load time instead of silently getting a wrong result. `make
check-mvec` builds a glibc-linked consumer against the real glibc libmvec and
checks that the musl-linked companion satisfies its versioned imports, that
lane order is correct, and that results match musl's scalar math. It is an ABI
compatibility layer, not glibc's vector math: each lane calls musl's scalar
function and only the ten baseline symbols exist.

### `_Float128` math bridge

`src/lib/float128_math.c` supplies binary128 entry points that glibc ABI
consumers such as `libgfortran.so.5` import. It is an ABI bridge, not a
quad-precision math library. `_Float128` is IEEE binary128 with a 113-bit
significand, while musl's x86-64 `long double` is the x87 80-bit format with a
64-bit significand. Every wrapper converts its argument to long double, calls
the musl long-double routine, and converts the result back (exact, since long
double is a subset of binary128). Delivered accuracy is therefore at most
long-double precision, usually a few ulps at a 64-bit significand, not
correctly rounded binary128. Complex wrappers convert both components.

`jnf128`/`ynf128` are weaker still: musl has no `jnl`/`ynl`, so they use the
double-precision functions. `copysignf128` copies the binary128 sign bit and is
exact. `strfromf128`/`strtof128` go through long double, so at most 21
significant decimal digits are meaningful; decimal input at the top of the
exponent range can round to infinity, and input below 2^-16445 underflows to
zero, where a true binary128 parser would still produce a subnormal. NaN
payloads and signaling state are not preserved. Rounding modes and exceptions
are those of the long-double operations and conversions.

### Linux-specific ABI additions

`src/lib/linux_compat.c` adds Linux interfaces that musl 1.2.6 does not
export. `open_tree`, `move_mount` and `mount_setattr` are syscall wrappers with
glibc's zero-extension of unsigned flags and size arguments. `epoll_pwait2`
passes a 64-bit timespec; on kernels before 5.11 it falls back to
`epoll_pwait` only when the timeout converts exactly to milliseconds, and
otherwise reports `ENOSYS` rather than changing the sleep.

`pthread_attr_setaffinity_np` returns `ENOTSUP` for a non-empty CPU set:
musl's 56-byte `pthread_attr_t` has no CPU-set pointer or size and
`pthread_create` never consults one, so claiming the affinity would be applied
would be false. Clearing the set (NULL/0) is accepted because "no affinity" is
the only state a musl attribute can represent.

The `__atomic_load_16`, `__atomic_store_16`, `__atomic_exchange_16` and
`__atomic_compare_exchange_16` entry points are the
libatomic ABI that GCC emits for 16-byte atomics. They use a striped futex lock
rather than `cmpxchg16b`, so they are lock-based, not lock-free, and remain
consistent for aligned and unaligned objects. The
`__pthread_register_cancel`/`__pthread_unregister_cancel` pair bridges glibc's
cancellation cleanup buffers onto musl's per-thread cleanup list; it allocates
per registration, so it is not async-signal-safe, and it relies on glibc's
x86-64 buffer layout.

### Locale ctype bridge

`src/lib/locale_compat.c` bridges the ctype pointers embedded in glibc's
`locale_t`. A glibc-compiled program treats `locale_t` as
`struct __locale_struct *` and may expand `isdigit_l(c, l)` to
`l->__ctype_b[c]`. Glibc 2.41's structure is 232 bytes on x86-64 with
`__ctype_b` at offset 0x68; musl's is 48 bytes and holds only `cat[LC_ALL]`.
Reading glibc's field from a musl handle walks past the object and
dereferences garbage.

The shim interposes the four locale-object entry points and maintains a
glibc-shaped wrapper for each musl handle, so the embedded ctype, tolower and
toupper pointers are valid. This covers those ctype fields only; glibc's
other locale internals (`__locales[]`, `__names[]`) are not reproduced, and
the wrapper layout is x86-64 glibc-specific.

### Architecture guards

The supported target is pinned at compile time. `src/loader/loader.c` and the
shim headers reject anything that is not Linux, x86-64 and LP64, and
`Makefile`'s `validate-toolchain` additionally rejects glibc, Bionic and
uClibc toolchains. `scripts/glibc2musl-setup` checks `uname -m` and refuses to
fetch the amd64 Debian runtime on another architecture. Architecture-specific
shim sources fail loudly instead of compiling into a wrong-ABI library.
`tests/arch-guards.sh` is the opt-in test for these paths; cross-compiler and
multilib probes skip when the toolchain is absent.

### C23 integer parsing

The `__isoc23_strto*` and `__isoc23_wcsto*` entry points add the C23 `0b`/`0B`
binary prefix for base 0 and base 2. For prefixed input the shim parses the
digits itself and applies glibc's sign, `endptr`, saturation and `errno` rules
instead of delegating to musl's parser, which does not know the prefix. An
invalid base is rejected with `EINVAL`. The `__isoc23_scanf`/`wscanf` family
still forwards to musl and therefore does not gain binary-prefix input.

### POSIX regex bridge

glibc and musl both use a 64-byte `regex_t` on x86-64, but their fields
differ, and glibc's `regmatch_t` holds two 32-bit `int` offsets where musl
uses two 64-bit `long`s. `src/lib/regex_compat.c` interposes `regcomp`,
`regexec`, `regerror` and `regfree` and resolves musl's originals through
`RTLD_NEXT`. The caller's ABI is identified from the ELF object containing
the return address: `dl_iterate_phdr` finds that object, and its in-memory
dynamic section classifies it as glibc only when `DT_NEEDED` names
`libc.so.6`. For a glibc caller the shim keeps a private musl `regex_t`,
stores a validated handle at glibc's field offsets, and copies match offsets
into glibc's `regmatch_t` array; musl callers are forwarded unchanged, and
code from an unknown mapping (for example a JIT) is treated as musl, the
process's native ABI.

`REG_STARTEND` is emulated over NUL-free ranges, with offsets reported
relative to the full string. A range that contains or extends past a NUL is
rejected with `REG_BADPAT` because musl's engine is NUL-terminated. Match
offsets above `INT_MAX` return `REG_ESPACE`. The emulation first matches the
`[0, rm_eo)` prefix so anchors stay correct; if the leftmost match starts
before `rm_so` it retries with one preceding character of context, and if
that context itself matches it falls back to the plain slice with
`REG_NOTBOL`. The GNU `re_*` entry points are supplied by `regex_gnu.c` on
top of the same bridge; `re_match_2`/`re_search_2` concatenate the two
strings and truncate at `stop`, which is conservative at anchors. Only the
x86-64 layouts are supported, guarded by static assertions.

### GNU aliases and descriptor wrappers

The shim also supplies low-level names that musl 1.2.6 does not export:
`rawmemchr`, `rpmatch`, `strerrorname_np`, `__mbrlen`, `__strftime_l`, the
`arc4random` family, `preadv64v2`/`pwritev64v2`, `close_range`, `closefrom`,
and `__sched_cpualloc`/`__sched_cpufree`. `fcntl64` now forwards no-argument,
integer and pointer commands through one full-width argument slot, and the
fortified `__open*_2` entry points abort on a missing mode exactly as glibc
does.

`preadv64v2`/`pwritev64v2` split the 64-bit offset into the kernel's low/high
pair. Without the syscall they refuse nonzero `RWF_*` flags with `ENOTSUP`
rather than faking success. `close_range` is a direct syscall wrapper like
glibc's Linux implementation: all flags go to the kernel, and kernels
without the syscall report `ENOSYS`. No emulation is attempted, because it
could claim descriptors were closed when a lowered soft `RLIMIT_NOFILE` hid
already-open ones. `closefrom` uses `close_range`; if that fails it snapshots
`/proc/self/fd`, closes the collected descriptors, and aborts with a
diagnostic if it cannot guarantee that every descriptor was closed.

### Verified runs

On Gentoo x86-64 with musl 1.2.6:

- Real-ESRGAN ran through the native shim on an Intel Iris Xe GPU and
  upscaled a 32x32 image to 64x64, using the host's musl `libgomp` and Vulkan
  stack plus this tree's `libmvec`.
- Debian Bash 5.2.37 ran basic UTF-8 string operations and `SRANDOM` with musl
  `libtinfo`, and `[[ ... =~ ... ]]` matching with `BASH_REMATCH` and
  `nocasematch` works through the regex bridge. Bash is not fully compatible
  through the shim.
- Limusic 1.5.0 (Type 2 AppImage) opened its window through the native
  interpreter and shim on the Bubblewrap identity path. It segfaulted on
  shutdown/SIGTERM, and its bundled `libgomp` uses initial-exec TLS that can
  exceed the static TLS surplus available to a dynamically loaded library.

These are individual observations, not a compatibility claim.

In the plain shim path, `/proc/self/exe` remains the loader's known identity
limit because the loader re-execs into musl. For glibc AppRun payloads, the
AppImage path with Bubblewrap binds musl over the interpreter instead, so the
kernel loads the program directly and identity is preserved for it and its
child execs. Other identity paths are under research; no general fix is
claimed here.
