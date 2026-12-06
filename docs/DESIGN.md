# Design and limits

> **Status (0.1.0):** the runtime launcher is the supported path. The musl
> shim is experimental and covers only the APIs described below.
>
> The 0.1.0 sections are kept as released. Development after the tag is
> recorded at the end of this file.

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

## Development after 0.1.0

These descriptions cover the working tree after the 0.1.0 tag, not the
release scope above. They are narrow ABI additions; the shim is still
experimental.

### Native shim AppImages

Runtime mode delegates AppImage extraction to the embedded runtime inside a
Bubblewrap namespace. Shim mode has neither Bubblewrap nor a glibc runtime,
so `scripts/glibc2musl-run` performs the extraction itself:

- It recognizes a Type 2 image from the ELF `EI_PAD` magic and validates the
  x86-64 runtime, its ELF section and program headers, the payload offset and
  the SquashFS superblock.
- It extracts into a private temporary directory. When the embedded runtime
  is statically linked and advertises `--appimage-extract`, that runtime
  extracts the payload; otherwise host `unsquashfs` is required. Payload
  names are validated before `unsquashfs` runs so they cannot escape the
  destination.
- It sets `APPIMAGE`, `APPDIR`, `ARGV0` and `OWD`, then executes `AppRun`.
  A dynamically linked `AppRun` is started through the shim; scripts and
  static executables run directly.

This path does not mount the image with FUSE, does not enter a Bubblewrap
namespace, and does not load a glibc runtime. It is not a general AppImage
compatibility guarantee: `AppRun` and every library it loads must fit the
shim ABI, and Type 1 images are rejected.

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
lane order is correct, and that results match musl's scalar math.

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
`REG_NOTBOL`. GNU `re_*` entry points are not supplied, and only the x86-64
layouts are supported, guarded by static assertions.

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

`/proc/self/exe` remains the loader's known identity limit because the loader
re-execs into musl. Future identity paths are under research; no fix is
claimed here.
