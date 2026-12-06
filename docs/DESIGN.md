# Design and limits

> **Status (0.1.0):** the runtime launcher is the supported path. The musl
> shim is experimental and covers only the APIs described below.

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
