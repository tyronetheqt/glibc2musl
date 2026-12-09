# `FILE` layout notes

The current shim uses musl `FILE` objects. [stdio.c](../src/lib/stdio.c)
and [stdio_io.c](../src/lib/stdio_io.c) supply some of glibc's function
names on top of musl. For instance, `_IO_fopen` calls `fopen`.
`_IO_file_init` returns success without constructing an object, and the
`_IO_str_init_*` stubs report `ENOTSUP`. The shim does not supply glibc's
`_IO_2_1_*` objects or libio vtables.

The earlier layout study compared glibc 2.41 with musl 1.2.6 on x86-64.
Some read pointers happen to share offsets. Others don't: glibc's
`_fileno` and musl's next-stream pointer are at the same offset. A
glibc-compiled inline field access goes to that offset without passing
through a function the shim can replace. Matching results from a couple
of `getc_unlocked` calls don't generalize to other operations.

## The old proposal

Keep a glibc-shaped stream for the caller and a separate musl stream to
do the I/O. Every function that accepts or returns a stream would have
to agree on which one it sees and when they sync. That would also cover
functions that implicitly use `stdin`, `stdout` or `stderr`. Passing the
wrong stream to either side can corrupt memory. The shadow design and its
proposed environment flag were never implemented.

For applications that depend on the layout, use real glibc. For the
measured offsets, disassembly and proposed tests, see the
[original notes](https://github.com/tyronetheqt/glibc2musl/blob/d740c5a/docs/FILE-BRIDGE-PLAN.md)
or `git show d740c5a:docs/FILE-BRIDGE-PLAN.md`.
