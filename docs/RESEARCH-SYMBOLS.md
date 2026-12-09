# Checking symbols and libraries

Build the shim with `make`. To inspect one program, run the
[dependency checker](../scripts/glibc2musl-check) from the checkout:

```sh
scripts/glibc2musl-check ./program
```

It uses the stub's `--list` mode to check library resolution and flag
some ABI mismatches. It returns 0 for OK, 1 for RISK and 2 for FAIL.
For a directory of binaries, the [corpus scanner](../scripts/shim-gap-scan)
groups missing libraries and symbols:

```sh
scripts/shim-gap-scan --corpus /path/to/corpus --executables-only
```

Use `readelf --dyn-syms -W` and `readelf -V` to inspect a binary's
imports and version requirements. A name resolving under musl doesn't
show that the version, layout or behavior matches glibc. A listing also
can't predict which libraries the program will open later.
