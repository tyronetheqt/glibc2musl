# Symbol counts from the old gcompat comparison

On December 5, 2026, the comparison used glibc 2.41 from Debian trixie,
musl 1.2.6 and gcompat 1.1.0, all on x86-64. It counted dynamic symbol names
after stripping versions. This predates much of this shim.

The report counted 2,859 names in glibc's `libc.so.6` and 33 in its
loader. Of those, 1,377 libc names and 30 loader names didn't appear in
the combined musl and gcompat export lists. In a separate pass over
125 Debian binaries, 52 of 680 distinct `GLIBC_*` import names were missing
from the combined list. Large-file aliases and C23 functions accounted
for much of the observed gap.

These are name counts for that input set. They don't account for object
layouts, semantics, symbol versions or libraries loaded later. They don't
rank this shim against gcompat or estimate how many programs will run.

## Running a new check

`nm -D --defined-only` and `readelf --dyn-syms -W` show exports and imports.
`readelf -V` shows the version tables. The [original
report](https://github.com/tyronetheqt/glibc2musl/blob/d740c5a/docs/RESEARCH-SYMBOLS.md)
has the package versions, commands and full gap lists. It is also
available as `git show d740c5a:docs/RESEARCH-SYMBOLS.md`. Its `vendor/`
inputs aren't included in a source release.

To see missing libraries and symbols with this shim, build it first and
run the [corpus scanner](../scripts/shim-gap-scan) on local fixtures:

```sh
scripts/shim-gap-scan --corpus /path/to/corpus --executables-only
```

The scanner uses the shim loader's `--list` mode and aggregates the
diagnostics. Use `--help` for library search and output options. This checks
what gets loaded and resolved for the listing; it doesn't run the app's
normal code paths.
