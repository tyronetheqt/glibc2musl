# IRELATIVE loader experiment

This directory is a test of one relocation on musl 1.2.6. The patch is
outside the project build and install. The launcher and shim don't use it.

`R_X86_64_IRELATIVE` tells the loader to call a resolver at a
load-relative address and store its result. Stock musl 1.2.6 rejects the
relocation. [irelative.patch](irelative.patch) adds one case to the
x86-64 relocation pass. It calls the resolver there, without glibc's
resolver ordering or general handling of `STT_GNU_IFUNC` symbols.

## Run the experiment

Use an x86-64 musl toolchain, `make`, `patch` and `readelf`. Put the musl
1.2.6 source in `vendor/musl-1.2.6` or set `MUSL_SRC` to its location.

```sh
src/loader/irelative/test-irelative.sh
```

The [test](test-irelative.sh) builds stock and patched musl in separate
directories under `build/irelative/` by default. It patches a scratch
copy and installs each build into that work tree. It then builds a small
shared library and consumer. In the recorded run, the stock loader
exited 127 on the test DSO and the patched loader returned 42 through both
tested relocations. The test only covers this local resolver and x86-64
RELA. Real resolvers can depend on initialized TLS or already relocated
dependencies, which this patch doesn't arrange.

The [original experiment notes](https://github.com/tyronetheqt/glibc2musl/blob/d740c5a/src/loader/irelative/README.md)
have the relocation trace and recorded output.
