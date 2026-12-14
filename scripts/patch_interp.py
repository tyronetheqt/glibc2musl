#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-or-later
"""Write an ELF64 executable with a replacement PT_INTERP.

Usage: patch_interp.py INPUT OUTPUT NEW_INTERP

INPUT and OUTPUT may be the same file. The new interpreter path must not
be longer than the existing one; the remaining bytes are NUL padded.
"""
import struct
import sys


def fail(message):
    sys.exit(f"patch_interp: {message}")


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    inp, outp, new = sys.argv[1], sys.argv[2], sys.argv[3]
    try:
        with open(inp, "rb") as fh:
            data = bytearray(fh.read())
    except OSError as exc:
        fail(f"cannot read {inp}: {exc}")
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        fail("not a little-endian ELF64 file")
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    if e_phentsize < 56:
        fail(f"invalid program header size: {e_phentsize}")
    if e_phoff > len(data) or e_phnum > (len(data) - e_phoff) // e_phentsize:
        fail("program header table is outside the file")
    encoded = new.encode()
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", data, off)[0]
        if p_type != 3:  # PT_INTERP
            continue
        p_offset = struct.unpack_from("<Q", data, off + 8)[0]
        p_filesz = struct.unpack_from("<Q", data, off + 32)[0]
        if p_offset > len(data) or p_filesz > len(data) - p_offset:
            fail("PT_INTERP is outside the file")
        old = bytes(data[p_offset:p_offset + p_filesz]).rstrip(b"\0")
        if len(encoded) > len(old):
            fail(f"new interpreter {new!r} longer than {old!r} ({len(old)} bytes)")
        data[p_offset:p_offset + p_filesz] = encoded.ljust(p_filesz, b"\0")
        try:
            with open(outp, "wb") as fh:
                fh.write(data)
        except OSError as exc:
            fail(f"cannot write {outp}: {exc}")
        print(f"{outp}: {old.decode(errors='replace')} -> {new}")
        return
    fail("no PT_INTERP")


if __name__ == "__main__":
    main()
