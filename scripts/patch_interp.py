#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-or-later
"""Patch PT_INTERP of an ELF64 executable in place.

Usage: patch_interp.py INPUT OUTPUT NEW_INTERP

The new interpreter path must not be longer than the existing one; the
remainder is NUL padded, exactly like patchelf does it.
"""
import struct
import sys


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    inp, outp, new = sys.argv[1], sys.argv[2], sys.argv[3]
    data = bytearray(open(inp, "rb").read())
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        sys.exit("not a little-endian ELF64 file")
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", data, off)[0]
        if p_type == 3:  # PT_INTERP
            p_offset = struct.unpack_from("<Q", data, off + 8)[0]
            p_filesz = struct.unpack_from("<Q", data, off + 32)[0]
            old = bytes(data[p_offset:p_offset + p_filesz]).rstrip(b"\0")
            if len(new.encode()) > len(old):
                sys.exit(f"new interpreter {new!r} longer than {old!r} ({len(old)} bytes)")
            data[p_offset:p_offset + p_filesz] = new.encode().ljust(p_filesz, b"\0")
            open(outp, "wb").write(data)
            print(f"{outp}: {old.decode()} -> {new}")
            return
    sys.exit("no PT_INTERP")


if __name__ == "__main__":
    main()
