"""Remove oversized local debug names from a linked ARM ELF for SDK 0.3.0.

The SDK's exception descriptor reader also processes non-exported names,
with a 512-byte limit. Two libc++ template names in the bundled Abseil
archive exceed that limit. Only clear their local .symtab name indices.
Keep addresses, binding, relocations, exports and every loadable byte intact.
"""
from pathlib import Path
import struct
import sys


def trim(path):
    data = bytearray(path.read_bytes())
    if data[:6] != b"\x7fELF\x01\x01" or struct.unpack_from("<H", data, 18)[0] != 40:
        raise ValueError("Expected little-endian ARM ELF32")
    table = struct.unpack_from("<I", data, 32)[0]
    stride, count = struct.unpack_from("<HH", data, 46)
    sections = [struct.unpack_from("<10I", data, table + n*stride) for n in range(count)]
    for _, kind, flags, _, offset, size, link, _, _, entry in sections:
        if kind != 2 or flags != 0 or entry != 16:  # static, non-allocated SHT_SYMTAB
            continue
        strings = sections[link][4]
        for pos in range(offset, offset+size, entry):
            name = strings + struct.unpack_from("<I", data, pos)[0]
            if data[pos+12:pos+14] != bytes([2, 2]):  # local hidden function
                continue
            if data.find(0, name) - name > 512 and data.startswith(b"_ZNSt9__symbian", name):
                struct.pack_into("<I", data, pos, 0)
    path.write_bytes(data)


if __name__ == "__main__":
    trim(Path(sys.argv[1]))
