# src/pare_firmware_mcp/formats/magic.py
"""The magic table the deterministic core claims to read, plus extent checks
for the containers with no module of their own. A magic HIT is a candidate
region, never a fact: the 531507.gz lesson (spike Q1) is that 1f8b bytes can
sit inside a compressed stream. An extent is reported only when the format
itself states it, so coverage never claims bytes nobody parsed."""
from __future__ import annotations

import struct, zlib

MAGICS = {
    "7z": b"7z\xbc\xaf\x27\x1c",
    "gzip": b"\x1f\x8b\x08",
    "pack": b"PACK",
    "uimage": b"\x27\x05\x19\x56",
    "jffs2": b"\x85\x19",            # 0x1985 little-endian
    "squashfs": b"hsqs",             # v4 little-endian
}


def gzip_extent(data: bytes, offset: int) -> int | None | str:
    """Length of the gzip member at offset (the CRC32 trailer is checked by
    zlib), None if it does not decode, or "truncated" if the data ends first."""
    if data[offset:offset + 3] != MAGICS["gzip"]:
        return None
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    buf = data[offset:offset + (1 << 16)]
    fed = offset + len(buf)
    try:
        while True:
            d.decompress(buf, 1 << 20)
            if d.eof:
                return fed - len(d.unused_data) - offset
            buf = d.unconsumed_tail
            if not buf:
                buf = data[fed:fed + (1 << 16)]
                if not buf:
                    return "truncated"
                fed += len(buf)
    except zlib.error:
        return None


def check_gzip(data: bytes, offset: int) -> bool:
    return isinstance(gzip_extent(data, offset), int)


def seven_zip_extent(data: bytes, offset: int) -> int | None:
    """Total archive length from the 32-byte start header, or None when the
    start-header CRC disagrees."""
    h = data[offset:offset + 32]
    if len(h) < 32 or h[:6] != MAGICS["7z"]:
        return None
    if zlib.crc32(h[12:32]) != struct.unpack_from("<I", h, 8)[0]:
        return None
    next_offset, next_size = struct.unpack_from("<QQ", h, 12)
    return 32 + next_offset + next_size


def check_zlib(data: bytes, offset: int) -> bool:
    if offset + 2 > len(data):
        return False
    cmf, flg = data[offset], data[offset + 1]
    if (cmf << 8 | flg) % 31 != 0 or cmf & 0x0F != 0x08:
        return False
    try:
        zlib.decompressobj().decompress(data[offset:offset + (1 << 16)])
    except zlib.error:
        return False
    return True
