# src/pare_firmware_mcp/formats/uimage.py
"""Legacy uImage header (big-endian, 64 bytes), as found at slot 0x100 on the
target's Firmware slot (spike Q1). Both CRCs are recomputable with stdlib.

Layout: seven u32 (magic, hdr_crc, time, data_size, load, entry, data_crc),
four u8 (os, arch, type, comp), then a 32-byte name."""
from __future__ import annotations

import struct, zlib
from dataclasses import dataclass

MAGIC = 0x27051956
HDR_LEN = 64
_HDR = struct.Struct(">7I4B32s")
TYPE_NAMES = {1: "standalone", 2: "kernel", 3: "ramdisk", 4: "multi",
              5: "firmware", 6: "script"}


@dataclass(frozen=True)
class UImageHeader:
    magic: int
    hdr_crc: int
    time: int
    data_size: int
    load: int
    entry: int
    data_crc: int
    os: int
    arch: int
    type_: int
    comp: int
    name: str


def parse(data: bytes, offset: int) -> UImageHeader | None:
    if offset + HDR_LEN > len(data):
        return None
    *fields, raw_name = _HDR.unpack_from(data, offset)
    if fields[0] != MAGIC:
        return None
    name = raw_name.split(b"\x00", 1)[0].decode("utf-8", "replace")
    return UImageHeader(*fields, name=name)


def hdr_crc_ok(data: bytes, offset: int) -> bool:
    if offset + HDR_LEN > len(data):
        return False
    h = bytearray(data[offset:offset + HDR_LEN])
    struct.pack_into(">I", h, 4, 0)               # zero the field, then CRC the 64
    return zlib.crc32(h) == struct.unpack_from(">I", data, offset + 4)[0]


def data_crc_ok(data: bytes, offset: int) -> bool | None:
    h = parse(data, offset)
    if h is None:
        return None
    end = offset + HDR_LEN + h.data_size
    if end > len(data):
        return None                                # truncated: named, not failed
    return zlib.crc32(data[offset + HDR_LEN:end]) == h.data_crc
