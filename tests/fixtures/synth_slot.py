"""A small firmware slot in the target's form: PACK header, uImage header, an
LZMA-packed kernel holding a packed root filesystem, 0xFF to the end. Every
value is made up."""
from __future__ import annotations

import struct

from pare_firmware_mcp.formats import lzop
from tests.fixtures import synth


def packed_rootfs(entries=synth.ROOTFS) -> bytes:
    blob = synth.cpio_newc(entries)
    return lzop.pack(blob, synth.lzop(blob))


def build(entries=synth.ROOTFS, size: int = 0x20000, archive: bytes | None = None) -> bytes:
    if archive is None:
        archive = packed_rootfs(entries)
    payload = synth.KERNEL_TEXT + bytes(500) + archive
    payload += bytes(-len(payload) % 4) + struct.pack("<I", len(archive)) + b"\x27" * 300
    image = synth._uimage("Made Up Kernel", synth._lzma_alone(payload), wrong_crc=False)
    header = bytearray(0x100)
    struct.pack_into("<4sIII16s8s", header, 0, b"PACK", len(image), 0x11223344, 7,
                     bytes(range(16)), b"Firmware")
    header[0xFC:] = b"\xa1\xa2\xa3\xa4"
    return bytes(header + image).ljust(size, b"\xff")
