# src/pare_firmware_mcp/formats/squashfs.py
"""Squashfs v4 superblock: present / truncated / absent, as three answers.

Spec §8: "a truncated superblock is reported as truncated, not absent". The
96-byte little-endian v4 superblock: magic `hsqs`, u16 compression id at 20,
u16 major version at 28, u64 bytes_used at 40."""
from __future__ import annotations

import struct
from dataclasses import dataclass

MAGIC = b"hsqs"
SB_SIZE = 96
COMPRESSION = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}


@dataclass(frozen=True)
class Superblock:
    inode_count: int
    block_size: int
    compression: str
    modification_time: int
    bytes_used: int


def parse(data: bytes, offset: int = 0) -> tuple[str, Superblock | None]:
    if data[offset:offset + 4] != MAGIC:
        return "absent", None
    if offset + SB_SIZE > len(data):
        return "truncated", None
    inode_count, mtime, block_size = struct.unpack_from("<III", data, offset + 4)
    comp_id, = struct.unpack_from("<H", data, offset + 20)
    major, = struct.unpack_from("<H", data, offset + 28)
    bytes_used, = struct.unpack_from("<Q", data, offset + 40)
    if major != 4:
        return "absent", None                      # `hsqs` bytes, not a v4 superblock
    if bytes_used < SB_SIZE or offset + bytes_used > len(data):
        return "truncated", None                   # filesystem runs past the image end
    return "present", Superblock(
        inode_count=inode_count, block_size=block_size,
        compression=COMPRESSION.get(comp_id, f"unknown-{comp_id}"),
        modification_time=mtime, bytes_used=bytes_used)
