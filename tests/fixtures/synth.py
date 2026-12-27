"""The §8 unit corpus: a synthetic image containing exactly the structures the
core claims to parse: 0xFF erase runs, genuine JFFS2 node headers
(one CRC-broken), a squashfs superblock (full AND truncated), 7z/gzip/LZMA
members, a uImage with a DELIBERATELY WRONG CRC and a sound one. Built by the
test, never committed as a blob."""
from __future__ import annotations

import lzma, struct, zlib

from pare_firmware_mcp.formats import jffs2

LAYOUT_LOG_TEXT = """\
[08:41:42.671] [    1.404000] Creating 4 MTD partitions on "raspi":
[08:41:42.671] [    1.408000] 0x000000000000-0x000002000000 : "ALL"
[08:41:42.687] [    1.416000] 0x000000000000-0x000000030000 : "Bootloader"
[08:41:42.687] [    1.424000] 0x000000030000-0x000000040000 : "Config"
[08:41:42.703] [    1.428000] 0x000000040000-0x000000050000 : "Factory"
"""

KERNEL_TEXT = b"Linux version 3.10.14 (root@ubuntu) #1 SMP\n"
LZMA_PAYLOAD = (b"payload- BusyBox v1.24.1 " * 273) + b"tail"


def _uimage(name: str, payload: bytes, *, wrong_crc: bool) -> bytes:
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    if wrong_crc:
        dcrc ^= 0xDEAD
    hdr = struct.pack(">7I4B32s", 0x27051956, 0, 0, len(payload), 0x80000000,
                      0x802ECB00, dcrc, 5, 5, 2, 3, name.encode())
    hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
    return hdr[:4] + struct.pack(">I", hcrc) + hdr[8:] + payload


def jffs2_node(nodetype: int, totlen: int, *, break_crc=False) -> bytes:
    crc = jffs2.crc32(struct.pack("<HHI", jffs2.MAGIC, nodetype, totlen))
    if break_crc:
        crc ^= 0xBEEF
    return struct.pack("<HHII", jffs2.MAGIC, nodetype, totlen, crc) + b"\x00" * (totlen - 12)


def _7z_empty() -> bytes:
    start = b"\x00" * 20                             # next header: offset 0, size 0, crc 0
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start


def _lzma_alone(payload: bytes) -> bytes:
    c = bytearray(lzma.compress(payload, format=lzma.FORMAT_ALONE,
                                filters=[{"id": lzma.FILTER_LZMA1, "preset": 9,
                                          "dict_size": 1 << 25}]))
    struct.pack_into("<Q", c, 5, len(payload))      # vendor form (spike Q1)
    return bytes(c)


def build_image() -> bytes:
    import gzip
    parts: list[bytes] = []
    parts.append(b"\xff" * 0x10000)                              # erase run
    sound = _uimage("Kernel A", KERNEL_TEXT + b"\x11" * (4096 - len(KERNEL_TEXT)), wrong_crc=False)
    parts.append(sound)
    parts.append(_uimage("Kernel Bad", b"\x22" * 4096, wrong_crc=True))
    parts.append(b"\xff" * 0x10000)                              # erase run
    parts.append(_lzma_alone(LZMA_PAYLOAD))
    parts.append(gzip.compress(b"hello " * 4096))
    parts.append(_7z_empty())
    parts.append(squashfs_block())                               # full superblock
    parts.append(squashfs_block(bytes_used=1 << 30))             # runs past the image end
    parts.append(jffs2_node(jffs2.TYPE_CLEANMARKER, 12))
    parts.append(jffs2_node(jffs2.TYPE_DIRENT, 40))
    parts.append(jffs2_node(jffs2.TYPE_INODE, 68))
    parts.append(b"gap!")
    parts.append(jffs2_node(jffs2.TYPE_DIRENT, 40, break_crc=True))
    parts.append(b"gap gap gap" * 64)                            # unexplained bytes
    parts.append(b"\x1f\x8b\x08\x99" + b"\x00" * 32)            # gzip FALSE POSITIVE
    return b"".join(parts)


def squashfs_block(bytes_used: int = 96) -> bytes:
    sb = bytearray(96)
    sb[0:4] = b"hsqs"
    struct.pack_into("<III", sb, 4, 37, 0x65000000, 131072)   # inodes, mtime, block size
    struct.pack_into("<HH", sb, 20, 1, 17)                    # gzip, block_log
    struct.pack_into("<HH", sb, 28, 4, 0)                     # version 4.0
    struct.pack_into("<Q", sb, 40, bytes_used)
    return bytes(sb)


def dirent(name: str, ino: int, version: int, *, pino: int = 1, dtype: int = 8) -> bytes:
    raw = name.encode()
    head = struct.pack("<HHI", jffs2.MAGIC, jffs2.TYPE_DIRENT, 40 + len(raw))
    head += struct.pack("<I", jffs2.crc32(head))
    head += struct.pack("<IIIIBB2x", pino, version, ino, 0, len(raw), dtype)
    n = head + struct.pack("<II", jffs2.crc32(head), jffs2.crc32(raw)) + raw
    return n + b"\xff" * (-len(n) % 4)


def inode(ino: int, version: int, data: bytes, *, offset: int = 0,
          isize: int | None = None, compr: int = 0) -> bytes:
    raw = zlib.compress(data) if compr == jffs2.COMPR_ZLIB else data
    head = struct.pack("<HHI", jffs2.MAGIC, jffs2.TYPE_INODE, 68 + len(raw))
    head += struct.pack("<I", jffs2.crc32(head))
    head += struct.pack("<IIIHHIIIIIII", ino, version, 0o100644, 0, 0,
                        offset + len(data) if isize is None else isize,
                        0, 0, 0, offset, len(raw), len(data))
    head += struct.pack("<BBH", compr, compr, 0)
    n = head + struct.pack("<II", jffs2.crc32(raw), jffs2.crc32(head)) + raw
    return n + b"\xff" * (-len(n) % 4)


def jffs2_fs() -> bytes:
    return b"".join([
        jffs2_node(jffs2.TYPE_CLEANMARKER, 12),
        dirent("plain.cfg", 2, 1), inode(2, 1, b"AAA\n"),
        dirent("zlib.cfg", 3, 2), inode(3, 1, b"BBB " * 100, compr=jffs2.COMPR_ZLIB),
        dirent("rewritten.cfg", 4, 3), inode(4, 1, b"old contents"),
        inode(4, 2, b"new", isize=3),                       # later version truncates
        dirent("etc", 5, 4, dtype=4), dirent("in.cfg", 6, 1, pino=5), inode(6, 1, b"nested"),
        dirent("deleted.cfg", 7, 5), inode(7, 1, b"gone"), dirent("deleted.cfg", 0, 6),
        dirent("ghost.cfg", 8, 7),                          # no inode 8 anywhere
    ])


def cpio_newc(entries: list[tuple[str, int, bytes]], *, trailer: bool = True) -> bytes:
    """entries are (name, mode, data). An inode of its own for each."""
    out = b""
    for i, (name, mode, data) in enumerate(entries + ([("TRAILER!!!", 0, b"")] if trailer else [])):
        raw = name.encode() + b"\0"
        fields = (i + 1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw), 0)
        head = b"070701" + b"".join(b"%08X" % v for v in fields) + raw
        out += head + bytes(-len(head) % 4) + data + bytes(-len(data) % 4)
    return out


def lzop(data: bytes, block: int = 4096) -> bytes:
    """An lzop stream with adler32 checksums, as lzop itself writes by default."""
    head = struct.pack(">HHHBBIIIIB", 0x1030, 0x2080, 0x0940, 1, 5, 0x3, 0, 0, 0, 0)
    out = b"\x89LZO\x00\r\n\x1a\n" + head + struct.pack(">I", zlib.adler32(head))
    for i in range(0, len(data), block):
        raw = data[i:i + block]
        out += struct.pack(">III", len(raw), len(raw), zlib.adler32(raw)) + raw
    return out + bytes(4)


ROOTFS = [("dev", 0o040755, b""), ("dev/console", 0o020600, b""),
          ("bin", 0o040755, b""), ("bin/busybox", 0o100755, b"\x7fELF made up" * 40),
          ("etc", 0o040755, b""), ("etc/inittab", 0o100644, b"::sysinit:/etc/start\n"),
          ("etc/start", 0o100755, b"#!/bin/sh\necho made up\n"),
          ("init", 0o120777, b"bin/busybox")]


def kernel_with(archive: bytes) -> bytes:
    """An LZMA-packed kernel with the archive inside. The strings are those of a
    real kernel's own unpacker, which are signatures with no archive behind them."""
    noise = b"no cpio magic\x00070701\x00\x00\x89LZO\x00\r\n\x1a\n\x00\x1f\x8b\x08\x00"
    return _lzma_alone(KERNEL_TEXT + noise + bytes(500) + archive + bytes(300))
