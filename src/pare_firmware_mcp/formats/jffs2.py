# src/pare_firmware_mcp/formats/jffs2.py
"""JFFS2 node walk (little-endian), per Linux include/uapi/linux/jffs2.h.

Common header, 12 bytes: magic u16 (0x1985) | nodetype u16 | totlen u32 |
hdr_crc u32. Nodes start on 4-byte boundaries. hdr_crc covers the first 8
bytes with the ACCURATE bit of nodetype set: on NOR flash the kernel marks a
node obsolete by clearing that bit in place and leaves the CRC alone.

The CRC is the kernel's crc32(0, ...), which has no pre- or post-inversion,
so it is not zlib.crc32 of the same bytes.

A CRC-disagreeing node of a known type is kept, flagged, and named in the
map's evidence (spec §8 counter-test), never dropped."""
from __future__ import annotations

import math, re, struct, zlib
from dataclasses import dataclass

MAGIC = 0x1985
MAGIC_BYTES = b"\x85\x19"
ACCURATE = 0x2000
TYPE_DIRENT = 0xE001
TYPE_INODE = 0xE002
TYPE_CLEANMARKER = 0x2003
KNOWN_TYPES = {TYPE_DIRENT, TYPE_INODE, TYPE_CLEANMARKER,
               0x2004, 0x2006, 0xE008, 0xE009}     # padding, summary, xattr, xref
_NOT_FF = re.compile(rb"[^\xff]")


@dataclass(frozen=True)
class Node:
    offset: int
    nodetype: int          # with the ACCURATE bit restored
    totlen: int
    hdr_crc_ok: bool
    obsolete: bool


def crc32(data: bytes) -> int:
    return zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF


def parse_node(data: bytes, off: int, end: int) -> Node | None:
    if off + 12 > end:
        return None
    magic, raw_type, totlen, crc = struct.unpack_from("<HHII", data, off)
    nodetype = raw_type | ACCURATE
    if magic != MAGIC or nodetype not in KNOWN_TYPES:
        return None
    if totlen < 12 or off + totlen > end:
        return None
    ok = crc32(struct.pack("<HHI", magic, nodetype, totlen)) == crc
    return Node(offset=off, nodetype=nodetype, totlen=totlen, hdr_crc_ok=ok,
                obsolete=not raw_type & ACCURATE)


def walk_nodes(data: bytes, start: int, end: int) -> list[Node]:
    """Nodes from start. Erased 0xFF gaps between nodes are skipped; anything
    else that is not a node ends the walk."""
    out: list[Node] = []
    off = start
    while (node := parse_node(data, off, end)) is not None:
        out.append(node)
        off += (node.totlen + 3) & ~3
        m = _NOT_FF.search(data, off, end)
        if m is None:
            break
        off = m.start()
        if (off - start) % 4:
            break
    return out


def erase_size_evidence(nodes: list[Node]) -> int | None:
    offs = [n.offset for n in nodes if n.nodetype == TYPE_CLEANMARKER]
    if len(offs) < 2:
        return None
    g = math.gcd(*(b - a for a, b in zip(offs, offs[1:])))
    return g if g >= 0x1000 and g & (g - 1) == 0 else None


def extent(data: bytes, nodes: list[Node], end: int) -> int:
    """Bytes from the first node to the end of the filesystem: the last node,
    rounded up to an erase block when cleanmarkers state the block size and
    the remainder of the block is erased."""
    start = nodes[0].offset
    stop = min(end, nodes[-1].offset + ((nodes[-1].totlen + 3) & ~3))
    erase = erase_size_evidence(nodes)
    if erase:
        block_end = start + -(-(stop - start) // erase) * erase
        if block_end <= end and _NOT_FF.search(data, stop, block_end) is None:
            stop = block_end
    return stop - start
