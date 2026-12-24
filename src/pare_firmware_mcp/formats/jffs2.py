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


def scan_nodes(data: bytes, start: int, end: int) -> tuple[list[Node], list[tuple[int, int]]]:
    """Every node between start and end, and the ranges that are neither nodes
    nor erased. Unlike walk_nodes this continues after damage, and it does not
    trust the length in a header whose CRC fails."""
    nodes: list[Node] = []
    skipped: list[tuple[int, int]] = []
    off = start
    while (m := _NOT_FF.search(data, off, end)) is not None:
        off = start + (m.start() - start) // 4 * 4
        node = parse_node(data, off, end)
        if node is not None:
            nodes.append(node)
            if node.hdr_crc_ok:
                off += (node.totlen + 3) & ~3
                continue
        bad, off = off, off + 4
        while (off := data.find(MAGIC_BYTES, off, end)) != -1:
            if (off - start) % 4 == 0 and (n := parse_node(data, off, end)) and n.hdr_crc_ok:
                break
            off += 1
        off = end if off == -1 else off
        skipped.append((bad, bad + len(data[bad:off].rstrip(b"\xff"))))
    return nodes, skipped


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


ROOT_INO = 1
DT_DIR, DT_REG = 4, 8
COMPR_NONE, COMPR_ZERO, COMPR_RTIME, COMPR_ZLIB = 0, 1, 2, 6
MAX_FILE = 64 << 20                # isize above this is refused, not allocated
_DIRENT = struct.Struct("<IIIIBB2xII")          # from +12; name at +40
_INODE = struct.Struct("<IIIHHIIIIIIIBBHII")    # from +12; data at +68


class OverBudget(Exception):
    pass


class MixedFilesystems(Exception):
    pass


def read_files(data: bytes, start: int, end: int,
               budget: int | None = None) -> tuple[list[tuple[str, bytes]], list[str]]:
    """Reassemble regular files. Returns (files sorted by path, findings).

    Raises OverBudget when the files' stated sizes add up to more than budget
    bytes, before they are built, and MixedFilesystems when two different nodes
    claim the same inode number and version, which one filesystem never does."""
    nodes, skipped = scan_nodes(data, start, end)
    findings = [f"0x{a:x}-0x{b:x}: not JFFS2 nodes, skipped" for a, b in skipped]
    seen: dict[tuple, bytes] = {}

    def claim(key: tuple, content: bytes) -> None:
        if seen.setdefault(key, content) != content:
            raise MixedFilesystems(f"two different nodes for {key[0]} {key[1]} v{key[2]}")

    names: dict[tuple[int, bytes], tuple[int, int, int]] = {}   # (pino, name) -> version, ino, type
    writes: dict[int, list[tuple]] = {}
    for node in nodes:
        at = node.offset
        if not node.hdr_crc_ok:
            findings.append(f"node at 0x{at:x}: hdr_crc mismatch, skipped")
            continue
        if node.obsolete:
            continue
        header = {TYPE_DIRENT: 40, TYPE_INODE: 68}.get(node.nodetype)
        if header is None:
            continue
        if node.totlen < header:
            findings.append(f"node at 0x{at:x}: {node.totlen} B is too short for its type, skipped")
            continue
        if node.nodetype == TYPE_DIRENT:
            pino, version, ino, _mctime, nsize, dtype, node_crc, name_crc = \
                _DIRENT.unpack_from(data, at + 12)
            name = data[at + 40:at + 40 + nsize]
            if crc32(data[at:at + 32]) != node_crc or crc32(name) != name_crc:
                findings.append(f"dirent at 0x{at:x}: CRC mismatch, skipped")
                continue
            claim(("directory", pino, version), data[at + 12:at + 40 + nsize])
            if name in (b"", b".", b"..") or b"/" in name or b"\0" in name:
                findings.append(f"dirent at 0x{at:x}: unusable name {name!r}, skipped")
                continue
            if version > names.get((pino, name), (-1,))[0]:
                names[pino, name] = (version, ino, dtype)
        else:
            (ino, version, _mode, _uid, _gid, isize, _at, _mt, _ct, offset, csize,
             dsize, compr, _uc, _flags, data_crc, node_crc) = _INODE.unpack_from(data, at + 12)
            raw = data[at + 68:at + 68 + csize]
            if crc32(data[at:at + 60]) != node_crc or crc32(raw) != data_crc:
                findings.append(f"inode {ino} v{version} at 0x{at:x}: CRC mismatch, skipped")
                continue
            claim(("inode", ino, version), struct.pack("<III", isize, offset, dsize) + raw)
            writes.setdefault(ino, []).append((version, offset, isize, dsize, compr, raw))

    dirs = {ino: (pino, name) for (pino, name), (_v, ino, t) in names.items() if t == DT_DIR}

    def path_of(pino: int, name: bytes) -> str:
        parts, seen = [name], set()
        while pino != ROOT_INO and pino in dirs and pino not in seen:
            seen.add(pino)
            pino, parent = dirs[pino]
            parts.append(parent)
        prefix = "/" if pino == ROOT_INO else f"/orphan-{pino}/"
        return prefix + "/".join(p.decode("utf-8", "backslashreplace") for p in reversed(parts))

    files: list[tuple[str, bytes]] = []
    total = 0
    for (pino, name), (version, ino, dtype) in names.items():
        if ino == 0 or dtype == DT_DIR:            # ino 0 records a deletion
            continue
        path = path_of(pino, name)
        if dtype != DT_REG:
            findings.append(f"{path}: dirent type {dtype} is not a regular file, skipped")
        elif ino not in writes:
            findings.append(f"dirent {path} v{version}: no inode {ino}")
        else:
            total += max(writes[ino], key=lambda w: w[0])[2]
            if budget is not None and total > budget:
                raise OverBudget(f"files state more than {budget} B")
            try:
                files.append((path, _assemble(writes[ino])))
            except ValueError as exc:
                findings.append(f"{path}: {exc}")
    return sorted(files), findings


def rtime(raw: bytes, size: int) -> bytes:
    """Decode JFFS2 rtime: pairs of (byte, repeat), where repeat copies from
    just after that byte's previous occurrence."""
    after = [0] * 256
    out = bytearray()
    for value, repeat in zip(raw[::2], raw[1::2]):
        out.append(value)
        back = after[value]
        after[value] = len(out)
        for i in range(repeat):                    # may read bytes it just wrote
            out.append(out[back + i])
        if len(out) >= size:
            break
    if len(out) != size:
        raise ValueError(f"rtime data decodes to {len(out)} B, expected {size}")
    return bytes(out)


def _assemble(writes: list[tuple]) -> bytes:
    """Apply an inode's data nodes in version order, as the kernel does."""
    buf = bytearray()
    for version, offset, isize, dsize, compr, raw in sorted(writes, key=lambda x: x[0]):
        if max(isize, offset + dsize) > MAX_FILE:
            raise ValueError(f"v{version} states a size above {MAX_FILE} B")
        if compr == COMPR_NONE:
            chunk = raw
        elif compr == COMPR_ZERO:
            chunk = bytes(dsize)
        elif compr == COMPR_RTIME:
            chunk = rtime(raw, dsize)
        elif compr == COMPR_ZLIB:
            try:
                chunk = zlib.decompressobj().decompress(raw, dsize)
            except zlib.error as exc:
                raise ValueError(f"v{version} zlib data does not decode: {exc}") from None
        else:
            raise ValueError(f"v{version} uses unsupported compression {compr}")
        if len(chunk) != dsize:
            raise ValueError(f"v{version} decoded to {len(chunk)} B, expected {dsize}")
        if len(buf) < offset:
            buf.extend(bytes(offset - len(buf)))
        buf[offset:offset + dsize] = chunk
        del buf[isize:]
        buf.extend(bytes(isize - len(buf)))
    return bytes(buf)
