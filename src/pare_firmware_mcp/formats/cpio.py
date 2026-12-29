"""cpio "newc" archives, the only format the Linux kernel accepts for an
initramfs. Entries are returned as data: nothing here writes to disk."""
from __future__ import annotations

import re, stat
from dataclasses import dataclass

HEADER = re.compile(rb"07070[12][0-9A-Fa-f]{104}")
HDR_LEN = 110
TRAILER = "TRAILER!!!"
MAX_ENTRIES = 50_000


@dataclass(frozen=True)
class Entry:
    name: str
    kind: str                           # file, dir, symlink or special
    data: bytes


def parse(data, offset: int = 0) -> tuple[list[Entry], int, str | None]:
    """(entries, offset past the archive, what stopped it early or None)."""
    out: list[Entry] = []
    links: dict[tuple, list[int]] = {}  # hard links: only the last one carries the data
    p, problem = offset, None
    while True:
        head = bytes(data[p:p + HDR_LEN])
        if not HEADER.fullmatch(head):
            problem = f"no valid entry header at +0x{p - offset:x}"
            break
        f = [int(head[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        ino, mode, nlink, size, name_size = f[0], f[1], f[4], f[6], f[11]
        body = p + (HDR_LEN + name_size + 3 & ~3)
        raw = bytes(data[p + HDR_LEN:p + HDR_LEN + name_size])
        blob = bytes(data[body:body + size])
        if not name_size or len(raw) < name_size or len(blob) < size:
            problem = f"entry at +0x{p - offset:x} is truncated"
            break
        name = raw.split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
        p = body + (size + 3 & ~3)
        if name == TRAILER:
            break
        if len(out) >= MAX_ENTRIES:
            problem = f"more than {MAX_ENTRIES} entries"
            break
        kind = ("file" if stat.S_ISREG(mode) else "dir" if stat.S_ISDIR(mode)
                else "symlink" if stat.S_ISLNK(mode) else "special")
        if kind == "file" and nlink > 1:
            links.setdefault((ino, f[7], f[8]), []).append(len(out))
        out.append(Entry(name, kind, blob))
    for group in links.values():
        blob = next((out[i].data for i in reversed(group) if out[i].data), b"")
        for i in group:
            out[i] = Entry(out[i].name, "file", blob)
    return out, min(p, len(data)), problem


class CpioError(Exception):
    pass


@dataclass(frozen=True)
class Record:
    """One entry with everything needed to write it back unchanged."""
    name: str
    fields: tuple[int, ...]             # the 13 header numbers, in header order
    data: bytes
    raw: bytes                          # header, name, data and padding

    @property
    def ino(self) -> int:
        return self.fields[0]

    @property
    def mode(self) -> int:
        return self.fields[1]

    @property
    def nlink(self) -> int:
        return self.fields[4]


def records(data: bytes) -> tuple[list[Record], bytes]:
    """(entries, the trailer entry and everything after it). Unlike parse, this
    refuses any archive it cannot write back byte for byte."""
    out: list[Record] = []
    p = 0
    while True:
        head = data[p:p + HDR_LEN]
        if not HEADER.fullmatch(head):
            raise CpioError(f"no valid cpio entry header at +0x{p:x}")
        if head[:6] == b"070702":
            raise CpioError("cpio format 070702 (with checksums) is not supported")
        fields = tuple(int(head[6 + 8 * i:14 + 8 * i], 16) for i in range(13))
        size, name_size = fields[6], fields[11]
        body = p + (HDR_LEN + name_size + 3 & ~3)
        end = body + (size + 3 & ~3)
        raw_name = data[p + HDR_LEN:p + HDR_LEN + name_size]
        if raw_name == TRAILER.encode() + b"\0":
            if data[end:].strip(b"\0"):
                # The kernel would unpack a second archive over this one.
                raise CpioError("there is data after the end of the cpio archive")
            return out, data[p:]
        if end > len(data):
            raise CpioError(f"cpio entry at +0x{p:x} is truncated")
        if len(out) >= MAX_ENTRIES:
            raise CpioError(f"more than {MAX_ENTRIES} cpio entries")
        try:
            name = raw_name.removesuffix(b"\0").decode()
        except UnicodeDecodeError:
            raise CpioError(f"cpio entry at +0x{p:x} has a name that is not UTF-8") from None
        out.append(Record(name, fields, data[body:body + size], data[p:end]))
        p = end


def make(name: str, fields: tuple[int, ...], data: bytes) -> Record:
    """An entry with the given header numbers. Both sizes are set here."""
    raw_name = name.encode() + b"\0"
    f = list(fields)
    f[6], f[11] = len(data), len(raw_name)
    if max(f) > 0xFFFFFFFF:
        raise CpioError(f"cpio entry {name}: a header number does not fit 32 bits")
    head = b"070701" + b"".join(b"%08X" % v for v in f) + raw_name
    raw = head + bytes(-len(head) % 4) + data + bytes(-len(data) % 4)
    return Record(name, tuple(f), data, raw)


def join(entries: list[Record], tail: bytes) -> bytes:
    return b"".join(r.raw for r in entries) + tail
