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
