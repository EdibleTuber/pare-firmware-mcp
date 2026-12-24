# src/pare_firmware_mcp/layout.py
"""Console layout evidence (spec §3 source 1): the kernel's own MTD print.

Optional input, never a guarantee: a printed table can disagree with the image
(stale environment), and that disagreement is a finding. This parser accepts
the uart_session.log shape and REFUSES to guess from anything else (spec §8
counter-test)."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from pare_firmware_mcp.carve import CarveMap, make_region

_HEADER_RE = re.compile(r'Creating (\d+) MTD partitions on "([^"]+)"')
# Any number of [timestamp] prefixes: a capture tool adds its own before the kernel's.
_RANGE_RE = re.compile(r'^\s*(?:\[[^\]]*\]\s*)*0x([0-9a-fA-F]+)-0x([0-9a-fA-F]+)\s*:\s*"([^"]+)"\s*$')


class NotAPartitionTable(Exception):
    pass


@dataclass(frozen=True)
class ConsolePartition:
    name: str
    start: int
    end: int


@dataclass(frozen=True)
class LayoutEvidence:
    partitions: tuple[ConsolePartition, ...]
    declared_count: int | None
    source: str


def parse_console_layout(text: str) -> LayoutEvidence:
    declared = None
    parts: list[ConsolePartition] = []
    lines = text.splitlines()
    for line in lines:
        h = _HEADER_RE.search(line)
        if h:
            declared, parts = int(h.group(1)), []      # a later boot replaces an earlier one
            continue
        m = _RANGE_RE.match(line)
        if not m:
            continue
        start, end, name = int(m.group(1), 16), int(m.group(2), 16), m.group(3)
        if end <= start:
            raise NotAPartitionTable(
                f'partition "{name}" has inverted range 0x{start:x}-0x{end:x}')
        parts.append(ConsolePartition(name=name, start=start, end=end))
    if not parts:
        raise NotAPartitionTable(
            f"not a partition table: no MTD range lines in {len(lines)} lines "
            f"(header present: {declared is not None})")
    return LayoutEvidence(partitions=tuple(parts), declared_count=declared,
                          source="console-log")


def merge_carve_with_console(m: CarveMap, ev: LayoutEvidence) -> tuple[CarveMap, list[dict]]:
    """Add in-range console partitions as exact regions and report where the
    console and the image disagree. Both records are kept (spec §3)."""
    inferred = [r for r in m.regions if r.provenance != "console"]
    regions, found = list(inferred), []
    if ev.declared_count is not None and ev.declared_count != len(ev.partitions):
        found.append({"kind": "count", "declared": ev.declared_count,
                      "parsed": len(ev.partitions)})
    for n, p in enumerate(ev.partitions):
        whole = p.name == "ALL" and p.start == 0
        if p.end > m.image_size or (whole and p.end != m.image_size):
            found.append({"kind": "capacity", "console": asdict(p),
                          "image_size": m.image_size})
        if whole or p.end > m.image_size:
            continue        # ALL would explain every byte; an overrun is not a region
        # The name is console text and region_id becomes a directory name.
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", p.name)
        regions.append(make_region(
            offset=p.start, size=p.end - p.start, kind="partition", name=p.name,
            confidence="exact", provenance="console", region_id=f"c{n:02d}_{safe}",
            evidence=(f'console: 0x{p.start:x}-0x{p.end:x} "{p.name}"',),
            image_size=m.image_size))
        for r in inferred:
            # A structure with a partition edge strictly inside it contradicts
            # that edge. Erased padding runs across partitions legitimately.
            if r.kind != "padding" and any(
                    r.offset < edge < r.offset + r.size for edge in (p.start, p.end)):
                found.append({"kind": "boundary", "console": asdict(p),
                              "inferred": {"region_id": r.region_id, "name": r.name,
                                           "start": r.offset, "end": r.offset + r.size}})
    return CarveMap(m.image_size, regions), found
