"""The carve map: the worker's central object (spec §3).

Regions carry offset, size, kind, confidence, provenance and the evidence
that produced them. Coverage is part of the map: gaps are named regions of
unexplained bytes, and overlaps are REPORTED, never merged: a disagreement
between two sources is a finding, not something to average away (spec §3).
"""
from __future__ import annotations

from dataclasses import dataclass

KINDS = ("padding", "header", "container", "filesystem", "region", "payload",
         "partition")
CONFIDENCES = ("exact", "high", "inferred", "low")
PROVENANCES = ("console", "inference", "chip")


class RegionOutOfRange(Exception):
    pass


@dataclass(frozen=True)
class Region:
    region_id: str
    offset: int
    size: int
    kind: str
    name: str | None
    confidence: str
    provenance: str
    evidence: tuple[str, ...]


def make_region(*, offset: int, size: int, kind: str, name: str | None,
                confidence: str, provenance: str, evidence: tuple[str, ...],
                image_size: int, region_id: str | None = None) -> Region:
    if offset < 0 or size <= 0 or offset + size > image_size:
        raise RegionOutOfRange(
            f"region {name or kind} at 0x{offset:x}+0x{size:x} exceeds the "
            f"image span [0, 0x{image_size:x})")
    if kind not in KINDS or confidence not in CONFIDENCES or provenance not in PROVENANCES:
        raise RegionOutOfRange(
            f"vocabulary violation: kind={kind!r} confidence={confidence!r} "
            f"provenance={provenance!r}")
    return Region(region_id=region_id or f"r{offset:08x}", offset=offset,
                  size=size, kind=kind, name=name, confidence=confidence,
                  provenance=provenance, evidence=tuple(evidence))


class CarveMap:
    def __init__(self, image_size: int, regions: list[Region]) -> None:
        self.image_size = image_size
        self.regions = sorted(regions, key=lambda r: (r.offset, r.size))
        # A partition is a name for a range, not an account of its bytes, so it
        # counts towards neither coverage nor overlaps (spec §3).
        self._structures = [r for r in self.regions if r.kind != "partition"]

    @classmethod
    def from_dict(cls, d: dict) -> "CarveMap":
        """Raises RegionOutOfRange, KeyError or TypeError on contents that
        to_dict cannot have written."""
        return cls(d["image_size"], [make_region(**r, image_size=d["image_size"])
                                     for r in d["regions"]])

    def overlap_pairs(self) -> list[tuple[str, str]]:
        pairs: list[tuple[str, str]] = []
        active: list[Region] = []            # earlier regions still open here
        for r in self._structures:
            active = [a for a in active if a.offset + a.size > r.offset]
            pairs += [(a.region_id, r.region_id) for a in active]
            active.append(r)
        return pairs

    def gaps(self) -> list[tuple[int, int]]:
        out: list[tuple[int, int]] = []
        cursor = 0
        for r in self._structures:
            if r.offset > cursor:
                out.append((cursor, r.offset - cursor))
            cursor = max(cursor, r.offset + r.size)
        if cursor < self.image_size:
            out.append((cursor, self.image_size - cursor))
        return out

    @property
    def explained_bytes(self) -> int:
        total = 0
        cursor = 0
        for r in self._structures:
            start = max(r.offset, cursor)
            end = r.offset + r.size
            if end > start:
                total += end - start
                cursor = end
        return total

    def coverage(self) -> dict:
        gs = self.gaps()
        return {
            "image_size": self.image_size,
            "explained": self.explained_bytes,
            "gap_bytes": sum(g[1] for g in gs),
            "gaps": gs,
            "overlaps": self.overlap_pairs(),
        }

    def to_dict(self) -> dict:
        return {"image_size": self.image_size,
                "regions": [vars(r) for r in self.regions],
                "coverage": self.coverage()}
