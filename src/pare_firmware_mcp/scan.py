"""Deterministic core segmentation (spec §3 source 2).

Two views of the same bytes: 0xFF erase runs (SPI NOR erased state) and a
Shannon entropy profile. Both are pure functions over a buffer; the map
driver is added in Task 7.
"""
from __future__ import annotations

import math
import re
from collections import Counter

ERASE_RUN_MIN = 0x10000      # the spike-confirmed erase size on this target
_NOT_FF = re.compile(rb"[^\xff]")


def find_ff_runs(data: bytes, min_len: int = ERASE_RUN_MIN) -> list[tuple[int, int]]:
    runs: list[tuple[int, int]] = []
    needle = b"\xff" * min_len
    i = data.find(needle)
    while i != -1:
        m = _NOT_FF.search(data, i + min_len)
        end = m.start() if m else len(data)
        runs.append((i, end - i))
        i = data.find(needle, end)
    return runs


def entropy_profile(data: bytes, block: int = 4096) -> list[dict]:
    out: list[dict] = []
    n = len(data)
    for off in range(0, n, block):
        chunk = data[off:off + block]
        counts = Counter(chunk)
        h = 0.0
        ln = len(chunk)
        for c in counts.values():
            p = c / ln
            h -= p * math.log2(p)
        out.append({"offset": off, "size": ln, "entropy": round(h, 4)})
    return out


def entropy_peaks(profile: list[dict], *, threshold: float = 7.5,
                  max_peaks: int = 50) -> list[dict]:
    peaks = [p for p in profile if p["entropy"] >= threshold]
    peaks.sort(key=lambda p: -p["entropy"])
    return peaks[:max_peaks]
