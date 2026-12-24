"""Capability probe: which external extractors are on THIS machine, at which
version (spec §4 status row; §8 measured list is 2026-12-23, not permanent).

A tool found here never becomes a dependency: it becomes an extractor option
(Phase 2) or a named refusal ('no extractor for 7z on this host'). Versions
are reported so a map entry can name the extractor AND version that produced
it (spec §4 rule 2)."""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass

EXT_TOOLS = ("binwalk", "jffs2reader", "mkfs.jffs2", "sumtool",
             "unsquashfs", "mksquashfs", "7z")
# These do not answer --version: squashfs-tools takes -version, 7z prints its
# banner on any call, binwalk 2.x states its version only in --help.
_VERSION_ARGS = {"unsquashfs": "-version", "mksquashfs": "-version",
                 "7z": "i", "binwalk": "--help"}

_VERSION_RE = re.compile(r"(\d+\.\d+[0-9.]*)")


@dataclass(frozen=True)
class ToolInfo:
    name: str
    path: str | None
    version: str | None
    error: str | None


def probe() -> list[ToolInfo]:
    out: list[ToolInfo] = []
    for name in EXT_TOOLS:
        path = shutil.which(name)
        if path is None:
            out.append(ToolInfo(name, None, None, f"{name}: not found on PATH"))
            continue
        try:
            r = subprocess.run([path, _VERSION_ARGS.get(name, "--version")],
                               capture_output=True, text=True, timeout=2.0,
                               stdin=subprocess.DEVNULL)
            # The exit code is not used: unsquashfs -version prints and exits 1.
            m = _VERSION_RE.search(r.stdout + r.stderr)
            if m is None:
                out.append(ToolInfo(name, path, None, f"{name}: version probe "
                                    f"failed (exit {r.returncode}, no version text)"))
            else:
                out.append(ToolInfo(name, path, m.group(1), None))
        except (OSError, subprocess.TimeoutExpired):
            out.append(ToolInfo(name, path, None, f"{name}: version probe failed"))
    return out
