"""Worker configuration, read from the environment.

This is a stdio worker: workers.yaml `env` is the operator's channel for stdio
workers (pare-hardware-mcp/config.py documents the networked-worker exception;
this worker is stdio per spec Decision P1). Three knobs: where scratch lives,
how big it may get, and where finished images go.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Config:
    # PARE_FW_STORE: root of the session-scratch zone (spec §5 zone 2). One
    # directory per image, named by the image sha256. Default under the user
    # state dir so out-of-process runs work unconfigured.
    store_root: Path
    # PARE_FW_STORE_MAX_BYTES: per-image scratch quota. The default is 256 MiB:
    # a 32 MB dump extracts to a comparable amount, and the bench specs'
    # `+partial` lesson is that unwatched caches fill disks. status() reports
    # bytes held; extract() refuses with QuotaExceeded once an
    # extraction passes the cap, and keeps nothing of it.
    store_max_bytes: int
    # PARE_FW_ARTIFACT_ROOT: where candidate writes. No default: it must be the
    # artifact_root of this worker's workers.yaml entry.
    artifact_root: str | None = None


def load_config() -> Config:
    root = os.environ.get("PARE_FW_STORE") or str(
        Path.home() / ".local" / "state" / "pare-firmware-mcp")
    raw = os.environ.get("PARE_FW_STORE_MAX_BYTES")
    quota = 256 << 20
    if raw:
        try:
            quota = int(raw)
        except ValueError:
            raise ValueError(f"PARE_FW_STORE_MAX_BYTES={raw!r} is not an integer") from None
        if quota <= 0:
            raise ValueError(f"PARE_FW_STORE_MAX_BYTES={raw!r} must be positive")
    return Config(store_root=Path(root), store_max_bytes=quota,
                  artifact_root=os.environ.get("PARE_FW_ARTIFACT_ROOT") or None)
