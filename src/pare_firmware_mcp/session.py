"""Image sessions. Identity is sha256, never path (spec §1).

`open` streams the image through hashlib (a 32 MB dump must not double in
RAM), creates {store_root}/{sha256}/ and refuses (by name, with both hashes
in the message) when a supplied expected_sha256 disagrees. It is the copy
verification rule from spec §1: the refusal IS the point.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

from pare_firmware_mcp.config import load_config

_CHUNK = 65536
SESSION_FILE = "session.json"
_ID_RE = re.compile(r"[0-9a-f]{64}")


class SessionError(Exception):
    pass


class ImageNotFound(SessionError):
    pass


class Sha256Mismatch(SessionError):
    pass


def write_json(path: Path, value) -> None:
    """Replace path in one step, so an interrupted write leaves the old file."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(value, f)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def read_json(path: Path) -> dict | None:
    """The object in path, or None when it is missing or damaged."""
    try:
        value = json.loads(path.read_text())
    except (FileNotFoundError, ValueError):
        return None
    return value if isinstance(value, dict) else None


@dataclass(frozen=True)
class ImageSession:
    session_id: str          # the image sha256 hex, full length
    image_path: Path
    size: int
    sha256: str
    store_dir: Path

    def read_image(self) -> bytes:
        """The image bytes, re-checked: identity is the sha256, so a file that
        changed on disk since load is refused, not analysed."""
        if not self.image_path.is_file():
            raise ImageNotFound(f"no such image file: {self.image_path}")
        data = self.image_path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != self.sha256:
            raise Sha256Mismatch(
                f"sha256 mismatch for {self.image_path}: loaded as {self.sha256}, "
                f"the file is now {digest}. Load it again.")
        return data

    def scratch_bytes(self) -> int:
        if not self.store_dir.exists():
            return 0
        # Symlinks in an extracted rootfs are not charged at their target's size.
        return sum(f.lstat().st_size for f in self.store_dir.rglob("*")
                   if f.is_file() and not f.is_symlink())


class SessionStore:
    def __init__(self, root: Path, max_bytes: int) -> None:
        self.root = root
        self.max_bytes = max_bytes

    @classmethod
    def from_config(cls) -> "SessionStore":
        cfg = load_config()
        return cls(cfg.store_root, cfg.store_max_bytes)

    def open(self, image_path: str | Path,
             expected_sha256: str | None = None) -> ImageSession:
        p = Path(image_path)
        if not p.is_file():
            raise ImageNotFound(f"no such image file: {p}")
        h = hashlib.sha256()
        size = 0
        with p.open("rb") as f:          # read-only; zone 1 invariant
            while True:
                chunk = f.read(_CHUNK)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
        digest = h.hexdigest()
        if expected_sha256 is not None and expected_sha256 != digest:
            raise Sha256Mismatch(
                f"sha256 mismatch for {p}: descriptor said {expected_sha256}, "
                f"the file is {digest}. Analysis will not begin.")
        store_dir = self.root / digest
        store_dir.mkdir(parents=True, exist_ok=True)
        write_json(store_dir / SESSION_FILE, {"image_path": str(p.resolve()), "size": size})
        return ImageSession(session_id=digest, image_path=p, size=size,
                            sha256=digest, store_dir=store_dir)

    def get(self, session_id: str) -> ImageSession:
        """Re-entry after a process restart, from session.json."""
        # The id is model-supplied and becomes a path component.
        if not _ID_RE.fullmatch(session_id):
            raise SessionError(f"invalid session id {session_id!r}")
        store_dir = self.root / session_id
        meta_path = store_dir / SESSION_FILE
        if not meta_path.is_file():
            raise SessionError(f"no such session {session_id!r}")
        meta = read_json(meta_path) or {}
        if not isinstance(meta.get("image_path"), str) or not isinstance(meta.get("size"), int):
            raise SessionError(f"session {session_id} has a damaged {SESSION_FILE}: "
                               "load the image again")
        return ImageSession(session_id=session_id, image_path=Path(meta["image_path"]),
                            size=meta["size"], sha256=session_id, store_dir=store_dir)
