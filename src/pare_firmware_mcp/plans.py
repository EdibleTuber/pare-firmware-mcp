"""Checked edit plans, kept in session scratch.

A plan holds the contents of its source files, so an image is built from what
was planned even when a source changed since. The id is a hash of the plan, and
load recomputes it: a plan damaged on disk is refused.
"""
from __future__ import annotations

import hashlib, json, re
from dataclasses import dataclass
from pathlib import Path

from pare_firmware_mcp.repack import Edit
from pare_firmware_mcp.session import SessionError, read_json, write_json

PLANS_DIR = "plans"
PLAN_FILE = "plan.json"
_ID = re.compile(r"[0-9a-f]{16}")
_REGION_KEYS = ("region_id", "name", "offset", "size")


class PlanError(SessionError):
    pass


@dataclass(frozen=True)
class Plan:
    plan_id: str
    region: dict                        # region_id, name, offset, size
    edits: list[Edit]
    report: dict


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hex(data: bytes | None) -> str | None:
    return None if data is None else data.hex()


def _unhex(text: str | None) -> bytes | None:
    return None if text is None else bytes.fromhex(text)


def _stated(edits: list[Edit]) -> list[dict]:
    return [{"op": e.op, "path": e.path, "mode": e.mode, "source": e.source,
             "content_sha256": None if e.content is None else _sha(e.content),
             "find": _hex(e.find), "replace": _hex(e.replace)} for e in edits]


def _id(region: dict, edits: list[Edit]) -> str:
    text = json.dumps([region["offset"], region["size"], _stated(edits)])
    return _sha(text.encode())[:16]


def save(sess, region: dict, edits: list[Edit], report: dict, quota: int) -> Plan:
    region = {k: region[k] for k in _REGION_KEYS}
    plan = Plan(_id(region, edits), region, edits, report)
    try:
        return load(sess, plan.plan_id)
    except PlanError:
        pass                            # new, or damaged: write it
    contents = {_sha(e.content): e.content for e in edits if e.content is not None}
    stated = {"region": region, "edits": _stated(edits), "report": report}
    need = sum(map(len, contents.values())) + len(json.dumps(stated))
    left = quota - sess.scratch_bytes()
    if need > left:
        raise PlanError(f"scratch quota: the plan needs {need} B and {max(0, left)} B are left")
    root: Path = sess.store_dir / PLANS_DIR / plan.plan_id
    try:
        root.mkdir(parents=True, exist_ok=True)
        for name, data in contents.items():
            (root / name).write_bytes(data)
        write_json(root / PLAN_FILE, stated)
    except OSError as exc:
        raise PlanError(f"cannot write the plan: {exc.strerror}") from exc
    return plan


def load(sess, plan_id: str) -> Plan:
    # The id is model-supplied and becomes a path component.
    if not _ID.fullmatch(plan_id):
        raise PlanError(f"invalid plan id {plan_id!r}")
    root = sess.store_dir / PLANS_DIR / plan_id
    if not (root / PLAN_FILE).is_file():
        raise PlanError(f"no plan {plan_id} in this session: call plan first")
    try:
        d = read_json(root / PLAN_FILE)
        edits = [Edit(e["op"], e["path"], mode=e["mode"], source=e["source"],
                      content=(root / e["content_sha256"]).read_bytes()
                      if e["content_sha256"] else None,
                      find=_unhex(e["find"]), replace=_unhex(e["replace"]))
                 for e in d["edits"]]
        plan = Plan(plan_id, d["region"], edits, d["report"])
        ok = _id(plan.region, edits) == plan_id
    except (KeyError, TypeError, ValueError, OSError):
        ok = False
    if not ok:
        raise PlanError(f"plan {plan_id} is damaged: call plan again with the same edits")
    return plan
