"""What this worker exposes, and at what risk tier.

NAMES ARE BARE. The daemon prefixes with the workers.yaml key, so `load` here
dispatches and pins as `firmware_load`. Writing the prefix in this file
produces `firmware_firmware_load` on the wire and the operator pin matches
nothing, with no error anywhere.

NOTHING HERE MAY TOUCH AN IMAGE, A PATH, OR A BINARY. PARE's CI imports this
module on a runner with no binwalk, unsquashfs, mksquashfs or capstone
installed, to validate risk pins against real tool names (spec §8). An import
that reaches a handler module turns that check into a silent skip.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pare_worker_kit import PRODUCES_RESULT

from pare_firmware_mcp import limits

CONTRACT_VERSION = 1

_SUMMARY_OUT: dict[str, Any] = {"type": "object", "properties": {
    "summary": {"type": "string"},
}}


@dataclass(frozen=True)
class ToolSpec:
    name: str
    risk_tier: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] = field(default_factory=lambda: dict(_SUMMARY_OUT))
    produces: str = PRODUCES_RESULT


def _in(**props: Any) -> dict[str, Any]:
    return {"type": "object", "properties": props}


TOOL_SPECS: list[ToolSpec] = [
    ToolSpec("load", "low",
             "STATIC (reads a local file; no device, no target, no flash). "
             "Open a firmware dump by path; its identity is its sha256, never "
             "its path. Pass expected_sha256 from the dump's descriptor: a "
             "mismatch is a named refusal, not a warning (spec §1). Returns "
             "identity, size, the deterministic region table (capped at "
             f"{limits.DEFAULT_MAX_REGIONS}) and coverage.",
             _in(image_path={"type": "string"},
                 expected_sha256={"type": "string"})),
    ToolSpec("status", "low",
             "STATIC. What is already computed for this session: is the carve "
             "map cached, which regions are extracted and where, scratch bytes "
             "held against the quota. Phase 2 adds the capability probe here.",
             _in(session={"type": "string"})),
    ToolSpec("regions", "low",
             "STATIC. The carve map, or one region with its evidence. Regions "
             "carry offset, size, kind, confidence, provenance and the bytes "
             "that justify them. Coverage names the bytes the map cannot "
             "account for (spec §3). Bounded: default "
             f"{limits.DEFAULT_MAX_REGIONS}, clamp {limits.MAX_REGIONS}, with "
             "limit_applied and remaining.",
             _in(session={"type": "string"},
                 region_id={"type": "string"},
                 kind={"type": "string"},
                 max_regions={"type": "integer"})),
    ToolSpec("extract", "medium",
             "STATIC (spawns no target; may run a host extractor). Extract ONE "
             "region by region_id: there is no carve-and-see tool (spec §4). "
             "Idempotent: a second call returns the same tree, it does not "
             "re-run. JFFS2 uses this worker's own reader. Refuses with a "
             "named error when no extractor exists for the region type, or "
             "when the session scratch quota would be crossed.",
             _in(session={"type": "string"}, region_id={"type": "string"})),
    ToolSpec("tree", "low",
             "STATIC. List the extracted tree of a session (relative paths, "
             "kinds, sizes). Bounded: defaults to "
             f"{limits.DEFAULT_MAX_ENTRIES} entries, clamped at "
             f"{limits.MAX_ENTRIES}, with limit_applied and remaining.",
             _in(session={"type": "string"}, path={"type": "string"},
                 depth={"type": "integer"}, max_entries={"type": "integer"})),
]


class WorkerContractAdapter:
    """Exposes the agent_core WorkerContract shape for assert_conformance."""

    def contract_version(self) -> int:
        return CONTRACT_VERSION

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {"name": s.name, "risk_tier": s.risk_tier,
             "input_schema": s.input_schema, "output_schema": s.output_schema}
            for s in TOOL_SPECS
        ]
