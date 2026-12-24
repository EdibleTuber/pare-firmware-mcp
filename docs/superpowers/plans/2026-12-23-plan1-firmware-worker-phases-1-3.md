# pare-firmware-mcp Phases 1–3 (the analysis core) — Implementation Plan (Plan 1)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A `pare-worker-kit` stdio MCP worker that opens a firmware image from a local file path, builds a carve map from deterministic parsing alone, extracts regions into a sha256-keyed session store, answers bounded questions over the extracted tree, and merges a console log's MTD layout evidence when one is supplied.

**Status, 2026-12-23:** the code for Tasks 1 to 11, 14 and 15 was run in a scratch copy: 88 unit tests pass, and the results match the known facts on the golden dump. Tasks 12, 13 and 16 are specified but have not been run.

**Implemented, 2026-12-23:** all 16 tasks, on branch `feat/firmware-worker`. The code there is the reference where it differs from this text.

**Architecture:** The contract/server/handler split mirrors `pare-apk-mcp` and `pare-hardware-mcp`: a `contract.py` of bare-named `ToolSpec`s (import-rule safe), a `server.py` that turns them into FastMCP tools carrying risk-tier and produces metadata, and handler modules behind them. The deterministic core (magic/superblock parsers plus erase-run segmentation) produces the worker's central object — a `CarveMap` of typed regions with confidence, provenance and coverage arithmetic. Sessions are keyed by image `sha256`, never path, and own a scratch directory; the loaded image is never written to. External binaries are capability-probed, never assumed, and every extractor result names the tool and version that produced it.

**Tech Stack:** Python ≥3.12 stdlib only (`struct`, `lzma`, `zlib`, `hashlib`, `re`, `shutil`), `mcp>=1.27.0,<2`, `pare-worker-kit` (git tag v0.3.0). No `binwalk`, no `unblob`, no `capstone`, no `agent_core`, ever. Phase 1 passes with zero external binaries installed.

**Spec:** `docs/superpowers/specs/2026-12-23-pare-firmware-mcp-design.md` — §3 (carve map), §4 (tool surface and its two rules), §5 (zones), §8 (testing and the import rule) are load-bearing.
**Phase 0 findings:** `docs/superpowers/spikes/2026-12-23-phase0-roundtrip-spike-findings.md` — the measured format facts this plan's parsers must match; read it before Task 5.

**Not in this plan:** Phase 4 candidate build — its own plan, `docs/superpowers/plans/2026-12-23-plan2-firmware-worker-phase-4-candidate-build.md`. Phase 5 (`disassemble`, capstone). PARE-side wiring (the `workers.yaml` entry, the analysis-host artifact root and its `.bench-store-id` sentinel, the system-prompt paragraph) — spec §10 item 5 puts those in PARE, not here. `spike/` is throwaway: never commit it, never import from it.

## Global Constraints

- `requires-python = ">=3.12"`. Dependencies are **exactly** `mcp>=1.27.0,<2` and `pare-worker-kit @ git+https://github.com/EdibleTuber/pare-worker-kit.git@v0.3.0`; dev extra is `pytest` and `pytest-asyncio`. Nothing else. `[tool.hatch.metadata] allow-direct-references = true` is load-bearing: hatchling hard-fails on the git URL without it (`pare-apk-mcp/pyproject.toml:23-27`).
- **Tool names in `contract.py` are BARE.** The daemon prefixes with the `workers.yaml` key, so `load` here dispatches as `firmware_load`. Writing the prefix yields `firmware_firmware_load` and silently breaks operator pins.
- **`contract.py` imports only:** `__future__`, `dataclasses`, `typing`, `pare_worker_kit`, `pare_firmware_mcp.limits`. Never `os`, `subprocess`, `shutil`, `lzma`, or any handler module. Spec §8: the contract module must import cleanly on a CI runner with no `binwalk`, `unsquashfs`, `mksquashfs` or `capstone` installed, because PARE's CI imports it to validate risk pins. A Task-1 AST test enforces this.
- **Bounded in the `console_read` way** (spec §4 rule 1): every unbounded surface has a default, a hard clamp, returns `limit_applied`, and reports `remaining`. All defaults and clamps live in `limits.py` and are **imported by `contract.py`, not retyped** (the `ringbuffer.MAX_READ_LIMIT` precedent at `pare-hardware-mcp/src/pare_hardware_mcp/contract.py:25`).
- **The loaded image is read-only** (spec §5 zone 1): the worker never opens a loaded path in write mode. A test opens a session and asserts the image's mtime and bytes are unchanged.
- **Session scratch** is `{store_root}/{sha256}/` (spec §5 zone 2), quota-capped by `PARE_FW_STORE_MAX_BYTES` (default 268435456 = 256 MiB), and `status` reports bytes held. No artifact zone in this plan (Phase 4 owns artifacts).
- **Raw blob bytes never travel in a tool result** (spec §3): results carry regions, names, counts, hashes and small byte windows.
- **The fixture never enters the repo:** no firmware bytes, no paths under `/path/to/fixture` in code or tests, no test that reads that tree. The one real-image tier (`scripts/regression_real_image.py`) reads env-var paths and is **never run in CI**.
- `FastMCP("pare-firmware-mcp")` — server name equals the distribution name (`stamp_version` resolves reported version from package metadata keyed by it; `pare-hardware-mcp` Phase-1 plan, Global Constraints).
- Spec §2's "7z container" claim for the Firmware slot is **corrected** by the spike: the slot is a 320-byte `PACK` header + legacy uImage + **LZMA-alone** stream + `0xFF` padding; there is no 7z archive in this target. The synthetic corpus keeps a 7z *magic* only to exercise inference. Full-dump scan fact from the spike: exactly two `PACK` images and two uImage magics in the golden dump.
- `mqtt` counts depend on case sensitivity: pin the spike's corrected values (case-**insensitive**: Data1 0 / Firmware1.bin 1 / payload 7) in the regression tier, not the spec's mixed-case 0/1/4.

## File structure (what exists when this plan is done)

```
pyproject.toml
README.md
.github/workflows/test.yml                  unit tier only; never runs the regression script
src/pare_firmware_mcp/__init__.py
src/pare_firmware_mcp/contract.py           ToolSpecs + WorkerContractAdapter; grows at Tasks 10, 12, 13, 15
src/pare_firmware_mcp/limits.py             every default/clamp, imported by contract, never retyped
src/pare_firmware_mcp/server.py             FastMCP wiring; stubs handlers not yet implemented
src/pare_firmware_mcp/config.py             PARE_FW_STORE, PARE_FW_STORE_MAX_BYTES
src/pare_firmware_mcp/session.py            SessionStore, ImageSession, sha256 identity, scratch accounting
src/pare_firmware_mcp/carve.py              Region, CarveMap, coverage/gap/overlap arithmetic
src/pare_firmware_mcp/scan.py               scan driver: erase runs + magic dispatch -> CarveMap
src/pare_firmware_mcp/formats/__init__.py
src/pare_firmware_mcp/formats/magic.py      magic table + trivial header checks (7z/gzip/zlib)
src/pare_firmware_mcp/formats/uimage.py     legacy uImage (BE) parse + CRC recomputation
src/pare_firmware_mcp/formats/lzmaalone.py  LZMA-alone header (props / dict LE u32 / size LE u64)
src/pare_firmware_mcp/formats/squashfs.py   superblock: present / truncated / absent
src/pare_firmware_mcp/formats/jffs2.py      node walk (Task 6), file reassembly (Task 11)
src/pare_firmware_mcp/probe.py              capability probe (Phase 2)
src/pare_firmware_mcp/extract.py            per-kind extractor dispatch + idempotency (Phase 2)
src/pare_firmware_mcp/query.py              tree/grep/read_file/hash/strings/entropy/versions helpers (Phase 2)
src/pare_firmware_mcp/layout.py             console MTD parser + merge + disagreement (Phase 3)
src/pare_firmware_mcp/tools.py              one async handler per contract tool
tests/__init__.py
tests/unit/test_contract.py  test_config.py  test_session.py  test_carve.py  test_scan.py
tests/unit/test_uimage.py  test_lzmaalone.py  test_magic.py  test_squashfs.py  test_jffs2.py
tests/unit/test_probe.py  test_extract.py  test_query.py  test_layout.py  test_tools.py
tests/fixtures/synth.py                     the §8 synthetic-image builder
scripts/regression_real_image.py            §8 tier; env-var driven; never in CI
```

---

### Task 1: Repo scaffold, limits, and the hardware-free contract

**Files:**
- Create: `pyproject.toml`, `README.md`, `.github/workflows/test.yml`, `src/pare_firmware_mcp/__init__.py`, `src/pare_firmware_mcp/limits.py`, `src/pare_firmware_mcp/contract.py`, `src/pare_firmware_mcp/server.py`, `tests/__init__.py`, `.gitignore` is already committed — extend it only if a new tool-state path appears.
- Test: `tests/unit/test_contract.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `ToolSpec(name, risk_tier, description, input_schema, output_schema, produces)` frozen dataclass; `TOOL_SPECS: list[ToolSpec]`; `CONTRACT_VERSION = 1`; `WorkerContractAdapter` with `contract_version()` and `list_tools()` (the apk worker's shape, `pare-apk-mcp/src/pare_apk_mcp/contract.py:128-139`); `limits.py` constants: `DEFAULT_MAX_REGIONS=200`, `MAX_REGIONS=2000`, `DEFAULT_MAX_ENTRIES=200`, `MAX_ENTRIES=2000`, `DEFAULT_MAX_HITS=100`, `MAX_HITS=1000`, `DEFAULT_MAX_BYTES=8192`, `MAX_BYTES=65536`, `DEFAULT_MAX_STRINGS=200`, `MAX_STRINGS=2000`, `DEFAULT_MAX_LINES=200`, `MAX_LINES=2000`, `SCAN_FILE_CAP=16<<20`, `DEFAULT_WINDOW=1<<20`, `MAX_WINDOW=8<<20`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_contract.py
"""The contract is the one module PARE's CI imports on a runner with no
firmware tools installed, so it must not reach a filesystem, a binary, or an
image at import time (spec §8)."""
from __future__ import annotations

import ast
import pathlib

from pare_worker_kit import PRODUCES_RESULT, VALID_RISK_TIERS

from pare_firmware_mcp.contract import CONTRACT_VERSION, TOOL_SPECS
from pare_firmware_mcp import limits

EXPECTED = {"load", "status", "regions"}
ALLOWED_IMPORT_ROOTS = {"__future__", "dataclasses", "typing",
                        "pare_worker_kit", "pare_firmware_mcp"}


def test_the_contract_declares_exactly_the_phase_1_surface():
    assert {s.name for s in TOOL_SPECS} == EXPECTED


def test_no_tool_name_carries_the_worker_prefix():
    # The daemon prefixes with the workers.yaml key; `firmware_load` here
    # dispatches as firmware_firmware_load and the operator pin matches nothing.
    for spec in TOOL_SPECS:
        assert not spec.name.startswith("firmware_"), spec.name


def test_every_tool_advertises_a_valid_tier_and_produces_result():
    for spec in TOOL_SPECS:
        assert spec.risk_tier in VALID_RISK_TIERS, spec.name
        assert spec.produces == PRODUCES_RESULT, spec.name


def test_phase_1_is_all_low():
    # Spec §4/§5: this worker has nothing above low until Phase 4.
    for spec in TOOL_SPECS:
        assert spec.risk_tier == "low", spec.name


def test_the_contract_imports_only_the_allow_list():
    src = pathlib.Path("src/pare_firmware_mcp/contract.py").read_text()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in ALLOWED_IMPORT_ROOTS, alias.name
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            assert node.module.split(".")[0] in ALLOWED_IMPORT_ROOTS, node.module
            if node.module.split(".")[0] == "pare_firmware_mcp":
                # Of our own modules, only limits: a handler import would pull
                # in subprocess and lzma.
                assert node.module == "pare_firmware_mcp"
                assert [a.name for a in node.names] == ["limits"]


def test_bounded_inputs_reference_limits_not_literals():
    # Spec §4 rule 1: the description text and the clamp come from the same
    # source limits.py defines, so a description cannot drift from the clamp.
    src = pathlib.Path("src/pare_firmware_mcp/contract.py").read_text()
    assert "limits." in src
    assert limits.DEFAULT_MAX_REGIONS < limits.MAX_REGIONS


def test_readme_lists_exactly_the_contract_tools():
    # pare-hardware-mcp's stale "eight tools" README (spec §10 item 6) is the
    # lesson: a count that drifts trains the operator to stop trusting it.
    readme = pathlib.Path("README.md").read_text()
    rows = [line for line in readme.splitlines() if line.startswith("| `")]
    listed = {line.split("`")[1] for line in rows}
    assert listed == {s.name for s in TOOL_SPECS}


def test_contract_version_is_declared():
    assert CONTRACT_VERSION >= 1
```

- [ ] **Step 2: Run them and watch them fail**

Run: `uv venv .venv && uv pip install -e ".[dev]"` (after Step 3's pyproject exists) — but first `pytest tests/unit/test_contract.py -v`.
Expected: FAIL — `ModuleNotFoundError: No module named 'pare_firmware_mcp'`

- [ ] **Step 3: Write `pyproject.toml`**

```toml
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "pare-firmware-mcp"
version = "0.1.0"
description = "Firmware analysis MCP worker for PARE (local images; no device access)"
readme = "README.md"
requires-python = ">=3.12"
dependencies = [
    "mcp>=1.27.0,<2",  # agent_core targets 1.x; 2.0 renamed streamablehttp_client
    "pare-worker-kit @ git+https://github.com/EdibleTuber/pare-worker-kit.git@v0.3.0",
]

[project.optional-dependencies]
dev = ["pytest", "pytest-asyncio"]

[project.scripts]
pare-firmware-mcp = "pare_firmware_mcp.server:main"

[tool.hatch.metadata]
# Without this hatchling hard-fails on the pare-worker-kit git URL:
# pare-apk-mcp/pyproject.toml:23-27.
allow-direct-references = true

[tool.hatch.build.targets.wheel]
packages = ["src/pare_firmware_mcp"]

[tool.pytest.ini_options]
testpaths = ["tests"]
asyncio_mode = "auto"
```

- [ ] **Step 4: Write `src/pare_firmware_mcp/limits.py`**

```python
"""Every bounded surface's default and clamp, in one place.

Spec §4 rule 1: anything unbounded carries a default, a hard clamp,
`limit_applied`, and `remaining`. contract descriptions quote THESE numbers by
import (the pare-hardware `ringbuffer.MAX_READ_LIMIT` precedent) so a
description can never drift away from the clamp the handler enforces.
"""

DEFAULT_MAX_REGIONS = 200
MAX_REGIONS = 2000

DEFAULT_MAX_ENTRIES = 200
MAX_ENTRIES = 2000

DEFAULT_MAX_HITS = 100
MAX_HITS = 1000

DEFAULT_MAX_BYTES = 8192          # read_file windows
MAX_BYTES = 65536

DEFAULT_MAX_STRINGS = 200
MAX_STRINGS = 2000

DEFAULT_MAX_LINES = 200           # grep context lines
MAX_LINES = 2000

SCAN_FILE_CAP = 16 << 20          # bytes of one file grep will scan before reporting `remaining`
DEFAULT_WINDOW = 1 << 20          # strings windows over raw region bytes
MAX_WINDOW = 8 << 20
```

- [ ] **Step 5: Write `src/pare_firmware_mcp/contract.py`**

```python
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
```

- [ ] **Step 6: Write `server.py` and `README.md` and CI**

```python
# src/pare_firmware_mcp/server.py  (the apk worker's shape, verbatim pattern:
# pare-apk-mcp/src/pare_apk_mcp/server.py)
from __future__ import annotations

import importlib

from mcp.server.fastmcp import FastMCP

from pare_worker_kit import PRODUCES_META_KEY, RISK_TIER_META_KEY, run_worker
from pare_firmware_mcp.contract import TOOL_SPECS

try:
    tools_mod = importlib.import_module("pare_firmware_mcp.tools")
except ModuleNotFoundError as exc:
    # Only "tools.py does not exist yet" means stubs. Any other import failure
    # is a bug and must not turn every tool into a stub.
    if exc.name != "pare_firmware_mcp.tools":
        raise
    tools_mod = None


def build_server() -> FastMCP:
    server = FastMCP("pare-firmware-mcp")
    for spec in TOOL_SPECS:
        handler = getattr(tools_mod, spec.name, None) if tools_mod else None
        if handler is None:
            handler = _stub_for(spec.name)
        server.add_tool(handler, name=spec.name, description=spec.description,
                        meta={RISK_TIER_META_KEY: spec.risk_tier,
                              PRODUCES_META_KEY: spec.produces})
    return server


def _stub_for(name: str):
    async def _stub(**kwargs) -> str:
        import json
        return json.dumps({"summary": f"{name} not implemented in this build"})
    _stub.__name__ = name
    return _stub


def main() -> None:
    run_worker(build_server())
```

`README.md` (the tool table must list exactly `load`, `status`, `regions` at this stage — the Task-1 test pins it; later tasks add rows):

```markdown
# pare-firmware-mcp

A PARE analysis worker: opens a firmware image that already exists as a local
file and answers questions about it. It cannot touch a target, adapter, port
or bench; dumping and flashing live in `pare-hardware-mcp`. A loaded image is
read-only; a copy is verified by sha256 before analysis begins.

## Tools (implemented in this build)

| Tool | Tier | Produces |
|---|---|---|
| `load` | low | result |
| `status` | low | result |
| `regions` | low | result |

Phase 4 (candidate build) adds `plan` and `candidate`, both medium. See
`docs/superpowers/specs/2026-12-23-pare-firmware-mcp-design.md`.
```

`.github/workflows/test.yml`:

```yaml
name: test
on: [push, pull_request]
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v3
      - uses: actions/setup-python@v5
        with: {python-version: "3.12"}
      - run: uv venv && uv pip install -e ".[dev]"
      - run: .venv/bin/python -m pytest tests/unit -v
```

This workflow runs the **unit tier only**. `scripts/regression_real_image.py` (Task 16) is env-var driven against the real fixture and is NEVER invoked in CI — the fixture tree is never checked out here.

- [ ] **Step 7: Install, run, pass**

Run: `uv venv .venv && uv pip install -e ".[dev]"`
Run: `.venv/bin/python -m pytest tests/unit/test_contract.py -v`
Expected: PASS (8 tests)

- [ ] **Step 8: Commit**

```bash
git add pyproject.toml README.md .github/workflows/test.yml src tests
git commit -m "feat: worker scaffold + Phase-1 contract (import rule enforced by AST test)"
```

---

### Task 2: Session store — sha256 identity, read-only image, scratch quota

**Files:**
- Create: `src/pare_firmware_mcp/config.py`, `src/pare_firmware_mcp/session.py`
- Test: `tests/unit/test_config.py`, `tests/unit/test_session.py`

**Interfaces:**
- Consumes: nothing from Task 1 (this module is NOT imported by contract.py).
- Produces: `config.Config(store_root: pathlib.Path, store_max_bytes: int)` frozen dataclass and `config.load_config() -> Config` reading `PARE_FW_STORE` / `PARE_FW_STORE_MAX_BYTES`; `session.SessionStore(root: Path, max_bytes: int)` with `.open(image_path: str | Path, expected_sha256: str | None = None) -> ImageSession`; `session.ImageSession` with fields `session_id` (== the image sha256 hex), `image_path: Path`, `size: int`, `sha256: str`, `store_dir: Path`, and method `scratch_bytes() -> int`; named exceptions `session.ImageNotFound`, `session.Sha256Mismatch` (message contains both hashes), `session.ScratchFull`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_session.py
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from pare_firmware_mcp import session


def _image(tmp_path: Path, name: str = "img.bin", data: bytes = b"A" * 4096) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_identity_is_the_sha256_not_the_path(tmp_path):
    img = _image(tmp_path)
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    s1 = store.open(img)
    assert s1.session_id == hashlib.sha256(img.read_bytes()).hexdigest()
    assert s1.size == 4096
    # Re-opening the same bytes from a different path yields the SAME session id
    # and the same store dir (spec §1: identity is the sha256).
    img2 = _image(tmp_path, "copy.bin")
    s2 = store.open(img2)
    assert s2.session_id == s1.session_id
    assert s2.store_dir == s1.store_dir


def test_expected_sha256_mismatch_is_a_named_refusal(tmp_path):
    img = _image(tmp_path)
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    with pytest.raises(session.Sha256Mismatch) as exc:
        store.open(img, expected_sha256="0" * 64)
    msg = str(exc.value)
    assert "sha256 mismatch" in msg
    assert "0" * 64 in msg                       # the expected hash is named
    assert hashlib.sha256(img.read_bytes()).hexdigest() in msg   # and the actual one


def test_missing_image_is_named(tmp_path):
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    with pytest.raises(session.ImageNotFound):
        store.open(tmp_path / "nope.bin")


def test_the_loaded_image_is_never_written(tmp_path):
    # Spec §5 zone 1, promoted to an invariant: the worker never opens the
    # loaded path in write mode.
    img = _image(tmp_path)
    before = img.read_bytes(), img.stat().st_mtime_ns
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    store.open(img)
    assert (img.read_bytes(), img.stat().st_mtime_ns) == before


def test_store_dir_is_keyed_by_hash(tmp_path):
    img = _image(tmp_path)
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    s = store.open(img)
    assert s.store_dir == tmp_path / "store" / s.session_id
    assert s.store_dir.is_dir()


def test_get_rebuilds_a_session_after_a_restart(tmp_path):
    img = _image(tmp_path)
    sid = session.SessionStore(tmp_path / "store", max_bytes=1 << 20).open(img).session_id
    again = session.SessionStore(tmp_path / "store", max_bytes=1 << 20).get(sid)
    assert again.size == 4096
    assert again.read_image() == img.read_bytes()


def test_session_id_cannot_leave_the_store(tmp_path):
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    for bad in ("..", "../..", "/etc", "", "A" * 64):
        with pytest.raises(session.SessionError):
            store.get(bad)


def test_an_image_changed_after_load_is_refused(tmp_path):
    img = _image(tmp_path)
    s = session.SessionStore(tmp_path / "store", max_bytes=1 << 20).open(img)
    img.write_bytes(b"B" * 4096)
    with pytest.raises(session.Sha256Mismatch):
        s.read_image()
```

```python
# tests/unit/test_config.py
import os
from pathlib import Path

from pare_firmware_mcp.config import load_config


def test_defaults_without_env(monkeypatch, tmp_path):
    for k in ("PARE_FW_STORE", "PARE_FW_STORE_MAX_BYTES"):
        monkeypatch.delenv(k, raising=False)
    cfg = load_config()
    assert cfg.store_max_bytes == 268435456
    assert cfg.store_root.name == "pare-firmware-mcp"   # under ~/.local/state


def test_env_override(monkeypatch, tmp_path):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "fwstore"))
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", "1048576")
    cfg = load_config()
    assert cfg.store_root == tmp_path / "fwstore"
    assert cfg.store_max_bytes == 1048576


def test_bad_quota_is_named(monkeypatch, tmp_path):
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", "-1")
    try:
        load_config()
    except ValueError as e:
        assert "PARE_FW_STORE_MAX_BYTES" in str(e)
    else:
        raise AssertionError("bad quota must raise naming the variable")
```

- [ ] **Step 2: Run to see them fail**

Run: `.venv/bin/python -m pytest tests/unit/test_session.py tests/unit/test_config.py -v`
Expected: FAIL — `ModuleNotFoundError` for `pare_firmware_mcp.session` / `.config`

- [ ] **Step 3: Write `config.py`**

```python
"""Worker configuration, read from the environment.

This is a stdio worker: workers.yaml `env` is the operator's channel for stdio
workers (pare-hardware-mcp/config.py documents the networked-worker exception;
this worker is stdio per spec Decision P1). Two knobs only: where scratch
lives and how big it may get. The artifact root arrives in Phase 4 (Plan 2).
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
    # bytes held; extract() refuses with ScratchFull before crossing the cap.
    store_max_bytes: int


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
    return Config(store_root=Path(root), store_max_bytes=quota)
```

- [ ] **Step 4: Write `session.py`**

```python
"""Image sessions. Identity is sha256, never path (spec §1).

`open` streams the image through hashlib (a 32 MB dump must not double in
RAM), creates {store_root}/{sha256}/ and refuses — by name, with both hashes
in the message — when a supplied expected_sha256 disagrees. It is the copy
verification rule from spec §1: the refusal IS the point.
"""
from __future__ import annotations

import hashlib
import json
import re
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


class ScratchFull(SessionError):
    pass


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
        return sum(f.stat().st_size for f in self.store_dir.rglob("*") if f.is_file())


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
                f"the file is {digest}. Named refusal — analysis will not begin.")
        store_dir = self.root / digest
        store_dir.mkdir(parents=True, exist_ok=True)
        (store_dir / SESSION_FILE).write_text(
            json.dumps({"image_path": str(p.resolve()), "size": size}))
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
        meta = json.loads(meta_path.read_text())
        return ImageSession(session_id=session_id, image_path=Path(meta["image_path"]),
                            size=meta["size"], sha256=session_id, store_dir=store_dir)
```

(`get` is the re-entry after a process restart, from `session.json`. Session ids are model-supplied and become a path component, so anything but 64 hex digits is refused. `read_image` re-hashes the file, so an image that changed on disk is refused.)

- [ ] **Step 5: Run to pass**

Run: `.venv/bin/python -m pytest tests/unit/test_session.py tests/unit/test_config.py -v`
Expected: PASS (11 tests)

- [ ] **Step 6: Commit**

```bash
git add src/pare_firmware_mcp/config.py src/pare_firmware_mcp/session.py tests/unit/test_session.py tests/unit/test_config.py
git commit -m "feat: sha256-keyed image sessions — copy verification, read-only invariant, scratch quota"
```

---

### Task 3: The carve map — Region, coverage, gaps, overlap arithmetic

**Files:**
- Create: `src/pare_firmware_mcp/carve.py`
- Test: `tests/unit/test_carve.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `carve.Region` frozen dataclass `(region_id: str, offset: int, size: int, kind: str, name: str | None, confidence: str, provenance: str, evidence: tuple[str, ...])`; KINDS vocabulary `("padding","header","container","filesystem","region","payload","partition")`; CONFIDENCES `("exact","high","inferred","low")`; PROVENANCES `("console","inference","chip")`; `carve.CarveMap(image_size: int, regions: list[Region])` with `.gaps() -> list[tuple[int,int]]`, `.overlap_pairs() -> list[tuple[str,str]]`, `.explained_bytes: int`, `.coverage() -> dict` (keys `image_size`, `explained`, `gap_bytes`, `gaps`, `overlaps`), and `carve.make_region(...)` validating `offset >= 0`, `size > 0`, `offset+size <= image_size` (raises `carve.RegionOutOfRange`, named) and `region_id` convention `f"r{offset:08x}"`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_carve.py
import pytest

from pare_firmware_mcp import carve


def R(offset, size, kind="region", name=None, confidence="inferred",
      provenance="inference", evidence=("test",)):
    return carve.Region(region_id=f"r{offset:08x}", offset=offset, size=size,
                        kind=kind, name=name, confidence=confidence,
                        provenance=provenance, evidence=tuple(evidence))


def test_coverage_arithmetic_sums_to_the_byte_count_exactly():
    # Spec §8 counter-test: the map's numbers must add up, gap-for-gap.
    m = carve.CarveMap(1000, [R(0, 100), R(200, 300)])
    c = m.coverage()
    assert c["explained"] == 400
    assert c["gaps"] == [(100, 100), (500, 500)]
    assert c["explained"] + c["gap_bytes"] == 1000


def test_overlapping_regions_are_reported_as_overlapping_not_merged():
    # Spec §8 counter-test. Union arithmetic, overlap kept visible.
    m = carve.CarveMap(1000, [R(0, 200), R(100, 200)])
    assert m.overlap_pairs() == [("r00000000", "r00000064")]
    assert m.explained_bytes == 300          # union, not sum
    assert m.coverage()["gaps"] == [(300, 700)]


def test_region_outside_the_image_is_refused_by_name():
    with pytest.raises(carve.RegionOutOfRange):
        carve.make_region(offset=900, size=200, kind="region",
                          name=None, confidence="inferred",
                          provenance="inference", evidence=("x",), image_size=1000)


def test_empty_map_reports_the_whole_image_unexplained():
    m = carve.CarveMap(1000, [])
    assert m.coverage()["gaps"] == [(0, 1000)]
    assert m.explained_bytes == 0


def test_coverage_reports_what_the_map_cannot_account_for():
    # Spec §3: "here are the nine partitions" and "here are the 1.7 MB I
    # cannot account for" are different claims; only the second is honest.
    m = carve.CarveMap(33554432, [R(0x50000, 12582912, name="slot")])
    c = m.coverage()
    assert c["gaps"] == [(0, 0x50000), (0x50000 + 12582912, 33554432 - 0x50000 - 12582912)]


def test_every_overlapping_pair_is_reported():
    m = carve.CarveMap(1000, [R(0, 300), R(100, 100), R(150, 100)])
    assert m.overlap_pairs() == [("r00000000", "r00000064"), ("r00000000", "r00000096"),
                                 ("r00000064", "r00000096")]


def test_a_partition_names_bytes_without_explaining_them():
    m = carve.CarveMap(1000, [R(0, 500, kind="partition", name="Data1"), R(0, 100)])
    assert m.coverage()["explained"] == 100
    assert m.overlap_pairs() == []
    assert len(m.regions) == 2
```

- [ ] **Step 2: Run to see them fail**

Run: `.venv/bin/python -m pytest tests/unit/test_carve.py -v`
Expected: FAIL — `ModuleNotFoundError` for `pare_firmware_mcp.carve`

- [ ] **Step 3: Write `carve.py`**

```python
"""The carve map: the worker's central object (spec §3).

Regions carry offset, size, kind, confidence, provenance and the evidence
that produced them. Coverage is part of the map: gaps are named regions of
unexplained bytes, and overlaps are REPORTED, never merged — a disagreement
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
        return cls(d["image_size"], [Region(**{**r, "evidence": tuple(r["evidence"])})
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
```

- [ ] **Step 4: Run to pass**

Run: `.venv/bin/python -m pytest tests/unit/test_carve.py -v`
Expected: PASS (7 tests)

- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/carve.py tests/unit/test_carve.py
git commit -m "feat: carve map model — coverage, named gaps, overlaps reported not merged"
```

---

### Task 4: Erase-run segmentation and the entropy profile

**Files:**
- Create: `src/pare_firmware_mcp/scan.py` (this task creates it with the two segmentation functions; Task 7 adds the map driver to the same file)
- Test: `tests/unit/test_scan.py` (created here; extended by Task 7)

**Interfaces:**
- Consumes: `carve.Region/CarveMap/make_region` (Task 3).
- Produces: `scan.find_ff_runs(data: bytes, min_len: int) -> list[tuple[int, int]]` (offset, size; runs of `0xFF` at least `min_len`); `scan.entropy_profile(data: bytes, block: int = 4096) -> list[dict]` (`{"offset", "size", "entropy"}` per block, Shannon 0.0–8.0); `scan.entropy_peaks(profile: list[dict], *, threshold: float = 7.5, max_peaks: int = 50) -> list[dict]` (highest-first).

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_scan.py
from pare_firmware_mcp import scan


def test_ff_runs_found_at_start_middle_end_and_ignored_below_floor():
    data = (b"\xff" * 0x10000
            + b"ABCD" * 100
            + b"\xff" * 0x10000
            + b"xy"
            + b"\xff" * 100)          # short tail run, below the floor
    runs = scan.find_ff_runs(data, min_len=0x10000)
    assert runs == [(0, 0x10000), (0x10000 + 400, 0x10000)]


def test_adjacent_content_separates_runs_exactly():
    data = b"\x00" + b"\xff" * 0x10000 + b"\x00"
    assert scan.find_ff_runs(data, min_len=0x10000) == [(1, 0x10000)]


def _rand(n: int) -> bytes:
    # Deterministic high-entropy filler: repeated sha256 streams.
    import hashlib
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(i.to_bytes(8, "little")).digest()
        i += 1
    return bytes(out[:n])


def test_entropy_separates_random_from_flat():
    data = _rand(4096) + b"\x00" * 4096 + b"\xff" * 4096
    prof = scan.entropy_profile(data, block=4096)
    assert len(prof) == 3
    assert prof[0]["entropy"] > 7.0
    assert prof[1]["entropy"] < 0.1
    assert prof[2]["entropy"] < 0.1
    peaks = scan.entropy_peaks(prof)
    assert peaks and peaks[0]["offset"] == 0     # only the random block peaks


def test_profile_blocks_cover_the_data_exactly():
    data = _rand(10000)
    prof = scan.entropy_profile(data, block=4096)
    assert sum(b["size"] for b in prof) == 10000
```

- [ ] **Step 2: Run to see them fail**

Run: `.venv/bin/python -m pytest tests/unit/test_scan.py -v`
Expected: FAIL — `ModuleNotFoundError` for `pare_firmware_mcp.scan`

- [ ] **Step 3: Write the two functions in `scan.py`**

```python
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
```

- [ ] **Step 4: Run to pass**

Run: `.venv/bin/python -m pytest tests/unit/test_scan.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/scan.py tests/unit/test_scan.py
git commit -m "feat: 0xFF erase-run segmentation + Shannon entropy profile"
```

---

### Task 5: Container headers — uImage (recomputable CRCs), LZMA-alone, trivial magics

The shapes are fixed by the spike (findings Q1/Q3): legacy uImage at slot 0x100 (BE fields; hdr CRC = `zlib.crc32` with the field zeroed; data CRC = `crc32(compressed stream)`); payload compressed as **LZMA-alone** (props `5d`, dict **LE u32** 0x02000000, uncompressed size **LE u64**). The `531507.gz` lesson: a byte-level `1f8b` inside a compressed stream is a false positive — a magic hit is a *candidate* until the stream verifies.

**Files:**
- Create: `src/pare_firmware_mcp/formats/__init__.py` (empty), `src/pare_firmware_mcp/formats/uimage.py`, `src/pare_firmware_mcp/formats/lzmaalone.py`, `src/pare_firmware_mcp/formats/magic.py`
- Test: `tests/unit/test_uimage.py`, `tests/unit/test_lzmaalone.py`, `tests/unit/test_magic.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `uimage.UImageHeader` frozen dataclass `(magic, hdr_crc, time, data_size, load, entry, data_crc, os, arch, type_, comp: int, name: str)`; `uimage.parse(data: bytes, offset: int) -> UImageHeader | None` (None when the magic `0x27051956`, big-endian, is absent); `uimage.hdr_crc_ok(data, offset) -> bool`; `uimage.data_crc_ok(data, offset) -> bool | None` (None when the declared data size overruns the buffer: **truncated**, not failed); `uimage.TYPE_NAMES` (1 standalone, 2 kernel, 3 ramdisk, 4 multi, 5 firmware, 6 script).
  - `lzmaalone.AloneInfo` frozen dataclass `(props: int, dict_size: int, uncompressed_size: int | None, consumed: int)`; `lzmaalone.parse(data: bytes, offset: int) -> AloneInfo | None | str` — `None` when bytes[0] is not a plausible props byte or dict_size is not a power of two ≥ 0x1000; the string `"truncated"` when the data ends before the stream does; `consumed` = exact stream length via `lzma.LZMADecompressor(lzma.FORMAT_ALONE).unused_data`.
  - `magic.MAGICS: dict[str, bytes]` with keys `7z`, `gzip`, `pack`, `uimage`, `jffs2`, `squashfs`; `magic.gzip_extent(data, offset) -> int | None` (member length, decoded to its trailer); `magic.check_gzip`; `magic.seven_zip_extent(data, offset) -> int | None` (from the CRC-checked start header); `magic.check_zlib(data, offset) -> bool` (CMF/FLG `% 31 == 0` rule).

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_uimage.py
import struct, zlib

from pare_firmware_mcp.formats import uimage


def build(name: str, payload: bytes, *, wrong_crc: bool = False) -> bytes:
    data_crc = zlib.crc32(payload) & 0xFFFFFFFF
    if wrong_crc:
        data_crc ^= 0xDEAD
    hdr = struct.pack(">7I4B32s", 0x27051956, 0, 0x65000000, len(payload),
                      0x80000000, 0x802ECB00, data_crc, 5, 5, 2, 3, name.encode())
    hdr_crc = zlib.crc32(hdr) & 0xFFFFFFFF
    hdr = hdr[:4] + struct.pack(">I", hdr_crc) + hdr[8:]
    return hdr + payload


def test_parses_the_spike_shape():
    payload = b"k" * 4096
    blob = build("Linux Kernel Image", payload)
    h = uimage.parse(blob, 0)
    assert h is not None
    assert h.name == "Linux Kernel Image"
    assert h.data_size == 4096 and h.load == 0x80000000 and h.entry == 0x802ECB00
    assert (h.os, h.arch, h.type_, h.comp) == (5, 5, 2, 3)   # linux, mips, kernel, lzma
    assert uimage.hdr_crc_ok(blob, 0) is True
    assert uimage.data_crc_ok(blob, 0) is True          # data CRC over the payload


def test_deliberately_wrong_data_crc_is_named_not_silent():
    blob = build("Kernel", b"k" * 4096, wrong_crc=True)
    assert uimage.hdr_crc_ok(blob, 0) is True           # header self-consistent
    assert uimage.data_crc_ok(blob, 0) is False         # but payload CRC disagrees


def test_truncated_payload_reports_truncated():
    blob = build("Kernel", b"k" * 4096)[:4096 + 40]    # cut payload short
    assert uimage.data_crc_ok(blob, 0) is None          # overrun = truncated


def test_absent_magic_is_none():
    assert uimage.parse(b"\x00" * 64, 0) is None
```

```python
# tests/unit/test_lzmaalone.py
import lzma, struct

from pare_firmware_mcp.formats import lzmaalone

FILTERS = [{"id": lzma.FILTER_LZMA1, "preset": 9, "dict_size": 1 << 25}]


def vendor_form(payload: bytes) -> bytes:
    # Spike recipe: python writes -1 for the size field; the vendor writes the
    # explicit uncompressed size LE u64. dict 0x02000000 matches the vendor.
    c = bytearray(lzma.compress(payload, format=lzma.FORMAT_ALONE, filters=FILTERS))
    struct.pack_into("<Q", c, 5, len(payload))
    return bytes(c)


def test_vendor_form_parses_with_spike_fields():
    payload = b"payload" * 8192
    info = lzmaalone.parse(vendor_form(payload), 0)
    assert info is not None
    assert info.props == 0x5D
    assert info.dict_size == 0x02000000
    assert info.uncompressed_size == len(payload)
    assert info.consumed == len(vendor_form(payload))   # exact stream extent


def test_python_default_unknown_size_is_reported_as_none():
    c = lzma.compress(b"abc" * 1000, format=lzma.FORMAT_ALONE, filters=FILTERS)
    info = lzmaalone.parse(c, 0)
    assert info is not None
    assert info.uncompressed_size is None or info.uncompressed_size == len(b"abc" * 1000)


def test_truncated_stream_is_named():
    c = vendor_form(b"payload" * 8192)
    assert lzmaalone.parse(c[: len(c) // 2], 0) == "truncated"


def test_non_plausible_props_is_none():
    assert lzmaalone.parse(b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", 0) is None
```

```python
# tests/unit/test_magic.py
from pare_firmware_mcp.formats import magic


def test_gzip_hit_requires_stream_plausibility_not_just_1f8b():
    # The 531507.gz false positive (spike Q1): 1f8b inside a compressed stream.
    fake = b"\x1f\x8b\x08\x99" + b"\x00" * 64          # bad FLG: not a real member
    assert magic.check_gzip(fake, 0) is False
    import gzip
    real = gzip.compress(b"hello" * 100)
    assert magic.check_gzip(real, 0) is True
    assert magic.gzip_extent(real + b"tail", 0) == len(real)
    assert magic.gzip_extent(real[:-4], 0) is None      # short trailer


def test_zlib_header_rule():
    import zlib
    c = zlib.compress(b"z" * 100)
    assert magic.check_zlib(c, 0) is True
    assert magic.check_zlib(b"\x78\x05" + b"\x00" * 16, 0) is False   # bad FCHECK


def test_magic_table_has_the_shapes_the_core_claims_to_read():
    assert magic.MAGICS["7z"] == b"7z\xbc\xaf\x27\x1c"
    assert magic.MAGICS["pack"] == b"PACK"
    assert magic.MAGICS["uimage"] == bytes.fromhex("27051956")
    assert magic.MAGICS["jffs2"] == b"\x85\x19"         # 0x1985 LE
    assert magic.MAGICS["squashfs"] == b"hsqs"
```

- [ ] **Step 2: Run to see them fail**

Run: `.venv/bin/python -m pytest tests/unit/test_uimage.py tests/unit/test_lzmaalone.py tests/unit/test_magic.py -v`
Expected: FAIL — missing modules

- [ ] **Step 3: Write the three format modules**

```python
# src/pare_firmware_mcp/formats/uimage.py
"""Legacy uImage header (big-endian, 64 bytes), as found at slot 0x100 on the
target's Firmware slot (spike Q1). Both CRCs are recomputable with stdlib.

Layout: seven u32 (magic, hdr_crc, time, data_size, load, entry, data_crc),
four u8 (os, arch, type, comp), then a 32-byte name."""
from __future__ import annotations

import struct, zlib
from dataclasses import dataclass

MAGIC = 0x27051956
HDR_LEN = 64
_HDR = struct.Struct(">7I4B32s")
TYPE_NAMES = {1: "standalone", 2: "kernel", 3: "ramdisk", 4: "multi",
              5: "firmware", 6: "script"}


@dataclass(frozen=True)
class UImageHeader:
    magic: int
    hdr_crc: int
    time: int
    data_size: int
    load: int
    entry: int
    data_crc: int
    os: int
    arch: int
    type_: int
    comp: int
    name: str


def parse(data: bytes, offset: int) -> UImageHeader | None:
    if offset + HDR_LEN > len(data):
        return None
    *fields, raw_name = _HDR.unpack_from(data, offset)
    if fields[0] != MAGIC:
        return None
    name = raw_name.split(b"\x00", 1)[0].decode("utf-8", "replace")
    return UImageHeader(*fields, name=name)


def hdr_crc_ok(data: bytes, offset: int) -> bool:
    if offset + HDR_LEN > len(data):
        return False
    h = bytearray(data[offset:offset + HDR_LEN])
    struct.pack_into(">I", h, 4, 0)               # zero the field, then CRC the 64
    return zlib.crc32(h) == struct.unpack_from(">I", data, offset + 4)[0]


def data_crc_ok(data: bytes, offset: int) -> bool | None:
    h = parse(data, offset)
    if h is None:
        return None
    end = offset + HDR_LEN + h.data_size
    if end > len(data):
        return None                                # truncated: named, not failed
    return zlib.crc32(data[offset + HDR_LEN:end]) == h.data_crc
```

```python
# src/pare_firmware_mcp/formats/lzmaalone.py
"""LZMA-alone header: props byte | dict size LE u32 | uncompressed size LE u64.

Vendor form (spike Q1): props 0x5D, dict 0x02000000, explicit size. python's
FORMAT_ALONE writer may leave the size field as -1 (all FF); parse reports
that as None, not as 18446744073709551615. The consumed-stream extent is the
decompressor's own unused_data — the exact boundary the spike measured.
"""
from __future__ import annotations

import lzma, struct
from dataclasses import dataclass

UNKNOWN_SIZE = (1 << 64) - 1


@dataclass(frozen=True)
class AloneInfo:
    props: int
    dict_size: int
    uncompressed_size: int | None
    consumed: int


def parse(data: bytes, offset: int) -> AloneInfo | None | str:
    if offset + 13 > len(data) or data[offset] != 0x5D:
        return None
    dict_size = struct.unpack_from("<I", data, offset + 1)[0]
    if dict_size < 0x1000 or (dict_size & (dict_size - 1)) != 0:
        return None
    size_field = struct.unpack_from("<Q", data, offset + 5)[0]
    d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    try:
        # Output is discarded in 1 MiB steps: only the stream extent is wanted.
        d.decompress(data[offset:], 1 << 20)
        while not d.eof and not d.needs_input:
            d.decompress(b"", 1 << 20)
    except lzma.LZMAError:
        return None                                # not an LZMA stream after all
    if not d.eof:
        return "truncated"                         # liblzma does not raise on a short stream
    consumed = (len(data) - offset) - len(d.unused_data)
    size = None if size_field == UNKNOWN_SIZE else size_field
    return AloneInfo(props=0x5D, dict_size=dict_size,
                     uncompressed_size=size, consumed=consumed)
```

```python
# src/pare_firmware_mcp/formats/magic.py
"""The magic table the deterministic core claims to read, plus extent checks
for the containers with no module of their own. A magic HIT is a candidate
region, never a fact: the 531507.gz lesson (spike Q1) is that 1f8b bytes can
sit inside a compressed stream. An extent is reported only when the format
itself states it, so coverage never claims bytes nobody parsed."""
from __future__ import annotations

import struct, zlib

MAGICS = {
    "7z": b"7z\xbc\xaf\x27\x1c",
    "gzip": b"\x1f\x8b\x08",
    "pack": b"PACK",
    "uimage": b"\x27\x05\x19\x56",
    "jffs2": b"\x85\x19",            # 0x1985 little-endian
    "squashfs": b"hsqs",             # v4 little-endian
}


def gzip_extent(data: bytes, offset: int) -> int | None:
    """Length of the gzip member at offset, or None if it does not decode to
    its end (the CRC32 trailer is checked by zlib)."""
    if data[offset:offset + 3] != MAGICS["gzip"]:
        return None
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    buf = data[offset:offset + (1 << 16)]
    fed = offset + len(buf)
    try:
        while True:
            d.decompress(buf, 1 << 20)
            if d.eof:
                return fed - len(d.unused_data) - offset
            buf = d.unconsumed_tail
            if not buf:
                buf = data[fed:fed + (1 << 16)]
                if not buf:
                    return None
                fed += len(buf)
    except zlib.error:
        return None


def check_gzip(data: bytes, offset: int) -> bool:
    return gzip_extent(data, offset) is not None


def seven_zip_extent(data: bytes, offset: int) -> int | None:
    """Total archive length from the 32-byte start header, or None when the
    start-header CRC disagrees."""
    h = data[offset:offset + 32]
    if len(h) < 32 or h[:6] != MAGICS["7z"]:
        return None
    if zlib.crc32(h[12:32]) != struct.unpack_from("<I", h, 8)[0]:
        return None
    next_offset, next_size = struct.unpack_from("<QQ", h, 12)
    return 32 + next_offset + next_size


def check_zlib(data: bytes, offset: int) -> bool:
    if offset + 2 > len(data):
        return False
    cmf, flg = data[offset], data[offset + 1]
    if (cmf << 8 | flg) % 31 != 0 or cmf & 0x0F != 0x08:
        return False
    try:
        zlib.decompressobj().decompress(data[offset:offset + (1 << 16)])
    except zlib.error:
        return False
    return True
```

- [ ] **Step 4: Run to pass**

Run: `.venv/bin/python -m pytest tests/unit/test_uimage.py tests/unit/test_lzmaalone.py tests/unit/test_magic.py -v`
Expected: PASS (11 tests)

- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/formats tests/unit/test_uimage.py tests/unit/test_lzmaalone.py tests/unit/test_magic.py
git commit -m "feat: uImage + LZMA-alone + trivial magic parsers (CRCs recomputable per spike Q1)"
```

---

### Task 6: squashfs superblock (present / truncated / absent) and the JFFS2 node walk

Facts checked on the golden dump, 2026-12-23: Data1 is standard little-endian JFFS2. Magic `0x1985`, dirent `0xE001`, inode `0xE002`, cleanmarker `0x2003`, erase size `0x10000`. Obsolete nodes have the ACCURATE bit (`0x2000`) cleared in place, so their type reads `0xC002`, and their CRC only matches with the bit restored. The CRC is the kernel's `crc32(0, ...)`, not `zlib.crc32`.

**Files:**
- Create: `src/pare_firmware_mcp/formats/squashfs.py`, `src/pare_firmware_mcp/formats/jffs2.py`
- Test: `tests/unit/test_squashfs.py`, `tests/unit/test_jffs2.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `squashfs.Superblock` frozen dataclass `(inode_count, block_size, compression: str, modification_time, bytes_used)`; `squashfs.parse(data, offset=0) -> tuple[str, Superblock | None]` returning `("present", sb)`, `("truncated", None)` when the magic is there but the superblock or its `bytes_used` runs past the image end, or `("absent", None)`. The three-way distinction is a spec §8 counter-test.
  - `jffs2.Node` frozen dataclass `(offset, nodetype, totlen, hdr_crc_ok: bool, obsolete: bool)`; `jffs2.crc32(data) -> int`; `jffs2.parse_node(data, off, end) -> Node | None`; `jffs2.walk_nodes(data, start, end) -> list[Node]` (4-byte-aligned, skips erased `0xFF` gaps, ends at anything else); `jffs2.erase_size_evidence(nodes) -> int | None`; `jffs2.extent(data, nodes, end) -> int`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_squashfs.py
import struct

from pare_firmware_mcp.formats import squashfs


def sqs_block(bytes_used: int = 96) -> bytes:
    sb = bytearray(96)
    sb[0:4] = b"hsqs"
    struct.pack_into("<III", sb, 4, 37, 0x65000000, 131072)   # inodes, mtime, block size
    struct.pack_into("<HH", sb, 20, 1, 17)                    # gzip, block_log
    struct.pack_into("<HH", sb, 28, 4, 0)                     # version 4.0
    struct.pack_into("<Q", sb, 40, bytes_used)
    return bytes(sb)


def test_present_absent_truncated_are_three_different_answers():
    good = sqs_block()
    assert squashfs.parse(good, 0)[0] == "present"
    assert squashfs.parse(good)[1].inode_count == 37
    assert squashfs.parse(good)[1].block_size == 131072
    assert squashfs.parse(good)[1].compression == "gzip"
    assert squashfs.parse(b"\x00" * 96, 0)[0] == "absent"
    # Spec §8: a truncated superblock is reported as TRUNCATED, not absent.
    assert squashfs.parse(good[:40], 0)[0] == "truncated"
    # A superblock whose filesystem runs past the image end is truncated too.
    assert squashfs.parse(sqs_block(bytes_used=4096), 0)[0] == "truncated"
```

```python
# tests/unit/test_jffs2.py
import struct

from pare_firmware_mcp.formats import jffs2


def node(nodetype: int, totlen: int, *, break_crc: bool = False,
         obsolete: bool = False) -> bytes:
    crc = jffs2.crc32(struct.pack("<HHI", jffs2.MAGIC, nodetype, totlen))
    if break_crc:
        crc ^= 0xBEEF
    if obsolete:
        nodetype &= ~jffs2.ACCURATE                # cleared in place; CRC untouched
    return struct.pack("<HHII", jffs2.MAGIC, nodetype, totlen, crc) + b"\x00" * (totlen - 12)


def test_cleanmarker_matches_the_bytes_on_real_flash():
    # The 12-byte cleanmarker every little-endian JFFS2 erase block starts with.
    assert node(jffs2.TYPE_CLEANMARKER, 12) == bytes.fromhex("851903200c000000b1b01ee4")


def test_chain_walks_across_erased_gaps():
    data = (node(jffs2.TYPE_CLEANMARKER, 12) + node(jffs2.TYPE_DIRENT, 41) + b"\xff" * 3
            + b"\xff" * 64 + node(jffs2.TYPE_DIRENT, 40))
    nodes = jffs2.walk_nodes(data, 0, len(data))
    assert [n.nodetype for n in nodes] == [0x2003, 0xE001, 0xE001]
    assert all(n.hdr_crc_ok and not n.obsolete for n in nodes)


def test_obsolete_node_keeps_a_valid_crc():
    (n,) = jffs2.walk_nodes(node(jffs2.TYPE_INODE, 68, obsolete=True), 0, 68)
    assert n.obsolete is True and n.hdr_crc_ok is True
    assert n.nodetype == jffs2.TYPE_INODE


def test_node_crc_mismatch_is_low_confidence_and_named():
    data = node(jffs2.TYPE_DIRENT, 40, break_crc=True)
    (n,) = jffs2.walk_nodes(data, 0, len(data))
    assert n.hdr_crc_ok is False                   # named by the flag, kept not dropped


def test_magic_with_an_unknown_type_is_not_a_node():
    assert jffs2.walk_nodes(b"\x85\x19\x34\x12" + b"\x00" * 60, 0, 64) == []


def test_cleanmarker_alignment_names_the_erase_size():
    one = node(jffs2.TYPE_CLEANMARKER, 12)
    data = (one + b"\xff" * (0x10000 - 12)) * 3
    nodes = jffs2.walk_nodes(data, 0, len(data))
    assert len(nodes) == 3
    assert jffs2.erase_size_evidence(nodes) == 0x10000
    assert jffs2.extent(data, nodes, len(data)) == len(data)
```

- [ ] **Step 2: Run to see them fail**

Run: `.venv/bin/python -m pytest tests/unit/test_squashfs.py tests/unit/test_jffs2.py -v`
Expected: FAIL — missing modules

- [ ] **Step 3: Write the two modules**

```python
# src/pare_firmware_mcp/formats/squashfs.py
"""Squashfs v4 superblock: present / truncated / absent, as three answers.

Spec §8: "a truncated superblock is reported as truncated, not absent". The
96-byte little-endian v4 superblock: magic `hsqs`, u16 compression id at 20,
u16 major version at 28, u64 bytes_used at 40."""
from __future__ import annotations

import struct
from dataclasses import dataclass

MAGIC = b"hsqs"
SB_SIZE = 96
COMPRESSION = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}


@dataclass(frozen=True)
class Superblock:
    inode_count: int
    block_size: int
    compression: str
    modification_time: int
    bytes_used: int


def parse(data: bytes, offset: int = 0) -> tuple[str, Superblock | None]:
    if data[offset:offset + 4] != MAGIC:
        return "absent", None
    if offset + SB_SIZE > len(data):
        return "truncated", None
    inode_count, mtime, block_size = struct.unpack_from("<III", data, offset + 4)
    comp_id, = struct.unpack_from("<H", data, offset + 20)
    major, = struct.unpack_from("<H", data, offset + 28)
    bytes_used, = struct.unpack_from("<Q", data, offset + 40)
    if major != 4:
        return "absent", None                      # `hsqs` bytes, not a v4 superblock
    if bytes_used < SB_SIZE or offset + bytes_used > len(data):
        return "truncated", None                   # filesystem runs past the image end
    return "present", Superblock(
        inode_count=inode_count, block_size=block_size,
        compression=COMPRESSION.get(comp_id, f"unknown-{comp_id}"),
        modification_time=mtime, bytes_used=bytes_used)
```

```python
# src/pare_firmware_mcp/formats/jffs2.py
"""JFFS2 node walk (little-endian), per Linux include/uapi/linux/jffs2.h.

Common header, 12 bytes: magic u16 (0x1985) | nodetype u16 | totlen u32 |
hdr_crc u32. Nodes start on 4-byte boundaries. hdr_crc covers the first 8
bytes with the ACCURATE bit of nodetype set: on NOR flash the kernel marks a
node obsolete by clearing that bit in place and leaves the CRC alone.

The CRC is the kernel's crc32(0, ...), which has no pre- or post-inversion,
so it is not zlib.crc32 of the same bytes.

A CRC-disagreeing node of a known type is kept, flagged, and named in the
map's evidence (spec §8 counter-test), never dropped."""
from __future__ import annotations

import math, re, struct, zlib
from dataclasses import dataclass

MAGIC = 0x1985
MAGIC_BYTES = b"\x85\x19"
ACCURATE = 0x2000
TYPE_DIRENT = 0xE001
TYPE_INODE = 0xE002
TYPE_CLEANMARKER = 0x2003
KNOWN_TYPES = {TYPE_DIRENT, TYPE_INODE, TYPE_CLEANMARKER,
               0x2004, 0x2006, 0xE008, 0xE009}     # padding, summary, xattr, xref
_NOT_FF = re.compile(rb"[^\xff]")


@dataclass(frozen=True)
class Node:
    offset: int
    nodetype: int          # with the ACCURATE bit restored
    totlen: int
    hdr_crc_ok: bool
    obsolete: bool


def crc32(data: bytes) -> int:
    return zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF


def parse_node(data: bytes, off: int, end: int) -> Node | None:
    if off + 12 > end:
        return None
    magic, raw_type, totlen, crc = struct.unpack_from("<HHII", data, off)
    nodetype = raw_type | ACCURATE
    if magic != MAGIC or nodetype not in KNOWN_TYPES:
        return None
    if totlen < 12 or off + totlen > end:
        return None
    ok = crc32(struct.pack("<HHI", magic, nodetype, totlen)) == crc
    return Node(offset=off, nodetype=nodetype, totlen=totlen, hdr_crc_ok=ok,
                obsolete=not raw_type & ACCURATE)


def walk_nodes(data: bytes, start: int, end: int) -> list[Node]:
    """Nodes from start. Erased 0xFF gaps between nodes are skipped; anything
    else that is not a node ends the walk."""
    out: list[Node] = []
    off = start
    while (node := parse_node(data, off, end)) is not None:
        out.append(node)
        off += (node.totlen + 3) & ~3
        m = _NOT_FF.search(data, off, end)
        if m is None:
            break
        off = m.start()
        if (off - start) % 4:
            break
    return out


def erase_size_evidence(nodes: list[Node]) -> int | None:
    offs = [n.offset for n in nodes if n.nodetype == TYPE_CLEANMARKER]
    if len(offs) < 2:
        return None
    g = math.gcd(*(b - a for a, b in zip(offs, offs[1:])))
    return g if g >= 0x1000 and g & (g - 1) == 0 else None


def extent(data: bytes, nodes: list[Node], end: int) -> int:
    """Bytes from the first node to the end of the filesystem: the last node,
    rounded up to an erase block when cleanmarkers state the block size and
    the remainder of the block is erased."""
    start = nodes[0].offset
    stop = min(end, nodes[-1].offset + ((nodes[-1].totlen + 3) & ~3))
    erase = erase_size_evidence(nodes)
    if erase:
        block_end = start + -(-(stop - start) // erase) * erase
        if block_end <= end and _NOT_FF.search(data, stop, block_end) is None:
            stop = block_end
    return stop - start
```

- [ ] **Step 4: Run to pass**

Run: `.venv/bin/python -m pytest tests/unit/test_squashfs.py tests/unit/test_jffs2.py -v`
Expected: PASS (7 tests)

- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/formats/squashfs.py src/pare_firmware_mcp/formats/jffs2.py tests/unit/test_squashfs.py tests/unit/test_jffs2.py
git commit -m "feat: squashfs 3-way superblock + JFFS2 node walk with named CRC failures"
```

---

### Task 7: The synthetic corpus (§8) and the scan → CarveMap driver

**Files:**
- Create: `tests/fixtures/__init__.py`, `tests/fixtures/synth.py`
- Modify: `src/pare_firmware_mcp/scan.py` (append the driver)
- Test: extend `tests/unit/test_scan.py`

**Interfaces:**
- Consumes: Tasks 3–6 producers (`make_region`, `find_ff_runs`, `uimage`, `lzmaalone`, `squashfs`, `jffs2`, `magic`).
- Produces: `synth.build_image() -> bytes` (the §8 corpus, deterministic) and `synth.LAYOUT_LOG_TEXT: str` (a `uart_session.log`-shaped fake console log, consumed by Task 14); `scan.scan_image(path: Path) -> tuple[CarveMap, list[dict]]` (map + entropy profile); scan region kinds/evidence as pinned by the tests below.

- [ ] **Step 1: Write the failing tests (append to tests/unit/test_scan.py)**

```python
# append to tests/unit/test_scan.py
import lzma, struct
from pathlib import Path

from pare_firmware_mcp import carve, scan
from tests.fixtures import synth


def _scan(tmp_path):
    img = tmp_path / "synth.bin"
    img.write_bytes(synth.build_image())
    m, profile = scan.scan_image(img)
    return m, img.read_bytes(), profile


def test_every_claimed_structure_in_the_corpus_is_found(tmp_path):
    m, data, _ = _scan(tmp_path)
    kinds = {(r.kind, r.name) for r in m.regions}
    assert ("padding", "erase-run") in kinds
    assert ("filesystem", "squashfs") in kinds
    assert ("filesystem", "jffs2") in kinds
    assert ("container", "lzma-alone") in kinds
    assert ("container", "gzip") in kinds
    assert ("container", "7z") in kinds
    assert sum(1 for r in m.regions if r.kind == "header" and r.name == "uimage") == 2
    # The corpus ends with a gzip false positive: only the real member counts.
    assert sum(1 for r in m.regions if r.name == "gzip") == 1


def test_truncated_superblock_is_reported_truncated_not_absent(tmp_path):
    m, data, _ = _scan(tmp_path)
    trunc = [r for r in m.regions if r.kind == "filesystem" and r.name == "squashfs-truncated"]
    assert trunc and trunc[0].evidence[0].startswith("squashfs superblock truncated")


def test_crc_broken_jffs2_node_is_low_confidence_and_named(tmp_path):
    m, data, _ = _scan(tmp_path)
    jnodes = [r for r in m.regions if r.kind == "filesystem" and r.name == "jffs2-node"]
    assert any(r.confidence == "low" and any("hdr_crc" in e for e in r.evidence)
               for r in jnodes)


def test_crc_broken_uimage_is_named(tmp_path):
    m, data, _ = _scan(tmp_path)
    uimgs = [r for r in m.regions if r.name == "uimage"]
    bad = [r for r in uimgs if r.confidence == "low"]
    assert len(bad) == 1 and any("data CRC" in e for e in bad[0].evidence)


def test_coverage_arithmetic_sums_to_the_byte_count_exactly(tmp_path):
    m, data, _ = _scan(tmp_path)
    c = m.coverage()
    assert c["image_size"] == len(data)
    assert c["explained"] + c["gap_bytes"] == len(data)


def test_nothing_inferred_is_claimed_as_exact(tmp_path):
    # "exact" is reserved for console evidence (Phase 3). Inference tops out
    # at "high" (verified containers) or "inferred"/"low".
    m, _, _ = _scan(tmp_path)
    assert all(r.confidence != "exact" for r in m.regions)
    assert all(r.provenance == "inference" for r in m.regions)
```

- [ ] **Step 2: Run to see them fail**

Run: `.venv/bin/python -m pytest tests/unit/test_scan.py -v`
Expected: FAIL — `synth` missing / driver missing

- [ ] **Step 3: Write `tests/fixtures/synth.py`**

```python
"""The §8 unit corpus: a synthetic image containing exactly the structures the
core claims to parse — 0xFF erase runs, genuine JFFS2 node headers
(one CRC-broken), a squashfs superblock (full AND truncated), 7z/gzip/LZMA
members, a uImage with a DELIBERATELY WRONG CRC and a sound one. Built by the
test, never committed as a blob."""
from __future__ import annotations

import lzma, struct, zlib

from pare_firmware_mcp.formats import jffs2

LAYOUT_LOG_TEXT = """\
[08:41:42.671] [    1.404000] Creating 4 MTD partitions on "raspi":
[08:41:42.671] [    1.408000] 0x000000000000-0x000002000000 : "ALL"
[08:41:42.687] [    1.416000] 0x000000000000-0x000000030000 : "Bootloader"
[08:41:42.687] [    1.424000] 0x000000030000-0x000000040000 : "Config"
[08:41:42.703] [    1.428000] 0x000000040000-0x000000050000 : "Factory"
"""

KERNEL_TEXT = b"Linux version 3.10.14 (root@ubuntu) #1 SMP\n"
LZMA_PAYLOAD = (b"payload- BusyBox v1.24.1 " * 273) + b"tail"


def _uimage(name: str, payload: bytes, *, wrong_crc: bool) -> bytes:
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    if wrong_crc:
        dcrc ^= 0xDEAD
    hdr = struct.pack(">7I4B32s", 0x27051956, 0, 0, len(payload), 0x80000000,
                      0x802ECB00, dcrc, 5, 5, 2, 3, name.encode())
    hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
    return hdr[:4] + struct.pack(">I", hcrc) + hdr[8:] + payload


def jffs2_node(nodetype: int, totlen: int, *, break_crc=False) -> bytes:
    crc = jffs2.crc32(struct.pack("<HHI", jffs2.MAGIC, nodetype, totlen))
    if break_crc:
        crc ^= 0xBEEF
    return struct.pack("<HHII", jffs2.MAGIC, nodetype, totlen, crc) + b"\x00" * (totlen - 12)


def _7z_empty() -> bytes:
    start = b"\x00" * 20                             # next header: offset 0, size 0, crc 0
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start


def _lzma_alone(payload: bytes) -> bytes:
    c = bytearray(lzma.compress(payload, format=lzma.FORMAT_ALONE,
                                filters=[{"id": lzma.FILTER_LZMA1, "preset": 9,
                                          "dict_size": 1 << 25}]))
    struct.pack_into("<Q", c, 5, len(payload))      # vendor form (spike Q1)
    return bytes(c)


def build_image() -> bytes:
    import gzip
    parts: list[bytes] = []
    parts.append(b"\xff" * 0x10000)                              # erase run
    sound = _uimage("Kernel A", KERNEL_TEXT + b"\x11" * (4096 - len(KERNEL_TEXT)), wrong_crc=False)
    parts.append(sound)
    parts.append(_uimage("Kernel Bad", b"\x22" * 4096, wrong_crc=True))
    parts.append(b"\xff" * 0x10000)                              # erase run
    parts.append(_lzma_alone(LZMA_PAYLOAD))
    parts.append(gzip.compress(b"hello " * 4096))
    parts.append(_7z_empty())
    parts.append(squashfs_block())                               # full superblock
    parts.append(squashfs_block(bytes_used=1 << 30))             # runs past the image end
    parts.append(jffs2_node(jffs2.TYPE_CLEANMARKER, 12))
    parts.append(jffs2_node(jffs2.TYPE_DIRENT, 40))
    parts.append(jffs2_node(jffs2.TYPE_INODE, 68))
    parts.append(b"gap!")
    parts.append(jffs2_node(jffs2.TYPE_DIRENT, 40, break_crc=True))
    parts.append(b"gap gap gap" * 64)                            # unexplained bytes
    parts.append(b"\x1f\x8b\x08\x99" + b"\x00" * 32)            # gzip FALSE POSITIVE
    return b"".join(parts)


def squashfs_block(bytes_used: int = 96) -> bytes:
    sb = bytearray(96)
    sb[0:4] = b"hsqs"
    struct.pack_into("<III", sb, 4, 37, 0x65000000, 131072)   # inodes, mtime, block size
    struct.pack_into("<HH", sb, 20, 1, 17)                    # gzip, block_log
    struct.pack_into("<HH", sb, 28, 4, 0)                     # version 4.0
    struct.pack_into("<Q", sb, 40, bytes_used)
    return bytes(sb)
```

(The `1f8b 08 99` tail is the corpus's deliberate false positive: it must produce NO gzip region, because `gzip_extent` fails — the 531507.gz lesson encoded as a test.)

- [ ] **Step 4: Write the driver (append to `scan.py`)**

```python
# append to src/pare_firmware_mcp/scan.py
from pathlib import Path

from pare_firmware_mcp.carve import CarveMap, Region, make_region
from pare_firmware_mcp.formats import jffs2, lzmaalone, magic, squashfs, uimage


def _uimage(data: bytes, off: int) -> dict | None:
    h = uimage.parse(data, off)
    if h is None:
        return None
    hdr_ok = uimage.hdr_crc_ok(data, off)
    dcrc = uimage.data_crc_ok(data, off)
    ev = [f"name={h.name!r} load=0x{h.load:x} entry=0x{h.entry:x}"]
    if not hdr_ok:
        ev.insert(0, "uImage hdr CRC mismatch")
    if dcrc is None:
        ev.insert(0, f"uImage declared data {h.data_size} B runs past end (truncated)")
    elif not dcrc:
        ev.insert(0, f"uImage data CRC mismatch (declared {h.data_crc:#010x})")
    if hdr_ok and dcrc:
        ev.insert(0, f"uImage hdr CRC ok; data CRC ok ({h.data_size} B)")
    # A size from a header whose own CRC fails is not a fact: claim the header only.
    size = uimage.HDR_LEN + (h.data_size if hdr_ok else 0)
    return dict(size=size, kind="header", name="uimage",
                confidence="high" if hdr_ok and dcrc else "low", evidence=ev)


def _lzma(data: bytes, off: int) -> dict | None:
    info = lzmaalone.parse(data, off)
    if not isinstance(info, lzmaalone.AloneInfo):
        return None
    return dict(size=info.consumed, kind="container", name="lzma-alone",
                confidence="high",
                evidence=[f"LZMA-alone props 5d dict {info.dict_size:#x} "
                          f"uncompressed {info.uncompressed_size} "
                          f"consumed {info.consumed} B"])


def _gzip(data: bytes, off: int) -> dict | None:
    size = magic.gzip_extent(data, off)
    if size is None:
        return None
    return dict(size=size, kind="container", name="gzip", confidence="high",
                evidence=[f"gzip member of {size} B decodes to its trailer"])


def _7z(data: bytes, off: int) -> dict | None:
    size = magic.seven_zip_extent(data, off)
    if size is None:
        return dict(size=6, kind="container", name="7z", confidence="low",
                    evidence=["7z magic; start header CRC mismatch"])
    return dict(size=size, kind="container", name="7z", confidence="inferred",
                evidence=[f"7z start header CRC ok; archive is {size} B"])


def _squashfs(data: bytes, off: int) -> dict | None:
    verdict, sb = squashfs.parse(data, off)
    if verdict == "present":
        return dict(size=sb.bytes_used, kind="filesystem", name="squashfs",
                    confidence="inferred",
                    evidence=[f"squashfs superblock: {sb.inode_count} inodes, "
                              f"block {sb.block_size}, {sb.compression}, "
                              f"{sb.bytes_used} B"])
    if verdict == "truncated":
        return dict(size=squashfs.SB_SIZE, kind="filesystem",
                    name="squashfs-truncated", confidence="low",
                    evidence=[f"squashfs superblock truncated at 0x{off:x}, or "
                              "its bytes_used runs past the image end"])
    return None


def _jffs2(data: bytes, off: int) -> dict | None:
    nodes = jffs2.walk_nodes(data, off, len(data))
    if not nodes:
        return None
    bad = [x for x in nodes if not x.hdr_crc_ok]
    ev = [f"JFFS2 chain of {len(nodes)} nodes, "
          f"{sum(x.obsolete for x in nodes)} obsolete"]
    ev += [f"node at 0x{x.offset:x} hdr_crc mismatch" for x in bad[:5]]
    erase = jffs2.erase_size_evidence(nodes)
    if erase:
        ev.append(f"erase size {erase:#x} (cleanmarker spacing); adjacent JFFS2 "
                  "partitions read as one region without layout evidence")
    return dict(size=jffs2.extent(data, nodes, len(data)), kind="filesystem",
                name="jffs2" if len(nodes) >= 3 else "jffs2-node",
                confidence="low" if bad else "inferred", evidence=ev)


_PROBES = ((magic.MAGICS["uimage"], _uimage), (b"\x5d\x00\x00", _lzma),
           (magic.MAGICS["gzip"], _gzip), (magic.MAGICS["7z"], _7z),
           (magic.MAGICS["squashfs"], _squashfs), (magic.MAGICS["jffs2"], _jffs2))


def scan_bytes(data: bytes) -> CarveMap:
    """Deterministic scan: erase runs plus magic dispatch. Every region names
    the evidence that produced it; confidence never reaches 'high' without a
    verified stream or CRC."""
    n = len(data)
    regions: list[Region] = [
        make_region(offset=off, size=size, kind="padding", name="erase-run",
                    confidence="high", provenance="inference",
                    evidence=(f"0xFF run {size} B at 0x{off:x}",), image_size=n)
        for off, size in find_ff_runs(data)]
    for needle, probe in _PROBES:
        off = data.find(needle)
        while off != -1:
            hit = probe(data, off)
            step = 1
            if hit is not None:
                hit["size"] = min(hit["size"], n - off)
                hit["evidence"] = tuple(hit["evidence"])
                regions.append(make_region(offset=off, provenance="inference",
                                           image_size=n, **hit))
                if probe is _jffs2:
                    step = hit["size"]         # its inner nodes are not new regions
            off = data.find(needle, off + step)
    return CarveMap(n, regions)


def scan_image(path: Path) -> tuple[CarveMap, list[dict]]:
    data = Path(path).read_bytes()
    return scan_bytes(data), entropy_profile(data)
```

- [ ] **Step 5: Run to pass**

Run: `.venv/bin/python -m pytest tests/unit/test_scan.py -v`
Expected: PASS (10 tests total in the file)

- [ ] **Step 6: Commit**

```bash
git add tests/fixtures src/pare_firmware_mcp/scan.py tests/unit/test_scan.py
git commit -m "feat+test: synthetic §8 corpus + scan driver — counter-tests all pass (truncated!=absent, bad CRCs named, coverage exact)"
```

---

### Task 8: Wire `load`, `status`, `regions` — handlers, map cache, bounded output

**Files:**
- Create: `src/pare_firmware_mcp/tools.py`
- Test: `tests/unit/test_tools.py`

**Interfaces:**
- Consumes: `session.SessionStore` (Task 2), `scan.scan_image` (Task 7), `carve.CarveMap.to_dict` (Task 3), `limits` (Task 1).
- Produces: async handlers `load(image_path, expected_sha256=None) -> str`, `status(session) -> str`, `regions(session, region_id=None, kind=None, max_regions=None) -> str` (FastMCP builds the wire schema from these signatures, so the names must match the contract), each returning a JSON string; module-level `tools.SESSIONS: dict[str, ImageSession]` and `tools.STORE: SessionStore` (tests rebuild both); `tools._ok(summary, **kw) -> str` and `tools._err(message) -> str` used by every later task; cache file `{store_dir}/carve.json` (a re-load of a known sha256 does NOT re-scan).

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_tools.py
import json
from pathlib import Path

import pytest

from pare_firmware_mcp import session, tools
from tests.fixtures import synth


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", str(8 << 20))
    tools.STORE = session.SessionStore.from_config()
    tools.SESSIONS = {}
    return tools.STORE


@pytest.fixture
def image(tmp_path):
    p = tmp_path / "synth.bin"
    p.write_bytes(synth.build_image())
    return p


async def test_load_returns_identity_regions_coverage(store, image):
    import hashlib
    out = json.loads(await tools.load(str(image)))
    assert out["sha256"] == hashlib.sha256(image.read_bytes()).hexdigest()
    assert len(out["sha256"]) == 64
    assert out["size"] == image.stat().st_size
    assert out["regions"] and all("region_id" in r for r in out["regions"])
    assert out["coverage"]["explained"] + out["coverage"]["gap_bytes"] == out["size"]
    assert out["session"] == out["sha256"]


async def test_load_refuses_sha256_mismatch_by_name(store, image):
    out = json.loads(await tools.load(str(image), expected_sha256="0" * 64))
    assert "sha256 mismatch" in out["error"]


async def test_second_load_uses_the_cache_not_the_scanner(store, image, monkeypatch):
    calls = 0
    real = tools.scan.scan_image
    def counting(p):
        nonlocal calls
        calls += 1
        return real(p)
    monkeypatch.setattr(tools.scan, "scan_image", counting)
    await tools.load(str(image))
    assert calls == 1
    await tools.load(str(image))
    assert calls == 1                       # carve.json served it


async def test_status_reports_map_and_scratch(store, image):
    out = json.loads(await tools.load(str(image)))
    st = json.loads(await tools.status(out["session"]))
    assert st["map_cached"] is True
    assert st["scratch_bytes"] > 0
    assert st["scratch_limit"] == 8 << 20
    assert len(st["coverage"]["gaps"]) == len(out["coverage"]["gaps"])


async def test_regions_is_bounded_with_limit_applied_and_remaining(store, image):
    out = json.loads(await tools.load(str(image)))
    r = json.loads(await tools.regions(out["session"], max_regions=2))
    assert len(r["regions"]) == 2
    assert r["limit_applied"] == 2
    assert r["remaining"] == len(out["regions"]) - 2
    one = json.loads(await tools.regions(out["session"], region_id=r["regions"][0]["region_id"]))
    assert one["region"]["region_id"] == r["regions"][0]["region_id"]
    assert one["region"]["evidence"]


def test_handler_parameters_match_the_contract():
    # FastMCP builds the wire schema from the handler signature, not from
    # ToolSpec.input_schema, so the two must name the same arguments.
    import inspect
    from pare_firmware_mcp.contract import TOOL_SPECS
    for spec in TOOL_SPECS:
        params = set(inspect.signature(getattr(tools, spec.name)).parameters)
        assert params == set(spec.input_schema["properties"]), spec.name
```

- [ ] **Step 2: Run to see them fail**

Run: `.venv/bin/python -m pytest tests/unit/test_tools.py -v`
Expected: FAIL — `tools` missing

- [ ] **Step 3: Write `tools.py`**

```python
"""Handlers: one function per contract tool, by contract name.

server.py getattr-matches these names. Every handler returns a JSON string;
_ok carries a summary line plus structured fields, _err carries a NAMED
refusal (the spec's refusals are always named: mismatch, not found, refused).
Disk work is real I/O over 32 MB buffers: run it off the event loop with
asyncio.to_thread when a call is more than a dict lookup.
"""
from __future__ import annotations

import asyncio
import json

from pare_firmware_mcp import limits, scan
from pare_firmware_mcp.session import ImageSession, SessionError, SessionStore

STORE = SessionStore.from_config()
SESSIONS: dict[str, ImageSession] = {}
CACHE_NAME = "carve.json"


def _ok(summary: str, **kw) -> str:
    return json.dumps({"summary": summary, **kw})


def _err(message: str) -> str:
    return json.dumps({"summary": message, "error": message})


def _load_compute(image_path: str, expected_sha256: str | None) -> dict:
    sess = STORE.open(image_path, expected_sha256=expected_sha256)
    SESSIONS[sess.session_id] = sess
    cache = sess.store_dir / CACHE_NAME
    used_cache = cache.is_file()
    if used_cache:
        data = json.loads(cache.read_text())
    else:
        m, profile = scan.scan_image(sess.image_path)
        data = m.to_dict()
        data["entropy_peaks"] = scan.entropy_peaks(profile, max_peaks=20)
        cache.write_text(json.dumps(data))
    return {"session": sess.session_id, "sha256": sess.sha256, "size": sess.size,
            "image_path": str(sess.image_path), "regions": data["regions"],
            "coverage": data["coverage"], "entropy_peaks": data["entropy_peaks"],
            "map_source": "cache" if used_cache else "scan",
            "scratch_bytes": sess.scratch_bytes()}


async def load(image_path: str, expected_sha256: str | None = None) -> str:
    try:
        d = await asyncio.to_thread(_load_compute, image_path, expected_sha256)
    except SessionError as exc:
        return _err(str(exc))
    capped = d["regions"][:limits.DEFAULT_MAX_REGIONS]
    return _ok(f"loaded {d['size']} B image, identity {d['sha256'][:16]}…",
               **{**d, "regions": capped,
                  "limit_applied": limits.DEFAULT_MAX_REGIONS,
                  "remaining": len(d["regions"]) - len(capped)})


def _session(session_id: str) -> ImageSession:
    """The live session, or one rebuilt from the store. Raises SessionError."""
    if session_id not in SESSIONS:
        SESSIONS[session_id] = STORE.get(session_id)
    return SESSIONS[session_id]


def _status_compute(session_id: str) -> dict:
    sess = _session(session_id)
    cache = sess.store_dir / CACHE_NAME
    d = json.loads(cache.read_text()) if cache.is_file() else None
    return {"session": sess.session_id, "sha256": sess.sha256,
            "map_cached": d is not None,
            "region_count": len(d["regions"]) if d else 0,
            "coverage": d["coverage"] if d else None,
            "scratch_bytes": sess.scratch_bytes(),
            "scratch_limit": STORE.max_bytes}


async def status(session: str) -> str:
    try:
        d = await asyncio.to_thread(_status_compute, session)
    except SessionError as exc:
        return _err(str(exc))
    return _ok("session state", **d)


async def regions(session: str, region_id: str | None = None,
                  kind: str | None = None,
                  max_regions: int | None = None) -> str:
    try:
        sess = _session(session)
    except SessionError as exc:
        return _err(str(exc))
    cache = sess.store_dir / CACHE_NAME
    if not cache.is_file():
        return _err("no carve map for this session yet: call load first")
    d = json.loads(cache.read_text())
    rs = d["regions"]
    if region_id is not None:
        hit = [r for r in rs if r["region_id"] == region_id]
        if not hit:
            return _err(f"no region {region_id!r}")
        return _ok("one region", region=hit[0])
    if kind is not None:
        rs = [r for r in rs if r["kind"] == kind]
    cap = max(1, min(max_regions or limits.DEFAULT_MAX_REGIONS, limits.MAX_REGIONS))
    return _ok(f"{len(rs)} regions", regions=rs[:cap], limit_applied=cap,
               remaining=max(0, len(rs) - cap), coverage=d["coverage"])
```

- [ ] **Step 4: Run to pass**

Run: `.venv/bin/python -m pytest tests/unit/test_tools.py -v`
Expected: PASS (6 tests)

- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/tools.py tests/unit/test_tools.py
git commit -m "feat: load/status/regions handlers with carve.json cache and bounded regions"
```

---

### Task 9 (Phase 2): The capability probe

Spec §4: `status` carries the capability probe — which external extractors were found, at which version. The probe exists because that list is a property of whichever machine runs the worker (spec §8 measured: binwalk present, unblob absent, no MIPS qemu) and it changes. Nothing in this repo depends on any of these binaries.

**Files:**
- Create: `src/pare_firmware_mcp/probe.py`
- Modify: `src/pare_firmware_mcp/tools.py` (status gains `"capabilities"`), `README.md` (one sentence: Phase 2 in progress — do not list tools yet not implemented)
- Test: `tests/unit/test_probe.py`

**Interfaces:**
- Consumes: `shutil`, `subprocess` only.
- Produces: `probe.ToolInfo` frozen dataclass `(name, path: str | None, version: str | None, error: str | None)`; `probe.EXT_TOOLS: tuple[str, ...] = ("binwalk", "jffs2reader", "mkfs.jffs2", "sumtool", "unsquashfs", "mksquashfs", "7z")`; `probe.probe() -> list[ToolInfo]` — `shutil.which` for presence, one subprocess (2 s timeout) for version, with per-tool arguments because squashfs-tools, 7z and binwalk do not answer `--version`; NEVER at import time; results are safe to cache in the handler for the process lifetime.

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_probe.py
import importlib
import os
import stat
import subprocess

from pare_firmware_mcp import probe


def _fake(tmp_path, name: str, version_text: str) -> str:
    p = tmp_path / name
    p.write_text(f"#!/bin/sh\necho {version_text}\n")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


def test_present_tool_is_reported_with_version(tmp_path, monkeypatch):
    _fake(tmp_path, "jffs2reader", "jffs2reader 2.1.1")
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    found = {t.name: t for t in probe.probe()}
    assert found["jffs2reader"].path.startswith(str(tmp_path))
    assert found["jffs2reader"].version == "2.1.1"
    assert found["jffs2reader"].error is None


def test_absent_tool_is_named_absent_not_guessed(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))       # empty PATH
    found = {t.name: t for t in probe.probe()}
    assert all(t.path is None and "not found" in t.error for t in found.values())


def test_probe_runs_nothing_at_import(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("subprocess at import time")
    monkeypatch.setattr(subprocess, "run", refuse)
    importlib.reload(probe)


def test_version_command_failure_is_named_not_fatal(tmp_path, monkeypatch):
    p = tmp_path / "binwalk"
    p.write_text("#!/bin/sh\nexit 3\n")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    found = {t.name: t for t in probe.probe()}
    assert found["binwalk"].path is not None
    assert found["binwalk"].version is None
    assert "version probe failed" in found["binwalk"].error
```

- [ ] **Step 2: Run to see them fail**

Run: `.venv/bin/python -m pytest tests/unit/test_probe.py -v`
Expected: FAIL — `probe` missing

- [ ] **Step 3: Write `probe.py`**

```python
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
```

- [ ] **Step 4: Add capabilities to `status` in tools.py and pass**

In `_status_compute`, add `"capabilities": [vars(t) for t in probe.probe()]` to the returned dict; import `probe` in `tools.py`. In `test_tools.py`, import `probe` and add to `test_status_reports_map_and_scratch`: `assert {c["name"] for c in st["capabilities"]} == set(probe.EXT_TOOLS)`.

Run: `.venv/bin/python -m pytest tests/unit/test_probe.py tests/unit/test_tools.py -v`
Expected: PASS (10 tests)

- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/probe.py src/pare_firmware_mcp/tools.py tests/unit/test_probe.py tests/unit/test_tools.py README.md
git commit -m "feat(Phase 2): capability probe surfaced in status"
```

### Task 10 (Phase 2): extract + tree — container extractors, idempotency, quota

**Files:**
- Create: `src/pare_firmware_mcp/extract.py`
- Modify: `src/pare_firmware_mcp/contract.py` (add `extract`, `tree`), `src/pare_firmware_mcp/tools.py` (handlers), `README.md` (add rows), `tests/unit/test_contract.py` (`EXPECTED = {"load","status","regions","extract","tree"}`; replace `test_phase_1_is_all_low` with `test_read_tools_are_low_and_extract_is_medium` asserting tiers `{"load","status","regions","tree"} == low`, `extract == medium` per spec §4)
- Test: `tests/unit/test_extract.py`

**Interfaces:**
- Consumes: Task 8 handler plumbing (`_ok`/`_err`/`SESSIONS`/`STORE`/carve.json), Task 9 `probe.probe`, Task 7 corpus, `limits.DEFAULT_MAX_ENTRIES/MAX_ENTRIES`.
- Produces: `extract.ExtractError`/`extract.NoExtractor`/`extract.QuotaExceeded`; `extract.resolve_format(region, window)` (a console partition's format comes from the structure at its start); `extract.extract_region(sess: ImageSession, region: dict, caps: list[probe.ToolInfo], store_max_bytes: int) -> dict` (keys `region_id`, `extractor`, `extractor_version`, `reused: bool`, `findings`, `total_bytes`, `file_count`, `tree: list[dict]`); meta file `{store_dir}/extracted/{region_id}/extract.json` (written last — its presence is the idempotency marker); `tools.extract(session, region_id)` and `tools.tree(session, path=None, depth=None, max_entries=None)` handlers.

Extraction is always by `region_id` — there is no carve-and-see tool (spec §4 rule 2). Dispatch by region name/kind from the carve cache:

| carve region | extractor | on missing external tool |
|---|---|---|
| `uimage` (high conf) | stdlib: payload = bytes `offset+64 .. offset+64+data_size`; if payload starts `0x5D`, also decode via `lzmaalone` and write `payload-lzma.bin` | — |
| `lzma-alone` | stdlib `lzma.LZMADecompressor(FORMAT_ALONE)` over the region bytes | — |
| `gzip` | stdlib `zlib.decompressobj(16+MAX_WBITS)` | — |
| `7z` | external `7z` from the probe | `NoExtractor("no 7z extractor on this host: 7z not found")` |
| `squashfs` | external `unsquashfs` from the probe | named refusal as above |
| `jffs2`/`jffs2-node` | own reader. `jffs2.read_files` lands in Task 11: until then leave its branch out of `extract.py`, so these regions get the `NoExtractor` refusal | — |
| `erase-run` | copy the window to `region.bin` (scratch, never a result) | — |

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_extract.py
import hashlib, json
from pathlib import Path

import pytest

from pare_firmware_mcp import extract, session, tools
from tests.fixtures import synth


@pytest.fixture
def loaded(tmp_path, monkeypatch):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", str(8 << 20))
    tools.STORE = session.SessionStore.from_config()
    tools.SESSIONS = {}
    img = tmp_path / "synth.bin"
    img.write_bytes(synth.build_image())
    out = json.loads(asyncio_run(tools.load(str(img))))
    return out


def asyncio_run(coro):
    import asyncio
    return asyncio.run(coro)


def _region(out, name):
    return next(r for r in out["regions"] if r["name"] == name)


def test_extract_lzma_region_recovers_the_exact_payload(loaded):
    r = _region(loaded, "lzma-alone")
    res = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    assert res["extractor"].startswith("stdlib-lzma")
    # tree paths are relative to extracted/{region_id}/:
    names = {f["path"] for f in res["tree"]}
    assert "payload.bin" in names
    p = tools.SESSIONS[loaded["session"]].store_dir / "extracted" / r["region_id"] / "payload.bin"
    assert hashlib.sha256(p.read_bytes()).hexdigest() == \
        hashlib.sha256(synth.LZMA_PAYLOAD).hexdigest()


def test_extract_is_idempotent_and_renames_its_extractor(loaded):
    r = _region(loaded, "lzma-alone")
    a = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    b = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    assert a["reused"] is False and b["reused"] is True
    assert a["tree"] == b["tree"]
    assert a["extractor"] == b["extractor"] and a["extractor"].startswith("stdlib-lzma")   # §4 rule 2: named


def test_missing_external_extractor_is_a_named_refusal(loaded, monkeypatch):
    r = _region(loaded, "7z")
    monkeypatch.setattr(tools.probe, "probe", lambda: [])   # host-agnostic: no tools found
    out = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    assert "no 7z extractor on this host" in out["error"]   # refusal names the tool


def test_unknown_region_id_is_named(loaded):
    out = json.loads(asyncio_run(tools.extract(loaded["session"], "rdeadbeef")))
    assert "no region" in out["error"]


def test_extract_refuses_before_crossing_the_scratch_quota(loaded):
    sess = tools.SESSIONS[loaded["session"]]
    tools.STORE.max_bytes = sess.scratch_bytes() + 100     # payload is about 6.8 KB
    r = _region(loaded, "lzma-alone")
    res = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    assert "scratch quota" in res["error"]
    assert not (sess.store_dir / "extracted" / r["region_id"]).exists()


def test_tree_lists_extracted_files_bounded(loaded):
    r = _region(loaded, "lzma-alone")
    asyncio_run(tools.extract(loaded["session"], r["region_id"]))
    t = json.loads(asyncio_run(tools.tree(loaded["session"])))
    assert any(f["path"].endswith("payload.bin") for f in t["entries"])
    assert t["limit_applied"] >= len(t["entries"]) - t["remaining"]


def test_tree_refuses_paths_outside_the_extracted_tree(loaded):
    r = _region(loaded, "lzma-alone")
    asyncio_run(tools.extract(loaded["session"], r["region_id"]))
    t = json.loads(asyncio_run(tools.tree(loaded["session"], path="../..")))
    assert "outside the extracted tree" in t["error"]


def test_status_lists_what_was_extracted(loaded):
    r = _region(loaded, "lzma-alone")
    asyncio_run(tools.extract(loaded["session"], r["region_id"]))
    st = json.loads(asyncio_run(tools.status(loaded["session"])))
    assert [e["region_id"] for e in st["extracted"]] == [r["region_id"]]


def test_squashfs_command_names_the_image(loaded, monkeypatch):
    seen = []
    monkeypatch.setattr(extract, "_external", lambda argv, tool: seen.append(argv))
    monkeypatch.setattr(tools.probe, "probe", lambda: [
        tools.probe.ToolInfo("unsquashfs", "/x/unsquashfs", "4.6.1", None)])
    r = _region(loaded, "squashfs")
    res = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    assert res["extractor_version"] == "4.6.1"
    assert seen[0][-1].endswith(f"{r['region_id']}.window")
```

- [ ] **Step 2: Run to see them fail**

Run: `.venv/bin/python -m pytest tests/unit/test_extract.py tests/unit/test_contract.py -v`
Expected: FAIL — `extract` missing, contract EXPECTED mismatch

- [ ] **Step 3: Write `extract.py`**

```python
# src/pare_firmware_mcp/extract.py
"""Per-region extraction with dispatch the map justifies, idempotency, and a
quota wall. A region type with no available extractor gets a NAMED refusal,
never a silent carve (spec §4 rule 2)."""
from __future__ import annotations

import hashlib, json, lzma, shutil, subprocess, sys, zlib
from pathlib import Path

from pare_firmware_mcp.formats import jffs2, uimage
from pare_firmware_mcp.probe import ToolInfo

META = "extract.json"
STDLIB_VERSION = f"python {sys.version.split()[0]}"
JFFS2_READER = "pare-firmware-mcp own JFFS2 reader"


class ExtractError(Exception):
    pass


class NoExtractor(ExtractError):
    pass


class QuotaExceeded(ExtractError):
    pass


def _quota(budget: int) -> QuotaExceeded:
    return QuotaExceeded(f"scratch quota: extraction needs more than the {budget} B left")


def _inflate(d, stream: bytes, budget: int) -> bytes:
    """Decompress with the output capped at the remaining quota."""
    try:
        out = d.decompress(stream, budget + 1)
    except (lzma.LZMAError, zlib.error) as exc:
        raise ExtractError(f"stream does not decode: {exc}") from None
    if len(out) > budget:
        raise _quota(budget)
    if not d.eof:
        raise ExtractError("stream ends before its end marker (truncated)")
    return out


def _lzma(stream: bytes, budget: int) -> bytes:
    return _inflate(lzma.LZMADecompressor(format=lzma.FORMAT_ALONE), stream, budget)


def resolve_format(region: dict, window: bytes) -> tuple[str, int]:
    """(format name, offset in the window). A console partition is named by the
    vendor, so its format comes from the structure at its start: JFFS2 at 0, or
    a uImage at 0 or behind a 256-byte vendor header (spike Q1)."""
    if region["kind"] != "partition":
        return region["name"], 0
    node = jffs2.parse_node(window, 0, len(window))
    if node is not None and node.hdr_crc_ok:
        return "jffs2", 0
    for off in (0, 0x100):
        if uimage.parse(window, off) is not None and uimage.hdr_crc_ok(window, off):
            return "uimage", off
    raise NoExtractor(f"no known format at the start of partition {region['name']}")


def _external(argv: list[str], tool: str) -> None:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=120,
                           stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise ExtractError(f"{tool} timed out after 120 s") from None
    if r.returncode != 0:
        raise ExtractError(f"{tool} exit {r.returncode}: {r.stderr.strip()[-300:]}")


def _tool(caps: list[ToolInfo], name: str, what: str) -> ToolInfo:
    tool = next((c for c in caps if c.name == name and c.path), None)
    if tool is None:
        raise NoExtractor(f"no {what} extractor on this host: {name} not found on PATH")
    return tool


def _listing(region_dir: Path) -> list[dict]:
    # Symlinks are skipped: a rootfs link such as /etc/passwd would otherwise
    # read the host's file.
    return [{"path": str(p.relative_to(region_dir)), "size": p.stat().st_size,
             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in sorted(region_dir.rglob("*"))
            if p.is_file() and not p.is_symlink() and p != region_dir / META]


def _safe_target(region_dir: Path, name: str) -> Path:
    target = region_dir / name.lstrip("/")
    if not target.resolve().is_relative_to(region_dir.resolve()):
        raise ExtractError(f"file name {name!r} leaves the region directory")
    return target


def extract_region(sess, region: dict, caps: list[ToolInfo],
                   store_max_bytes: int) -> dict:
    region_dir = sess.store_dir / "extracted" / region["region_id"]
    meta_path = region_dir / META
    if meta_path.is_file():
        return {**json.loads(meta_path.read_text()), "reused": True}
    image = sess.read_image()
    window = image[region["offset"]: region["offset"] + region["size"]]
    budget = store_max_bytes - sess.scratch_bytes()
    if budget <= 0:
        raise _quota(0)
    name, off = resolve_format(region, window)
    outputs: dict[str, bytes] = {}
    findings: list[str] = []
    argv_for = None

    if name == "lzma-alone":
        outputs["payload.bin"] = _lzma(window, budget)
        extractor, version = "stdlib-lzma FORMAT_ALONE", STDLIB_VERSION
    elif name == "uimage":
        h = uimage.parse(window, off)
        body = off + uimage.HDR_LEN
        payload = window[body: body + h.data_size]
        outputs["payload-raw.bin"] = payload
        extractor, version = "stdlib-uimage-unwrap", STDLIB_VERSION
        if payload[:1] == b"\x5d":
            outputs["payload-lzma.bin"] = _lzma(payload, budget)
            extractor = "stdlib-uimage-unwrap + stdlib-lzma"
    elif name == "gzip":
        outputs["decompressed.bin"] = _inflate(
            zlib.decompressobj(16 + zlib.MAX_WBITS), window, budget)
        extractor, version = "stdlib-zlib", STDLIB_VERSION
    elif name == "erase-run":
        outputs["region.bin"] = window
        extractor, version = "byte-copy", STDLIB_VERSION
    elif name in ("jffs2", "jffs2-node"):
        files, findings = jffs2.read_files(window, 0, len(window))
        outputs = dict(files)
        extractor, version = JFFS2_READER, STDLIB_VERSION
    elif name == "7z":
        tool = _tool(caps, "7z", "7z")
        extractor, version = "7z", tool.version
        argv_for = lambda src: [tool.path, "x", "-y", f"-o{region_dir}", str(src)]
    elif name == "squashfs":
        tool = _tool(caps, "unsquashfs", "squashfs")
        extractor, version = "unsquashfs", tool.version
        argv_for = lambda src: [tool.path, "-no-xattrs", "-dest",
                                str(region_dir / "squashfs-root"), str(src)]
    else:
        raise NoExtractor(f"no extractor for region type {name!r}")

    # Checked before anything is written. An external tool's output size is not
    # known until it has run, so that path is checked again afterwards.
    if sum(map(len, outputs.values())) > budget or (argv_for and len(window) > budget):
        raise _quota(budget)
    targets = {_safe_target(region_dir, n): b for n, b in outputs.items()}
    region_dir.mkdir(parents=True, exist_ok=True)
    try:
        for path, blob in targets.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(blob)
        if argv_for:
            src = sess.store_dir / f"{region['region_id']}.window"
            src.write_bytes(window)
            try:
                _external(argv_for(src), extractor)
            finally:
                src.unlink()
        files_out = _listing(region_dir)
        total = sum(f["size"] for f in files_out)
        if total > budget:
            raise _quota(budget)
    except BaseException:
        shutil.rmtree(region_dir, ignore_errors=True)     # only this region's own output
        raise
    meta = {"region_id": region["region_id"], "extractor": extractor,
            "extractor_version": version, "reused": False, "findings": findings,
            "total_bytes": total, "file_count": len(files_out), "tree": files_out,
            "region_sha256": hashlib.sha256(window).hexdigest()}
    meta_path.write_text(json.dumps(meta))     # last: the idempotency marker
    return meta
```

(`resolve_format` matters because a console partition is named `Firmware1`, not `uimage`. Required outcome: the unwrapped payload and, when the payload is LZMA-alone, the decoded payload, under distinct filenames, all hashed.)

- [ ] **Step 4: Contract + tools + README growth**

`contract.py`: append two specs:

```python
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
```

`tools.py`: import `Path`, `extract as extract_mod` and `probe`; append the handlers below. `_status_compute` also gains the spec §4 report of what is extracted and where:

```python
            "extracted": [{"region_id": m["region_id"], "extractor": m["extractor"],
                           "extractor_version": m["extractor_version"],
                           "total_bytes": m["total_bytes"], "path": m["region_id"]}
                          for m in map(json.loads, (p.read_text() for p in sorted(
                              sess.store_dir.glob("extracted/*/extract.json"))))],
```

```python
def _region(sess: ImageSession, region_id: str) -> dict:
    cache = sess.store_dir / CACHE_NAME
    if not cache.is_file():
        raise SessionError("no carve map for this session yet: call load first")
    for r in json.loads(cache.read_text())["regions"]:
        if r["region_id"] == region_id:
            return r
    raise SessionError(f"no region {region_id!r} in this session's map")


def _extract_compute(session_id: str, region_id: str) -> dict:
    sess = _session(session_id)
    region = _region(sess, region_id)
    return extract_mod.extract_region(sess, region, probe.probe(), STORE.max_bytes)


async def extract(session: str, region_id: str) -> str:
    try:
        meta = await asyncio.to_thread(_extract_compute, session, region_id)
    except (SessionError, extract_mod.ExtractError) as exc:
        return _err(str(exc))
    shown = meta["tree"][:limits.DEFAULT_MAX_ENTRIES]
    return _ok(f"extracted region {region_id}: {meta['file_count']} files, "
               f"{meta['total_bytes']} B, reused={meta['reused']}",
               **{**meta, "tree": shown,
                  "limit_applied": limits.DEFAULT_MAX_ENTRIES,
                  "remaining": len(meta["tree"]) - len(shown)})


def _inside(base: Path, path: str) -> Path:
    """path under base, or a named refusal. Resolving also refuses a symlink in
    an extracted rootfs that points at the host."""
    p = (base / path.lstrip("/")).resolve()
    if not p.is_relative_to(base.resolve()):
        raise SessionError(f"path {path!r} is outside the extracted tree")
    return p


def _tree_compute(session_id: str, path: str | None, depth: int | None,
                  max_entries: int | None) -> dict:
    base = (_session(session_id).store_dir / "extracted").resolve()
    root = _inside(base, path) if path else base
    if not root.is_dir():
        raise SessionError(f"nothing extracted at {path or '/'}")
    cap = max(1, min(max_entries or limits.DEFAULT_MAX_ENTRIES, limits.MAX_ENTRIES))
    maxdepth = depth or 4
    entries, total = [], 0
    for p in sorted(root.rglob("*")):
        if len(p.relative_to(root).parts) > maxdepth:
            continue
        total += 1
        if len(entries) < cap:
            kind = "symlink" if p.is_symlink() else "dir" if p.is_dir() else "file"
            entries.append({"path": str(p.relative_to(base)), "kind": kind,
                            "size": p.lstat().st_size})
    return {"entries": entries, "limit_applied": cap, "remaining": total - len(entries)}


async def tree(session: str, path: str | None = None,
               depth: int | None = None, max_entries: int | None = None) -> str:
    try:
        d = await asyncio.to_thread(_tree_compute, session, path, depth, max_entries)
    except SessionError as exc:
        return _err(str(exc))
    return _ok("extracted tree", **d)
```

Add README rows `| \`extract\` | medium | result |` and `| \`tree\` | low | result |`.

- [ ] **Step 5: Run to pass**

Run: `.venv/bin/python -m pytest tests/unit -v`
Expected: PASS (full unit suite green)

- [ ] **Step 6: Commit**

```bash
git add src/pare_firmware_mcp/extract.py src/pare_firmware_mcp/contract.py src/pare_firmware_mcp/tools.py tests/unit/test_extract.py tests/unit/test_contract.py tests/fixtures/synth.py README.md
git commit -m "feat(Phase 2): extract + tree — named extractors, idempotency, quota wall"
```

---

### Task 11 (Phase 2): JFFS2 file reassembly and jffs2 extract

The worker carries its own reader so that extraction needs no external binary, and so that Plan 2 can verify a candidate. The code below was checked against the golden dump on 2026-12-23: Data1's four files match `jffs2-root-data1/` byte for byte, and so do the same files read back from a fresh `mkfs.jffs2` image. The Task 16 regression tier repeats that check.

**Files:**
- Modify: `src/pare_firmware_mcp/formats/jffs2.py` (append reassembly), `src/pare_firmware_mcp/extract.py` (the `jffs2`/`jffs2-node` branch left out in Task 10), `tests/fixtures/synth.py` (append the filesystem builders)
- Test: extend `tests/unit/test_jffs2.py`

**Interfaces:**
- Consumes: `jffs2.walk_nodes`, `jffs2.crc32` (Task 6).
- Produces: `jffs2.read_files(data, start, end) -> tuple[list[tuple[str, bytes]], list[str]]`, `(files, findings)`. Paths are absolute (`"/ArmSchedule.cfg"`), built through parent inodes. Findings are named anomalies: CRC mismatch, missing inode, unsupported compression. `synth.dirent`, `synth.inode`, `synth.jffs2_fs` are reused by Plan 2 Task 6.

Node layouts, little-endian, offsets from the node start, from Linux `include/uapi/linux/jffs2.h` (`struct jffs2_raw_dirent`, `struct jffs2_raw_inode`). `hdr_crc` covers bytes 0 to 8 in every node:

```text
dirent (0xE001), 40-byte header, then the name:
  12 pino u32 | 16 version u32 | 20 ino u32 | 24 mctime u32
  28 nsize u8 | 29 type u8 (4 dir, 8 file) | 30 unused[2]
  32 node_crc u32 (bytes 0 to 32) | 36 name_crc u32 | 40 name[nsize]
inode (0xE002), 68-byte header, then the data:
  12 ino u32 | 16 version u32 | 20 mode u32 | 24 uid u16 | 26 gid u16
  28 isize u32 | 32 atime | 36 mtime | 40 ctime | 44 offset u32
  48 csize u32 | 52 dsize u32 | 56 compr u8 | 57 usercompr u8 | 58 flags u16
  60 data_crc u32 (the csize data bytes) | 64 node_crc u32 (bytes 0 to 60)
  compr: 0 none, 1 zero-fill, 6 zlib. Others are a named finding.
```

Reassembly: obsolete nodes are ignored. For each (parent, name) the highest dirent version wins, and ino 0 means deleted. An inode's data nodes are applied in version order at their offsets, then the file is cut or extended to `isize`.

- [ ] **Step 1: Append the fixtures and the failing tests**

```python
# append to tests/fixtures/synth.py
def dirent(name: str, ino: int, version: int, *, pino: int = 1, dtype: int = 8) -> bytes:
    raw = name.encode()
    head = struct.pack("<HHI", jffs2.MAGIC, jffs2.TYPE_DIRENT, 40 + len(raw))
    head += struct.pack("<I", jffs2.crc32(head))
    head += struct.pack("<IIIIBB2x", pino, version, ino, 0, len(raw), dtype)
    n = head + struct.pack("<II", jffs2.crc32(head), jffs2.crc32(raw)) + raw
    return n + b"\xff" * (-len(n) % 4)


def inode(ino: int, version: int, data: bytes, *, offset: int = 0,
          isize: int | None = None, compr: int = 0) -> bytes:
    raw = zlib.compress(data) if compr == jffs2.COMPR_ZLIB else data
    head = struct.pack("<HHI", jffs2.MAGIC, jffs2.TYPE_INODE, 68 + len(raw))
    head += struct.pack("<I", jffs2.crc32(head))
    head += struct.pack("<IIIHHIIIIIII", ino, version, 0o100644, 0, 0,
                        offset + len(data) if isize is None else isize,
                        0, 0, 0, offset, len(raw), len(data))
    head += struct.pack("<BBH", compr, compr, 0)
    n = head + struct.pack("<II", jffs2.crc32(raw), jffs2.crc32(head)) + raw
    return n + b"\xff" * (-len(n) % 4)


def jffs2_fs() -> bytes:
    return b"".join([
        jffs2_node(jffs2.TYPE_CLEANMARKER, 12),
        dirent("plain.cfg", 2, 1), inode(2, 1, b"AAA\n"),
        dirent("zlib.cfg", 3, 2), inode(3, 1, b"BBB " * 100, compr=jffs2.COMPR_ZLIB),
        dirent("rewritten.cfg", 4, 3), inode(4, 1, b"old contents"),
        inode(4, 2, b"new", isize=3),                       # later version truncates
        dirent("etc", 5, 4, dtype=4), dirent("in.cfg", 6, 1, pino=5), inode(6, 1, b"nested"),
        dirent("deleted.cfg", 7, 5), inode(7, 1, b"gone"), dirent("deleted.cfg", 0, 6),
        dirent("ghost.cfg", 8, 7),                          # no inode 8 anywhere
    ])
```

```python
# append to tests/unit/test_jffs2.py
import asyncio
import json

from pare_firmware_mcp import session, tools
from tests.fixtures import synth

FILES = {"/plain.cfg": b"AAA\n", "/zlib.cfg": b"BBB " * 100,
         "/rewritten.cfg": b"new", "/etc/in.cfg": b"nested"}


def test_read_files_reassembles_names_contents_and_versions():
    data = synth.jffs2_fs()
    files, findings = jffs2.read_files(data, 0, len(data))
    assert dict(files) == FILES                    # deleted.cfg and ghost.cfg absent
    assert findings == ["dirent /ghost.cfg v7: no inode 8"]


def test_data_nodes_are_applied_at_their_offsets():
    data = (synth.dirent("a", 2, 1) + synth.inode(2, 1, b"0123456789")
            + synth.inode(2, 2, b"XY", offset=4, isize=10))
    files, _ = jffs2.read_files(data, 0, len(data))
    assert files == [("/a", b"0123XY6789")]


def test_corrupt_data_is_a_finding_not_content():
    good = synth.dirent("a", 2, 1) + synth.inode(2, 1, b"0123456789")
    data = good.replace(b"0123456789", b"0123456780")
    files, findings = jffs2.read_files(data, 0, len(data))
    assert files == []
    assert any("CRC mismatch" in f for f in findings)


def test_extract_dispatches_jffs2_regions_to_the_own_reader(tmp_path, monkeypatch):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "store"))
    tools.STORE = session.SessionStore.from_config()
    tools.SESSIONS = {}
    img = tmp_path / "fs.bin"
    img.write_bytes(synth.jffs2_fs())
    out = json.loads(asyncio.run(tools.load(str(img))))
    (r,) = [r for r in out["regions"] if r["name"] == "jffs2"]
    res = json.loads(asyncio.run(tools.extract(out["session"], r["region_id"])))
    assert res["extractor"] == "pare-firmware-mcp own JFFS2 reader"
    assert {f["path"] for f in res["tree"]} == {n.lstrip("/") for n in FILES}
    assert any("ghost.cfg" in f for f in res["findings"])
```

- [ ] **Step 2: Run to see them fail**: `.venv/bin/python -m pytest tests/unit/test_jffs2.py -v` → FAIL

- [ ] **Step 3: Append `read_files`, and add the `jffs2` branch to `extract.py`**

```python
# append to src/pare_firmware_mcp/formats/jffs2.py
ROOT_INO = 1
DT_DIR, DT_REG = 4, 8
COMPR_NONE, COMPR_ZERO, COMPR_ZLIB = 0, 1, 6
MAX_FILE = 64 << 20                # isize above this is refused, not allocated
_DIRENT = struct.Struct("<IIIIBB2xII")          # from +12; name at +40
_INODE = struct.Struct("<IIIHHIIIIIIIBBHII")    # from +12; data at +68


def read_files(data: bytes, start: int, end: int) -> tuple[list[tuple[str, bytes]], list[str]]:
    """Reassemble regular files. Returns (files sorted by path, findings)."""
    findings: list[str] = []
    names: dict[tuple[int, bytes], tuple[int, int, int]] = {}   # (pino, name) -> version, ino, type
    writes: dict[int, list[tuple]] = {}
    for node in walk_nodes(data, start, end):
        at = node.offset
        if not node.hdr_crc_ok:
            findings.append(f"node at 0x{at:x}: hdr_crc mismatch, skipped")
            continue
        if node.obsolete:
            continue
        if node.nodetype == TYPE_DIRENT:
            pino, version, ino, _mctime, nsize, dtype, node_crc, name_crc = \
                _DIRENT.unpack_from(data, at + 12)
            name = data[at + 40:at + 40 + nsize]
            if crc32(data[at:at + 32]) != node_crc or crc32(name) != name_crc:
                findings.append(f"dirent at 0x{at:x}: CRC mismatch, skipped")
                continue
            if version > names.get((pino, name), (-1,))[0]:
                names[pino, name] = (version, ino, dtype)
        elif node.nodetype == TYPE_INODE:
            (ino, version, _mode, _uid, _gid, isize, _at, _mt, _ct, offset, csize,
             dsize, compr, _uc, _flags, data_crc, node_crc) = _INODE.unpack_from(data, at + 12)
            raw = data[at + 68:at + 68 + csize]
            if crc32(data[at:at + 60]) != node_crc or crc32(raw) != data_crc:
                findings.append(f"inode {ino} v{version} at 0x{at:x}: CRC mismatch, skipped")
                continue
            writes.setdefault(ino, []).append((version, offset, isize, dsize, compr, raw))

    dirs = {ino: (pino, name) for (pino, name), (_v, ino, t) in names.items() if t == DT_DIR}

    def path_of(pino: int, name: bytes) -> str:
        parts, seen = [name], set()
        while pino != ROOT_INO and pino in dirs and pino not in seen:
            seen.add(pino)
            pino, parent = dirs[pino]
            parts.append(parent)
        prefix = "/" if pino == ROOT_INO else f"/orphan-{pino}/"
        return prefix + "/".join(p.decode("utf-8", "replace") for p in reversed(parts))

    files: list[tuple[str, bytes]] = []
    for (pino, name), (version, ino, dtype) in names.items():
        if ino == 0 or dtype == DT_DIR:            # ino 0 records a deletion
            continue
        path = path_of(pino, name)
        if dtype != DT_REG:
            findings.append(f"{path}: dirent type {dtype} is not a regular file, skipped")
        elif ino not in writes:
            findings.append(f"dirent {path} v{version}: no inode {ino}")
        else:
            try:
                files.append((path, _assemble(writes[ino])))
            except ValueError as exc:
                findings.append(f"{path}: {exc}")
    return sorted(files), findings


def _assemble(writes: list[tuple]) -> bytes:
    """Apply an inode's data nodes in version order, as the kernel does."""
    buf = bytearray()
    for version, offset, isize, dsize, compr, raw in sorted(writes, key=lambda x: x[0]):
        if max(isize, offset + dsize) > MAX_FILE:
            raise ValueError(f"v{version} states a size above {MAX_FILE} B")
        if compr == COMPR_NONE:
            chunk = raw
        elif compr == COMPR_ZERO:
            chunk = bytes(dsize)
        elif compr == COMPR_ZLIB:
            try:
                chunk = zlib.decompressobj().decompress(raw, dsize)
            except zlib.error as exc:
                raise ValueError(f"v{version} zlib data does not decode: {exc}") from None
        else:
            raise ValueError(f"v{version} uses unsupported compression {compr}")
        if len(chunk) != dsize:
            raise ValueError(f"v{version} decoded to {len(chunk)} B, expected {dsize}")
        if len(buf) < offset:
            buf.extend(bytes(offset - len(buf)))
        buf[offset:offset + dsize] = chunk
        del buf[isize:]
        buf.extend(bytes(isize - len(buf)))
    return bytes(buf)
```

- [ ] **Step 4: Run to pass**: `.venv/bin/python -m pytest tests/unit -v` → PASS

- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/formats/jffs2.py src/pare_firmware_mcp/extract.py tests/unit/test_jffs2.py tests/fixtures/synth.py
git commit -m "feat(Phase 2): own JFFS2 reader with CRC-checked reassembly"
```

---

### Task 12 (Phase 2): grep / read_file / hash / strings — bounded query surface

**Files:**
- Create: `src/pare_firmware_mcp/query.py`
- Modify: `src/pare_firmware_mcp/contract.py` (add the four tools), `src/pare_firmware_mcp/tools.py` (handlers), `README.md` (four rows), `tests/unit/test_contract.py` (EXPECTED + tiers stay low)
- Test: `tests/unit/test_query.py`

**Interfaces:**
- Consumes: extracted trees (Tasks 10–11), `tools._session`/`_region`/`_inside` (Task 10), `limits.py`, `SCAN_FILE_CAP`, `DEFAULT_WINDOW/MAX_WINDOW`.
- Produces: `query.grep(base: Path, pattern: str, *, glob=None, ignore_case=False, max_hits=100) -> dict` with `hits: [{file, line, byte_offset, match, context}]` (`context` ≤ 200 B), `limit_applied`, `remaining`; `query.read_file(base, path, from_line, max_bytes) -> {text, truncated, remaining_lines, truncated_at_byte}`; `query.hash_paths(base, session_root, paths|None) -> list[{path,size,sha256}]`; `query.strings(data, *, min_len=4, max_strings=200) -> list[{offset, string}]`. Handlers named `grep`, `read_file`, `hash`, `strings` in `tools.py`.

The spike's `mqtt` lesson is encoded in the surface: **grep is case-sensitive by default** (`ignore_case` is a named flag), because the spec's mixed-case 0/1/4 counts became 0/1/7 only under case-insensitive search — the flag must be visible in every pinned count.

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_query.py
import json
from pathlib import Path

import pytest

from pare_firmware_mcp import query, session, tools
from tests.fixtures import synth


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", str(8 << 20))
    tools.STORE = session.SessionStore.from_config()
    tools.SESSIONS = {}
    img = tmp_path / "synth.bin"
    img.write_bytes(synth.build_image())
    out = json.loads(asyncio_run(tools.load(str(img))))
    tree_dir = tools.SESSIONS[out["session"]].store_dir / "extracted" / "seed"
    tree_dir.mkdir(parents=True)
    (tree_dir / "app.txt").write_bytes(b"connect to MQTT broker\nmqtt.cloud.example:443\n" * 4)
    (tree_dir / "quiet.txt").write_bytes(b"nothing here\n")
    return out


def asyncio_run(coro):
    import asyncio
    return asyncio.run(coro)


pytestmark = pytest.mark.usefixtures("seeded")


def test_grep_is_case_sensitive_by_default_and_says_so_in_hits():
    out = json.loads(asyncio_run(tools.grep(_sess(tools), "mqtt", glob="**/*.txt")))
    assert len(out["hits"]) == 4   # only the lowercase "mqtt." lines match; "MQTT" lines do not
    assert {h["file"] for h in out["hits"]} == {"seed/app.txt"}
    out = json.loads(asyncio_run(tools.grep(_sess(tools), "MQTT", glob="**/*.txt", ignore_case=True)))
    assert len(out["hits"]) == 8   # case-insensitive sees both


def test_grep_reports_byte_offsets_and_bounded_context():
    out = json.loads(asyncio_run(tools.grep(_sess(tools), "cloud", glob="**/*.txt")))
    h = out["hits"][0]
    assert h["byte_offset"] == 28   # line 2 starts at 23; "cloud" starts 5 bytes in
    assert len(h["context"].encode()) <= 200


def test_grep_honors_limit_applied_and_remaining():
    out = json.loads(asyncio_run(tools.grep(_sess(tools), "mqtt", glob="**/*.txt", max_hits=2)))
    assert len(out["hits"]) == 2 and out["limit_applied"] == 2 and out["remaining"] == 2


def test_read_file_window_with_truncation_flags():
    out = json.loads(asyncio_run(tools.read_file(_sess(tools), "seed/app.txt", from_line=1, max_bytes=40)))
    assert out["truncated"] is True
    assert out["remaining_lines"] == 7          # 8 lines total; the 40-byte window cannot fit line 2 whole
    assert "MQTT" in out["text"]


def test_hash_of_tree_and_of_image_region_are_hashes_not_bytes():
    out = json.loads(asyncio_run(tools.hash(_sess(tools))))
    assert {"seed/app.txt"} <= {e["path"] for e in out["entries"]}
    assert all(len(e["sha256"]) == 64 for e in out["entries"])
    assert "bytes" not in out                  # raw content never travels


def _sess(t):
    return next(iter(t.SESSIONS))
```

(The seeded file's repeats are `connect to MQTT broker\nmqtt.cloud.example:443\n` — lowercase `mqtt` hits line 2 only (4 hits); `MQTT` with ignore_case hits both lines (8 hits). These numbers are pinned.)

- [ ] **Step 2: Run to see them fail** — `.venv/bin/python -m pytest tests/unit/test_query.py -v` → FAIL

- [ ] **Step 3: Implement `query.py`, the four handlers, and the contract specs**

Handler parameters are named exactly as in the contract (`session`, not `session_id`); `test_handler_parameters_match_the_contract` checks it. Every `path` goes through `tools._inside`, and tree walks skip symlinks, because an extracted rootfs can contain links to host paths. Region bytes come from `sess.read_image()`. An invalid regex is a named refusal.

`query.grep` walks `store_dir/"extracted"` under the glob (fnmatch over the relative path), reads each file up to `SCAN_FILE_CAP` bytes, splits lines keeping byte offsets, collects at most `max_hits` (clamped `limits.MAX_HITS`), each hit `{file (relative), line (1-based), byte_offset, match, context (±100 bytes, clamped)}`. `read_file` reads a file under `extracted/`, starts at `from_line` (1-based), returns at most `max_bytes` (clamped `limits.MAX_BYTES`) as text with `truncated`/`remaining_lines`/`truncated_at_byte` flags. `hash` with no path hashes every file in `extracted/` (tree walk) and every carve region's window (recompute from image, streaming); with a path hashes that one. `strings` takes `region_id` or `path`, reads at most `MAX_WINDOW` bytes (default `DEFAULT_WINDOW`), returns printable-ASCII runs (len ≥ 4) `{offset, string}`, capped `limits.MAX_STRINGS`, with `remaining`. Contract entries (all low tier) carry descriptions quoting the clamp constants by import, e.g.:

```python
    ToolSpec("grep", "low",
             "STATIC regex over the extracted tree. CASE-SENSITIVE by default — "
             "pass ignore_case=True for case-insensitive; every pinned finding "
             "must name which was used (the mqtt 0/1/4 vs 0/1/7 lesson, spike "
             f"§Corrections). Bounded: default {limits.DEFAULT_MAX_HITS} hits, "
             f"clamp {limits.MAX_HITS}, limit_applied + returned remaining.",
             _in(session={"type": "string"}, pattern={"type": "string"},
                 glob={"type": "string"}, ignore_case={"type": "boolean"},
                 max_hits={"type": "integer"})),
```

(`hash` and `strings` and `read_file` specs follow the same shape; write them in the task with their constants.)

- [ ] **Step 4: Run to pass** — `.venv/bin/python -m pytest tests/unit -v` → PASS

- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/query.py src/pare_firmware_mcp/contract.py src/pare_firmware_mcp/tools.py tests/unit/test_query.py tests/unit/test_contract.py README.md
git commit -m "feat(Phase 2): grep/read_file/hash/strings — bounded, case-sensitivity explicit"
```

---

### Task 13 (Phase 2): entropy + versions tools

**Files:**
- Modify: `src/pare_firmware_mcp/contract.py` (add `entropy`, `versions`), `src/pare_firmware_mcp/tools.py` (handlers), `README.md` (two rows), `tests/unit/test_contract.py`
- Test: extend `tests/unit/test_query.py` (or a new `tests/unit/test_versions.py`)

**Interfaces:**
- Consumes: `scan.entropy_profile`/`entropy_peaks` (Task 4), extracted trees + carve cache.
- Produces: handler `entropy(session, region_id=None, max_blocks=limits.DEFAULT_MAX_ENTRIES)` returning profile for the region (or the whole image when no region given) plus `peaks`, `limit_applied`, `remaining`; handler `versions(session)` scanning region bytes and extracted files for the fingerprint table and returning `{component, version, source, offset}` rows (cap 200).

Fingerprint table (regex on bytes):

```python
VERSION_PATTERNS = [
    ("kernel",  rb"Linux version (\S+)"),
    ("uboot",   rb"U-Boot (\d+\.\d+[\w.]*)"),
    ("busybox", rb"BusyBox v(\d+[\.\d]*)"),
    ("openssl", rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)"),
]
```

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_versions.py
import json

from pare_firmware_mcp import session, tools
from tests.fixtures import synth


def asyncio_run(coro):
    import asyncio
    return asyncio.run(coro)


def _loaded(tmp_path, monkeypatch):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", str(8 << 20))
    tools.STORE = session.SessionStore.from_config()
    tools.SESSIONS = {}
    img = tmp_path / "synth.bin"
    img.write_bytes(synth.build_image())
    return json.loads(asyncio_run(tools.load(str(img))))


def test_versions_finds_kernel_from_the_sound_uimage(tmp_path, monkeypatch):
    out = _loaded(tmp_path, monkeypatch)
    res = json.loads(asyncio_run(tools.versions(out["session"])))
    kernel = [v for v in res["versions"] if v["component"] == "kernel"]
    assert kernel and kernel[0]["version"].startswith("3.10.14")
    assert kernel[0]["source"].startswith("region:")     # found in the image window


def test_versions_finds_busybox_from_the_extracted_payload(tmp_path, monkeypatch):
    out = _loaded(tmp_path, monkeypatch)
    lzma_region = next(r for r in out["regions"] if r["name"] == "lzma-alone")
    asyncio_run(tools.extract(out["session"], lzma_region["region_id"]))
    res = json.loads(asyncio_run(tools.versions(out["session"])))
    bb = [v for v in res["versions"] if v["component"] == "busybox"]
    assert bb and bb[0]["version"] == "1.24.1"
    assert bb[0]["source"].startswith("extracted:")     # found in the payload file


def test_entropy_for_a_region_and_its_peaks(tmp_path, monkeypatch):
    out = _loaded(tmp_path, monkeypatch)
    pad = next(r for r in out["regions"] if r["name"] == "erase-run")
    res = json.loads(asyncio_run(tools.entropy(out["session"], region_id=pad["region_id"])))
    assert res["blocks"] and all(b["entropy"] < 0.1 for b in res["blocks"])
    assert res["peaks"] == []
```

(Requires `synth.py` to embed `KERNEL_TEXT = b"Linux version 3.10.14 (root@ubuntu) #1 SMP\n"` at the head of the sound uImage payload and `BusyBox v1.24.1` inside `LZMA_PAYLOAD` — pinned constants of the corpus.)

- [ ] **Step 2: Run to see them fail** — FAIL
- [ ] **Step 3: Implement handlers + contract specs (both low)** — `versions` scans: every carve region window capped at `MAX_WINDOW` (scan the region bytes), then every extracted file (capped `SCAN_FILE_CAP`); first match per (component, source) reported, rows capped 200 with `remaining`. `entropy` reads the region window and profiles it (blocks list capped `max_entries`, `remaining` reports blocks beyond).
- [ ] **Step 4: Run to pass** — `.venv/bin/python -m pytest tests/unit -v` → PASS
- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/contract.py src/pare_firmware_mcp/tools.py tests/unit/test_versions.py tests/unit/test_contract.py tests/fixtures/synth.py README.md
git commit -m "feat(Phase 2): entropy + versions — component fingerprints with source provenance"
```

---

### Task 14 (Phase 3): the console layout parser

**Files:**
- Create: `src/pare_firmware_mcp/layout.py`
- Test: `tests/unit/test_layout.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `layout.ConsolePartition` frozen dataclass `(name: str, start: int, end: int)`; `layout.LayoutEvidence` frozen dataclass `(partitions: tuple[ConsolePartition, ...], declared_count: int | None, source: str)`; `layout.parse_console_layout(text: str) -> LayoutEvidence`; `layout.NotAPartitionTable(Exception)` — raised with a message naming what was seen (line count, whether a `Creating N MTD partitions` header was present) but never guessing partition values from prose.

Grammar (exactly the `uart_session.log:107-116` kernel print shape): a `Creating (\d+) MTD partitions on "..."` header (optional) and lines `0x<hex>-0x<hex> : "<name>"` with 8-or-more-digit widths and any number of `[timestamp]` prefixes (the real capture has two per line). A range with `end <= start` is refused with a named finding. A text with zero range lines is `NotAPartitionTable` even if it mentions "MTD" or "partition" in prose — the spec §8 counter-test.

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_layout.py
import pytest

from pare_firmware_mcp import layout
from tests.fixtures import synth


def test_parses_the_uart_session_shape_exactly():
    # Two timestamp prefixes per line, as in the real capture; CRLF line ends.
    ev = layout.parse_console_layout(synth.LAYOUT_LOG_TEXT.replace("\n", "\r\n"))
    assert ev.declared_count == 4
    assert ev.partitions[0] == layout.ConsolePartition("ALL", 0x0, 0x2000000)
    assert ev.partitions[-1] == layout.ConsolePartition("Factory", 0x40000, 0x50000)


def test_timestamp_prefix_and_hex_widths_are_accepted():
    text = 'Creating 2 MTD partitions on "raspi":\n0x00-0x10000 : "A"\n[   1.23] 0x0000000000010000-0x0000000000020000 : "B"\n'
    ev = layout.parse_console_layout(text)
    assert [(p.start, p.end) for p in ev.partitions] == [(0, 0x10000), (0x10000, 0x20000)]


def test_a_second_boot_in_the_log_replaces_the_first():
    ev = layout.parse_console_layout(synth.LAYOUT_LOG_TEXT * 2)
    assert len(ev.partitions) == 4


def test_non_table_text_is_refused_not_guessed():
    with pytest.raises(layout.NotAPartitionTable):
        layout.parse_console_layout("the device has 9 partitions, they are Bootloader and more")


def test_inverted_range_is_named():
    with pytest.raises(layout.NotAPartitionTable) as exc:
        layout.parse_console_layout('0x200-0x100 : "Broken"')
    assert "Broken" in str(exc.value)
```

- [ ] **Step 2: Run to see them fail** — FAIL
- [ ] **Step 3: Implement layout.py**

```python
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
```

- [ ] **Step 4: Run to pass** — PASS
- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/layout.py tests/unit/test_layout.py
git commit -m "feat(Phase 3): console MTD parser — accepts the log shape, refuses to guess"
```

---

### Task 15 (Phase 3): load(layout_path) — merge, disagreement findings, capacity check

**Files:**
- Modify: `src/pare_firmware_mcp/contract.py` (the `load` spec gains `layout_path={"type":"string"}`; description updated: layout evidence is accepted only now that it can be read — spec §7 Phase 1), `src/pare_firmware_mcp/tools.py`, `src/pare_firmware_mcp/carve.py` (`from_dict`; the merge itself is in `layout.py` from Task 14), `README.md` (contract test EXPECTED unchanged — no new tools, only load's schema; add a "disagreements" field note)
- Test: extend `tests/unit/test_tools.py`

**Interfaces:**
- Consumes: `layout.parse_console_layout` (Task 14), `synth.LAYOUT_LOG_TEXT`, carve cache.
- Produces: `tools.load(image_path, layout_path=None, expected_sha256=None)`; cache file `{store_dir}/layout.json` (evidence plus disagreements); in-range console partitions as `Region(kind="partition", confidence="exact", provenance="console", region_id=f"c{n:02d}_{safe_name}")`; `load` gains `layout` and `disagreements`. Both records are kept and nothing is averaged (spec §3). Disagreement kinds:
  - `boundary`: a partition edge falls strictly inside an inferred structure. Erased padding is exempt. On the golden dump this names Data1/Data2, whose adjacent JFFS2 filesystems scan as one region.
  - `capacity`: `ALL` differs from the image size, or a partition runs past the image end (the four wrong 1 MB reads, spec §2). `ALL` and overrunning partitions never become regions.
  - `count`: the header's declared count differs from the rows parsed.
- Partition names come from console text and `region_id` becomes a directory name, so `safe_name` replaces everything outside `[A-Za-z0-9_-]`.
- A partition names bytes without explaining them, so it does not count towards coverage (Task 3).

- [ ] **Step 1: Write the failing tests (append to tests/unit/test_tools.py)**

```python
# append to tests/unit/test_tools.py
# Sized for the corpus image. Its sound uImage starts at 0x10000 and ends past
# 0x10800, so the Bootloader/Kernel edge falls inside it.
SMALL_LAYOUT = """\
Creating 3 MTD partitions on "raspi":
0x000000000000-0x000000010800 : "Bootloader"
0x000000010800-0x000000020000 : "Kernel/A"
0x000000020000-0x000002000000 : "Data"
"""


def _log(tmp_path, text):
    p = tmp_path / "console.log"
    p.write_text(text)
    return str(p)


async def test_load_accepts_layout_and_marks_console_regions_exact(store, image, tmp_path):
    out = json.loads(await tools.load(str(image), layout_path=_log(tmp_path, SMALL_LAYOUT)))
    console = [r for r in out["regions"] if r["provenance"] == "console"]
    # Data runs past the image end: reported, never made a region.
    assert [r["region_id"] for r in console] == ["c00_Bootloader", "c01_Kernel_A"]
    assert all(r["confidence"] == "exact" for r in console)
    assert [p["name"] for p in out["layout"]["partitions"]] == ["Bootloader", "Kernel/A", "Data"]
    assert out["coverage"]["explained"] + out["coverage"]["gap_bytes"] == out["size"]


async def test_partition_edge_inside_a_structure_is_a_disagreement(store, image, tmp_path):
    out = json.loads(await tools.load(str(image), layout_path=_log(tmp_path, SMALL_LAYOUT)))
    ds = [d for d in out["disagreements"] if d["kind"] == "boundary"]
    assert {(d["console"]["name"], d["inferred"]["name"]) for d in ds} == \
        {("Bootloader", "uimage"), ("Kernel/A", "uimage")}      # both records kept


async def test_layout_can_be_added_to_an_already_loaded_image(store, image, tmp_path):
    first = json.loads(await tools.load(str(image)))
    assert first["disagreements"] == [] and first["layout"] is None
    log = _log(tmp_path, SMALL_LAYOUT)
    a = json.loads(await tools.load(str(image), layout_path=log))
    b = json.loads(await tools.load(str(image), layout_path=log))
    assert a["regions"] == b["regions"]             # merged once, not twice


async def test_capacity_disagreement_names_both_numbers(store, tmp_path):
    small = tmp_path / "1mb.bin"
    small.write_bytes(b"\xff" * (1 << 20))          # a wrong read, by size
    log = _log(tmp_path, synth.LAYOUT_LOG_TEXT)     # ALL 0x0-0x2000000
    out = json.loads(await tools.load(str(small), layout_path=log))
    assert out["disagreements"] == [{
        "kind": "capacity", "console": {"name": "ALL", "start": 0, "end": 0x2000000},
        "image_size": 1 << 20}]


async def test_declared_count_mismatch_is_reported(store, image, tmp_path):
    text = SMALL_LAYOUT.replace("Creating 3", "Creating 9")
    out = json.loads(await tools.load(str(image), layout_path=_log(tmp_path, text)))
    assert {"kind": "count", "declared": 9, "parsed": 3} in out["disagreements"]


async def test_bad_layout_text_is_a_named_refusal(store, image, tmp_path):
    log = _log(tmp_path, "no partitions here, just vibes")
    out = json.loads(await tools.load(str(image), layout_path=log))
    assert "not a partition table" in out["error"]
```

- [ ] **Step 2: Run to see them fail** — FAIL
- [ ] **Step 3: Implement.** `tools.py`: import `asdict`, `CarveMap` and `layout`; add `LAYOUT_NAME = "layout.json"` and `MAX_LAYOUT_BYTES = 4 << 20`; replace `_load_compute` and `load` with the code below. `carve.py`: add `CarveMap.from_dict`. `contract.py`: `load` gains `layout_path={"type": "string"}` and one sentence saying it is an optional console capture and that text without a partition table is refused.

```python
def _read_layout(layout_path: str) -> layout.LayoutEvidence:
    p = Path(layout_path)
    if not p.is_file():
        raise SessionError(f"no such layout file: {p}")
    with p.open("rb") as f:
        text = f.read(MAX_LAYOUT_BYTES).decode("utf-8", "replace")
    return layout.parse_console_layout(text)


def _load_compute(image_path: str, layout_path: str | None,
                  expected_sha256: str | None) -> dict:
    evidence = _read_layout(layout_path) if layout_path else None
    sess = STORE.open(image_path, expected_sha256=expected_sha256)
    SESSIONS[sess.session_id] = sess
    cache = sess.store_dir / CACHE_NAME
    layout_cache = sess.store_dir / LAYOUT_NAME
    used_cache = cache.is_file()
    if used_cache:
        data = json.loads(cache.read_text())
    else:
        m, profile = scan.scan_image(sess.image_path)
        data = m.to_dict()
        data["entropy_peaks"] = scan.entropy_peaks(profile, max_peaks=20)
    if evidence is not None:
        m, found = layout.merge_carve_with_console(CarveMap.from_dict(data), evidence)
        data.update(m.to_dict())
        layout_cache.write_text(json.dumps({**asdict(evidence), "disagreements": found}))
    if evidence is not None or not used_cache:
        cache.write_text(json.dumps(data))
    known = json.loads(layout_cache.read_text()) if layout_cache.is_file() else None
    return {"session": sess.session_id, "sha256": sess.sha256, "size": sess.size,
            "image_path": str(sess.image_path), "regions": data["regions"],
            "coverage": data["coverage"], "entropy_peaks": data["entropy_peaks"],
            "layout": known, "disagreements": known["disagreements"] if known else [],
            "map_source": "cache" if used_cache else "scan",
            "scratch_bytes": sess.scratch_bytes()}


async def load(image_path: str, layout_path: str | None = None,
               expected_sha256: str | None = None) -> str:
    try:
        d = await asyncio.to_thread(_load_compute, image_path, layout_path, expected_sha256)
    except (SessionError, layout.NotAPartitionTable) as exc:
        return _err(str(exc))
    capped = d["regions"][:limits.DEFAULT_MAX_REGIONS]
    return _ok(f"loaded {d['size']} B image, identity {d['sha256'][:16]}…",
               **{**d, "regions": capped,
                  "limit_applied": limits.DEFAULT_MAX_REGIONS,
                  "remaining": len(d["regions"]) - len(capped)})
```

```python
    @classmethod
    def from_dict(cls, d: dict) -> "CarveMap":
        return cls(d["image_size"], [Region(**{**r, "evidence": tuple(r["evidence"])})
                                     for r in d["regions"]])
```

- [ ] **Step 4: Run to pass** — `.venv/bin/python -m pytest tests/unit -v` → PASS
- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/contract.py src/pare_firmware_mcp/carve.py src/pare_firmware_mcp/tools.py tests/unit/test_tools.py README.md
git commit -m "feat(Phase 3): load(layout_path) — console evidence merged, disagreements named, capacity checked"
```

---

### Task 16: the regression tier — `scripts/regression_real_image.py` (never CI)

**Files:**
- Create: `scripts/regression_real_image.py`
- Test: `tests/unit/test_regression_script.py` (imports the script's pure helpers only; the script itself is run by a human against the fixture tree)

**Interfaces:**
- Consumes: Tasks 2, 7, 8, 10, 11, 15 producers (runs the real pipeline).
- Produces: an executable script driven **only** by env vars — `PARE_FW_IMAGE` (golden dump or Firmware1.bin slice), `PARE_FW_LAYOUT` (uart_session.log copy), `PARE_FW_WRONG_READS` (optional, `:`-separated paths of the four 1 MB wrong reads), `PARE_FW_JFFS2_DIR` (optional, `jffs2-root-data1/` for sha comparison). Exit 0 + printed table, or exit 1 + named failures. It is NOT invoked by `.github/workflows/test.yml` (the workflow from Task 1 never mentions it) and reads no path unless the env var is set.

Assertions pinned from hand-verified facts (spec §8 + spike):

1. Layout parses exactly 9 partitions, names and order match `uart_session.log:108-116` (`ALL, Bootloader, Config, Factory, Firmware1, Firmware2, Data1, Data2, PADDING` as printed).
2. Within the `Firmware1` partition: a `uimage` region at `partition.start + 0x100` whose data CRC verifies, and an `lzma-alone` region at `partition.start + 0x140`; the slot is header→stream→`0xFF` to slot end (spike Q1 layout, NOT "7z").
3. Data1 reassembly by the worker's own reader yields **four** files (three `.cfg` and `UserOperation.bin`); when `PARE_FW_JFFS2_DIR` is set, every sha256 matches the corresponding file there.
4. `mqtt` counts, case-insensitive: Data1 0; Firmware1 region 1; Firmware1 extracted payload 7. Case-sensitive, all three are 0. The payload hits are fragments of LZO-compressed data, not readable strings (spike corrections).
5. Every path in `PARE_FW_WRONG_READS` produces a `capacity` disagreement against the `ALL` span.

```python
# tests/unit/test_regression_script.py
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "regression", Path(__file__).resolve().parents[2] / "scripts" / "regression_real_image.py")
regression = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(regression)


def test_wrong_reads_list_parses_colon_separated():
    assert regression.parse_wrong_reads("a.bin:b.bin") == ["a.bin", "b.bin"]
    assert regression.parse_wrong_reads("") == []


def test_mqtt_expectations_are_pinned_case_insensitive():
    assert regression.MQTT_EXPECT == {"Data1": 0, "Firmware1": 1, "payload": 7}


def test_no_env_means_no_reads(monkeypatch):
    for k in ("PARE_FW_IMAGE", "PARE_FW_LAYOUT", "PARE_FW_WRONG_READS", "PARE_FW_JFFS2_DIR"):
        monkeypatch.delenv(k, raising=False)
    assert regression.main() == 2        # 2 = "no fixture configured", refuses, reads nothing
```

The script body follows the pipeline order of this plan (load → regions → extract Firmware1 → grep counts → Data1 reassembly → hash compare → capacity loop), each assertion appending to a `failures: list[str]` before exiting 1 — the script prints the full failure list, not just the first. Its header docstring states in its first lines: env-var driven, real fixture, NEVER run in CI.

- [ ] **Step 1: Write the failing tests** (above) → run → FAIL
- [ ] **Step 2: Implement the script** (pipeline order above; helpers `parse_wrong_reads`, constant `MQTT_EXPECT`)
- [ ] **Step 3: Run unit tests** — `.venv/bin/python -m pytest tests/unit -v` → PASS
- [ ] **Step 4: Human-run acceptance (documented, not CI)** — the person running the plan executes:

```bash
PARE_FW_IMAGE=/path/to/fixture/firmware/W25Q256FV_backup1.bin \
PARE_FW_LAYOUT=/path/to/fixture/uart_session.log \
PARE_FW_WRONG_READS=/path/to/fixture/firmware/backup_slow1.bin:/path/to/fixture/firmware/backup_slow2.bin:/path/to/fixture/firmware/W25Q80.V_backup1.bin:/path/to/fixture/firmware/W25Q80.V_backup2.bin \
PARE_FW_JFFS2_DIR=/path/to/fixture/firmware/slices/jffs2-root-data1 \
.venv/bin/python scripts/regression_real_image.py
```

Expected: exit 0. Any failure is a FINDING for this plan (fix task follows; the fixture is not modified).

- [ ] **Step 5: Commit**

```bash
git add scripts/regression_real_image.py tests/unit/test_regression_script.py
git commit -m "test: §8 regression tier — hand-verified facts pinned against the real fixture, env-var driven, never CI"
```

---

## Done-when checklist (whole plan)

- [ ] `.venv/bin/python -m pytest tests/unit -v` green, with no `binwalk`/`unsquashfs`/`mksquashfs`/`capstone` installed on the runner.
- [ ] `python -c "import pare_firmware_mcp.contract"` works in a bare environment (the §8 import rule; the AST test already enforces it).
- [ ] README tool table equals `TOOL_SPECS` names (Task-1 test).
- [ ] The Task-16 human-run regression command exits 0 against the real fixture; every failure was treated as a finding with its own fix task.
- [ ] No file under `fixture/`, no firmware blob, nothing from `spike/` committed anywhere in this plan.

---
