# tests/unit/test_tools.py
import json
from pathlib import Path

import pytest

from pare_firmware_mcp import probe, session, tools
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
    assert {c["name"] for c in st["capabilities"]} == set(probe.EXT_TOOLS)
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
