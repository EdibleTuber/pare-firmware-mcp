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
    real = tools.scan.scan_in_child
    def counting(p):
        nonlocal calls
        calls += 1
        return real(p)
    monkeypatch.setattr(tools.scan, "scan_in_child", counting)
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
    assert {c["name"] for c in st["capabilities"]} == {*probe.EXT_TOOLS, "liblzo2"}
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
