import json, random, re

import pytest

from pare_firmware_mcp import plans, tools
from tests.fixtures import synth_slot

EDIT = {"op": "replace", "path": "etc/start", "text": "#!/bin/sh\nexit 0\n"}


async def plan(loaded, *edits):
    return json.loads(await tools.plan(*loaded, list(edits)))


async def test_plan_reports_what_will_change(loaded):
    out = await plan(loaded, EDIT)
    assert re.fullmatch(r"[0-9a-f]{16}", out["plan_id"]) and out["fits"] is True
    assert out["packed_size"] <= out["packed_room"] and out["over_by"] == 0
    assert out["unpacked_change"] == -4
    assert out["edits"][0]["path"] == "etc/start"
    assert (await plan(loaded, EDIT))["plan_id"] == out["plan_id"]


async def test_different_edits_get_different_plans(loaded):
    a = await plan(loaded, EDIT)
    b = await plan(loaded, {**EDIT, "text": "#!/bin/sh\nexit 1\n"})
    assert a["plan_id"] != b["plan_id"]


async def test_plan_that_does_not_fit_has_no_id(loaded):
    out = await plan(loaded, {"op": "add", "path": "etc/big", "mode": "0644",
                              "text": random.Random(1).randbytes(4000).hex()})
    assert out["fits"] is False and out["plan_id"] is None
    assert out["over_by"] == out["packed_size"] - out["packed_room"] > 0


async def test_plan_keeps_the_source_as_it_was(loaded, tmp_path):
    src = tmp_path / "start"
    src.write_bytes(b"first")
    out = await plan(loaded, {"op": "replace", "path": "etc/start", "source_path": str(src)})
    src.write_bytes(b"second")
    saved = plans.load(tools._session(loaded[0]), out["plan_id"])
    assert saved.edits[0].content == b"first"
    assert saved.region["name"] == "Firmware1"


async def test_every_kind_of_edit_survives_saving(loaded, tmp_path):
    src = tmp_path / "prog"
    src.write_bytes(b"\x7fELF")
    out = await plan(loaded, {"op": "remove", "path": "bin/busybox"},
                     {"op": "add", "path": "bin/p", "mode": "0755", "source_path": str(src)},
                     {"op": "patch_bytes", "path": "etc/start", "find": "made", "replace": "hex:00ff00ff"})
    rm, add, patch = plans.load(tools._session(loaded[0]), out["plan_id"]).edits
    assert rm == tools.repack.Edit("remove", "bin/busybox")
    assert (add.content, add.mode, add.source) == (b"\x7fELF", 0o755, str(src))
    assert (patch.find, patch.replace) == (b"made", b"\x00\xff\x00\xff")


async def test_region_that_is_not_a_partition_says_which_to_use(loaded):
    sid, rid = loaded
    kernel = next(r["region_id"] for r in json.loads(await tools.regions(sid))["regions"]
                  if r["name"] == "lzma-alone")
    assert f"Firmware1 ({rid})" in (await plan((sid, kernel), EDIT))["error"]


async def test_without_a_layout_the_refusal_names_it(loaded, tmp_path):
    image = tmp_path / "other.bin"
    image.write_bytes(b"\xff" * 0x20000 + synth_slot.build())
    d = json.loads(await tools.load(str(image)))
    out = await plan((d["session"], d["regions"][0]["region_id"]), EDIT)
    assert "layout_path" in out["error"]


async def test_other_refusals_are_named(loaded, monkeypatch, tmp_path):
    assert "at least one edit" in (await plan(loaded))["error"]
    assert "no file" in (await plan(loaded, {**EDIT, "path": "etc/none"}))["error"]
    assert "no such session" in (await plan(("0" * 64, "r0"), EDIT))["error"]
    monkeypatch.setattr(tools.STORE, "max_bytes", 10)
    assert "scratch quota" in (await plan(loaded, EDIT))["error"]
    (tmp_path / "dump.bin").write_bytes(b"changed")
    assert "sha256 mismatch" in (await plan(loaded, EDIT))["error"]


async def test_damaged_or_unknown_plans_are_refused(loaded):
    sess = tools._session(loaded[0])
    out = await plan(loaded, EDIT)
    for bad in ("../../etc", "", "0" * 16):
        with pytest.raises(plans.PlanError):
            plans.load(sess, bad)
    [content] = [p for p in (sess.store_dir / "plans" / out["plan_id"]).iterdir()
                 if p.name != "plan.json"]
    content.write_bytes(b"something else")
    with pytest.raises(plans.PlanError, match="damaged"):
        plans.load(sess, out["plan_id"])
    # Planning again repairs it.
    assert (await plan(loaded, EDIT))["plan_id"] == out["plan_id"]
    assert plans.load(sess, out["plan_id"]).edits[0].content == EDIT["text"].encode()


async def test_paths_from_an_extract_reply_of_the_slot_are_accepted(loaded):
    sid, rid = loaded
    kernel = next(r["region_id"] for r in json.loads(await tools.regions(sid))["regions"]
                  if r["name"] == "lzma-alone")
    for region in (rid, kernel):
        reply = json.loads(await tools.extract(sid, region))
        [path] = [f["path"] for f in reply["tree"] if f["path"].endswith("/etc/start")]
        assert path.startswith(f"{region}/rootfs/")
        out = await plan(loaded, {**EDIT, "path": path})
        assert out.get("error") is None and out["edits"][0]["path"] == "etc/start"


async def test_a_path_from_another_region_is_refused(loaded):
    out = await plan(loaded, {**EDIT, "path": "c02_Data1/rootfs/etc/start"})
    assert "c02_Data1" in out["error"] and "another region" in out["error"]
