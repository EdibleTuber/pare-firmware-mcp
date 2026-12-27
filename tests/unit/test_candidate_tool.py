import hashlib, json
from pathlib import Path

import pytest
from pare_worker_kit import ARTIFACT_DESCRIPTOR_FIELDS
from pare_worker_kit.artifacts import ArtifactWriteError

from pare_firmware_mcp import repack, tools

TEXT = "#!/bin/sh\nexit 0\n"


class Bench:
    def __init__(self, sid, plan_id, root):
        self.sid, self.plan_id, self.root = sid, plan_id, root
        self.args = {"project_slug": "proj", "expected_drive_id": "test-drive"}

    async def build(self, name, **changed):
        args = {"session": self.sid, "plan_id": self.plan_id, "name": name, **self.args}
        return json.loads(await tools.candidate(**{**args, **changed}))

    def files(self):
        return sorted(p.name for p in self.root.rglob("*")
                      if p.is_file() and p.name != ".bench-store-id")


@pytest.fixture
async def bench(loaded, tmp_path, monkeypatch):
    root = tmp_path / "artifacts"
    root.mkdir()
    (root / ".bench-store-id").write_text("test-drive\n")
    monkeypatch.setattr(tools, "ARTIFACT_ROOT", str(root))
    out = json.loads(await tools.plan(*loaded, [
        {"op": "replace", "path": "etc/start", "text": TEXT},
        {"op": "patch_bytes", "path": "etc/inittab", "find": "sysinit", "replace": "respawn"},
        # Makes room: the other two pack slightly larger than what they replace.
        {"op": "remove", "path": "bin/busybox"}]))
    assert out["fits"]
    return Bench(loaded[0], out["plan_id"], root)


async def test_candidate_writes_an_image_and_a_manifest(bench):
    out = await bench.build("slot.bin")
    assert set(out) - {"summary"} == set(ARTIFACT_DESCRIPTOR_FIELDS)
    image = Path(out["path"]).read_bytes()
    assert out["sha256"] == hashlib.sha256(image).hexdigest()
    recs = {r.name: r for r in repack.open_slot(image).records}
    assert recs["etc/start"].data == TEXT.encode()
    m = json.loads(Path(out["path"] + ".manifest.json").read_text())
    assert m["output"] == {"sha256": out["sha256"], "size": len(image)}
    assert m["source"]["sha256"] == bench.sid
    assert m["region"]["name"] == "Firmware1"
    assert m["not_understood"] == list(repack.NOT_UNDERSTOOD)
    assert m["noop_archive_identical"] is True and m["tools"]["liblzo2"]
    assert [e["path"] for e in m["edits"]] == ["etc/start", "etc/inittab", "bin/busybox"]
    assert "exit 0" not in json.dumps(m) and "respawn" not in json.dumps(m)


async def test_same_plan_gives_the_same_image(bench):
    a, b = [await bench.build(n) for n in ("a.bin", "b.bin")]
    assert a["sha256"] == b["sha256"]


async def test_failed_image_write_is_reported_and_can_be_retried(bench, monkeypatch):
    real, calls = tools.open_artifact, []

    def second_fails(*a, **kw):
        calls.append(a)
        if len(calls) == 2:
            raise ArtifactWriteError("the drive is full")
        return real(*a, **kw)
    with monkeypatch.context() as m:
        m.setattr(tools, "open_artifact", second_fails)
        error = (await bench.build("slot.bin"))["error"]
    assert error.startswith("the drive is full")
    assert "slot.bin.manifest.json was written" in error and "another name" in error
    assert "error" not in await bench.build("slot2.bin")


async def test_refusals_are_named_and_write_nothing(bench, monkeypatch, tmp_path):
    assert "did not inject" in (await bench.build("a", project_slug=None))["error"]
    assert "did not inject" in (await bench.build("a", expected_drive_id=None))["error"]
    assert "other-drive" in (await bench.build("a", expected_drive_id="other-drive"))["error"]
    assert "no plan" in (await bench.build("a", plan_id="0" * 16))["error"]
    assert "error" in await bench.build("../a")
    with monkeypatch.context() as m:
        m.setattr(tools, "ARTIFACT_ROOT", None)
        assert "PARE_FW_ARTIFACT_ROOT" in (await bench.build("a"))["error"]
    (tmp_path / "dump.bin").write_bytes(b"changed")
    assert "sha256 mismatch" in (await bench.build("a"))["error"]
    assert bench.files() == []


async def test_an_existing_name_is_refused(bench):
    first = await bench.build("slot.bin")
    before = bench.files()
    assert "slot.bin already exists" in (await bench.build("slot.bin"))["error"]
    assert bench.files() == before
    assert hashlib.sha256(Path(first["path"]).read_bytes()).hexdigest() == first["sha256"]


async def test_status_reports_the_library_and_the_artifact_root(bench):
    out = json.loads(await tools.status(bench.sid))
    [row] = [c for c in out["capabilities"] if c["name"] == "liblzo2"]
    assert row["version"] and row["error"] is None
    assert out["artifact_root"] == str(bench.root)
