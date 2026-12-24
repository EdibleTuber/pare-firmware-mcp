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


def test_a_bad_regex_is_a_named_refusal():
    out = json.loads(asyncio_run(tools.grep(_sess(tools), "(")))
    assert "invalid pattern" in out["error"]


def test_paths_cannot_leave_the_extracted_tree(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("mqtt outside")
    (tools.SESSIONS[_sess(tools)].store_dir / "extracted/seed/link.txt").symlink_to(secret)
    for path in ("../carve.json", "seed/link.txt"):
        for call in (tools.read_file(_sess(tools), path), tools.hash(_sess(tools), path),
                     tools.strings(_sess(tools), path=path)):
            assert "outside" in json.loads(asyncio_run(call))["error"]
    out = json.loads(asyncio_run(tools.grep(_sess(tools), "mqtt")))
    assert {h["file"] for h in out["hits"]} == {"seed/app.txt"}     # link not followed


def test_context_stays_bounded_on_binary_lines():
    tree = tools.SESSIONS[_sess(tools)].store_dir / "extracted/seed"
    (tree / "blob.bin").write_bytes(b"\xfe" * 5000 + b"needle" + b"\xfe" * 5000)
    (h,) = json.loads(asyncio_run(tools.grep(_sess(tools), "needle")))["hits"]
    assert h["byte_offset"] == 5000 and "needle" in h["context"]
    assert len(h["context"].encode()) <= 200


def test_grep_names_the_files_it_did_not_scan_to_the_end(monkeypatch):
    monkeypatch.setattr(query.limits, "SCAN_FILE_CAP", 30)
    base = tools.SESSIONS[_sess(tools)].store_dir / "extracted"
    out = query.grep(base, "nothing")
    assert out["files_cut_at_cap"] == ["seed/app.txt"]


def test_read_file_resumes_at_a_line_and_cuts_one_that_does_not_fit():
    out = json.loads(asyncio_run(tools.read_file(_sess(tools), "seed/app.txt", from_line=8)))
    assert out["text"] == "mqtt.cloud.example:443\n"
    assert out["truncated"] is False and out["remaining_lines"] == 0
    out = json.loads(asyncio_run(tools.read_file(_sess(tools), "seed/app.txt", max_bytes=7)))
    assert out["text"] == "connect" and out["truncated_at_byte"] == 7


def test_hash_covers_regions_and_one_file():
    import hashlib
    out = json.loads(asyncio_run(tools.hash(_sess(tools))))
    regions = json.loads(asyncio_run(tools.regions(_sess(tools))))["regions"]
    assert {f"region:{r['region_id']}" for r in regions} <= {e["path"] for e in out["entries"]}
    (e,) = json.loads(asyncio_run(tools.hash(_sess(tools), "seed/quiet.txt")))["entries"]
    assert e["sha256"] == hashlib.sha256(b"nothing here\n").hexdigest()


def test_strings_from_a_file_and_from_a_region():
    s = _sess(tools)
    out = json.loads(asyncio_run(tools.strings(s, path="seed/app.txt", offset=23, max_strings=1)))
    assert out["strings"] == [{"offset": 23, "string": "mqtt.cloud.example:443"}]
    assert out["limit_applied"] == 1 and out["remaining"] == 6
    rs = json.loads(asyncio_run(tools.regions(s)))["regions"]
    rid = next(r["region_id"] for r in rs if r["name"] == "uimage")
    out = json.loads(asyncio_run(tools.strings(s, region_id=rid)))
    assert any(x["string"].startswith("Linux version 3.10.14") for x in out["strings"])


def test_strings_needs_exactly_one_source():
    for kw in ({}, {"path": "seed/app.txt", "region_id": "r00000000"}):
        out = json.loads(asyncio_run(tools.strings(_sess(tools), **kw)))
        assert "region_id or path" in out["error"]


def test_hash_is_bounded_and_a_directory_reaches_the_rest(monkeypatch):
    monkeypatch.setattr(tools.limits, "DEFAULT_MAX_ENTRIES", 1)
    out = json.loads(asyncio_run(tools.hash(_sess(tools))))
    assert len(out["entries"]) == 1 and out["remaining"] > 1
    out = json.loads(asyncio_run(tools.hash(_sess(tools), "seed", max_entries=5)))
    assert [e["path"] for e in out["entries"]] == ["seed/app.txt", "seed/quiet.txt"]
    assert out["limit_applied"] == 5 and out["remaining"] == 0


def test_a_runaway_regex_is_stopped_and_named(monkeypatch):
    # re cannot be interrupted, so without a child process this hangs the worker.
    monkeypatch.setattr(tools.limits, "GREP_TIMEOUT", 1, raising=False)
    tree = tools.SESSIONS[_sess(tools)].store_dir / "extracted/seed"
    (tree / "a.txt").write_bytes(b"a" * 60 + b"!")
    out = json.loads(asyncio_run(tools.grep(_sess(tools), "(a+)+$")))
    assert "did not finish in 1 s" in out["error"]
