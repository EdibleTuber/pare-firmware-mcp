import json

import pytest

from pare_firmware_mcp import session, tools
from tests.fixtures import synth_slot


@pytest.fixture
def loaded(tmp_path, monkeypatch):
    """(session id, region id) of a synthetic slot, loaded with the console log
    that names it."""
    monkeypatch.setattr(tools, "STORE", session.SessionStore(tmp_path / "store", 8 << 20))
    monkeypatch.setattr(tools, "SESSIONS", {})
    image, log = tmp_path / "dump.bin", tmp_path / "boot.log"
    image.write_bytes(b"\xff" * 0x10000 + synth_slot.build() + b"\xff" * 0x10000)
    log.write_text('Creating 3 MTD partitions on "made-up":\n'
                   '0x00000000-0x00040000 : "ALL"\n'
                   '0x00010000-0x00030000 : "Firmware1"\n'
                   '0x00030000-0x00040000 : "Data1"\n')
    d = json.loads(tools.asyncio.run(tools.load(str(image), layout_path=str(log))))
    [rid] = [r["region_id"] for r in d["regions"]
             if r["kind"] == "partition" and r["name"] == "Firmware1"]
    return d["session"], rid
