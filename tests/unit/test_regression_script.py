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


def test_ci_never_runs_the_regression_script():
    root = Path(__file__).resolve().parents[2]
    assert "regression" not in (root / ".github/workflows/test.yml").read_text()
