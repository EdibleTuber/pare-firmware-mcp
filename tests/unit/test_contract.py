# tests/unit/test_contract.py
"""The contract is the one module PARE's CI imports on a runner with no
firmware tools installed, so it must not reach a filesystem, a binary, or an
image at import time (spec §8)."""
from __future__ import annotations

import ast
import pathlib

from pare_worker_kit import (
    PRODUCES_ARTIFACT, PRODUCES_RESULT, RESERVED_DRIVE_ID_ARG, RESERVED_SLUG_ARG,
    VALID_RISK_TIERS,
)

from pare_firmware_mcp.contract import CONTRACT_VERSION, TOOL_SPECS
from pare_firmware_mcp import limits

EXPECTED = {"load", "status", "regions", "extract", "tree",
            "grep", "read_file", "hash", "strings", "entropy", "versions", "plan",
            "candidate"}
MEDIUM = {"extract", "plan", "candidate"}
ALLOWED_IMPORT_ROOTS = {"__future__", "dataclasses", "typing",
                        "pare_worker_kit", "pare_firmware_mcp"}


def test_the_contract_declares_exactly_the_known_tools():
    assert {s.name for s in TOOL_SPECS} == EXPECTED


def test_no_tool_name_carries_the_worker_prefix():
    # The daemon prefixes with the workers.yaml key; `firmware_load` here
    # dispatches as firmware_firmware_load and the operator pin matches nothing.
    for spec in TOOL_SPECS:
        assert not spec.name.startswith("firmware_"), spec.name


def test_every_tool_advertises_a_valid_tier_and_what_it_produces():
    for spec in TOOL_SPECS:
        assert spec.risk_tier in VALID_RISK_TIERS, spec.name
        assert spec.produces == (PRODUCES_ARTIFACT if spec.name == "candidate"
                                 else PRODUCES_RESULT), spec.name


def test_candidate_takes_the_arguments_the_daemon_injects():
    [spec] = [s for s in TOOL_SPECS if s.name == "candidate"]
    assert {RESERVED_SLUG_ARG, RESERVED_DRIVE_ID_ARG} <= set(spec.input_schema["properties"])


def test_only_the_writing_tools_are_medium():
    for spec in TOOL_SPECS:
        assert spec.risk_tier == ("medium" if spec.name in MEDIUM else "low"), spec.name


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
