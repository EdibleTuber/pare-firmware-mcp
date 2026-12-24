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


# What a model writes for an option it does not want to give.
_NOT_GIVEN = {"", "none", "null"}


class _Server(FastMCP):
    async def call_tool(self, name, arguments):
        """Drop options sent as the word None, before they are type-checked.
        A required argument is passed on as it is."""
        tool = self._tool_manager.get_tool(name)
        required = tool.parameters.get("required", []) if tool else arguments
        return await super().call_tool(name, {
            k: v for k, v in arguments.items()
            if k in required or not (isinstance(v, str) and v.strip().lower() in _NOT_GIVEN)})


def build_server() -> FastMCP:
    server = _Server("pare-firmware-mcp")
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
