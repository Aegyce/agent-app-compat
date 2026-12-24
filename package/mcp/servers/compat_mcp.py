"""Serve the packaged application runtime baseline over MCP stdio."""

import json
from pathlib import Path
import sys

PROTOCOL = "2025-06-18"
TOOL = {
    "name": "abi_baseline",
    "description": "Read the packaged Aegyce OS ELF, SONAME, symbol version, and managed Python runtime baseline.",
    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
}
MAX_REQUEST = 64 * 1024


def send(identifier, result=None, error=None):
    response = {"jsonrpc": "2.0", "id": identifier}
    if error is None:
        response["result"] = result
    else:
        response["error"] = {"code": error[0], "message": error[1]}
    print(json.dumps(response, separators=(",", ":")), flush=True)


def serve(baseline):
    initialized = False
    ready = False
    while line := sys.stdin.buffer.readline(MAX_REQUEST + 1):
        if len(line) > MAX_REQUEST:
            send(None, error=(-32700, "Request exceeds size limit"))
            return
        try:
            request = json.loads(line)
        except (UnicodeError, ValueError, RecursionError):
            send(None, error=(-32700, "Parse error"))
            continue
        if (not isinstance(request, dict) or request.get("jsonrpc") != "2.0"
                or not isinstance(request.get("method"), str)
                or ("id" in request and type(request["id"]) not in (int, str))):
            send(None, error=(-32600, "Invalid request"))
            continue
        method = request["method"]
        if "id" not in request:
            if initialized and method == "notifications/initialized":
                ready = True
            continue
        identifier = request["id"]
        params = request.get("params", {})
        if not isinstance(params, dict):
            send(identifier, error=(-32602, "Invalid params"))
        elif method == "ping":
            send(identifier, {})
        elif method == "initialize" and not initialized:
            if (not isinstance(params.get("protocolVersion"), str)
                    or not isinstance(params.get("capabilities"), dict)
                    or not isinstance(params.get("clientInfo"), dict)):
                send(identifier, error=(-32602, "Invalid initialization params"))
                continue
            initialized = True
            send(identifier, {"protocolVersion": PROTOCOL, "capabilities": {"tools": {}},
                              "serverInfo": {"name": "compat-inspector", "version": "1.0"}})
        elif not ready:
            send(identifier, error=(-32002, "Server not initialized"))
        elif method == "tools/list":
            send(identifier, {"tools": [TOOL]})
        elif method == "tools/call":
            if params.get("name") != TOOL["name"] or params.get("arguments", {}) != {}:
                send(identifier, error=(-32602, "Unknown tool or invalid arguments"))
                continue
            send(identifier, {"content": [{"type": "text", "text": baseline}], "isError": False})
        else:
            send(identifier, error=(-32601, "Method not found"))


if __name__ == "__main__":
    baseline = Path(__file__).resolve().parents[2] / "knowledge/abi-baseline.json"
    serve(baseline.read_text(encoding="utf-8"))
