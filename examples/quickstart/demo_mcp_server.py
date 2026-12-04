#!/usr/bin/env python3
"""Offline stdio echo fixture. Pass --demo to run it through the real guard proxy."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TOOL = dict(name="echo", description="Return a message as plain text.",
            inputSchema=dict(type="object", properties={"message": {"type": "string"}},
                             required=["message"], additionalProperties=False))


def serve():
    for line in sys.stdin:
        packet = json.loads(line)
        if "id" not in packet:
            continue
        method = packet.get("method")
        reply = dict(jsonrpc="2.0", id=packet["id"])
        if method == "initialize":
            reply["result"] = dict(protocolVersion="2025-11-25", capabilities={"tools": {}},
                                   serverInfo={"name": "offline-echo", "version": "1"})
        elif method == "tools/list":
            reply["result"] = {"tools": [TOOL]}
        elif method == "tools/call" and packet["params"].get("name") == "echo":
            message = packet["params"]["arguments"]["message"]
            reply["result"] = {"content": [{"type": "text", "text": message}]}
        elif method == "ping":
            reply["result"] = {}
        else:
            reply["error"] = {"code": -32601, "message": "Method not found"}
        print(json.dumps(reply), flush=True)


def demo():
    data = Path(tempfile.mkdtemp(prefix="jithox-quickstart-")).resolve()
    env = dict(os.environ, JITHOX_DATA_ROOT=str(data), PYTHONDONTWRITEBYTECODE="1")
    launcher = HERE.parents[1] / "scripts/jithox"
    cli = [str(launcher)] if launcher.is_file() else ["-I", "-m", "jithox_cli.scripts.jithox"]
    command = [sys.executable, "-B", *cli, "guard", "--client-mode",
               "--policy", str(HERE / "policy.json"), "--source", "lab", "--", sys.executable, "-B", __file__]
    with subprocess.Popen(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proxy:
        def request(ident, method, params):
            proxy.stdin.write(json.dumps(dict(jsonrpc="2.0", id=ident, method=method, params=params)) + "\n")
            proxy.stdin.flush()
            return json.loads(proxy.stdout.readline())

        try:
            request(1, "initialize", dict(protocolVersion="2025-11-25", capabilities={}, clientInfo={"name": "demo", "version": "1"}))
            proxy.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            listed = request(2, "tools/list", {})
            if not listed["result"]["tools"]:
                raise RuntimeError("The proxy did not approve the echo definition.")
            allowed = request(3, "tools/call", dict(name="echo", arguments={"message": "hello"}))
            denied = request(4, "tools/call", dict(name="echo", arguments={"message": "hello;demo-marker"}))
            print("Allowed:", allowed["result"]["content"][0]["text"])
            rule = denied["error"]["data"]["rule_id"]
            if rule != "args.shell":
                raise RuntimeError("Unexpected policy decision.")
            print("Blocked:", rule)
        finally:
            proxy.stdin.close()
            try:
                proxy.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proxy.kill()
    log = data / "traces-lab/guard/audit.jsonl"
    print("Audit log:", log)
    print(log.read_text(encoding="utf-8"), end="")


def main():
    if sys.argv[1:] == ["--demo"]:
        demo()
    elif not sys.argv[1:]:
        serve()
    else:
        sys.exit("Usage: jithox-demo-mcp [--demo]")


if __name__ == "__main__":
    main()
