"""Initialize a Jithox project or discover a policy from a local stdio server."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import tempfile
import time
from uuid import uuid4

from . import audit
from .classify import path_kind
from .mcp_proxy import envelope, finite
from .policy_engine import CallPolicy, PolicyError, _IDENT, _TYPES, inspect_output

LIMIT = 1024 * 1024
VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")


class Discovery:
    def __init__(self, process, timeout):
        self.reader, self.writer = process.stdout, process.stdin
        self.buffer = bytearray()
        self.deadline = time.monotonic() + timeout
        self.received = 0

    def wait(self, reading):
        rest = self.deadline - time.monotonic()
        if rest <= 0:
            raise TimeoutError("discovery deadline exceeded")
        ready, writable, _ = select.select([self.reader] if reading else [], [] if reading else [self.writer], [], rest)
        if not ready and not writable:
            raise TimeoutError("discovery deadline exceeded")

    def send(self, message):
        raw = (audit.canonical(dict(jsonrpc="2.0", **message)) + "\n").encode("ascii")
        while raw:
            self.wait(False)
            raw = raw[os.write(self.writer.fileno(), raw[:512]):]

    def read(self):
        while b"\n" not in self.buffer:
            self.wait(True)
            chunk = os.read(self.reader.fileno(), 65536)
            self.received += len(chunk)
            if not chunk or len(self.buffer) > LIMIT or self.received > 8 * LIMIT:
                raise ValueError("incomplete or oversized discovery session")
            self.buffer.extend(chunk)
        line, _, self.buffer = self.buffer.partition(b"\n")
        if len(line) > LIMIT or time.monotonic() > self.deadline:
            raise ValueError("discovery limit exceeded")
        return json.loads(line.decode("utf-8"), object_pairs_hook=audit.unique_object, parse_constant=finite, parse_float=finite)

    def request(self, ident, method, params):
        self.send(dict(id=ident, method=method, params=params))
        while True:
            packet = self.read()
            kind = envelope(packet)
            if kind == "request" and packet["method"] == "ping":
                self.send(dict(id=packet["id"], result={}))
            elif kind == "notification" and packet["method"] == "notifications/progress":
                continue
            elif kind == "response" and packet["id"] == ident and "result" in packet:
                return packet["result"]
            else:
                raise ValueError("unexpected discovery response")

    def tools(self, definitions=None):
        """The policy of every listed tool. definitions, when given, also gets every tool definition as listed."""
        hello = self.request(1, "initialize", dict(protocolVersion=VERSIONS[0], capabilities={},
                                                   clientInfo=dict(name="jithox-init", version="1")))
        if hello.get("protocolVersion") not in VERSIONS:
            raise ValueError("unsupported MCP protocol version")
        self.send(dict(method="notifications/initialized"))
        tools, cursors, params = {}, set(), {}
        for page in range(128):
            result = self.request(page + 2, "tools/list", params)
            if not isinstance(result.get("tools"), list):
                raise ValueError("invalid tools/list response")
            for item in result["tools"]:
                if not isinstance(item, dict) or not isinstance(item.get("name"), str) or item["name"] in tools:
                    raise ValueError("invalid or duplicate tool name")
                if len(tools) >= 512:
                    raise ValueError("too many discovered tools")
                tools[item["name"]] = tool_spec(item)
                if definitions is not None:
                    definitions.append(item)
            if "nextCursor" not in result:
                return tools
            cursor = result["nextCursor"]
            if not isinstance(cursor, str) or not cursor or len(cursor) > 1024 or cursor in cursors:
                raise ValueError("invalid or repeated discovery cursor")
            cursors.add(cursor)
            params = {"cursor": cursor}
        raise ValueError("too many discovery pages")


def tool_spec(item):
    if not isinstance(item.get("name"), str) or not _IDENT.fullmatch(item["name"]):  # Before any argument is read.
        raise ValueError("invalid tool name")
    schema = item.get("inputSchema")
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise ValueError("invalid tool inputSchema")
    props, required = schema.get("properties", {}), schema.get("required", [])
    if not isinstance(props, dict) or not isinstance(required, list) or not all(isinstance(k, str) and k in props for k in required):
        raise ValueError("invalid tool properties or required fields")
    annotations = {"title", "description", "default", "examples", "$comment"}
    enabled = not (schema.keys() - annotations - {"type", "properties", "required", "additionalProperties", "$schema"})
    args = {}
    for key, prop in props.items():
        typ = prop.get("type") if isinstance(prop, dict) else None
        if typ not in ("string", "number", "integer", "boolean", "null", "array", "object"):
            enabled = False
            args[key] = {"type": "unsupported"}
            continue
        spec = {"type": typ}
        fmt = prop.get("format")
        if "enum" in prop:
            choices = prop["enum"]
            if not isinstance(choices, list):
                raise ValueError("invalid argument enum")
            values = [value for value in choices if type(value) in _TYPES[typ]]
            if not values:
                args[key] = {"type": "unsupported"}
                enabled = False
                continue
            spec["enum"] = values
        if prop.keys() - annotations - {"type", "format", "enum"} or typ in ("array", "object") or fmt is not None:
            enabled = False
        words = re.sub(r"([a-z])([A-Z])", r"\1_\2", key).lower().split("_")
        if set(words) & {"command", "script", "shell", "argv", "sql"}:
            enabled = False
        found = path_kind(str(item.get("name", "")), key, prop)
        if typ == "string" and (fmt in ("uri", "url", "uri-reference") or set(words) & {"url", "uri", "endpoint", "href"}):
            spec["format"] = "url"
            enabled = False
        elif found in ("path", "paths"):  # A path, or a list of paths: the guard keeps each one in the folders.
            spec["format"] = "path"
            enabled = False
        elif found == "nested":  # A path deeper in a list or an object: the guard cannot check it, so it cannot open.
            args[key] = {"type": "unsupported"}
            enabled = False
            continue
        else:
            spec["format"] = "outbound"
        args[key] = spec
    safe = inspect_output(item["name"], item).allowed
    hints = item.get("annotations", {})
    if not isinstance(hints, dict):
        raise ValueError("invalid tool annotations")
    result = dict(arguments=args, required=sorted(set(required)), deny_shell_metachars=True,
                  definition_hash=audit.digest(item))
    if not enabled or not safe or hints.get("destructiveHint") is True or hints.get("openWorldHint") is True:
        result["enabled"] = False
    return result


def discover(command, timeout=5):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          start_new_session=True, bufsize=0) as child:
        try:
            tools = Discovery(child, timeout).tools()
            policy = dict(scope="discovery-" + audit.digest(tools)[:24], tools=tools)
            try:
                CallPolicy(policy)
            except PolicyError:  # init names the error class only; keep it the one it was.
                raise ValueError("the discovered policy does not load") from None
            return policy
        finally:
            child.stdin.close()
            try:
                os.killpg(child.pid, signal.SIGTERM)
                child.wait(timeout=.25)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


PROJECT_FILES = (
    ".jithox/policy.json", ".jithox/contract-registry.json", "jithox_contracts/level.py",
    ".jithox/contracts/level.json", ".jithox/batch.json", ".jithox/mcp-client.json",
    ".github/workflows/jithox-verify.yml",
)


TEMPLATES = Path(__file__).resolve().parents[1] / "examples/integrations/project"  # Absent from the package.


def scaffold(directory, force=False):
    template = TEMPLATES
    if not template.is_dir():  # The installed package holds the guard commands only.
        raise ValueError("the project templates come with a source checkout; to discover a policy, use "
                         "init --output FILE -- SERVER")
    directory.mkdir(parents=True, exist_ok=True)
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as cleanup:
        root = os.open(directory, flags)
        cleanup.callback(os.close, root)
        for name in PROJECT_FILES:
            path = Path(name)
            parent = root
            for part in path.parts[:-1]:
                try:
                    os.mkdir(part, dir_fd=parent)
                except FileExistsError:
                    pass
                parent = os.open(part, flags, dir_fd=parent)
                cleanup.callback(os.close, parent)
            try:
                existing = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not force:
                    print("Skipped", name)
                    continue
                if not stat.S_ISREG(existing.st_mode):
                    raise ValueError(f"Refusing to replace non-regular file {name}")
            data = (template / path).read_bytes()
            temp = ".jithox-init-" + uuid4().hex
            fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644, dir_fd=parent)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                if force:
                    os.replace(temp, path.name, src_dir_fd=parent, dst_dir_fd=parent)
                else:
                    try:
                        os.link(temp, path.name, src_dir_fd=parent, dst_dir_fd=parent)
                    except FileExistsError:
                        print("Skipped", name)
                        continue
                print("Wrote", name)
            finally:
                try:
                    os.unlink(temp, dir_fd=parent)
                except FileNotFoundError:
                    pass


def main(argv):
    templates = TEMPLATES.is_dir()  # Without them, as in the installed package, init only discovers a policy.
    parser = argparse.ArgumentParser(prog="jithox init", description=__doc__ if templates else
                                     "Discover a policy from a local stdio server.")
    location = parser.add_mutually_exclusive_group()
    # Without the templates, --dir and --force stay out of the help but still get the reason they are refused.
    location.add_argument("--dir", type=Path, help="Project directory (defaults to the current directory)"
                          if templates else argparse.SUPPRESS)
    location.add_argument("--output", type=Path, help="Discover a policy for the command after --")
    parser.add_argument("--force", action="store_true", help="Replace existing project scaffold files"
                        if templates else argparse.SUPPRESS)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
    if args.output is None:
        if cmd:
            parser.error("discovery requires --output FILE before the server command")
        try:
            scaffold(args.dir or Path.cwd(), args.force)
        except (OSError, ValueError) as exc:
            parser.exit(1, f"Could not initialize project: {exc}\n")
        return
    if args.force:
        parser.error("--force applies to project scaffolding")
    if not cmd:
        parser.error("supply a local stdio server command after --")
    if os.path.lexists(args.output):
        parser.exit(1, "Output policy already exists. Choose a new file.\n")
    try:
        policy = discover(cmd)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=args.output.parent, mode="w", encoding="utf-8") as temp:
            json.dump(policy, temp, indent=2, sort_keys=True)
            temp.write("\n")
            temp.flush()
            os.fsync(temp.fileno())
            os.link(temp.name, args.output)
    except (OSError, ValueError, RecursionError, TypeError, OverflowError) as exc:
        # Discovery content is controlled by the server. Keep it off the developer terminal.
        parser.exit(1, f"Could not generate the policy ({type(exc).__name__}). Check local discovery and the output path.\n")
    disabled = sum(spec.get("enabled") is False for spec in policy["tools"].values())
    print(f"Policy written to {args.output} ({len(policy['tools'])} tools, {disabled} disabled for review)")
