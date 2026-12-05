"""Newline-delimited MCP stdio proxy. Use one trusted policy scope per server."""
import argparse
import io
import json
import math
import os
from pathlib import Path
from queue import Empty, Queue
import sqlite3
import subprocess
import sys
import threading
import time

if "--client-mode" in sys.argv:
    sys.dont_write_bytecode = True

from .audit import unique_object
from .policy_engine import PolicyEngine, PolicyDecision, PolicyError
from jithox_paths import audit_path

MAX_FRAME = 16 * 1024 * 1024
MAX_CANCELLED = 1024  # Cancelled request ids that one session keeps.
POLICY_ERROR = -32001


# Only this MCP surface can cross the proxy: tools, the resource and prompt lists, prompts, reads of listed resources,
# and the client's cancellation of its own requests.
# Replies other than tool results take the generic path in Session.from_server and are screened as protocol content.
CLIENT_METHODS = {"initialize": "request", "ping": "request", "tools/list": "request",
                  "tools/call": "request", "tasks/result": "request", "notifications/initialized": "notification",
                  "resources/list": "request", "prompts/list": "request", "prompts/get": "request",
                  "resources/read": "request", "notifications/cancelled": "notification"}
SERVER_METHODS = {"ping": "request", "notifications/tools/list_changed": "notification",
                  "notifications/resources/list_changed": "notification",
                  "notifications/prompts/list_changed": "notification"}


class PolicyFileError(Exception):
    """A tenant policy file that cannot be read. The text names the tenant at most, never a path."""


class TenantsError(ValueError):
    """A tenants file that does not load. The text names an entry by its number at most, never a key or a value."""


def finite(token):
    number = float(token)
    if not math.isfinite(number):
        raise ValueError("nonfinite number")
    return number


def read_frames(side, stream, events):
    try:
        while True:
            raw = stream.readline(MAX_FRAME + 1)
            if not raw:
                break
            if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
                raise ValueError("incomplete or oversized frame")
            try:
                packet = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                                    parse_float=finite, parse_constant=finite)
            except (ValueError, RecursionError):
                events.put((side, "parse_error", None))
                continue
            events.put((side, "message", packet))
    except (OSError, ValueError):
        events.put((side, "invalid", None))
    finally:
        events.put((side, "eof", None))


def send(stream, packet):
    stream.write(json.dumps(packet, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n")
    stream.flush()


def error(request_id, code, message, rule=None):
    value = {"code": code, "message": message}
    if rule:
        value["data"] = {"rule_id": rule}
    return {"jsonrpc": "2.0", "id": request_id, "error": value}


def envelope(packet):
    if not isinstance(packet, dict) or packet.get("jsonrpc") != "2.0":
        raise ValueError
    if "id" in packet and type(packet["id"]) not in (str, int):
        raise ValueError
    if "method" in packet:
        if (not isinstance(packet["method"], str) or "result" in packet or "error" in packet
                or ("params" in packet and not isinstance(packet["params"], dict))):
            raise ValueError
        return "request" if "id" in packet else "notification"
    if ("id" not in packet or ("error" in packet) == ("result" in packet)
            or not isinstance(packet.get("result", packet.get("error")), dict)):
        raise ValueError
    return "response"


class Session:
    def __init__(self, engine, client, server):
        self.engine = engine
        self.client, self.server = client, server
        self.pending = {}
        self.callbacks = set()
        self.visible = set()
        self.generation = 0
        self.cursors = set()
        self.tasks = {}
        self.resources = set()  # URIs from the server's own resources/list replies.
        self.listing = 0  # Raised by every fresh resources/list; a reply to an earlier listing changes nothing.
        self.cancelled = {}  # Ids of requests the client cancelled, and whether their one late answer came.

    def invalidate(self):
        self.generation += 1
        self.visible.clear()
        self.cursors.clear()

    def protocol_denial(self, payload=None):
        # Never copy peer-controlled names, ids, error text or payloads into the log.
        return self.engine.record(None, "protocol", PolicyDecision(False, "proxy.protocol",
                                  "Invalid MCP message or request correlation."), payload)

    def denied(self, request_id, decision):
        reason = decision.reason
        if decision.approval:  # A host may show only the message of an error, so the code goes there too.
            reason = "%s Approval code: %s." % (reason, decision.approval)
        reply = error(request_id, POLICY_ERROR, reason, decision.rule_id)
        reply["error"]["data"]["hint"] = decision.hint
        if decision.approval:
            reply["error"]["data"]["approval"] = decision.approval
        send(self.client, reply)

    def permits_method(self, packet, kind, methods, peer):
        method = packet["method"]
        if method not in methods:
            decision = self.engine.record(None, "protocol", PolicyDecision(False, "proxy.method",
                                          "Method is outside the proxy allowlist."),
                                          [method, packet.get("params", {})])
            if kind == "request":
                send(peer, error(packet["id"], -32601, decision.reason, decision.rule_id))
            return False
        if kind != methods[method]:
            raise ValueError
        return True

    def control(self, method, payload, ident, peer, reply=True, shadowable=False):
        decision = self.engine.inspect_protocol(method, payload, shadowable)
        if decision.allowed or decision.would_block:
            return True
        if reply:
            send(peer, error(ident, POLICY_ERROR, decision.reason, decision.rule_id))
        return False

    def check_request(self, ident, method, params, listed=True):
        decision = self.engine.check_request(method, params, listed)
        if decision.allowed or decision.would_block:
            return True
        self.denied(ident, decision)
        return False

    def tool_call(self, packet, started):
        ident, params = packet["id"], packet.get("params", {})
        name, arguments = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or not name or not isinstance(arguments, dict):
            raise ValueError
        metadata = {k: v for k, v in params.items() if k not in ("name", "arguments")}
        decision = self.engine.check_call(name, arguments, discovered=name in self.visible, metadata=metadata)
        if decision.allowed or decision.would_block:
            if self.engine.mode == "enforce":
                packet = dict(packet, params=dict(params, arguments=decision.sanitized_args))
            self.pending[ident] = ("tools/call", name, self.generation)
            send(self.server, packet)
        else:
            self.denied(ident, decision)
        if decision.rule_id != "audit.unavailable":
            elapsed = round((time.perf_counter_ns() - started) / 1_000_000, 6)
            # record() keeps the name only when the policy declares it: the client chose it.
            timing = self.engine.record(name, "timing", decision, arguments, shadowable=decision.would_block,
                                        delivery=(decision.seq, elapsed), defer=True)
            if timing.rule_id == "audit.unavailable":
                raise OSError("Could not publish dispatch timing")

    def from_client(self, packet, kind):
        started = time.perf_counter_ns()
        request_id = packet.get("id")
        if kind == "response":
            if request_id not in self.callbacks:
                raise ValueError
            self.callbacks.remove(request_id)
            if self.control("ping", packet, request_id, self.server):
                send(self.server, packet)
            return
        method = packet["method"]
        params = packet.get("params", {})
        name = None
        if kind == "request" and (request_id in self.pending or request_id in self.cancelled):
            raise ValueError
        if not self.permits_method(packet, kind, CLIENT_METHODS, self.client):
            return
        if method == "tools/call":
            return self.tool_call(packet, started)
        if method == "prompts/get":
            prompt, arguments = params.get("name"), params.get("arguments", {})
            if not isinstance(prompt, str) or not prompt or not isinstance(arguments, dict):
                raise ValueError
            if not self.check_request(request_id, method, params):
                return
        elif method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri:
                raise ValueError
            if not self.check_request(request_id, method, params, uri in self.resources):
                return
        elif method == "notifications/cancelled":
            target = params.get("requestId")
            if type(target) not in (str, int):
                raise ValueError
            # A reason is free text for the server, so all of a cancel gets the injection screen, and the whole
            # message the outbound check of a prompts/get request.
            decision = self.engine.check_request(method, params)
            if not decision.allowed and not decision.would_block:
                return
            if target in self.pending:
                # A session keeps few short ids, so a client cannot grow the guard's memory without end. A cancel
                # beyond them is refused, and the request it names runs on.
                long_id = len(target) > 256 if type(target) is str else target.bit_length() > 64
                if long_id or len(self.cancelled) >= MAX_CANCELLED:
                    self.protocol_denial()
                    return
                del self.pending[target]
                self.cancelled[target] = False
            # Forwarded also for an unknown id: a stateless HTTP exchange cannot see the request it cancels.
        elif (params or method != "tools/list") and not self.control(method, params, request_id, self.client, kind == "request"):
            return
        if method == "tools/list":
            if "cursor" not in params:
                self.invalidate()
            elif not isinstance(params["cursor"], str) or params["cursor"] not in self.cursors:
                raise ValueError
        elif method == "resources/list":
            if "cursor" not in params:
                self.listing += 1
            # A page adds to the listed URIs; a fresh list replaces them when its reply arrives.
            name = (self.listing, "cursor" in params)
        elif method == "tasks/result":
            task = params.get("taskId")
            if not isinstance(task, str) or task not in self.tasks:
                raise ValueError
            name = self.tasks[task]
        if kind == "request":
            self.pending[request_id] = (method, name, self.generation)
        send(self.server, packet)

    def from_server(self, packet, kind):
        request_id = packet.get("id")
        if kind != "response":
            if not self.permits_method(packet, kind, SERVER_METHODS, self.server):
                return
            if not self.control(packet["method"], packet.get("params", {}), request_id, self.server, kind == "request"):
                return
            if packet["method"] == "notifications/tools/list_changed":
                self.invalidate()
            if kind == "request":
                if request_id in self.callbacks:
                    raise ValueError
                self.callbacks.add(request_id)
            send(self.client, packet)
            return
        if request_id not in self.pending:
            if self.cancelled.get(request_id) is not False:
                raise ValueError
            # The client cancelled this request and ignores its late answer, which is dropped once. MCP never reuses
            # the id, so it stays closed, and a second answer is a protocol violation.
            self.cancelled[request_id] = True
            return
        method, name, generation = self.pending.pop(request_id)
        result = packet.get("result")
        # Forward just the correlated JSON-RPC response, without uninspected sibling fields.
        packet = {"jsonrpc": "2.0", "id": request_id,
                  **({"result": result} if result is not None else {"error": packet["error"]})}
        if method == "tools/list":
            if generation != self.generation:
                self.protocol_denial()
                send(self.client, error(request_id, POLICY_ERROR, "Discovery changed; repeat tools/list.", "proxy.protocol"))
                return
            metadata = packet.get("error") if result is None else {k: v for k, v in result.items() if k != "tools"}
            if metadata and not self.control(method, metadata, request_id, self.client):
                return
            if result is not None:
                definitions = result.get("tools")
                if not isinstance(definitions, list):
                    raise ValueError
                safe = []
                for item in definitions:
                    tool = item.get("name") if isinstance(item, dict) else None
                    decision = self.engine.inspect_tool_context(tool, definition=item)
                    if decision.rule_id == "audit.unavailable":
                        self.denied(request_id, decision)
                        return
                    if decision.allowed or (decision.would_block and isinstance(item, dict) and isinstance(tool, str)):
                        safe.append(item)
                    elif isinstance(tool, str):
                        self.visible.discard(tool)
                        # A second, conflicting definition can quarantine an earlier item on this page.
                        safe = [definition for definition in safe if definition["name"] != tool]
                self.visible.update(item["name"] for item in safe)
                if "nextCursor" in result:
                    if not isinstance(result["nextCursor"], str):
                        raise ValueError
                    self.cursors.add(result["nextCursor"])
                packet = dict(packet, result=dict(result, tools=safe))
        elif method == "tools/call" or (method == "tasks/result" and name is not None):
            decision = self.engine.inspect_tool_context(name, output=result if result is not None else packet["error"])
            if not decision.allowed and not decision.would_block:
                self.denied(request_id, decision)
                return
        else:
            # Resource contents are documents, like a tool result: observe forwards a suspect one with would_block.
            if not self.control(method, packet.get("result", packet.get("error")), request_id, self.client,
                                shadowable=method == "resources/read"):
                return
            if (method == "resources/list" and result is not None and isinstance(result.get("resources"), list)
                    and name[0] == self.listing):
                if not name[1]:  # In place: a stateless HTTP upstream shares this set across exchanges.
                    self.resources.clear()
                self.resources.update(item["uri"] for item in result["resources"]
                                      if isinstance(item, dict) and isinstance(item.get("uri"), str))
        if method == "tools/call" and result is not None and "task" in result:
            task = result["task"]
            if not isinstance(task, dict) or not isinstance(task.get("taskId"), str) or task["taskId"] in self.tasks:
                raise ValueError
            self.tasks[task["taskId"]] = name
        send(self.client, packet)


def dispatch(session, side, packet):
    kind = envelope(packet)
    if kind != "response":
        packet = {key: packet[key] for key in ("jsonrpc", "id", "method", "params") if key in packet}
    if side == "client":
        session.from_client(packet, kind)
    else:
        session.from_server(packet, kind)


def relay(engine, child):
    events = Queue(maxsize=32)
    session = Session(engine, sys.stdout.buffer, child.stdin)
    # Own the reader's buffer. Interpreter shutdown must not lock sys.stdin while a peer is idle.
    client_input = io.BufferedReader(io.FileIO(0, "rb", closefd=False))
    for side, stream in (("client", client_input), ("server", child.stdout)):
        threading.Thread(target=read_frames, args=(side, stream, events), daemon=True).start()
    client_closed = False
    while True:
        try:
            side, event, packet = events.get(timeout=5 if client_closed else None)
        except Empty:
            return 1
        if event == "eof":
            if side == "client":
                child.stdin.close()
                client_closed = True
                continue
            for request_id in session.pending:
                send(session.client, error(request_id, -32603, "Server closed before responding."))
            return 1 if session.pending else child.wait(timeout=3)
        if event == "parse_error":
            session.protocol_denial()
            send(session.client, error(None, -32700, "Invalid JSON."))
            if side == "server":
                return 1
            continue
        try:
            if event == "invalid":
                raise ValueError
            dispatch(session, side, packet)
        except (ValueError, RecursionError):
            session.protocol_denial(packet)
            if side == "server" or event == "invalid":
                send(session.client, error(None, -32600, "Invalid MCP frame."))
                return 1
            request_id = packet.get("id") if isinstance(packet, dict) else None
            if type(request_id) not in (str, int):
                request_id = None
            send(session.client, error(request_id, -32600, "Invalid MCP request."))


def guard_parser(prog=None, parser_class=argparse.ArgumentParser):
    """The argument grammar of jithox guard. scan passes a parser class that answers instead of exiting."""
    parser = parser_class(description=__doc__, prog=prog)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--audit-log", type=Path)
    parser.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    parser.add_argument("--tenants-config", type=Path, help="Bearer-token mapping and optional per-tenant policy files")
    parser.add_argument("--listen", help="Numeric loopback host:port for HTTP")
    parser.add_argument("--upstream", help="Local Streamable HTTP or legacy SSE endpoint URL")
    parser.add_argument("--mode", choices=("enforce", "observe"), default="enforce")
    parser.add_argument("--client-mode", action="store_true", help="Keep proxy state outside the checkout")
    parser.add_argument("--source", help="Trace source (lab by default, client:local in client mode)")
    parser.add_argument("--trace-run-id", help="Trusted run ID for a proxy dedicated to one trace")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    return parser


def guard_args(parser, argv):
    """The arguments of one guard; parser.error() refuses what the guard refuses."""
    args = parser.parse_args(argv)
    args.command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if args.transport == "http" and (args.command or not args.upstream or not args.listen):
        parser.error("HTTP requires --listen and --upstream")
    if args.transport == "stdio" and (args.upstream or args.listen or args.tenants_config):
        parser.error("--listen, --upstream and --tenants-config require --transport http")
    if args.transport == "stdio" and not args.command:
        parser.error("supply a stdio server command after --")
    return args


def main(argv=None, *, prog=None):
    args = guard_args(guard_parser(prog), argv)
    command = args.command
    try:
        source = args.source or ("client:local" if args.client_mode else "lab")
        args.audit_log = audit_path(source, args.client_mode, args.audit_log)
        try:
            policy = args.policy.read_text(encoding="utf-8")
        except (OSError, ValueError):
            print("Could not read the policy file.", file=sys.stderr)
            return 1
        options = dict(audit_path=args.audit_log, trace_run_id=args.trace_run_id, source=source, mode=args.mode)
        engine = PolicyEngine(policy, **options)
        if args.transport == "http":
            from .http_transport import load_tenants, serve
            tenants = load_tenants(args.tenants_config, policy, options) if args.tenants_config else None
            return serve(engine, args.listen, args.upstream, tenants)
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1") if args.client_mode else None
        with subprocess.Popen(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            try:
                code = relay(engine, child)
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        child.kill()
                written = engine.flush()  # The timing row of the last call waits for the next decision.
            if not written:
                raise OSError("Could not publish the waiting audit records")
            return code
    except PolicyFileError as exc:
        print(f"Could not read the policy file of {exc}.", file=sys.stderr)
        return 1
    except TenantsError as exc:
        print(f"Could not load the tenants file: {exc}.", file=sys.stderr)
        return 1
    except PolicyError as exc:  # Only loading a policy raises it; the text names a field, never a value.
        print(f"Could not load the policy: {exc}.", file=sys.stderr)
        return 1
    except (OSError, ValueError, sqlite3.Error, subprocess.TimeoutExpired):
        print("MCP proxy could not start or complete the local session.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
