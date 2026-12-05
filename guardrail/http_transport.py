"""Loopback HTTP transports for the same tool-oriented session used by stdio."""
from contextlib import contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import ipaddress
import json
import re
import secrets
import socket
import sys
import sqlite3
import threading
import time
from urllib.parse import urljoin, urlsplit

from . import mcp_proxy as rpc

VERSIONS = {"2025-11-25", "2025-06-18", "2025-03-26"}
ACCEPT = "application/json, text/event-stream"
SESSION = "Mcp-Session-Id"
PROTOCOL = "MCP-Protocol-Version"
TIMEOUT = 15
# A failed exchange of these methods may leave the published tools stale, so the client must list them again.
TOOL_METHODS = ("tools/list", "tools/call", "tasks/result")
MAX_SESSIONS = 128
TOKEN = re.compile(r"[!-~]{1,512}", re.ASCII)
BEARER = re.compile(r"[A-Za-z0-9._~+/-]+=*", re.ASCII)
# In a tenants file a token is 32 to 512 characters and the name of an agent 1 to 31. No string can be both, so a token
# is never written to the audit log or sent to the server as a name, and a file written the other way round does not
# load. A secret of 31 characters or fewer is no token here: written as a name, it is taken for one (README, Limits).
# A name starts with a letter or digit, so the server never gets . or .. as the name of an agent.
AGENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,30}", re.ASCII)


def _bearer(value):
    """A value the tenants file may use as a token."""
    return isinstance(value, str) and 32 <= len(value) <= 512 and BEARER.fullmatch(value) is not None


def _agent(value):
    """A value the tenants file may use as the name of an agent: always shorter than a token."""
    return isinstance(value, str) and AGENT.fullmatch(value) is not None


def load_tenants(path, default_policy, options):
    """Read {"tokens": {TOKEN: AGENT}, "policies": {AGENT: POLICY FILE}} and make the engine of every agent. An error
    names an entry by its number or an agent by its name, never a token."""
    try:
        raw = path.read_bytes()
    except OSError:
        raise rpc.TenantsError("it cannot be read") from None
    try:
        # The file holds no number, so each is read as a float: a long one is refused alike on every Python.
        config = json.loads(raw.decode("utf-8"), object_pairs_hook=rpc.unique_object, parse_int=rpc.finite,
                            parse_float=rpc.finite, parse_constant=rpc.finite)
    except (ValueError, RecursionError):
        raise rpc.TenantsError("the file is not valid JSON") from None
    if not isinstance(config, dict) or config.keys() - {"tokens", "policies"}:
        raise rpc.TenantsError("the file must be a JSON object with tokens and, optionally, policies")
    tokens, policies = config.get("tokens"), config.get("policies", {})
    if not isinstance(tokens, dict) or not tokens:
        raise rpc.TenantsError("tokens must map at least one token to an agent name")
    if not isinstance(policies, dict):
        raise rpc.TenantsError("policies must map agent names to policy files")
    for number, (key, tenant) in enumerate(tokens.items(), 1):
        if _agent(key) and _bearer(tenant):
            # Written the other way round, or a token too short next to a name too long: the guard cannot tell, so it
            # asks for no swap, which would make a short token a name.
            raise rpc.TenantsError(f"in entry {number} of tokens, the key is too short for a token and the value too "
                                   "long for an agent name; the key must be a token of 32 to 512 characters and the "
                                   "value an agent name of 1 to 31 characters")
        if not _bearer(key):
            raise rpc.TenantsError(f"in entry {number} of tokens, the key must be a token of 32 to 512 characters "
                                   "(letters, digits and . _ ~ + / -, with = only at the end)")
        if not _agent(tenant):
            raise rpc.TenantsError(f"in entry {number} of tokens, the value must be an agent name of 1 to 31 "
                                   "characters (letters, digits and . _ -, starting with a letter or digit)")
    for number, (tenant, filename) in enumerate(policies.items(), 1):
        if tenant not in tokens.values():
            raise rpc.TenantsError(f"in entry {number} of policies, the key names no agent of tokens")
        if not isinstance(filename, str):
            raise rpc.TenantsError(f"in entry {number} of policies, the value must be the name of a policy file")
    engines = {}
    for tenant in set(tokens.values()):  # Each name is one of AGENT, so an error may show it.
        policy = default_policy
        if tenant in policies:
            try:
                policy = (path.parent / policies[tenant]).read_text(encoding="utf-8")
            except (OSError, ValueError):
                raise rpc.PolicyFileError("tenant " + tenant) from None
        try:
            engines[tenant] = rpc.PolicyEngine(policy, tenant=tenant, **options)
        except rpc.PolicyError as exc:
            raise rpc.PolicyError("tenant " + tenant, str(exc)) from None
    return {hashlib.sha256(key.encode("ascii")).digest(): engines[tenant] for key, tenant in tokens.items()}


class Fault(Exception):
    def __init__(self, status):
        self.status = status


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=rpc.unique_object,
                      parse_float=rpc.finite, parse_constant=rpc.finite)


def encode(packet):
    return json.dumps(packet, separators=(",", ":"), allow_nan=False).encode("ascii")


def single(headers, key, status=400):
    values = headers.get_all(key, [])
    if len(values) > 1:
        raise Fault(status)
    return values[0] if values else None


def media(value):
    return (value or "").partition(";")[0].strip().lower()


def accepts(headers, required):
    types = set()
    for item in ",".join(headers.get_all("Accept", [])).split(","):
        parts = [p.strip().lower() for p in item.split(";")]
        if not any(re.fullmatch(r"q=0(?:\.0*)?", p) for p in parts[1:]):
            types.add(parts[0])
    if not required <= types:
        raise Fault(406)


def endpoint(value):
    if (not value.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in value)
            or "\\" in value or "#" in value):
        raise ValueError("invalid upstream URL")
    url = urlsplit(value)
    if (url.scheme not in ("http", "https") or url.username is not None or not url.hostname
            or url.port == 0):
        raise ValueError("invalid upstream URL")
    if url.hostname != "localhost" and not ipaddress.ip_address(url.hostname).is_loopback:
        raise ValueError("upstream must be loopback")
    return url


@contextmanager
def interrupt_at(sock, deadline):
    # Socket timeouts alone reset on each byte, including HTTP headers and SSE comments.
    def interrupt():
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("deadline exceeded")
    timer = threading.Timer(remaining, interrupt)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()
        timer.join()
        if time.monotonic() >= deadline:
            raise TimeoutError("deadline exceeded")


@contextmanager
def exchange(url, method, headers, packet=None, *, timeout=TIMEOUT, on_socket=None):
    factory = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    conn = factory(url.hostname, url.port, timeout=timeout)
    if url.hostname == "localhost":
        conn._create_connection = lambda addr, *a, **kw: socket.create_connection(("127.0.0.1", addr[1]), *a, **kw)
    path = (url.path or "/") + ("?" + url.query if url.query else "")
    try:
        if on_socket is not None:
            conn.connect()
            on_socket(conn.sock)
        conn.request(method, path, body=encode(packet) if packet is not None else None, headers=headers)
        sock = conn.sock
        with conn.getresponse() as response:
            yield response, sock
    finally:
        conn.close()


def events(stream, limit=rpc.MAX_FRAME):
    """Bound each SSE event, including comments and multi-line data."""
    name, data, size = "message", [], 0
    while True:
        line = stream.readline(limit - size + 1)
        if not line:
            if data:
                raise Fault(502)
            return
        size += len(line)
        if size > limit or not line.endswith(b"\n"):
            raise Fault(502)
        line = line.rstrip(b"\r\n")
        if not line:
            if data:
                yield name, b"\n".join(data)
            name, data, size = "message", [], 0
            continue
        key, _, val = line.partition(b":")
        val = val[1:] if val.startswith(b" ") else val
        if key == b"event":
            name = val.decode("utf-8") or "message"
        elif key == b"data":
            data.append(val)


class Channel:
    def __init__(self, engine, owner=None):
        self.owner = owner
        self.upstream_token = None
        self.dispatch_ns = {}
        self.session = rpc.Session(engine, None, None)
        self.lock = threading.RLock()
        self.version = None
        self.last = time.monotonic()
        self.post_url = None
        self.writer = None
        self.closed = False

    def process(self, side, packet, *, started=None):
        entry = started if started is not None else time.perf_counter_ns()
        with self.lock:
            if self.closed:
                raise Fault(404)
            self.last = time.monotonic()
            client, server = io.BytesIO(), io.BytesIO()
            self.session.client, self.session.server = client, server
            rpc.dispatch(self.session, side, packet)
            local, outgoing = ([decode(row) for row in buf.getvalue().splitlines()] for buf in (client, server))
            if side == "client" and outgoing and packet.get("method") == "tools/call":
                self.dispatch_ns[packet["id"]] = time.perf_counter_ns() - entry
            elif side == "server" and "method" not in packet:
                dispatch = self.dispatch_ns.pop(packet["id"], None)
                if dispatch is not None and local and "result" in local[0]:
                    elapsed = (dispatch + time.perf_counter_ns() - entry) / 1_000_000
                    decision = rpc.PolicyDecision(True, "timing", "HTTP request dispatch and response filtering.")
                    # Written with the next decision, like the dispatch timing row.
                    timing = self.session.engine.record(None, "http_timing", decision, latency_ms=round(elapsed, 6),
                                                        defer=True)
                    if timing.rule_id == "audit.unavailable":
                        raise Fault(503)
            return local, outgoing


class Proxy(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = MAX_SESSIONS

    def __init__(self, addr, upstream, engine, tenants=None):
        self.tenants = tenants
        self.engine = engine
        self.upstream = endpoint(upstream)
        self.sessions = {}
        self.registry = threading.Lock()
        # A stateless upstream has one published tool and resource catalog per policy scope.
        # Pending requests, callbacks and tasks remain local to each HTTP exchange.
        self.catalogs = {}
        self.catalog_lock = threading.Lock()
        self.capacity = threading.BoundedSemaphore(MAX_SESSIONS)
        super().__init__(addr, Handler)

    def process_request(self, request, address):
        if self.capacity.acquire(blocking=False):
            try:
                return super().process_request(request, address)
            except BaseException:
                self.capacity.release()
                raise
        self.shutdown_request(request)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.capacity.release()

    def register(self, token, channel, legacy=False):
        with self.registry:
            for key, old in list(self.sessions.items()):
                if not key[0] and time.monotonic() - old.last > 1800:
                    del self.sessions[key]
            if (legacy, token) in self.sessions or len(self.sessions) >= MAX_SESSIONS:
                raise Fault(503)
            # A reused upstream capability cannot identify two independent sessions.
            if channel.owner is not None:
                for key, other in list(self.sessions.items()):
                    if ((channel.upstream_token and other.upstream_token == channel.upstream_token)
                            or (channel.post_url and other.post_url == channel.post_url)):
                        # The peer may have reassigned its capability. Neither owner can use it safely.
                        other.closed = True
                        del self.sessions[key]
                        raise Fault(502)
            self.sessions[legacy, token] = channel

    def lookup(self, token, owner, legacy=False):
        with self.registry:
            chan = self.sessions.get((legacy, token))
            if chan is None or chan.owner != owner:
                raise Fault(404)
            chan.last = time.monotonic()
            return chan

    def discard(self, token, legacy=False):
        with self.registry:
            chan = self.sessions.pop((legacy, token), None)
            if chan:
                chan.closed = True


class Handler(BaseHTTPRequestHandler):
    # Connection-close framing also works for indefinite SSE streams on HTTP/1.0.
    server_version = "Jithox"
    timeout = TIMEOUT

    def log_message(self, *args):
        pass  # The legacy POST URI is a bearer capability.

    def reply(self, status, body=b"", content=None, token=None):
        self.send_response(status)
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        if content:
            self.send_header("Content-Type", content)
        if token:
            self.send_header(SESSION, token)
        if body is not None:
            self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.sent = True
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def event(self, name, data):
        self.wfile.write(b"event: " + name.encode("ascii") + b"\ndata: " + data + b"\n\n")
        self.wfile.flush()

    def authenticate(self):
        if self.server.tenants is None:
            return True
        values = self.headers.get_all("Authorization", [])
        match = re.fullmatch(r"Bearer +([^ ]{1,512})", values[0], re.ASCII | re.I) if len(values) == 1 else None
        if match and BEARER.fullmatch(match[1]):
            owner = hashlib.sha256(match[1].encode("ascii")).digest()
            if owner in self.server.tenants:
                self.owner, self.engine = owner, self.server.tenants[owner]
                return True
        rule = "auth.invalid" if values else "auth.missing"
        self.engine.record(None, "auth", rpc.PolicyDecision(False, rule, "Bearer authentication required."))
        self.reply(401, encode({"rule_id": rule}), "application/json")
        return False

    def upstream_headers(self, headers):
        if self.owner is not None:
            headers["X-Jithox-Tenant"] = self.engine.tenant
        return headers

    def check_headers(self):
        host, port = self.server.server_address[:2]
        authority = ("[" + host + "]" if ":" in host else host) + ":" + str(port)
        allowed = {authority, "localhost:" + str(port)}
        if port == 80:
            allowed.update({authority.rsplit(":", 1)[0], "localhost"})
        if single(self.headers, "Host") not in allowed:
            raise Fault(403)
        origin = single(self.headers, "Origin", 403)
        if origin is not None and origin != "http://" + single(self.headers, "Host"):
            raise Fault(403)
        self.token = single(self.headers, SESSION)
        if self.token is not None and not TOKEN.fullmatch(self.token):
            raise Fault(400)
        self.version = single(self.headers, PROTOCOL)
        legacy_header = self.version == "2024-11-05" and (self.path == "/sse" or self.path.startswith("/messages?"))
        if self.version is not None and self.version not in VERSIONS and not legacy_header:
            raise Fault(400)

    def packet(self):
        if media(single(self.headers, "Content-Type")) != "application/json":
            raise Fault(415)
        transfer = single(self.headers, "Transfer-Encoding")
        length = single(self.headers, "Content-Length")
        if transfer is not None:
            if transfer.strip().lower() != "chunked" or length is not None:
                raise Fault(400)
            raw = self.chunked()
        else:
            if length is None:
                raise Fault(411)
            if not re.fullmatch(r"[0-9]{1,9}", length):
                raise Fault(400)
            if int(length) > rpc.MAX_FRAME:
                raise Fault(413)
            raw = self.rfile.read(int(length))
            if len(raw) != int(length):
                raise Fault(400)
        packet = decode(raw)
        rpc.envelope(packet)
        return packet

    def chunked(self):
        body = bytearray()
        for _ in range(65536):
            line = self.rfile.readline(128)
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}\r\n", line):
                raise Fault(400)
            size = int(line, 16)
            if len(body) + size > rpc.MAX_FRAME:
                raise Fault(413)
            block = self.rfile.read(size)
            if len(block) != size or self.rfile.read(2) != b"\r\n":
                raise Fault(400)
            if not size:
                return body
            body.extend(block)
        raise Fault(413)

    def headers_for(self, channel):
        if self.version and channel.version and self.version != channel.version:
            raise Fault(400)
        headers = {"Accept": ACCEPT, "Content-Type": "application/json"}
        if self.version or channel.version:
            headers[PROTOCOL] = self.version or channel.version
        if channel.upstream_token:
            headers[SESSION] = channel.upstream_token
        return self.upstream_headers(headers)

    def incoming(self):
        self.started = time.perf_counter_ns()
        self.sent = False
        self.engine, self.owner = self.server.engine, None
        try:
            if not self.authenticate():
                return
            self.check_headers()
            if self.path in ("/", "/mcp"):
                if self.command == "POST":
                    accepts(self.headers, {"application/json", "text/event-stream"})
                    return self.stream_post(self.packet())
                if self.command == "DELETE":
                    return self.delete()
                if self.command == "GET":
                    accepts(self.headers, {"text/event-stream"})
                    return self.stream_get()
                raise Fault(405)
            if self.command == "GET" and self.path == "/sse":
                accepts(self.headers, {"text/event-stream"})
                return self.legacy_stream()
            match = re.fullmatch(r"/messages\?session_id=([a-f0-9]{64})", self.path)
            if self.command == "POST" and match:
                return self.legacy_post(match[1], self.packet())
            raise Fault(404)
        except (Fault, OSError, http.client.HTTPException, ValueError, RecursionError, sqlite3.Error) as exc:
            status = 400
            if isinstance(exc, Fault):
                status = exc.status
            elif isinstance(exc, (OSError, http.client.HTTPException)):
                status = 502
            self.engine.record(None, "transport", rpc.PolicyDecision(False, "proxy.transport",
                                      "HTTP exchange rejected or incomplete."), {"status": status})
            if not self.sent:
                self.reply(status)

    do_HEAD = do_OPTIONS = do_GET = do_POST = do_DELETE = incoming

    def delete(self):
        if not self.token:
            raise Fault(400)
        channel = self.server.lookup(self.token, self.owner)
        headers = self.headers_for(channel)
        if channel.upstream_token is None:
            self.server.discard(self.token)
            return self.reply(204)
        with exchange(self.server.upstream, "DELETE", headers) as (upstream, _):
            if upstream.status in (200, 202, 204, 404):
                self.server.discard(self.token)
            self.reply(upstream.status if upstream.status in (200, 202, 204, 404, 405) else 502)

    def stream_post(self, packet):
        method = packet.get("method")
        if method == "initialize":
            offered = packet.get("params", {}).get("protocolVersion")
            if not isinstance(offered, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", offered):
                raise Fault(400)
            if self.version is not None and self.version != offered:
                raise Fault(400)
        if self.token:
            if method == "initialize":
                raise Fault(400)
            channel = self.server.lookup(self.token, self.owner)
            return self.forward(channel, packet)
        if method == "initialize":
            return self.forward(Channel(self.engine, self.owner), packet)
        if self.owner is not None:
            raise Fault(400)
        with self.server.catalog_lock:
            catalogs = self.server.catalogs
            version = self.version or (next(iter(catalogs)) if len(catalogs) == 1 else "2025-03-26")
            if version not in catalogs:
                raise Fault(400)
            channel = Channel(self.engine, self.owner)
            channel.version = version
            visible, cursors, resources = catalogs[version]
            channel.session.visible.update(visible)
            channel.session.cursors.update(cursors)
            channel.session.resources = resources  # Shared, not copied: a stateless exchange holds catalog_lock.
            try:
                self.forward(channel, packet)
            finally:
                catalogs[version] = (channel.session.visible, channel.session.cursors, channel.session.resources)

    def forward(self, channel, packet):
        headers = self.headers_for(channel)
        kind = rpc.envelope(packet)
        method, ident = packet.get("method"), packet.get("id")
        with channel.lock:
            local, outgoing = channel.process("client", packet, started=self.started)
            pending = channel.session.pending.get(ident)
        if not outgoing:
            if local:
                self.reply(200, encode(local[0]), "application/json")
            else:
                self.reply(403)
            return
        try:
            with exchange(self.server.upstream, "POST", headers, outgoing[0]) as (upstream, _):
                if upstream.status == 404 and self.token:
                    self.server.discard(self.token)
                if upstream.status >= 400:
                    raise Fault(upstream.status)
                token = single(upstream.headers, SESSION, 502)
                if token is not None and (not TOKEN.fullmatch(token) or method != "initialize" and token != channel.upstream_token):
                    raise Fault(502)
                if kind != "request":
                    if upstream.status != 202:
                        raise Fault(502)
                    return self.reply(202)
                typ = media(single(upstream.headers, "Content-Type", 502))
                if upstream.status != 200 or typ not in ("text/event-stream", "application/json"):
                    raise Fault(502)
                if typ == "application/json":
                    data = upstream.read(rpc.MAX_FRAME + 1)
                    if len(data) > rpc.MAX_FRAME:
                        raise Fault(502)
                    frames = (("message", data),)
                else:
                    frames = events(upstream)
                for name, data in frames:
                    if not data:
                        continue
                    if name != "message":
                        raise Fault(502)
                    filter_start = time.perf_counter_ns()
                    reply = decode(data)
                    final = rpc.envelope(reply) == "response"
                    if (final and reply["id"] != ident) or (not final and typ == "application/json"):
                        raise Fault(502)
                    local, back = channel.process("server", reply, started=filter_start)
                    if not final and not self.token and local and local[0].get("method") == "ping":
                        # A stateless POST has no callback session. Answer the checked ping on this exchange.
                        _, pong = channel.process("client", {"jsonrpc": "2.0", "id": local[0]["id"], "result": {}})
                        local = []
                        back.extend(pong)
                    for message in back:
                        self.post_ack(self.server.upstream, message, headers)
                    if final and not local:  # The late answer to a cancelled request was dropped.
                        if not self.sent:
                            self.reply(202)
                        return
                    if method == "initialize" and final and local and "result" in local[0]:
                        version = local[0]["result"].get("protocolVersion")
                        if not isinstance(version, str) or version not in VERSIONS:
                            raise Fault(502)
                        channel.version = version
                        channel.upstream_token = token
                        if self.owner is not None:
                            token = secrets.token_hex(32)
                        if token:
                            self.server.register(token, channel)
                        else:
                            with self.server.catalog_lock:
                                self.server.catalogs.setdefault(version, (set(), set(), set()))
                    elif self.owner is not None:
                        token = None  # The upstream session identifier is private to the proxy.
                    if typ == "application/json":
                        if not local:
                            raise Fault(502)
                        return self.reply(200, encode(local[0]), typ, token)
                    if method == "initialize" and not final:
                        raise Fault(502)
                    if not self.sent:
                        self.reply(200, None, typ, token)
                    for message in local:
                        self.event("message", encode(message))
                    if final:
                        return
                with channel.lock:
                    cancelled = ident in channel.session.cancelled
                if not cancelled:
                    raise Fault(502)
                if not self.sent:  # The server ended the stream of a cancelled request without an answer.
                    self.reply(202)
        except (ValueError, RecursionError, OSError, http.client.HTTPException, Fault) as exc:
            with channel.lock:
                # Only the client's own requests can be cancelled; an answer to a server request has an id of the
                # server's own id space.
                cancelled = kind == "request" and ident in channel.session.cancelled
                if method in TOOL_METHODS and not cancelled:
                    channel.session.invalidate()
                if cancelled and not isinstance(exc, (OSError, http.client.HTTPException)):
                    # What the guard refuses is recorded, although the client gave up; a broken connection is not.
                    channel.session.protocol_denial()
            if cancelled:  # The client gave up on this request, so its stream may end in any way.
                if not self.sent:
                    self.reply(202)
                return
            if isinstance(exc, Fault):
                raise
            raise Fault(502) from None
        finally:
            if kind == "request":
                with channel.lock:
                    if channel.session.pending.get(ident) is pending:
                        channel.session.pending.pop(ident, None)
                        channel.dispatch_ns.pop(ident, None)
                    elif ident in channel.session.cancelled:
                        # This exchange is over, so no late answer can follow: the id is free again.
                        channel.session.cancelled.pop(ident, None)
                        channel.dispatch_ns.pop(ident, None)

    @staticmethod
    def post_ack(url, message, headers):
        with exchange(url, "POST", headers, message) as (upstream, _):
            if upstream.status != 202:
                raise Fault(502)

    @contextmanager
    def live_stream(self, channel, sock):
        stop = threading.Event()

        def keepalive():
            while not stop.wait(5):
                try:
                    with channel.lock:
                        if channel.closed:
                            break
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                except OSError:
                    break
            if not stop.is_set():
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        sock.settimeout(None)
        threading.Thread(target=keepalive, daemon=True).start()
        try:
            yield
        finally:
            stop.set()

    def server_events(self, channel, frames, post, headers, *, legacy):
        for name, data in frames:
            if not data:
                continue
            if name != "message":
                raise Fault(502)
            filter_start = time.perf_counter_ns()
            packet = decode(data)
            if not legacy and rpc.envelope(packet) == "response":
                raise Fault(502)
            with channel.lock:
                local, back = channel.process("server", packet, started=filter_start)
                for message in local:
                    self.event("message", encode(message))
            for message in back:
                self.post_ack(post, message, headers)

    def stream_get(self):
        if not self.token or self.headers.get("Last-Event-ID") is not None:
            raise Fault(405)
        channel = self.server.lookup(self.token, self.owner)
        headers = self.headers_for(channel)
        if channel.upstream_token is None:
            raise Fault(405)
        with exchange(self.server.upstream, "GET", dict(headers, Accept="text/event-stream")) as (upstream, sock):
            if upstream.status == 404:
                self.server.discard(self.token)
            if upstream.status != 200:
                raise Fault(upstream.status if upstream.status in (400, 404, 405) else 502)
            token = single(upstream.headers, SESSION, 502)
            typ = media(single(upstream.headers, "Content-Type", 502))
            if (token is not None and token != channel.upstream_token) or typ != "text/event-stream":
                raise Fault(502)
            self.reply(200, None, "text/event-stream", self.token if token else None)
            with self.live_stream(channel, sock):
                self.server_events(channel, events(upstream), self.server.upstream, headers, legacy=False)

    def legacy_stream(self):
        upstream = self.server.upstream
        with exchange(upstream, "GET", self.upstream_headers({"Accept": "text/event-stream"})) as (response, sock):
            if response.status != 200 or media(single(response.headers, "Content-Type", 502)) != "text/event-stream":
                raise Fault(502)
            frames = events(response)
            name, data = next(frames, ("", b""))
            if name != "endpoint":
                raise Fault(502)
            post = endpoint(urljoin(upstream.geturl(), data.decode("ascii")))
            if (post.scheme, post.netloc) != (upstream.scheme, upstream.netloc):
                raise Fault(502)
            token = secrets.token_hex(32)
            channel = Channel(self.engine, self.owner)
            channel.post_url, channel.writer = post, self.event
            self.server.register(token, channel, True)
            try:
                self.reply(200, None, "text/event-stream")
                self.event("endpoint", ("/messages?session_id=" + token).encode("ascii"))
                with self.live_stream(channel, sock):
                    self.server_events(channel, frames, post, self.upstream_headers({"Content-Type": "application/json"}), legacy=True)
            finally:
                self.server.discard(token, True)

    def legacy_post(self, token, packet):
        channel = self.server.lookup(token, self.owner, True)
        with channel.lock:
            local, outgoing = channel.process("client", packet, started=self.started)
            for message in local:
                channel.writer("message", encode(message))
        if outgoing:
            try:
                self.post_ack(channel.post_url, outgoing[0], self.upstream_headers({"Content-Type": "application/json"}))
            except (OSError, http.client.HTTPException, Fault):
                self.server.discard(token, True)
                raise
        self.reply(202)


def serve(engine, listen, upstream, tenants=None):
    address = urlsplit("http://" + listen)
    host = address.hostname
    if (not host or not ipaddress.ip_address(host).is_loopback or address.port is None
            or address.username is not None or address.path or address.query or address.fragment):
        raise ValueError("listen must be a numeric loopback address and port")
    class LocalProxy(Proxy):
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with LocalProxy((host, address.port), upstream, engine, tenants) as server:
        try:  # Ctrl-C right after the ready line also stops the guard cleanly.
            print("Guard listening on " + str(server.server_address[:2]), file=sys.stderr, flush=True)
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    # A timing row that waits for the next decision is written now.
    if not all([item.flush() for item in {engine, *(tenants or {}).values()}]):
        raise OSError("Could not publish the waiting audit records")
    return 0
