"""A CONNECT proxy that lets a fetch container reach only named hosts on named ports, and never a private address.

It runs in its own container, between an internal network (the fetch container, which has no route out) and the
outside. Usage: egress_proxy.py PORT HOST:PORT [HOST:PORT ...]. A host is resolved here once, and the connection
goes to the address that was checked, so a second lookup cannot point it elsewhere. Only the standard library.

The proxy reads the CONNECT line only, never what goes through the tunnel: a client that asks the network of an
allowed registry (a CDN) for another site behind it (domain fronting) is not stopped here. npm and pip do not do that,
and no code of the package runs while it is fetched; it would reach that CDN, never this machine or a private address.
"""
import ipaddress
import select
import socket
import socketserver
import sys

LINE = 4096


def allowed(target, rules):
    """The addresses to try for "host:port", IPv4 first, or None when the rules or an address forbid it."""
    host, _, port = target.rpartition(":")
    if f"{host}:{port}" not in rules:
        return None
    try:
        infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
    except (OSError, ValueError):
        return None
    addresses = {info[4][0] for info in infos}
    # Every address the name has must be public: no loopback, private, shared, link-local or reserved range.
    if not addresses or not all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addresses):
        return None
    return sorted(addresses, key=lambda a: (":" in a, a)), int(port)


class Handler(socketserver.BaseRequestHandler):
    rules = frozenset()

    def handle(self):
        self.request.settimeout(30)
        head = b""
        while b"\r\n\r\n" not in head:  # Read the request byte by byte, so nothing after it is held back here.
            byte = self.request.recv(1)
            if not byte or len(head) > LINE:
                return
            head += byte
        request = head.split(b"\r\n", 1)[0].decode("latin-1").split()
        target = allowed(request[1], self.rules) if len(request) == 3 and request[0] == "CONNECT" else None
        if target is None:
            self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        upstream = None
        for address in target[0]:  # Only the addresses that were checked, never a second lookup.
            try:
                upstream = socket.create_connection((address, target[1]), timeout=30)
                break
            except OSError:
                continue
        if upstream is None:
            self.request.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        with upstream:
            self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            ends = [self.request, upstream]
            while True:
                ready, _, _ = select.select(ends, [], [], 300)
                if not ready:
                    return
                for end in ready:
                    data = end.recv(65536)
                    if not data:
                        return
                    (upstream if end is self.request else self.request).sendall(data)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main(argv):
    port, rules = int(argv[0]), frozenset(argv[1:])
    Handler.rules = rules
    with Server(("0.0.0.0", port), Handler) as server:
        print("ready", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main(sys.argv[1:])
