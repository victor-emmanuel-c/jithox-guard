"""Fetch the package of an npx or uvx MCP server in a container that only reaches its registry, then list the tools
of the server in a container without a network.

No code of the package runs while it is fetched: npm installs with --ignore-scripts, and pip takes wheels only
(--only-binary :all:). The fetch container sits on an internal Docker network without a gateway, so it reaches
neither the internet nor the machine Docker runs on; its one way out is a proxy container of our own
(egress_proxy.py). The proxy connects to the registry's host names on port 443 only, and only when every address of
the name is public, so this machine, its network and cloud metadata stay out of reach; a name lookup from the
internal network gets no answer. Both containers have a read-only disk and no log, as in scan --discover: the
package, with everything npm or pip downloads for it, goes to a folder in memory of at most MAX_BYTES, and leaves the
container as a tar on its output. The fetched files are then copied into a container with --network none, as
scan --discover does, with an empty folder for every absolute path argument, so the server never sees a file of this
machine. Every container and the network carry one label and are removed on every way out.
"""
from collections import namedtuple
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import select
import subprocess
import sys
import tarfile
import tempfile
import time
from uuid import uuid4

from . import container
from .container import LABEL, LIMITS, QUIET, Unavailable

IMAGES = {"npx": "node:24-bookworm-slim", "uvx": "python:3.12-slim"}
PROXY_IMAGE = "python:3.12-slim"
PROXY = "http://proxy:3128"
REGISTRIES = {"npx": "https://registry.npmjs.org/", "uvx": "https://pypi.org/simple"}
RULES = {"npx": ("registry.npmjs.org:443",), "uvx": ("pypi.org:443", "files.pythonhosted.org:443")}
FETCH_TIMEOUT = 300  # Seconds to fetch the package and what it needs.
READY = 30  # Seconds for the proxy to listen.
MIB = 1024 * 1024
MAX_FILES, MAX_BYTES, MAX_MANIFEST = 100000, container.MAX_BYTES, MIB
# The fetch writes only into /pkg, a folder in memory: the package into /pkg/out, which it sends as a tar on its
# output, and what npm and pip download for it into /pkg/npm and /pkg/tmp. npm and pip say nothing.
FETCH = 'mkdir -p /pkg/out /pkg/tmp && TMPDIR=/pkg/tmp "$@" >/dev/null 2>&1 && cd /pkg/out && exec tar -cf - .'
# An internal network has an address on the machine Docker runs on (its gateway) unless it is told not to.
NO_GATEWAY = ("--ipv6=false", "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated", "-o",
              "com.docker.network.bridge.inhibit_ipv4=true")
OWN = ("/srv", "/proc", "/sys", "/dev")  # Folders of the container itself, never covered by an empty folder.
NPM = re.compile(r"((?:@[a-z0-9][a-z0-9._-]{0,99}/)?[a-z0-9][a-z0-9._-]{0,99})(?:@([A-Za-z0-9._^~*+-]{1,64}))?\Z",
                 re.ASCII)
PYPI = re.compile(r"([A-Za-z0-9](?:[A-Za-z0-9._-]{0,99}[A-Za-z0-9])?)(?:(==|@)([A-Za-z0-9.+!_-]{1,64}))?\Z",
                  re.ASCII)
VERSION = re.compile(r"[A-Za-z0-9.+!_-]{1,64}\Z", re.ASCII)

Package = namedtuple("Package", "runner spec name script args")


class Failed(Exception):
    """The package could not be fetched or started; the text names why, never what the registry sent."""


def parse(command):
    """The package of `npx [-y] SPEC ARGS...` or `uvx [--from SPEC] NAME ARGS...`; anything else is refused."""
    if not command:
        raise Unavailable("give the server command after --")
    runner, rest = PurePosixPath(command[0]).name, list(command[1:])
    if runner == "npx":
        while rest[:1] in (["-y"], ["--yes"]):
            rest = rest[1:]
        match = NPM.fullmatch(rest[0]) if rest else None
        if match is None:
            raise Unavailable("npx must name a package of the npm registry, with an optional @version, and no other "
                              "option than -y (no URL, git or path)")
        return Package("npx", rest[0], match.group(1), None, rest[1:])
    if runner == "uvx":
        source = None
        if rest[:1] == ["--from"] and len(rest) > 1:
            source, rest = rest[1], rest[2:]
        program = PYPI.fullmatch(rest[0]) if rest else None
        match = PYPI.fullmatch(source) if source is not None else program
        if program is None or match is None or (source is not None and program.group(3)):
            raise Unavailable("uvx must name a package of PyPI, with an optional ==version or @version, and no other "
                              "option than --from (no URL, git or path)")
        name, version = match.group(1), match.group(3)
        if match.group(2) == "@" and version.lower() == "latest":
            version = None  # uv reads NAME@latest as the newest version.
        return Package("uvx", name + ("==" + version if version else ""), name, program.group(1), rest[1:])
    raise Unavailable("the server is not started with npx or uvx; for a server in a folder, use --discover FOLDER")


def install(package, proxy=PROXY, registry=None):
    """The command that fetches the package into /pkg/out, without running any code of it."""
    registry = registry or REGISTRIES[package.runner]
    if package.runner == "npx":
        command = ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier",
                   "--loglevel", "error", "--prefix", "/pkg/out", "--cache", "/pkg/npm", "--registry", registry]
        return command + (["--proxy", proxy, "--https-proxy", proxy] if proxy else []) + [package.spec]
    command = ["python3", "-m", "pip", "install", "--target", "/pkg/out", "--only-binary", ":all:", "--no-cache-dir",
               "--no-input", "--disable-pip-version-check", "--quiet", "--index-url", registry]
    return command + (["--proxy", proxy] if proxy else []) + [package.spec]


def _run(program, *words, timeout=60):
    subprocess.run([program, *words], check=True, timeout=timeout, **QUIET)


def _network(program, run):
    """An internal network without a gateway: its containers reach each other, and nothing outside it, not even the
    machine Docker runs on. A Docker that still gives it a gateway is refused."""
    name = "jithox-fetch-net-" + run
    _run(program, "network", "create", "--internal", *NO_GATEWAY, "--label", f"{LABEL}={run}", name)
    reply = subprocess.run([program, "network", "inspect", "--format", "{{json .IPAM.Config}}", name],
                           capture_output=True, text=True, timeout=60, start_new_session=True)
    try:
        config = json.loads(reply.stdout) if reply.returncode == 0 else None
    except ValueError:
        config = None
    if not isinstance(config, list) or not config or \
            not all(isinstance(entry, dict) and not entry.get("Gateway") for entry in config):
        raise Unavailable("Docker did not make the fetch network without a gateway, an address on the machine Docker "
                          "runs on that the package could reach; update Docker (this was tested with Docker 29)")
    return name


def _attach(program, name, why):
    """Start a container with its output attached and wait until it says ready. Returns the docker client, which the
    caller ends (container._end) before the container is removed."""
    child = subprocess.Popen([program, "start", "-a", name], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, start_new_session=True, bufsize=0)
    try:
        line, deadline = b"", time.monotonic() + READY
        while not line.endswith(b"\n") and len(line) < 64:
            rest = deadline - time.monotonic()
            if rest <= 0 or not select.select([child.stdout], [], [], rest)[0]:
                break
            byte = os.read(child.stdout.fileno(), 1)
            if not byte:
                break
            line += byte
        if line != b"ready\n":
            raise Failed(why)
    except BaseException:
        container._quietly(lambda: container._end(child))
        raise
    return child


def _proxy(program, run, network, rules):
    """Start the proxy, on the normal network and on the internal one as `proxy`, and return its docker client once
    it listens. Its code goes in as an argument: a read-only disk takes no copy."""
    name = "jithox-fetch-proxy-" + run
    code = (Path(__file__).resolve().parent / "egress_proxy.py").read_text(encoding="utf-8")
    _run(program, "create", "--pull=never", "--name", name, "--label", f"{LABEL}={run}", "--network", "bridge",
         *LIMITS, PROXY_IMAGE, "python3", "-I", "-c", code, "3128", *rules)
    _run(program, "network", "connect", "--alias", "proxy", network, name)
    return _attach(program, name, "the fetch proxy did not start")


def _fetch(program, run, network, image, command):
    """Run the fetch on the internal network and return its files as a tar, read with a size limit and a deadline."""
    name = "jithox-fetch-" + run
    _run(program, "create", "--pull=never", "--name", name, "--label", f"{LABEL}={run}", "--network", network,
         *LIMITS, "--mount", f"type=tmpfs,destination=/pkg,tmpfs-size={MAX_BYTES},tmpfs-mode=1777", "--workdir",
         "/tmp", image, "sh", "-c", FETCH, "fetch", *command)
    out = tempfile.TemporaryFile()
    try:
        child = subprocess.Popen([program, "start", "-a", name], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, start_new_session=True, bufsize=0)
        try:
            deadline, size = time.monotonic() + FETCH_TIMEOUT, 0
            while True:
                rest = deadline - time.monotonic()
                if rest <= 0 or not select.select([child.stdout], [], [], rest)[0]:
                    raise Failed(f"fetching took longer than {FETCH_TIMEOUT} seconds")
                chunk = os.read(child.stdout.fileno(), MIB)
                if not chunk:
                    break
                size += len(chunk)
                if size > 2 * MAX_BYTES:  # The folder holds at most MAX_BYTES, and a tar of it adds less than that.
                    raise Failed(f"the package is larger than {MAX_BYTES // MIB} MiB")
                out.write(chunk)
            try:
                code = child.wait(timeout=max(deadline - time.monotonic(), 1))
            except subprocess.TimeoutExpired:
                raise Failed(f"fetching took longer than {FETCH_TIMEOUT} seconds") from None
        finally:
            container._quietly(lambda: container._end(child))
        if code != 0:
            raise Failed(f"{'npm' if command[0] == 'npm' else 'pip'} could not fetch the package (exit code {code}); "
                         "check the name and the version, and that the package with what it downloads fits in "
                         f"{MAX_BYTES // MIB} MiB")
    except BaseException:
        out.close()
        raise
    out.seek(0)
    return out


def _clean(program, run):
    """Remove the containers and the network of this run: by their names, and anything else with this run's label.
    A listing that fails, or that still finds something, ends in a warning."""
    left = False
    for listing, removal, names in ((["ps", "-aq", "--no-trunc"], ["rm", "-f", "-v"],
                                     ["jithox-fetch-" + run, "jithox-fetch-proxy-" + run]),
                                    (["network", "ls", "-q"], ["network", "rm"], ["jithox-fetch-net-" + run])):
        try:
            reply = subprocess.run([program, *listing, "--filter", f"label={LABEL}={run}"], capture_output=True,
                                   text=True, timeout=60, start_new_session=True)
            found = reply.stdout.split() if reply.returncode == 0 else []
            subprocess.run([program, *removal, *names, *found], timeout=60, **QUIET)
            reply = subprocess.run([program, *listing, "--filter", f"label={LABEL}={run}"], capture_output=True,
                                   text=True, timeout=60, start_new_session=True)
            left = left or reply.returncode != 0 or bool(reply.stdout.split())
        except (OSError, subprocess.SubprocessError):
            left = True
    if left:
        print(f"Warning: a container or network with the label {LABEL}={run} may still exist; remove it with: "
              f"docker rm -f -v $(docker ps -aq --filter label={LABEL}={run}); "
              f"docker network rm $(docker network ls -q --filter label={LABEL}={run})", file=sys.stderr)


def _close(program, run, proxy):
    """End the docker client of the proxy, then remove everything of the fetch."""
    if proxy is not None:
        container._end(proxy)
    _clean(program, run)


def _folders(args):
    """The absolute path arguments, each as an empty folder for the server to find: never /, a path with .. or a
    control character, /tmp itself, or a folder of the container's own (OWN) or one inside it."""
    out = set()
    for arg in args:
        path = PurePosixPath(arg)
        folder = "/" + "/".join(path.parts[1:])
        if not arg.startswith("/") or ".." in path.parts or folder in ("/", "/tmp") or \
                any(ord(char) < 32 or char == "\x7f" for char in arg) or \
                any(folder == own or folder.startswith(own + "/") for own in OWN):
            continue
        out.add(folder)
    return sorted(out)


def _repack(files, package):
    """A tar for /srv of the fetched files: owned by root, without special files, a name twice or anything under a
    link or a file; and the version, the command and the variables to start the server with."""
    out = tempfile.TemporaryFile()
    count = size = 0
    seen, ends, regular, manifest = set(), set(), set(), None
    if package.runner == "npx":
        wanted, dist = f"node_modules/{package.name}/package.json", None
    else:
        wanted = None
        name = "[-_.]+".join(re.escape(part) for part in re.split(r"[-_.]+", package.name))
        dist = re.compile(name + r"-[^/]*\.dist-info/METADATA", re.IGNORECASE)  # pip writes the name normalized.
    try:
        with tarfile.open(fileobj=files, mode="r|") as source, \
                tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
            def add(info, data=None):
                nonlocal count
                count += 1
                if count > MAX_FILES:
                    raise Failed(f"the package has more than {MAX_FILES} files")
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                tar.addfile(info, data)

            for member in source:
                parts = PurePosixPath(member.name).parts
                if not parts or member.name.startswith("/") or ".." in parts:
                    continue
                inside = "/".join(parts)
                if inside in seen or any("/".join(parts[:end]) in ends for end in range(1, len(parts))):
                    continue  # A name twice, or a name under a link or a file, would lead elsewhere.
                info = tarfile.TarInfo(inside)
                if member.isdir():
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    add(info)
                elif member.issym():
                    info.type, info.mode, info.linkname = tarfile.SYMTYPE, 0o777, member.linkname
                    add(info)
                    ends.add(inside)
                elif member.isfile():
                    size += member.size
                    if size > MAX_BYTES:
                        raise Failed(f"the package is larger than {MAX_BYTES // MIB} MiB")
                    info.type, info.size = tarfile.REGTYPE, member.size
                    info.mode = 0o755 if member.mode & 0o111 else 0o644
                    data = source.extractfile(member)
                    if member.size <= MAX_MANIFEST and (inside == wanted or (dist and dist.fullmatch(inside))):
                        manifest = data.read()
                        data = io.BytesIO(manifest)
                    add(info, data)
                    ends.add(inside)
                    regular.add(inside)
                else:
                    continue  # No hard link, device or FIFO.
                seen.add(inside)
    except tarfile.TarError:
        out.close()
        raise Failed("the fetched files could not be read") from None
    except BaseException:
        out.close()
        raise
    out.seek(0)
    try:
        if manifest is None:
            raise ValueError
        if package.runner == "npx":
            meta = json.loads(manifest)
            version, command, env = meta.get("version"), ["node", _bin(meta, package.name)], ()
        else:
            lines = manifest.decode("utf-8").splitlines()
            version = next(line[len("Version:"):].strip() for line in lines if line.startswith("Version:"))
            script = f"bin/{package.script}"
            if script not in regular:
                raise ValueError
            command, env = ["python3", "/srv/" + script], ("PYTHONPATH=/srv",)
        if not isinstance(version, str) or not VERSION.fullmatch(version):
            raise ValueError
    except (ValueError, TypeError, AttributeError, StopIteration, UnicodeDecodeError, RecursionError):
        out.close()
        raise Failed("the fetched package names no program to start, or no version") from None
    return out, version, command, env


def _bin(meta, name):
    """The program of an npm package that npx would start: its one program (one bin, or several names for one file),
    else the bin named after the package without its scope. npm leaves out a bin that is no text; a path that leads
    out of the package is refused here."""
    entry = meta.get("bin")
    short = name.rsplit("/", 1)[-1]
    if isinstance(entry, str):
        entry = {short: entry}
    if not isinstance(entry, dict):
        raise ValueError
    bins = {key: PurePosixPath(value) for key, value in entry.items() if isinstance(value, str) and value}
    files = set(bins.values())
    path = files.pop() if len(files) == 1 else bins.get(short)
    if path is None or path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError
    return str(PurePosixPath("/srv/node_modules", name, path))


def serve(program, package, image, files):
    """The tool definitions, the version and the seconds it took to list them, from the fetched files."""
    started = time.monotonic()
    with files:
        copy, version, command, env = _repack(files, package)
    with copy:
        definitions = container.serve(program, image, command + package.args, copy, env, _folders(package.args))
    return definitions, version, time.monotonic() - started


def list_tools(command, image=None):
    """Fetch the package of the command and list its tools. Returns the definitions, a description of the server
    ({"runner", "package", "version"}) and the seconds it took to fetch and to list."""
    package = parse(command)
    image = image or IMAGES[package.runner]
    program = container.docker()
    for needed, role in ((image, "server"), (PROXY_IMAGE, "fetch proxy")):
        try:
            container.present(program, needed)
        except Unavailable:
            if not container.IMAGE.fullmatch(needed):
                raise
            raise Unavailable(f"the image {needed} of the {role} is not on this machine, and discovery never pulls "
                              f"one; get it with: docker pull {needed}") from None
    run = uuid4().hex[:12]
    started, proxy = time.monotonic(), None
    try:
        network = _network(program, run)
        proxy = _proxy(program, run, network, RULES[package.runner])
        files = _fetch(program, run, network, image, install(package))
    finally:
        container._quietly(lambda: _close(program, run, proxy))
    fetched = time.monotonic() - started
    definitions, version, listed = serve(program, package, image, files)
    return definitions, {"runner": package.runner, "package": package.name, "version": version}, fetched, listed
