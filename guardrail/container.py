"""List the tools of one MCP server in an isolated container, never on this machine.

The container gets a copy of one explicit folder in a volume of its own at /srv (no folder of this machine is
mounted), a local image only (--pull=never), no network, no variables of this machine (also not the proxies of the
docker configuration), a user that is not root, no capabilities, and limits on processor, memory and processes. Its
disk is read-only and it keeps no log, so only the memory-bound /tmp and /dev/shm can be written. It carries a label
and is removed again, with its volume, on every way out: an answer, an error, a time-out, Ctrl-C, a stop signal or a
closed terminal.
"""
import csv
import io
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from uuid import uuid4

from .discover import Discovery

LABEL = "jithox.discover"
NEVER = "discovery only runs a server in a container, never on this machine"
TIMEOUT = 60  # Seconds for the server in the container to start and list its tools.
REMOVAL = 20  # Seconds to wait for a removal that Docker has already started itself (--rm).
MAX_FILES, MAX_BYTES = 10000, 256 * 1024 * 1024
HOME_FOLDER = "the folder holds your home folder; give the folder of the server itself"
IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}\Z", re.ASCII)
PROXIES = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "FTP_PROXY", "ALL_PROXY")
# Set and empty: docker hands the proxies of its configuration to a container only where such a variable is not set.
LIMITS = ("--user", "65532:65532", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--cpus", "1",
          "--memory", "1g", "--memory-swap", "1g", "--pids-limit", "128", "--read-only", "--log-driver", "none",
          "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=128m,mode=1777", "--env", "HOME=/tmp",
          *(word for name in PROXIES for word in ("--env", name + "=", "--env", name.lower() + "=")))
ISOLATION = ("--network", "none", *LIMITS, "--mount", "type=volume,destination=/srv", "--workdir", "/srv")
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)  # Ctrl-C, stop, closed terminal, quit.
QUIET = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
             start_new_session=True)  # Ctrl-C reaches this program only, which then removes the container itself.


class Unavailable(Exception):
    """Discovery cannot start here. Nothing ran."""


def docker():
    """The docker program, once its daemon answered."""
    program = shutil.which("docker")
    if program is None:
        raise Unavailable("Docker is not installed or not on PATH; " + NEVER)
    try:
        subprocess.run([program, "version", "--format", "{{.Server.Version}}"], check=True, timeout=20, **QUIET)
    except (OSError, subprocess.SubprocessError):
        raise Unavailable("Docker is not reachable; " + NEVER) from None
    return program


def _identity(path):
    try:
        return os.stat(path)
    except OSError:
        return None


def _holds_home(folder):
    """Whether the folder is the home folder or holds it, by identity, not by spelling: on macOS /users/name and
    /System/Volumes/Data/Users/name are the home folder too."""
    found, home = os.stat(folder), Path.home()
    places = (home, *home.parents, *home.resolve().parents)
    return any(os.path.samestat(found, same) for same in map(_identity, places) if same is not None)


def _raise(error):
    raise error


def archive(folder):
    """A tar of the folder for /srv, owned by root and readable for everyone, without special files. Every name is
    read relative to the folder it lies in, so a link is never followed, also not a folder that is swapped for a link
    while it is copied. A folder that cannot be read, or the home folder, stops the copy."""
    home = _identity(Path.home())
    out = tempfile.TemporaryFile()
    count = size = 0
    try:
        with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
            def add(name, kind, mode, data=None, length=0, link=""):
                nonlocal count, size
                count, size = count + 1, size + length
                if count > MAX_FILES or size > MAX_BYTES:
                    raise Unavailable(f"the folder is too large to copy into the container (at most {MAX_FILES} "
                                      f"files and {MAX_BYTES // (1024 * 1024)} MiB)")
                info = tarfile.TarInfo(name)
                info.type, info.mode, info.size, info.linkname = kind, mode, length, link
                info.uname = info.gname = "root"  # uid and gid are 0 in a new TarInfo.
                tar.addfile(info, data)

            for root, dirs, names, fd in os.fwalk(str(folder), onerror=_raise, follow_symlinks=False):
                if home is not None and os.path.samestat(os.fstat(fd), home):
                    raise Unavailable(HOME_FOLDER)
                above, enter = os.path.relpath(root, str(folder)).replace(os.sep, "/"), []
                for name in sorted(set(dirs) | set(names)):
                    inside = name if above == "." else above + "/" + name
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):
                        add(inside, tarfile.SYMTYPE, 0o777, link=os.readlink(name, dir_fd=fd))
                    elif stat.S_ISDIR(info.st_mode):
                        add(inside, tarfile.DIRTYPE, 0o755)
                        enter.append(name)
                    elif stat.S_ISREG(info.st_mode):
                        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
                        with open(os.open(name, flags, dir_fd=fd), "rb") as data:
                            info = os.fstat(data.fileno())
                            if stat.S_ISREG(info.st_mode):
                                add(inside, tarfile.REGTYPE, 0o755 if info.st_mode & 0o111 else 0o644, data,
                                    info.st_size)
                dirs[:] = enter  # Never a link; fwalk enters a folder only if it is still the one read here.
    except BaseException:  # A copy that stops halfway, too large or unreadable, is closed and thrown away.
        out.close()
        raise
    out.seek(0)
    return out


def _quietly(work):
    """Run work with Ctrl-C and stop signals held back, so that a second one cannot cut the removal short. A signal
    that came in the meantime is delivered once the work is done, once and in the order they came, so it still stops
    the run."""
    if threading.current_thread() is not threading.main_thread():
        return work()
    held = []

    def hold(signum, frame):
        if signum not in held:
            held.append(signum)
    previous = {sign: signal.signal(sign, hold) for sign in SIGNALS}
    try:
        return work()
    finally:
        for sign, handler in previous.items():
            signal.signal(sign, handler)
        for sign in held:
            signal.raise_signal(sign)


def _remove(program, name, run, label=LABEL):
    """Remove the container with its volume, also one that never started, and then every container with this run's
    label; with name None only the latter, for a run of several containers. A removal that Docker has already started
    is awaited for REMOVAL seconds before a warning."""
    left = True
    try:
        if name is not None:
            subprocess.run([program, "rm", "-f", "-v", name], timeout=60, **QUIET)
        deadline = time.monotonic() + REMOVAL
        while True:
            reply = subprocess.run([program, "ps", "-aq", "--no-trunc", "--filter", f"label={label}={run}"],
                                   capture_output=True, text=True, timeout=60, start_new_session=True)
            found = reply.stdout.split() if reply.returncode == 0 else [name] if name is not None else []
            left = reply.returncode != 0 or bool(found)
            if not left or time.monotonic() > deadline:
                break
            if found:
                subprocess.run([program, "rm", "-f", "-v", *found], timeout=60, **QUIET)
            time.sleep(.25)
    except (OSError, subprocess.SubprocessError):
        pass
    if left and name is not None:
        sys.stderr.write(f"Warning: the container {name} may still exist; remove it with: docker rm -f -v {name}\n")
    elif left:
        sys.stderr.write(f"Warning: a container with the label {label}={run} may still exist; remove it with: "
                         f"docker rm -f -v $(docker ps -aq --filter label={label}={run})\n")


def _end(child):
    """Stop the docker client of the container; the container itself is removed after it."""
    try:
        child.stdin.close()
    except OSError:
        pass
    for sign in (signal.SIGTERM, signal.SIGKILL):
        if child.poll() is not None:
            break
        try:
            os.killpg(child.pid, sign)
        except (ProcessLookupError, PermissionError):  # macOS refuses a group whose leader has just exited.
            break
        try:
            child.wait(timeout=.5)
            break
        except subprocess.TimeoutExpired:
            continue
    child.wait()
    child.stdout.close()


def present(program, image):
    """Refuse an image that is not on this machine: discovery never pulls one."""
    if not IMAGE.fullmatch(image):
        raise Unavailable("the image name is not valid")
    try:
        subprocess.run([program, "image", "inspect", "--format", "{{.Id}}", image], check=True, timeout=30, **QUIET)
    except (OSError, subprocess.SubprocessError):
        raise Unavailable("the image is not on this machine, and discovery never pulls one") from None


def _mount(folder):
    """The --mount value of an empty folder at folder: a small folder in memory, owned by root, that the server can
    read and not write. A comma or a quote in the path is quoted as --mount reads it (CSV)."""
    line = io.StringIO()
    csv.writer(line, lineterminator="").writerow(["type=tmpfs", "destination=" + folder, "tmpfs-size=65536",
                                                  "tmpfs-mode=0755"])
    return line.getvalue()


def serve(program, image, command, copy, env=(), folders=()):
    """The tool definitions of a server whose files come from copy (a tar for /srv), from an isolated container.
    env: variables for the server; folders: absolute paths it finds as empty folders."""
    run = uuid4().hex[:12]
    name = "jithox-discover-" + run
    extra = [word for item in env for word in ("--env", item)]
    extra += [word for folder in folders for word in ("--mount", _mount(folder))]
    try:
        subprocess.run([program, "create", "-i", "--rm", "--pull=never", "--name", name, "--label", f"{LABEL}={run}",
                        *ISOLATION, *extra, image, *command], check=True, timeout=60, **QUIET)
        subprocess.run([program, "cp", "-", name + ":/srv"], check=True, timeout=300,
                       **dict(QUIET, stdin=copy))
        child = subprocess.Popen([program, "start", "-a", "-i", name], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, start_new_session=True, bufsize=0)
        try:
            definitions = []
            Discovery(child, TIMEOUT).tools(definitions)
            return definitions
        finally:
            _quietly(lambda: _end(child))
    finally:
        _quietly(lambda: _remove(program, name, run))


def list_tools(folder, image, command):
    """Return the tool definitions of the server, as its tools/list gives them, from an isolated container."""
    folder = Path(folder)
    if not folder.is_dir():
        raise Unavailable("the folder does not exist")
    folder = folder.resolve(strict=True)
    if _holds_home(folder):
        raise Unavailable(HOME_FOLDER)
    if not IMAGE.fullmatch(image):
        raise Unavailable("the image name is not valid")
    program = docker()
    present(program, image)
    try:
        copy = archive(folder)
    except OSError:
        raise Unavailable("the folder cannot be read") from None
    with copy:
        return serve(program, image, command, copy)
