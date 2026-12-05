"""One-time local approval of a tool call whose policy sets require_approval.

The guard holds such a call back and writes a request for it. `jithox approve CODE` shows that request on
the person's own terminal and, after the typed word, writes a grant. The guard uses a grant once, for a call
with exactly the same scope, tool and arguments, within ten minutes. The files are private to the user, so
an agent that runs commands as the same user can also write them: see the README."""
import argparse
import errno
import fcntl
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

if "--client-mode" in sys.argv:
    sys.dont_write_bytecode = True

from .audit import digest

TTL = 600  # Seconds that a request or a grant stays valid.
WORD = "approve"
CODE = re.compile(r"[0-9A-F]{5}-[0-9A-F]{5}\Z")


def store_for(log):
    """The approval folder next to an audit log, like its pin database."""
    log = Path(log)
    return log.with_name(log.name + ".approvals")


def _code(value):
    return value[:5].upper() + "-" + value[5:10].upper()


def _folder(store):
    """A descriptor of store when it is private, else None: a folder, not a link, of the user this process runs as,
    that nobody else may enter and, on macOS, without an access control list. A request there keeps the arguments in
    plain text for the person who approves, and a grant there lets a call through. Every file of an approval is opened
    through this descriptor, so a folder put in the place of store after the check is never used. Raise
    FileNotFoundError when there is nothing at store."""
    try:
        folder = os.open(store, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise
    except OSError:  # A link, a file, a FIFO, or a folder this user may not open.
        return None
    private = False
    try:
        info = os.fstat(folder)
        private = info.st_uid == os.geteuid() and not info.st_mode & 0o077 and not _access_list(folder)
    finally:
        if not private:
            os.close(folder)
    return folder if private else None


def _access_list(folder):
    """Whether macOS keeps an access control list on the open folder, which can let others in whatever its mode says.
    An error counts as a list. On Linux a list cannot grant more than the group bits of the mode show, so the mode
    decides."""
    if sys.platform != "darwin":
        return False
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_get_fd_np.restype, libc.acl_get_fd_np.argtypes = ctypes.c_void_p, [ctypes.c_int, ctypes.c_int]
    libc.acl_free.argtypes = [ctypes.c_void_p]
    found = libc.acl_get_fd_np(folder, 0x100)  # ACL_TYPE_EXTENDED
    if not found:
        return ctypes.get_errno() != errno.ENOENT  # ENOENT: the folder has no list.
    libc.acl_free(found)
    return True


def _plain(fd):
    """Whether fd is a plain file of the user this process runs as, with no other name. Whoever could enter the folder
    while it was not private may have left a FIFO there, or a second name of a file elsewhere."""
    info = os.fstat(fd)
    return stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1


def _open(folder, name, flags):
    """Open a plain file of the folder: never through a link, and never waiting for the other end of a FIFO."""
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=folder)
    try:
        plain = _plain(fd)
    except BaseException:
        os.close(fd)
        raise
    if not plain:
        os.close(fd)
        raise OSError("An approval file is not a plain file of this user.")
    return fd


def _lock(folder):
    """The lock file of the folder. It is made with O_EXCL and then opened without O_CREAT: on macOS an openat() with
    O_CREAT can answer ENOENT while another thread creates that same name (measured: one in four of eight held calls
    at once in a new folder)."""
    try:
        os.close(os.open(".lock", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         0o600, dir_fd=folder))
    except FileExistsError:  # Also a link or a FIFO in its place: _open refuses those.
        pass
    return _open(folder, ".lock", os.O_RDWR)


def _write(folder, name, value):
    """Write a file of the folder whole or not at all, from a temporary file of its own, so two writers at once never
    mix."""
    temp = ".%s-%s" % (name, os.urandom(8).hex())
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=folder)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            json.dump(value, f, ensure_ascii=True, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.rename(temp, name, src_dir_fd=folder, dst_dir_fd=folder)
        os.fsync(folder)
    finally:
        try:
            os.unlink(temp, dir_fd=folder)
        except FileNotFoundError:
            pass


def _read(folder, name):
    with os.fdopen(_open(folder, name, os.O_RDONLY), "rb") as f:
        value = json.loads(f.read().decode("utf-8"))
    age = time.time() - value["time"] if isinstance(value, dict) and type(value.get("time")) in (int, float) else -1
    if not 0 <= age <= TTL or not isinstance(value.get("digest"), str):
        raise ValueError("The approval request or grant is invalid or expired.")
    return value


def take(store, scope, tool, arguments):
    """Use a grant for this exact call, or write a request for it. Return (granted, code)."""
    value = digest([scope, tool, arguments])
    code = _code(value)
    try:
        os.mkdir(store, 0o700)
    except FileExistsError:
        pass
    folder = _folder(store)
    if folder is None:
        raise OSError("The approval folder is not a private directory.")
    try:
        # Two removals of one file at the same moment can both succeed on APFS, so a grant is claimed under a lock.
        lock = _lock(folder)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                if _read(folder, code + ".grant")["digest"] == value:
                    os.unlink(code + ".grant", dir_fd=folder)
                    return True, code
            except (OSError, ValueError, KeyError):
                pass
        finally:
            os.close(lock)
        _write(folder, code + ".request",
               {"scope": scope, "tool": tool, "arguments": arguments, "digest": value, "time": time.time()})
        return False, code
    finally:
        os.close(folder)


def show(request):
    """The text for the terminal: every argument in full, as JSON with ASCII escapes, so no control character
    reaches the screen. The longest come first, so the short ones that usually decide, such as a path or an
    address, stand right above the question."""
    arguments = request.get("arguments")
    if isinstance(arguments, dict):
        lines = ["%s: %s" % (json.dumps(key, ensure_ascii=True), json.dumps(value, ensure_ascii=True, sort_keys=True))
                 for key, value in arguments.items()]
        arguments = "".join("\n    " + line for line in sorted(lines, key=lambda line: (-len(line), line)))
    else:
        arguments = json.dumps(arguments, ensure_ascii=True, sort_keys=True)
    return ("Jithox approval request\n"
            "  Scope:     %s\n  Tool:      %s\n  Arguments: %s\n"
            "Type %s to allow this one call, or anything else to refuse: "
            % (json.dumps(request.get("scope"), ensure_ascii=True), json.dumps(request.get("tool"), ensure_ascii=True),
               arguments, WORD))


def approve(store, code, ask):
    """Show the request for code through ask(prompt), which returns the typed line, and grant it after WORD."""
    if not isinstance(code, str) or not CODE.fullmatch(code):
        raise ValueError("Invalid approval code.")
    try:
        folder = _folder(store)
    except FileNotFoundError:
        raise ValueError("There is no open approval request with this code.") from None
    if folder is None:
        raise ValueError("The approval folder is not a private directory of this user.")
    try:
        try:
            request = _read(folder, code + ".request")
        except FileNotFoundError:
            raise ValueError("There is no open approval request with this code.") from None
        # The grant is for the call on the screen: its code must follow from the scope, tool and arguments shown.
        if (_code(request["digest"]) != code
                or digest([request.get("scope"), request.get("tool"), request.get("arguments")]) != request["digest"]):
            raise ValueError("The approval request does not match its code.")
        if ask(show(request)).strip() != WORD:
            return False
        _write(folder, code + ".grant", {"digest": request["digest"], "time": time.time()})
        try:
            os.unlink(code + ".request", dir_fd=folder)
        except FileNotFoundError:
            pass
        return True
    finally:
        os.close(folder)


def main(argv=None, *, prog=None):
    from jithox_paths import audit_path
    parser = argparse.ArgumentParser(prog=prog, description="Allow one held tool call from your own terminal.")
    parser.add_argument("code", help="The code of an approval.required reply, such as 1A2B3-C4D5E")
    parser.add_argument("--audit-log", type=Path, help="The --audit-log of the guard, if it had one")
    parser.add_argument("--client-mode", action="store_true", help="The guard ran with --client-mode")
    parser.add_argument("--source", help="The --source of the guard, if it had one")
    args = parser.parse_args(argv)
    try:
        # An agent's shell tool has no terminal of its own, so it cannot answer here.
        tty = io.FileIO(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY), "w+")
    except OSError:
        print("jithox approve needs your own terminal, and this process has none.", file=sys.stderr)
        return 2
    with io.TextIOWrapper(tty, encoding="utf-8", errors="replace") as terminal:
        def ask(prompt):
            terminal.write(prompt)
            terminal.flush()
            return terminal.readline()
        try:
            source = args.source or ("client:local" if args.client_mode else "lab")
            granted = approve(store_for(audit_path(source, args.client_mode, args.audit_log)), args.code, ask)
        except (OSError, ValueError, KeyError) as exc:
            terminal.write("No approval: %s\n" % (exc if isinstance(exc, ValueError) else "the request is unreadable."))
            return 1
        terminal.write("Approved once. Repeat the same call now.\n" if granted else "Not approved.\n")
        return 0 if granted else 1
