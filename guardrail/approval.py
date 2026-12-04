"""One-time local approval of a tool call whose policy sets require_approval.

The guard holds such a call back and writes a request for it. `jithox approve CODE` shows that request on
the person's own terminal and, after the typed word, writes a grant. The guard uses a grant once, for a call
with exactly the same scope, tool and arguments, within ten minutes. The files are private to the user, so
an agent that runs commands as the same user can also write them: see the README."""
import argparse
import fcntl
import io
import json
import os
from pathlib import Path
import re
import sys
import time

if "--client-mode" in sys.argv:
    sys.dont_write_bytecode = True

from .audit import atomic_writer, digest

TTL = 600  # Seconds that a request or a grant stays valid.
WORD = "approve"
CODE = re.compile(r"[0-9A-F]{5}-[0-9A-F]{5}\Z")


def store_for(log):
    """The approval folder next to an audit log, like its pin database."""
    log = Path(log)
    return log.with_name(log.name + ".approvals")


def _code(value):
    return value[:5].upper() + "-" + value[5:10].upper()


def _write(path, value):
    with atomic_writer(path) as f:  # A temporary file of its own, so two writers at once never mix.
        json.dump(value, f, ensure_ascii=True, sort_keys=True)


def _read(path):
    with open(path, encoding="utf-8") as f:
        value = json.load(f)
    age = time.time() - value["time"] if isinstance(value, dict) and type(value.get("time")) in (int, float) else -1
    if not 0 <= age <= TTL or not isinstance(value.get("digest"), str):
        raise ValueError("The approval request or grant is invalid or expired.")
    return value


def take(store, scope, tool, arguments):
    """Use a grant for this exact call, or write a request for it. Return (granted, code)."""
    value = digest([scope, tool, arguments])
    code = _code(value)
    store = Path(store)
    store.mkdir(mode=0o700, exist_ok=True)
    if store.is_symlink() or not store.is_dir():
        raise OSError("The approval folder is not a private directory.")
    grant = store / (code + ".grant")
    # Two removals of one file at the same moment can both succeed on APFS, so a grant is claimed under a lock.
    lock = os.open(store / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            if _read(grant)["digest"] == value:
                os.unlink(grant)
                return True, code
        except (OSError, ValueError, KeyError):
            pass
    finally:
        os.close(lock)
    _write(store / (code + ".request"),
           {"scope": scope, "tool": tool, "arguments": arguments, "digest": value, "time": time.time()})
    return False, code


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
        request = _read(Path(store) / (code + ".request"))
    except FileNotFoundError:
        raise ValueError("There is no open approval request with this code.") from None
    if _code(request["digest"]) != code:
        raise ValueError("The approval request does not match its code.")
    if ask(show(request)).strip() != WORD:
        return False
    _write(Path(store) / (code + ".grant"), {"digest": request["digest"], "time": time.time()})
    try:
        os.unlink(Path(store) / (code + ".request"))
    except FileNotFoundError:
        pass
    return True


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
