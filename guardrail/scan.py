"""Show, per MCP server of a client config, how it runs and whether jithox guard is in front of it.

Nothing is started and nothing is written: scan only reads the file. Values from env, headers and args never reach
the output, and a server name that is not plain text is shown escaped. Exit code 0: scanned; 2: the file cannot be read.

With --discover FOLDER, scan lists the tools of one server in an isolated container (guardrail/container.py) and
writes their definitions to --output; without Docker it refuses and runs nothing on this machine. With
--discover-package it first fetches the npx or uvx package of the command in a container that only reaches its
registry, without running code of the package (guardrail/fetch.py). Exit code 0: discovered; 1: the fetch or the
discovery failed; 2: it cannot start here; 130: Ctrl-C; 128 plus the signal for a stop signal (143), a closed terminal
(129) or quit (131). The containers are removed in each case.

With --config FILE --server NAME --out FOLDER, scan discovers the tools of that npx or uvx server of the config in the
same way, and writes FOLDER/tools.json and FOLDER/policy.json: a policy built for it (guardrail/scan_policy.py), with
the folders of the server command as the only place for paths (~ is read as the home folder). Every closed tool is
named with its reason. It also writes FOLDER/checks.json, practice sets made from the tool definitions, the choices of
a person and fixed families, never from the policy (guardrail/practice.py), and checks the policy with them as
`verify policy --tools` does. Exit code 0: the policy holds; 1: it does not, or the discovery failed, or the tool
definitions are more than scan reads back (16 MiB in tools.json, or a value such as a number of more than 1234
digits); 2 when the check cannot read a file it is given (such as a tools.json over the 1 MiB of verify policy), after
the files are written, and also when the server is not at the top level of the config, is not started with npx or
uvx, or names a folder that is refused, or when FOLDER is no folder that can be written, all before anything is fetched.

FOLDER/choices.json keeps the choices of a person, the folders of the server command and a digest of every file scan
wrote. With --out FOLDER --allow TOOL scan opens that tool of the scan in FOLDER, without approval, for its definition
as it is now; --close TOOL closes it. Nothing is discovered again: the policy, the practice sets and the check are made
anew from FOLDER/tools.json. A new scan of the same server into FOLDER keeps every choice, closes an allowed tool while
its definition differs from the one that was allowed, with the reason, and forgets the allow of a tool the server no
longer lists. No choice opens a tool the guard cannot keep (scan_policy.blocked()). choices.json is read as a person
left it: a change by hand is a choice, and its folders, checked as those of a server command, count until the next
scan. A file scan wrote that a person changed, locked or put in its place, also while scan writes, is never
overwritten; a file that is gone is written again, and a mode a person gave a file is kept. A write that fails or
stops half way leaves a folder the same command finishes, without a stray file. Exit code 1 also when FOLDER cannot be
used (it holds no scan, the scan of another server, or a file of a person) or a write failed; 2 when a tool cannot be
allowed or does not exist, or when the check cannot read a file; 130 or 128 plus the signal when a write was stopped.

With --out FOLDER --workflow, run from the root of a git repository, scan writes
.github/workflows/jithox-policy-FOLDER.yml (FOLDER with - for /): a GitHub workflow that checks the policy in FOLDER in
every pull request, with the attack set, the control set and the tool definitions of the base commit, and against the
policy of the base commit (verify policy --base). Without a policy in the base commit, the sets of the pull request
check it; with a policy but without sets there, as when no tool is open, only that policy passes. A file counts as git
keeps it in a commit: a link fails, and so does another path of the pull request that can take the place of the policy
on a disk that ignores case. jithox is installed with pip from the repository variable JITHOX_PACKAGE, which also gives
its sha256, so a pull request cannot change the jithox that checks it or the next one. FOLDER is written relative to
the root, with only letters, digits, '.', '_', '-' and '/', and must be a folder of exactly that name, without a link
on its way, with policy.json, checks.json and tools.json as files of their own. A file that is there is never
replaced, and nothing is written through a link. Exit code 0: written, or there already; 1: FOLDER or .github is not
like that, another file is in the way, or the write failed; 2: not run from the root of a repository, or FOLDER not
written that way; 130 or 128 plus the signal when the write was stopped.
"""
import argparse
from contextlib import redirect_stdout
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path, PurePath
import re
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from . import audit, container, fetch, practice, scan_policy, verify_policy
from .hermes_yaml import YamlError, mcp_servers
from .mcp_proxy import guard_args, guard_parser
from .policy_engine import _IDENT
from .verify_policy import InputError, loads, read_bytes, read_json, read_tools

LIMIT = 16 * 1024 * 1024  # A client file such as ~/.claude.json also keeps the history of every project.
LAUNCHERS = ("jithox", "jithox.py")
MODULE = "jithox_cli.scripts.jithox"
PYTHON = re.compile(r"python(?:\d+(?:\.\d+)?)?\Z", re.ASCII)
SHOWN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@/+-]{0,127}\Z", re.ASCII)
HOST = re.compile(r"[a-z0-9.:-]{1,253}\Z", re.ASCII)
WORDS = re.compile(r"[\s;&|()<>`'\"]+")
URL = re.compile(r"[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+\Z", re.ASCII)  # The characters RFC 3986 allows in a URL.
NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*\Z", re.ASCII)  # A last label that makes a client read the host as IPv4.
# Options of a package runner that come before the program, with whether they take a value. Any other option
# makes the line unclear: an unknown option may take the next word as its value.
RUNNERS = {
    "uvx": {"--from": True, "--python": True, "-p": True, "--with": True, "--isolated": False, "--offline": False,
            "--quiet": False, "-q": False, "--no-cache": False, "-n": False, "--refresh": False},
    "pipx run": {"--spec": True, "--python": True, "--no-cache": False, "--quiet": False, "-q": False,
                 "--verbose": False, "-v": False},
}
UNCLEAR, INSIDE = "unclear", "inside"
MADE, CHOICES = ("tools.json", "policy.json", "checks.json"), "choices.json"  # choices.json keeps a digest of each.
FIELDS = frozenset({"allow", "close", "folders", "server", "written"})
DIGEST = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
ENV_DEPTH, OWN_WORDS = 32, 64  # More env wrappers or guard words than a person writes are not read on.
PART = re.compile(r"[A-Za-z0-9._-]+\Z", re.ASCII)  # A part of the folder that the workflow puts in YAML and a shell.
# The workflow of --workflow, with {folder} for the folder of the scan. Its actions are pinned to a commit; a pull
# request is only read, and only the repository variable, with its sha256, chooses the jithox that runs.
WORKFLOW = """\
# Written by jithox scan --out {folder} --workflow. In every pull request, the policy of {folder} is checked with the
# attack set, the control set and the tool definitions of the base commit, and against the policy of the base commit
# (jithox verify policy --base). Without a policy in the base commit, the sets of the pull request check it.
name: Jithox policy {folder}
on: pull_request
permissions:
  contents: read

jobs:
  policy:
    runs-on: ubuntu-latest
    env:
      FOLDER: '{folder}'
    steps:
      - name: Check out the pull request
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          path: head
          persist-credentials: false
      - name: Check out its base commit
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: base
          persist-credentials: false
      - name: Set up Python
        uses: actions/setup-python@83679a892e2d95755f2dac6acb0bfd1e9ac5d548 # v6.1.0
        with:
          python-version: '3.12'
      - name: Install jithox
        working-directory: base
        env:
          JITHOX_PACKAGE: ${{ vars.JITHOX_PACKAGE }}
        run: |
          # What pip installs comes with its sha256 from a variable of the repository, which no pull request changes.
          # A path is read in the base commit, and -I runs pip itself, never a module of the base commit in its place.
          if [ -z "$JITHOX_PACKAGE" ]; then
            echo "Set the repository variable JITHOX_PACKAGE to what pip installs jithox from and its sha256," \\
              "such as the path of a jithox wheel in this repository and" \\
              "--hash=sha256:<the sha256 of that file>." >&2
            exit 1
          fi
          printf '%s\\n' "$JITHOX_PACKAGE" > "$RUNNER_TEMP/jithox.txt"
          python -I -m pip install --no-deps --require-hashes -r "$RUNNER_TEMP/jithox.txt"
      - name: Check the policy against the base commit
        run: |
          set -o pipefail
          # Only what git keeps counts: a link can lead out of a checkout, and a merge does not bring what it leads to.
          # kind CHECKOUT NAME sets KIND to file when FOLDER/NAME is a file of the commit of that checkout, to none when
          # neither it nor a folder on its way is there, and else to other.
          kind() {
            KIND=other path=
            for part in $(printf '%s' "$FOLDER/$2" | tr / ' '); do
              path=${path:+$path/}$part
              entry=$(git -C "$1" ls-tree HEAD -- "$path")
              case $entry in
                "") KIND=none; return ;;
                "040000 tree "*) ;;
                "100644 blob "* | "100755 blob "*) [ "$path" != "$FOLDER/$2" ] || KIND=file; return ;;
                *) return ;;
              esac
            done
          }
          kind head policy.json
          if [ "$KIND" != file ]; then
            echo "This pull request has no $FOLDER/policy.json of its own, the policy this workflow checks; a link" \\
              "is not followed." >&2
            exit 1
          fi
          # On a disk that ignores case, as on macOS and Windows, a path spelled otherwise can take the place of the
          # policy, or of a folder on its way, in a checkout.
          git -C head ls-tree -r -z --name-only HEAD | python -I -c '
          import sys, unicodedata
          def fold(path):  # As such a disk compares names with one of only letters, digits and ._-/, or wider.
              path = "".join(c for c in path if unicodedata.category(c) != "Cf").casefold()
              return "/".join(part.rstrip(". ") for part in path.split("/"))
          parts = sys.argv[1].split("/")
          ways = ["/".join(parts[:end]) for end in range(1, len(parts) + 1)]
          folded = set(map(fold, ways))
          names = sys.stdin.buffer.read().decode("utf-8", "surrogateescape").split(chr(0))
          others = sorted(name for name in names if name not in ways and fold(name) in folded)
          if others:
              sys.exit(f"In this pull request, {others[0]} can take the place of {ways[-1]}, or of a folder on its "
                       "way, on a disk that ignores case, as on macOS and Windows.")
          ' "$FOLDER/policy.json"
          kind base policy.json
          if [ "$KIND" = none ]; then
            echo "The base commit has no $FOLDER/policy.json yet, so the sets of this pull request check it."
            for name in checks.json tools.json; do
              kind head "$name"
              if [ "$KIND" != file ]; then
                echo "This pull request has no $FOLDER/$name of its own to check its first policy with." >&2
                exit 1
              fi
            done
            exec jithox verify policy "head/$FOLDER/policy.json" --checks "head/$FOLDER/checks.json" \\
              --tools "head/$FOLDER/tools.json"
          fi
          if [ "$KIND" != file ]; then
            echo "In the base commit, $FOLDER/policy.json, or a folder on its way, is a link or no file, so this" \\
              "pull request cannot be checked against it." >&2
            exit 1
          fi
          kind base checks.json
          sets=$KIND
          kind base tools.json
          if [ "$sets $KIND" = "file file" ]; then
            exec jithox verify policy "head/$FOLDER/policy.json" --checks "base/$FOLDER/checks.json" \\
              --tools "base/$FOLDER/tools.json" --base "base/$FOLDER/policy.json"
          fi
          # scan writes no checks.json when no tool is open: without the sets, only the policy of the base passes.
          if cmp -s "head/$FOLDER/policy.json" "base/$FOLDER/policy.json"; then
            echo "The base commit has no $FOLDER/checks.json or tools.json of its own, as when no tool is open, and" \\
              "this pull request keeps its policy."
            exit 0
          fi
          echo "The base commit has no $FOLDER/checks.json or tools.json of its own, as when no tool is open, so" \\
            "only its policy passes here." >&2
          exit 1
"""


class _Refused(Exception):
    pass


class _Strict(argparse.ArgumentParser):
    """The guard's own grammar, where a refusal is an answer instead of an exit."""

    def error(self, message):
        raise _Refused

    def exit(self, status=0, message=None):
        raise _Refused

    def print_help(self, file=None):
        pass

    def print_usage(self, file=None):
        pass


def shown(name):
    return name if SHOWN.fullmatch(name) else json.dumps(name, ensure_ascii=True)


def _unread(rest):
    """For words scan cannot read on: UNCLEAR when a later word can start jithox, None when none can."""
    return UNCLEAR if any(PurePath(word).name in LAUNCHERS or word == MODULE for word in rest) else None


def _python(rest):
    """The arguments after `guard` when the interpreter options in rest start the guard, else as program()."""
    while rest and rest[0].startswith("-") and rest[0] not in ("-", "--"):
        if rest[0].startswith("--"):  # A long option, such as --check-hash-based-pycs never.
            return _unread(rest[1:])
        letters = rest[0][1:]  # Short options may share a word: -Bm, -mMODULE, -Wignore.
        cut = next((i for i, letter in enumerate(letters) if letter in "cmWX"), None)
        if cut is None:
            rest = rest[1:]
            continue
        attached = letters[cut + 1:]
        value = attached or (rest[1] if len(rest) > 1 else "")
        rest = rest[1:] if attached else rest[2:]
        if letters[cut] == "m":
            return rest[1:] if value == MODULE and rest[:1] == ["guard"] else None
        if letters[cut] == "c":
            return None
    rest = rest[1:] if rest[:1] == ["--"] else rest
    if rest and rest[0] != "-" and PurePath(rest[0]).name in LAUNCHERS:
        return rest[2:] if rest[1:2] == ["guard"] else None
    return None


def program(argv):
    """The arguments after `jithox guard` when argv starts the guard itself, UNCLEAR when a known launcher has
    words scan cannot read before a word that can start jithox, and None when argv starts another program."""
    if not argv:
        return None
    for _ in range(ENV_DEPTH):  # env starts the next word, which may be env again.
        name = PurePath(argv[0]).name
        if name != "env":
            break
        rest = argv[1:]
        while rest and "=" in rest[0] and not rest[0].startswith("-"):
            rest = rest[1:]
        if not rest or rest[0].startswith("-"):
            return _unread(rest)
        argv = rest
    else:
        return _unread(argv)
    if "${" in name:  # The client fills in ${...} before it starts the program, so scan cannot know which one.
        return UNCLEAR if argv[1:2] == ["guard"] or _unread(argv[1:]) else None
    if name in LAUNCHERS:
        return argv[2:] if argv[1:2] == ["guard"] else None
    if PYTHON.fullmatch(name):
        return _python(argv[1:])
    runner = "pipx run" if name == "pipx" and argv[1:2] == ["run"] else name if name == "uvx" else None
    if runner:
        rest = argv[2:] if runner == "pipx run" else argv[1:]
        options = RUNNERS[runner]
        while rest and rest[0].startswith("-"):
            if rest[0] not in options:
                return _unread(rest[1:])
            rest = rest[2:] if options[rest[0]] else rest[1:]
        if rest[:1] == ["jithox"]:
            return rest[2:] if rest[1:2] == ["guard"] else None
        return None
    return None


def guard_mode(argv):
    """enforce or observe for a guard scan can read; UNCLEAR, INSIDE or None (no guard) otherwise."""
    tail = program(argv)
    if tail is None:
        # The words of every argument, also those of a shell string such as sh -c "cd /x; jithox guard ...".
        words = [word for arg in argv for word in WORDS.split(arg) if word]
        named = any(PurePath(a).name in LAUNCHERS and b == "guard" for a, b in zip(words, words[1:]))
        return INSIDE if named else None
    if tail == UNCLEAR:
        return UNCLEAR
    own = tail[:tail.index("--")] if "--" in tail else tail
    if len(own) > OWN_WORDS or any("${" in word for word in argv[1:len(argv) - len(tail)] + own):
        return UNCLEAR  # A client fills in ${...} before the guard reads it, and many words take argparse long.
    try:
        args = guard_args(guard_parser("jithox guard", _Strict), list(tail))
    except _Refused:
        return UNCLEAR
    return args.mode if args.transport == "stdio" else UNCLEAR


def remote(url):
    unread = "remote, but the address is not readable", None
    if not URL.fullmatch(url):  # A client reads a backslash or a tab otherwise than urlsplit does.
        return unread
    try:
        parts = urlsplit(url)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return unread
    if parts.scheme not in ("http", "https", "ws", "wss") or not HOST.fullmatch(host):
        return unread
    origin = f"{parts.scheme}://" + (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
    try:
        address = ipaddress.ip_address(host)
        mapped = getattr(address, "ipv4_mapped", None)
        local = address.is_loopback or address.is_unspecified or (mapped is not None and mapped.is_loopback)
    except ValueError:
        if NUMBER.fullmatch(host.rstrip(".").rsplit(".", 1)[-1]):  # 127.1 or 2130706433, which a client reads as IPv4.
            return unread
        local = host.rstrip(".") == "localhost" or host.rstrip(".").endswith(".localhost")
    if local:
        return f"remote on this machine ({origin}); scan cannot see what serves it", origin
    return f"remote ({origin}), NOT guarded: jithox guard only runs in front of servers on this machine", origin


def describe(entry):
    """One line for one server entry, and whether jithox guard enforces its policy in front of it."""
    if not isinstance(entry, dict):
        return "not readable (expected an object)", False
    off = ", disabled in this file" if entry.get("enabled") is False or entry.get("disabled") is True else ""
    url, command = entry.get("url", entry.get("serverUrl")), entry.get("command")
    if isinstance(command, str) and command and url is None:
        args = entry.get("args", [])
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return "not readable (args must be a list of strings)" + off, False
        mode = guard_mode([command, *args])
        if mode is None:
            return "stdio, NOT guarded" + off, False
        if mode == INSIDE:
            return "stdio, names jithox guard inside a command scan cannot read" + off, False
        if mode == UNCLEAR:
            return "stdio, runs jithox guard with arguments scan cannot read" + off, False
        if mode == "observe":
            return "stdio, jithox guard in observe mode: calls are logged, not blocked" + off, False
        return "stdio, guarded by jithox guard (enforce)" + off, True
    if isinstance(url, str) and command is None:
        return remote(url)[0] + off, False
    return "not readable (expected command or url)" + off, False


def servers_of(path):
    """The servers of a client config, and how many project sections list servers of their own."""
    if path.name.lower().endswith((".yaml", ".yml")):  # Hermes: ~/.hermes/config.yaml, key mcp_servers.
        try:
            servers = mcp_servers(read_bytes(path, "config", LIMIT).decode("utf-8"))  # The reader skips one BOM.
        except UnicodeDecodeError:
            raise InputError("the config is not valid UTF-8") from None
        except YamlError as exc:
            raise InputError(str(exc)) from None
        if servers is None:  # As for JSON: a file without the key is not a config scan can read.
            raise InputError("the config has no mcp_servers mapping")
        return servers, 0
    config = read_json(path, "config", limit=LIMIT, encoding="utf-8-sig")
    if not isinstance(config, dict) or not isinstance(config.get("mcpServers"), dict):
        raise InputError("the config has no mcpServers object")
    projects = config.get("projects")
    listed = sum(1 for section in projects.values() if isinstance(section, dict)
                 and isinstance(section.get("mcpServers"), dict) and section["mcpServers"]) \
        if isinstance(projects, dict) else 0
    return config["mcpServers"], listed


def report(servers, listed):
    lines, enforced = [], 0
    for name, entry in servers.items():
        text, guarded = describe(entry)
        enforced += guarded
        lines.append(f"{shown(name)}: {text}")
    if servers:
        lines.append(f"Guarded by jithox guard in enforce mode: {enforced} of {len(servers)} "
                     f"server{'' if len(servers) == 1 else 's'}.")
    else:
        lines.append("No MCP servers at the top level of this file.")
    if listed:
        lines.append(f"Note: {listed} project section{' lists its' if listed == 1 else 's list their'} own "
                     "servers; scan reads the top-level mcpServers only.")
    return lines


class _Stopped(BaseException):
    """A stop signal or a closed terminal, so that the container is removed on the way out. args[0]: the signal."""


STOPS = (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)  # Ctrl-C comes as KeyboardInterrupt.


def _stop(signum, frame):
    raise _Stopped(signum)


HELD = STOPS + (signal.SIGINT,)


def _hold():
    """Keep a stop signal and Ctrl-C waiting while a temporary file is made, until the code that removes it is in place
    (_let_go()): so a stop never leaves one behind. The signal mask as it was, or None where signals cannot wait."""
    if not hasattr(signal, "pthread_sigmask"):
        return None
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    try:  # A stop that came just before is raised here, before there is a file.
        signal.pthread_sigmask(signal.SIG_BLOCK, HELD)
    except BaseException:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        raise
    return mask


def _let_go(mask):
    """Let a stop that waited (see _hold()) come."""
    if mask is not None:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def _write_new(output, text):
    """Write a new file whole or not at all; an existing file is never replaced."""
    output.parent.mkdir(parents=True, exist_ok=True)
    mask = _hold()
    try:
        temp = tempfile.NamedTemporaryFile(dir=output.parent, mode="w", encoding="utf-8")
    except BaseException:
        _let_go(mask)
        raise
    with temp:
        _let_go(mask)  # A stop that waited comes here, where the with removes the file.
        temp.write(text)
        temp.flush()
        os.fsync(temp.fileno())
        os.link(temp.name, output)


def _replace(path, text, earlier):
    """Write a file whole or not at all, in place of the one scan read there (earlier: its digest), with the mode a
    person may have given that one. Checked again right before: one a person changed, locked or put there since is
    never replaced (_Unusable), and one that is gone is written anew."""
    mask = _hold()
    try:
        fd, name = tempfile.mkstemp(dir=path.parent)
    except BaseException:
        _let_go(mask)
        raise
    try:
        _let_go(mask)  # A stop that waited comes here, where the file is removed.
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.chmod(name, stat.S_IMODE(os.lstat(path).st_mode))
        except FileNotFoundError:
            pass
        if _on_disk(path, {earlier}) is False:
            raise _touched(path)
        os.replace(name, path)
    except BaseException:
        try:
            os.unlink(name)
        except OSError:
            pass
        raise


def _remove(path, earlier):
    """Remove the file scan read at path (earlier: its digest), unless a person changed, locked or put one there since
    (_Unusable); one that is gone stays gone."""
    found = _on_disk(path, {earlier})
    if found is False:
        raise _touched(path)
    if found is not None:
        os.unlink(path)


def _put(path, text, earlier):
    """Write a file: in place of the one scan read there (earlier: its digest), or else as a new file."""
    if earlier is None:
        _write_new(path, text)
    else:
        _replace(path, text, earlier)


def _digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _json(value):
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def _listed(find, what):
    """(definitions, server, timing, text) from find(): the definitions as the text of tools.json holds them and every
    later scan command reads them back; or the exit code of a failure, said. find() returns the definitions, the server
    ({"runner", "package", "version"}, or None) and the seconds to fetch and to list (or None)."""
    try:
        definitions, server, timing = find()
        text = json.dumps(dict({"tools": definitions}, **({"server": server} if server else {})), indent=2,
                          sort_keys=True) + "\n"
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError, TypeError, OverflowError) as exc:
        # What the server sends stays off the terminal, as with init.
        print(f"Could not discover the tools in the container ({type(exc).__name__}). Check the {what}, the image "
              "and the command" + (", and that every tool name holds only letters, digits and _.:/-."
                                   if isinstance(exc, ValueError) else "."), file=sys.stderr)
        return 1
    raw = text.encode("utf-8")
    if len(raw) > LIMIT:  # Discovery takes 8 MiB; tools.json writes it longer (\u0416 for a Cyrillic letter, indents).
        print(f"Could not keep the tool definitions: tools.json would be larger than {LIMIT // 2 ** 20} MiB, more than "
              "scan reads back.", file=sys.stderr)
        return 1
    try:  # So that a scan and a later choice see the same definitions, in the same order.
        return loads(raw, "tool definitions")["tools"], server, timing, text
    except InputError:
        print("Could not keep the tool definitions: they hold a value scan cannot read back, such as a number of more "
              "than 1234 digits.", file=sys.stderr)
        return 1


def _told(definitions, server, timing):
    names = [item["name"] for item in definitions]  # Discovery refused a name other than letters, digits, _.:/-
    of = f" of {server['package']} {server['version']}" if server else ""  # Both checked by fetch: plain text.
    print(f"Discovered {len(names)} tool{'' if len(names) == 1 else 's'}{of} in an isolated container"
          + (": " + ", ".join(names) if names else ""))
    if timing:
        print(f"Fetched in {timing[0]:.1f} s, listed in {timing[1]:.1f} s.")


def discover(output, find, what="folder"):
    """Write the tool definitions that find() gives to output (see _listed()), and say what was found."""
    if os.path.lexists(output):
        print("Output file already exists. Choose a new file.", file=sys.stderr)
        return 1

    def work():
        listing = _listed(find, what)
        if isinstance(listing, int):
            return listing
        try:
            _write_new(output, listing[3])
        except OSError as exc:
            print(f"Could not write the tool definitions ({type(exc).__name__}). Check the output path.",
                  file=sys.stderr)
            return 1
        _told(*listing[:3])
        print(f"Tool definitions written to {output}")
        return 0
    return _stoppable(work)


def _stoppable(work, stopped="Discovery stopped."):
    """work() with every stop signal ending it, so that a container or a half-written file is removed on the way out:
    what work() returns, or the exit code of a failure or a stop, said (stopped: what a stop says)."""
    previous = {sign: signal.signal(sign, _stop) for sign in STOPS}
    try:
        return work()
    except container.Unavailable as exc:
        print(f"Could not discover the tools: {exc}.", file=sys.stderr)
        return 2
    except fetch.Failed as exc:
        print(f"Could not fetch the package: {exc}.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(stopped, file=sys.stderr)
        return 130
    except _Stopped as stop:
        try:  # Straight to the terminal: on a closed one nothing may wait in a buffer, or Python ends with 120.
            os.write(2, (stopped + "\n").encode("utf-8", "backslashreplace"))
        except OSError:
            pass
        return 128 + stop.args[0]
    finally:
        for sign, handler in previous.items():
            signal.signal(sign, handler)


def server_command(entry):
    """The command that starts the server of a config entry, also from behind jithox guard; else None and why."""
    if not isinstance(entry, dict) or not isinstance(entry.get("command"), str) or not entry["command"]:
        return None, "it is not started with a command on this machine"
    args = entry.get("args", [])
    if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
        return None, "its args are not a list of strings"
    argv = [entry["command"], *args]
    tail = program(argv)
    if tail is None:
        return argv, None
    if tail == UNCLEAR:
        return None, "scan cannot read the jithox guard command in front of it"
    try:
        guard = guard_args(guard_parser("jithox guard", _Strict), list(tail))
    except _Refused:
        return None, "scan cannot read the jithox guard command in front of it"
    if guard.transport != "stdio":
        return None, "jithox guard in front of it does not start it on this machine"
    return list(guard.command), None


class _Unusable(Exception):
    """A folder scan cannot use; the text says why, whole."""


def _valid(choices):
    """Whether choices is a choices.json as scan writes it. While scan writes the files of a folder, choices.json also
    names each file as it was (before), so that a write that fails or stops leaves a folder the next command can use."""
    def digest(value):
        return isinstance(value, str) and DIGEST.fullmatch(value) is not None

    def files(value, needed=()):
        return isinstance(value, dict) and set(value) == set(MADE) and \
            all(digest(value[name]) or value[name] is None and name not in needed for name in MADE)
    return isinstance(choices, dict) and set(choices) - {"before"} == FIELDS and \
        isinstance(choices["server"], str) and isinstance(choices["folders"], list) and \
        all(isinstance(each, str) for each in choices["folders"]) and isinstance(choices["allow"], dict) and \
        all(map(digest, choices["allow"].values())) and isinstance(choices["close"], list) and \
        all(isinstance(each, str) for each in choices["close"]) and not set(choices["allow"]) & set(choices["close"]) \
        and files(choices["written"], ("tools.json", "policy.json")) and files(choices.get("before", dict.fromkeys(MADE)))


def _mine(path):
    """Whether path is a regular file its owner may write, as scan leaves the files it writes: a link, a folder or a
    file a person locked is not, also not by the Locked box of the Finder or by an access list."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and bool(info.st_mode & stat.S_IWUSR) and os.access(path, os.W_OK)


def _on_disk(path, accepted):
    """The digest of the file at path when it is a file scan wrote there (one of the digests accepted) as scan left
    it; None when it is gone; False when a person changed it, locked it or put it there."""
    if not os.path.lexists(path):
        return None
    if not _mine(path):
        return False
    try:
        found = hashlib.sha256(read_bytes(path, path.name, LIMIT)).hexdigest()
    except InputError:
        return False
    return found if found in accepted else False


def _touched(path):
    """_Unusable for a folder in which path is not as scan left it."""
    if path.name == CHOICES:
        return _Unusable(f"Could not use the folder {path.parent}: its choices.json changed while scan ran; scan again.")
    return _Unusable(f"Could not use the folder {path.parent}: {path} is not the file scan wrote there, and scan never "
                     "overwrites a file a person changed, locked or put there; move it away, or scan into a new folder.")


def _choices(out):
    """(choices, seen): the choices of the scan in out, with written as the files are now (None for one that is gone),
    and the digest of choices.json as it was read; when choices.json is as scan writes it and every file scan wrote
    there is as scan left it, or gone. Else _Unusable says why."""
    path = out / CHOICES
    if not os.path.lexists(path):
        if any(os.path.lexists(out / each) for each in MADE):
            raise _Unusable(f"Could not use the folder {out}: it holds tools.json, policy.json or checks.json but no "
                            "choices.json, so scan cannot tell its own files from those of a person; scan into a new "
                            "folder.")
        raise _Unusable(f"Could not use the folder {out}: it holds no scan (no choices.json); scan the server into it "
                        "first.")
    try:
        raw = read_bytes(path, CHOICES, LIMIT) if _mine(path) else b""
        choices = loads(raw, CHOICES)
    except InputError:
        raw, choices = b"", None
    if not _valid(choices):
        raise _Unusable(f"Could not use the folder {out}: its choices.json is not as scan writes it; scan into a new "
                        "folder.")
    before = choices.pop("before", dict.fromkeys(MADE))
    for name in MADE:
        choices["written"][name] = _on_disk(out / name, {choices["written"][name], before[name]} - {None})
        if choices["written"][name] is False:
            raise _touched(out / name)
    return choices, hashlib.sha256(raw).hexdigest()


def _earlier(out, name):
    """(choices, seen) of the scan of the server name in out, as _choices() gives them, or none (and None) for a folder
    that holds no scan and none of its files; else _Unusable says why."""
    if os.path.lexists(out / CHOICES):
        choices, seen = _choices(out)
        if choices["server"] != name:
            raise _Unusable(f"Could not use the folder {out}: it holds the scan of the server "
                            f"{shown(choices['server'])}; choose a new folder.")
        return choices, seen
    if any(os.path.lexists(out / each) for each in MADE):
        raise _Unusable("The folder already holds tools.json, policy.json or checks.json. Choose a new folder.")
    return {"allow": {}, "close": [], "folders": [], "server": name, "written": dict.fromkeys(MADE)}, None


def _write(out, kept, earlier, texts, listing, seen):
    """Write the files of a scan folder so that a failure or a stop at any point leaves a folder the next command can
    finish: first choices.json (seen: its digest as scan read it, or None for a new one), which also names every file as
    it was (earlier), then the files, then choices.json on its own. A file a person changed, locked or put there
    meanwhile is never overwritten. The exit code: 0, or 1 when a write failed or a file changed, said."""
    choices_file, what = out / CHOICES, "the choices"
    first = _json(dict(kept, before=earlier))
    try:
        _put(choices_file, first, seen)
        if listing:
            what = "the tool definitions"
            _put(out / "tools.json", listing[3], earlier["tools.json"])
            _told(*listing[:3])
            print(f"Tool definitions written to {out / 'tools.json'}")
        what = "the policy"
        _put(out / "policy.json", texts["policy.json"], earlier["policy.json"])
        what = "the practice sets"
        if texts["checks.json"] is not None:
            _put(out / "checks.json", texts["checks.json"], earlier["checks.json"])
        elif earlier["checks.json"] is not None:
            _remove(out / "checks.json", earlier["checks.json"])  # The practice sets of the earlier scan.
        what = "the choices"
        _replace(choices_file, _json(kept), _digest(first))
    except _Unusable as exc:
        print(exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Could not write {what} ({type(exc).__name__}) in {out}. Check the folder, and run the same command "
              "again to finish.", file=sys.stderr)
        return 1
    return 0


def _settle(out, choices, seen, definitions, folders, listing=None):
    """Write the policy, the practice sets and the choices of one server into out (seen: the digest of choices.json as
    scan read it), with a new tools.json when listing holds one (from _listed()), say what was written, and check the
    policy as verify policy --tools does. The exit code: that of verify policy, 0 when no tool is open, or that of a
    failed or stopped write."""
    tools_file, policy_file, checks_file = (out / name for name in MADE)
    policy, reasons = scan_policy.build(choices["server"], definitions, folders, choices)
    checks, left = practice.practice_sets(definitions, folders, choices)  # From the definitions, never from the policy.
    texts = {"policy.json": json.dumps(policy, indent=2) + "\n",
             "checks.json": practice.text(checks) if checks["controls"] else None}
    written = dict(choices["written"], **{name: text and _digest(text) for name, text in texts.items()})
    if listing:
        written["tools.json"] = _digest(listing[3])
    code = _stoppable(lambda: _write(out, dict(choices, folders=list(folders), written=written), choices["written"],
                                     texts, listing, seen),
                      f"Stopped while writing {out}; run the same command again to finish.")
    if code:
        return code
    specs = policy["tools"].values()
    closed = sum(spec.get("enabled") is False for spec in specs)
    held = sum(spec.get("require_approval") is True and spec.get("enabled") is not False for spec in specs)
    print(f"Policy written to {policy_file}: {len(policy['tools']) - closed - held} open, {held} held for approval, "
          f"{closed} closed; paths only inside the {len(folders)} folder{'' if len(folders) == 1 else 's'} of the "
          "server command.")
    for tool, reason in reasons.items():
        print(f"Closed {tool}: {reason}.")
    print(f"Open or close a tool with: jithox scan --out {shlex.quote(os.path.abspath(out))} --allow TOOL, or --close "
          "TOOL.")
    if not checks["controls"]:
        print("No tool is open, so there is no normal call to check; checks.json is not written.")
        return 0
    print(f"Practice sets written to {checks_file}: {len(checks['attacks'])} attacks, {len(checks['controls'])} "
          "controls.")
    if left:
        print(f"Left out {left} cases: verify policy reads at most {verify_policy.CASES} cases per set and "
              f"{verify_policy.LIMIT // 2 ** 20} MiB per file; every tool keeps its first attacks.")
    report = io.StringIO()
    with redirect_stdout(report):
        code = verify_policy.main([os.path.abspath(policy_file), "--checks", os.path.abspath(checks_file), "--tools",
                                   os.path.abspath(tools_file)])  # Absolute: a folder may start with -.
    print("\n".join(line for line in report.getvalue().splitlines() if not line.startswith("PASS ")))
    return code


def choose(out, allow, close):
    """Open (allow) or close tools of the scan in out, and make its policy, practice sets and check anew from its
    tools.json: nothing is discovered again."""
    try:
        choices, seen = _choices(out)
        if not os.path.lexists(out / "tools.json"):
            raise _Unusable(f"Could not use the folder {out}: its tools.json is gone; scan the server into it again.")
        try:
            folders = scan_policy.folders(choices["folders"])  # Checked again: a folder may have changed since.
        except scan_policy.Refused as exc:
            raise _Unusable(f"Could not use the folder {out}: {exc}.") from None
        try:
            definitions = read_tools(out / "tools.json", LIMIT)  # As much as scan wrote; verify says what it reads.
        except InputError:
            definitions = None
        names = [item.get("name") for item in definitions or () if isinstance(item, dict)]
        if definitions is None or folders != choices["folders"] or len(names) != len(definitions) or \
                not all(isinstance(each, str) and _IDENT.fullmatch(each) for each in names) or \
                len(set(names)) != len(names):
            raise _Unusable(f"Could not use the folder {out}: its choices.json or its tools.json is not as scan "
                            "writes it; scan into a new folder.")
    except _Unusable as exc:
        print(exc, file=sys.stderr)
        return 1
    found = dict(zip(names, definitions))
    for verb, wanted in (("allow", allow), ("close", close)):
        for name in wanted:
            if name not in found:
                print(f"Could not {verb} {shown(name)}: the server has no tool of that name.", file=sys.stderr)
                return 2
    for name in allow:
        why = scan_policy.blocked(found[name], folders)
        if why:
            print(f"Could not allow {name}: {why}.", file=sys.stderr)
            return 2
    allowed = {name: digest for name, digest in choices["allow"].items() if name not in close}
    allowed.update((name, audit.digest(found[name])) for name in allow)
    return _settle(out, dict(choices, allow=allowed, close=sorted(set(choices["close"]) - set(allow) | set(close))),
                   seen, definitions, folders)


def _spelled(path):
    """Whether every part of path, from the working folder down, is a folder of exactly that name, and no link: as git
    keeps it, also on a disk that ignores case."""
    here = Path(".")
    for part in path.parts:
        try:
            if part not in os.listdir(here) or not stat.S_ISDIR(os.lstat(here / part).st_mode):
                return False
        except OSError:
            return False
        here = here / part
    return True


def workflow(out):
    """Write .github/workflows/jithox-policy-FOLDER.yml (FOLDER with - for /), the workflow that checks the policy in
    out in every pull request (WORKFLOW). A file that is there is never replaced, and nothing is written through a
    link."""
    if not out.parts or ".." in out.parts or not all(PART.match(part) for part in out.parts):
        print("Could not write the workflow: --out must be the folder of a scan, relative to the root of the "
              "repository, with only letters, digits, '.', '_', '-' and '/' in its path.", file=sys.stderr)
        return 2
    if not os.path.lexists(".git"):  # A folder, or a file in a worktree or a submodule.
        print("Could not write the workflow: run it from the root of the repository, the folder that holds .git.",
              file=sys.stderr)
        return 2
    folder = "/".join(out.parts)
    if not _spelled(out):
        print(f"Could not use the folder {folder}: there is no folder of exactly that name in this repository, or a "
              "link is on its way; the workflow reads the folder as git keeps it.", file=sys.stderr)
        return 1
    for name in MADE:  # A policy a person changed is checked as well: only links and other files are refused.
        try:
            regular = stat.S_ISREG(os.lstat(out / name).st_mode)
        except OSError:
            regular = False
        if not regular:
            print(f"Could not use the folder {folder}: it holds no {name} as a file of its own, so the workflow would "
                  "have nothing to check with; scan the server into it again.", file=sys.stderr)
            return 1
    path = Path(".github/workflows") / f"jithox-policy-{folder.replace('/', '-')}.yml"
    for place in (path.parent.parent, path.parent):
        if os.path.lexists(place) and not _spelled(place):
            print(f"Could not write the workflow: {place} is a link, a file, or a folder spelled otherwise; git keeps "
                  "only a workflow in the folder .github/workflows of the repository itself.", file=sys.stderr)
            return 1
    text = WORKFLOW.replace("{folder}", folder)
    there = (f"Could not write the workflow: {path} is there and is not the workflow scan writes for {folder}; move it "
             "away first.")
    if os.path.lexists(path):
        try:
            same = stat.S_ISREG(os.lstat(path).st_mode) and read_bytes(path, "workflow", LIMIT) == text.encode("utf-8")
        except (OSError, InputError):
            same = False
        print(f"Unchanged: {path} is already the workflow for {folder}." if same else there,
              file=sys.stdout if same else sys.stderr)
        return 0 if same else 1
    made = []

    def write():  # The folders made for the workflow go again when it is not written.
        try:
            for place in (path.parent.parent, path.parent):
                if not os.path.lexists(place):
                    os.mkdir(place)
                    made.append(place)
            _write_new(path, text)
        except BaseException:
            for place in reversed(made):
                try:
                    os.rmdir(place)
                except OSError:
                    pass
            raise
        return 0
    try:
        code = _stoppable(write, "Stopped while writing the workflow; nothing was written.")
    except OSError as exc:
        print(there if os.path.lexists(path) else
              f"Could not write the workflow: {path} ({exc.strerror or type(exc).__name__}).", file=sys.stderr)
        return 1
    if code:
        return code
    print(f"Wrote {path}: in every pull request, the policy of {folder} is checked with the sets and tool definitions "
          "of the base commit, and against its policy (verify policy --base).")
    print("Set the repository variable JITHOX_PACKAGE to what pip installs jithox from and its sha256, such as the "
          "path of a jithox wheel in this repository and --hash=sha256:<the sha256 of that file>.")
    return 0


def build(config, name, out, image):
    """Discover the tools of one server of a config, and write its tools.json and a policy built for it into out: a
    new folder, or that of an earlier scan of the same server, whose choices are kept."""
    try:
        servers, listed = servers_of(config)
    except InputError as exc:
        print(f"Could not scan the config: {exc}.", file=sys.stderr)
        return 2
    if name not in servers:
        print(f"The config has no server {shown(name)}" + (" at its top level; scan reads only the top-level "
                                                           "mcpServers, not those of a project section."
                                                           if listed else "."), file=sys.stderr)
        return 2
    command, why = server_command(servers[name])
    try:
        if command is None:
            raise container.Unavailable(why)
        command = scan_policy.expand_home(command, Path.home())  # The container gets the folder itself, as for /x.
        folders = scan_policy.folders(fetch.parse(command).args)
    except (container.Unavailable, scan_policy.Refused) as exc:
        print(f"Could not build a policy for {shown(name)}: {exc}.", file=sys.stderr)
        return 2
    try:
        choices, seen = _earlier(out, name)
    except _Unusable as exc:
        print(exc, file=sys.stderr)
        return 1
    nearest = out
    while not os.path.lexists(nearest) and nearest.parent != nearest:
        nearest = nearest.parent
    if not nearest.is_dir() or not os.access(nearest, os.W_OK | os.X_OK):  # Known before minutes of fetching.
        print(f"Could not build a policy for {shown(name)}: --out {out} is no folder that can be written.",
              file=sys.stderr)
        return 2

    def package():
        definitions, server, fetched, listed = fetch.list_tools(command, image)
        return definitions, server, (fetched, listed)
    listing = _stoppable(lambda: _listed(package, "package"))
    if isinstance(listing, int):
        return listing
    try:  # Again, right before anything is written: a person may have changed the folder in the meantime.
        if _earlier(out, name) != (choices, seen):
            raise _touched(out / CHOICES)
    except _Unusable as exc:
        print(exc, file=sys.stderr)
        return 1
    listed = {item["name"] for item in listing[0]}  # An allow lasts as long as the server lists its tool.
    choices = dict(choices, allow={tool: digest for tool, digest in choices["allow"].items() if tool in listed})
    return _settle(out, choices, seen, listing[0], folders, listing)


def main(argv, prog="jithox scan"):
    # The docstring is None under python -OO, which drops every docstring.
    parser = argparse.ArgumentParser(prog=prog, description=__doc__ and __doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--config", type=Path,
                      help="An MCP client config: .mcp.json, ~/.claude.json, Cursor's mcp.json, Claude Desktop's, "
                      "or Hermes' ~/.hermes/config.yaml")
    mode.add_argument("--discover", type=Path, metavar="FOLDER",
                      help="List the tools of the server in FOLDER in an isolated container (Docker: a copy of the "
                      "folder, no network, not as root), never on this machine. Needs --image, --output and the "
                      "server command after --")
    mode.add_argument("--discover-package", action="store_true",
                      help="Fetch the npx or uvx package of the server command after -- in a container that only "
                      "reaches its registry (no code of the package runs), then list its tools in a container without "
                      "a network. Needs --output; the image is node:24-bookworm-slim for npx and python:3.12-slim for "
                      "uvx unless --image says otherwise")
    parser.add_argument("--server", metavar="NAME",
                        help="With --config and --out: discover the tools of this npx or uvx server of the config in "
                        "containers, as --discover-package does, and build a policy for it")
    parser.add_argument("--out", type=Path, metavar="FOLDER",
                        help="With --server: the folder for tools.json, policy.json and checks.json, and choices.json "
                        "with the choices of --allow and --close; a new folder, or that of an earlier scan of the "
                        "same server, whose choices it keeps. With --allow, --close or --workflow alone: the folder of "
                        "a scan")
    parser.add_argument("--allow", action="append", metavar="TOOL",
                        help="Open this tool of the scan in --out, without approval, for its definition as it is now; "
                        "a new scan closes it while its definition differs from that one (repeatable)")
    parser.add_argument("--close", action="append", metavar="TOOL",
                        help="Close this tool of the scan in --out (repeatable)")
    parser.add_argument("--workflow", action="store_true",
                        help="With --out alone, from the root of a git repository: write "
                        ".github/workflows/jithox-policy-FOLDER.yml (FOLDER with - for /), a GitHub workflow that "
                        "checks the policy of the scan in FOLDER in every pull request with the sets, the tool "
                        "definitions and the policy of its base commit")
    parser.add_argument("--image", help="A container image that is already on this machine; it is never pulled")
    parser.add_argument("--output", type=Path, help='The new file for the tool definitions, as {"tools": [...]}')
    parser.add_argument("command", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if args.workflow:
        if args.out is None or args.allow or args.close or args.config is not None or args.discover is not None or \
                args.discover_package or args.server is not None or args.image is not None or \
                args.output is not None or command:
            parser.error("--workflow goes with --out alone, the folder of a scan")
        return workflow(args.out)
    if args.allow or args.close:
        if args.out is None or args.config is not None or args.discover is not None or args.discover_package or \
                args.server is not None or args.image is not None or args.output is not None or command:
            parser.error("--allow and --close go with --out alone, the folder of a scan")
        if set(args.allow or ()) & set(args.close or ()):
            parser.error("a tool cannot be both allowed and closed")
        return choose(args.out, args.allow or [], args.close or [])
    if args.out is not None and args.server is None:
        parser.error("--out goes with --config and --server, or with --allow, --close or --workflow")
    if args.server is not None:
        if args.config is None or args.out is None or args.output is not None or command:
            parser.error("--server and --out go together, with --config and without --output or a command")
        return build(args.config, args.server, args.out, args.image)
    if args.discover is not None:
        if not args.image or args.output is None or not command:
            parser.error("--discover needs --image, --output and the server command after --")
        return discover(args.output, lambda: (container.list_tools(args.discover, args.image, command), None, None))
    if args.discover_package:
        if args.output is None or not command:
            parser.error("--discover-package needs --output and the server command after --")

        def package():
            definitions, server, fetched, listed = fetch.list_tools(command, args.image)
            return definitions, server, (fetched, listed)
        return discover(args.output, package, "package")
    if args.config is None:
        parser.error("one of the arguments --config --discover --discover-package is required, or --out with --allow, "
                     "--close or --workflow")
    if args.image is not None or args.output is not None or command:
        parser.error("--image, --output and a server command go with --discover or --discover-package")
    try:
        lines = report(*servers_of(args.config))
    except InputError as exc:
        print(f"Could not scan the config: {exc}.", file=sys.stderr)
        return 2
    print("\n".join(lines))
    return 0
