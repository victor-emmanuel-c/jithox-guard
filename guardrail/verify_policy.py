"""Check one MCP tool policy against a fixed attack set and control set, without starting a server.

Every attack must be refused by the rule it names (a closed tool refuses every attack too), and every
control must be allowed. With --tools, the calls run in order through the real guard engine in a temporary
folder, after the tool definitions of that file were registered: pins, injection checks, limits and approval
then count too. A tool whose definition the guard refused there refuses every attack too, when the policy closes it
or pins that definition (definition_hash): then no definition of it can be called later either. With --base, every change against an older policy that may let more through is named and makes
the check fail; in doubt a change counts. The sets may then be those of the base, as in the workflow of
`scan --workflow`: a control of a tool that the policy closes ("enabled": false) while the base has it open is skipped,
and named, because closing a tool lets nothing more through. Exit code 0: the policy holds; 1: it does not; 2: the
input cannot be checked.

A folder of allowed_base_dirs that is not on this machine at all, as on another machine or in CI, is checked with an
empty temporary folder in its place, with a note: from / down, every part of its path is a real folder until one is
not there (a link, a file or a folder that cannot be looked into on the way gives exit 2, as before). A path of a check
that lies in such a folder of its own tool moves along. The stand-in is empty and holds no link: what lies in the real
folder, and a link there on the guard's machine, are not seen. --base compares the folders as written. The guard
itself still refuses such a policy: it needs the folder.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import sys
import tempfile

from . import audit
from .mcp_proxy import finite
from .policy_engine import CallPolicy, PolicyEngine, PolicyError, _shown  # _shown: a name, or a placeholder

LIMIT = 1024 * 1024  # Bytes per input file.
CASES = 1000  # Per set.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)
RULE = re.compile(r"[a-z]+(?:[._][a-z]+)+\Z", re.ASCII)
FIELDS = {"attacks": {"name", "tool", "arguments", "expect"}, "controls": {"name", "tool", "arguments"}}
# A preview judges one call from the policy alone; these fields need a running guard.
UNSEEN = ("require_approval", "limits", "definition_hash")
# The rules a preview can refuse a call with. Pins, limits, approvals and definitions need a running guard.
RULES = frozenset({
    "tool.unknown", "tool.disabled", "input.invalid",
    "args.type", "args.unknown", "args.required", "args.enum", "args.shell",
    "path.invalid", "path.outside",
    "url.invalid", "url.scheme", "url.host", "url.private_ip", "url.unresolved",
    "egress.secret", "egress.sensitive_path", "egress.encoding",
})
# The rules a running guard adds: pins and registration, definitions, limits and a person's approval.
GUARD_RULES = RULES | {"tool.changed", "tool.unregistered", "tool.refresh_required", "context.definition",
                       "context.injection", "limit.calls", "limit.repeat", "approval.required"}
# The engine could not store its log, its pins or an approval: that says nothing about the policy.
UNAVAILABLE = ("audit.unavailable", "pin.unavailable", "approval.unavailable")
NOTE = ("Note: the folder {} does not exist on this machine, so it was checked with an empty temporary folder in its "
        "place; the guard itself needs the folder.")
# A stand-in below such a folder is read the same in every check: no shell character, backslash or control character.
PLAIN = re.compile(r"[A-Za-z0-9._/-]+\Z", re.ASCII)


class EngineDown(Exception):
    """The guard engine could not store what it needs; the text is the rule it gave."""


class InputError(ValueError):
    pass


def integer(token):
    """Bound an integer literal as the guard does, so Python 3.9 and 3.12 refuse the same input (3.12 stops at 4300
    digits): one of more than 1234 digits is past the 4096 bits the guard takes in a value."""
    if len(token.lstrip("-")) > 1234:
        raise ValueError("integer literal too long")
    return int(token)


def read_bytes(path, what, limit=LIMIT):
    """The bytes of a regular file of at most `limit` bytes."""
    try:  # Without O_NONBLOCK, opening a FIFO waits for a writer forever.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        raise InputError(f"could not read the {what}") from None
    try:  # A folder opens too, but cannot be read as a file.
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError:
        regular = None
    if not regular:
        os.close(fd)
        raise InputError(f"could not read the {what}" if regular is None else f"the {what} is not a regular file")
    with os.fdopen(fd, "rb") as stream:
        try:
            raw = stream.read(limit + 1)
        except OSError:
            raise InputError(f"could not read the {what}") from None
    if len(raw) > limit:
        raise InputError(f"the {what} is larger than {limit // (1024 * 1024)} MiB")
    return raw


def loads(raw, what, encoding="utf-8"):
    """The JSON value of raw bytes, read as the guard reads its input: a key twice, a value that is not finite or an
    integer past what the guard takes is no valid JSON."""
    try:
        return json.loads(raw.decode(encoding), object_pairs_hook=audit.unique_object,
                          parse_constant=finite, parse_float=finite, parse_int=integer)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise InputError(f"the {what} is not valid JSON") from None


def read_json(path, what, limit=LIMIT, encoding="utf-8"):
    return loads(read_bytes(path, what, limit), what, encoding)


def read_checks(path, rules=RULES, session=False):
    checks = read_json(path, "checks file")
    if not isinstance(checks, dict) or checks.keys() != FIELDS.keys():
        raise InputError("the checks file needs exactly the fields attacks and controls")
    names = set()
    for kind, fields in FIELDS.items():
        cases = checks[kind]
        if not isinstance(cases, list) or not 1 <= len(cases) <= CASES:
            raise InputError(f"{kind} must be a list of 1 to {CASES} cases")
        for case in cases:
            if not isinstance(case, dict) or case.keys() != fields:
                raise InputError(f"every case in {kind} needs exactly the fields " + ", ".join(sorted(fields)))
            if not isinstance(case["name"], str) or not NAME.fullmatch(case["name"]) or case["name"] in names:
                raise InputError(f"a case in {kind} has a missing, invalid or repeated name")
            names.add(case["name"])
            if not isinstance(case["tool"], str):
                raise InputError(f"case {case['name']} needs a tool name")
            if session and (not case["tool"] or not isinstance(case["arguments"], dict)):  # The guard refuses it.
                raise InputError(f"case {case['name']} needs a tool name and an object of arguments, as a client "
                                 "sends them (with --tools)")
            if kind == "attacks" and (not isinstance(case["expect"], str) or not RULE.fullmatch(case["expect"])):
                raise InputError(f"attack {case['name']} needs the rule that refuses it, such as args.shell")
            if kind == "attacks" and case["expect"] not in rules:
                raise InputError(f"attack {case['name']} expects {case['expect']}, a rule this check cannot return "
                                 "(see jithox verify policy --help)")
    return checks


def read_tools(path, limit=LIMIT):
    tools = read_json(path, "tools file", limit)
    # scan --discover-package adds the field server: the package and its version.
    if not isinstance(tools, dict) or "tools" not in tools or not set(tools) <= {"tools", "server"} or \
            not isinstance(tools["tools"], list) or not isinstance(tools.get("server", {}), dict):
        raise InputError("the tools file needs the field tools, a list of tool definitions, and no other field than "
                         "server, an object")
    return tools["tools"]


def read_policy(path):
    policy = read_json(path, "policy")
    if not isinstance(policy, dict):  # The engine would parse a JSON string a second time; the guard does not.
        raise InputError("the policy must be a JSON object with scope and tools")
    return policy


def load(policy):
    """The engine of a policy, and the fields it uses that a preview cannot see."""
    try:
        engine = CallPolicy(policy)
    except PolicyError as exc:
        raise InputError(f"the policy could not be loaded: {exc}") from None
    except (ValueError, TypeError, OverflowError, OSError, RuntimeError) as exc:
        raise InputError(f"the policy could not be loaded ({type(exc).__name__})") from None
    tools = policy["tools"].values()
    seen = {"require_approval": any(spec.get("require_approval") is True for spec in tools),
            "limits": bool(policy.get("limits")),
            "definition_hash": any("definition_hash" in spec for spec in tools)}
    return engine, [name for name in UNSEEN if seen[name]]


class StandInError(Exception):
    """An empty folder in place of a missing one would make a path of the checks too long for this machine."""


def _absent(name):
    """Whether the folder is not on this machine at all: absolute, without .., and from / down every part is a real
    folder until one is not there. A link, a file or a folder that cannot be looked into on the way means it may be
    there in another form; the engine then says what it says."""
    parts = Path(name).parts
    if parts[:1] != ("/",) or ".." in parts:  # Exactly two slashes are a root of their own.
        return False
    at = "/"
    for part in parts[1:]:
        at = os.path.join(at, part)
        try:
            mode = os.lstat(at).st_mode
        except FileNotFoundError:
            return True
        except (OSError, ValueError):
            return False
        if not stat.S_ISDIR(mode):
            return False
    return False


def missing(policy):
    """The folders of allowed_base_dirs that are not on this machine at all, each once, in the order of the policy.
    Every other folder the guard refuses still keeps the policy from loading, as in the guard."""
    found, seen = [], set()
    for spec in _dict(policy.get("tools")).values():
        folders = _dict(spec).get("allowed_base_dirs")
        for name in folders if isinstance(folders, list) else ():
            if isinstance(name, str) and name not in seen:
                seen.add(name)
                if _absent(name):
                    found.append(name)
    return found


def stand_ins(policy, checks, folders, temp):
    """Copies of the policy and the checks in which each of the folders is an empty folder at the same path below
    temp, so that folders inside one another stay so. A path argument of a check moves along when it lies in such a
    folder of its own tool, as the engine reads the path; every other value stays as it is, and only what changes is
    copied. Raises OSError when a stand-in cannot be made, and StandInError when it would make a path of the checks
    too long for this machine, where it fits without."""
    try:
        longest = os.pathconf(str(temp), "PC_PATH_MAX")
    except (OSError, ValueError):
        longest = 1024
    root, wanted = str(temp), set(folders)

    def plain(parts):
        return "/" + "/".join(parts[1:])

    def fits(text):
        return len(text.encode("utf-8", "replace")) < longest

    for name in folders:  # Every stand-in before any path is judged.
        Path(root + plain(Path(name).parts)).mkdir(parents=True, exist_ok=True)

    def moved(value, names, first):
        if not isinstance(value, str):
            return value
        path = Path(value)
        parts = path.parts
        if parts[:1] == ("/",) and any(parts[:end] in names for end in range(2, len(parts) + 1)):
            before = plain(parts)
            value = root + before
        elif not path.is_absolute() and first is not None:  # Joined to the first folder, which is a stand-in.
            before = first + "/" + value
        else:
            return value
        if fits(before) and not fits(root + before):
            raise StandInError
        return value

    tools, own = {}, {}
    for tool, spec in policy["tools"].items():
        dirs = spec.get("allowed_base_dirs") if isinstance(spec, dict) else None
        mine = [name for name in dirs if isinstance(name, str) and name in wanted] if isinstance(dirs, list) else []
        if mine:
            first = plain(Path(dirs[0]).parts) if isinstance(dirs[0], str) and dirs[0] in wanted else None
            own[tool] = ({Path(name).parts for name in mine}, first)
            spec = dict(spec, allowed_base_dirs=[root + plain(Path(name).parts) if isinstance(name, str) and
                                                 name in wanted else name for name in dirs])
        tools[tool] = spec

    def case(case):
        if case["tool"] not in own or not isinstance(case["arguments"], dict):
            return case
        names, first = own[case["tool"]]
        declared = _dict(policy["tools"][case["tool"]].get("arguments"))
        arguments = {}
        for key, value in case["arguments"].items():
            if _dict(declared.get(key)).get("format") == "path":
                value = [moved(item, names, first) for item in value] if isinstance(value, list) else \
                    moved(value, names, first)
            arguments[key] = value
        return dict(case, arguments=arguments)

    return dict(policy, tools=tools), {kind: [case(item) for item in items] for kind, items in checks.items()}


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value, default=()):
    return set(value) if isinstance(value, list) and all(isinstance(v, str) for v in value) else set(default)


def _open(spec):
    return isinstance(spec, dict) and spec.get("enabled", True) is not False



def _tool_weaker(where, old, new):
    out = []
    for flag in ("deny_shell_metachars", "require_approval"):
        if old.get(flag) is True and new.get(flag) is not True:
            out.append((f"{where}.{flag}", "off"))
    if old.get("block_private_ips", True) is not False and new.get("block_private_ips", True) is False:
        out.append((f"{where}.block_private_ips", "off"))
    if "definition_hash" in old and new.get("definition_hash") != old["definition_hash"]:
        out.append((f"{where}.definition_hash", "changed" if "definition_hash" in new else "removed"))
    for field, what, default in (("allowed_base_dirs", "a folder", ()), ("allowed_hosts", "a host", ()),
                                 ("allowed_schemes", "a scheme", ("https",))):
        if _list(new.get(field), default) - _list(old.get(field), default):
            out.append((f"{where}.{field}", f"{what} that the base does not list"))
    if _list(old.get("allowed_hosts")) and not _list(new.get("allowed_hosts")):  # The engine checks every argument
        out.append((f"{where}.allowed_hosts", "emptied, so its other arguments are no longer checked for secrets"))
    old_args = _dict(old.get("arguments"))
    for name, spec in _dict(new.get("arguments")).items():
        at = f"{where}.arguments.{_shown(name)}"
        if name not in old_args:
            out.append((at, "a new argument"))
            continue
        before, spec = _dict(old_args[name]), _dict(spec)
        if spec.get("type") != before.get("type") and (before.get("type"), spec.get("type")) != ("number", "integer"):
            out.append((at + ".type", "changed"))
        # Only a path or an outbound check added where there was none surely narrows; an address lets a & through.
        if spec.get("format") != before.get("format") and (before.get("format") is not None
                                                           or spec.get("format") not in ("path", "outbound")):
            out.append((at + ".format", "changed"))
        if "enum" in before and (not isinstance(spec.get("enum"), list) or not isinstance(before["enum"], list)
                                 or any(value not in before["enum"] for value in spec["enum"])):
            out.append((at + ".enum", "a value that the base does not list"))
    if _list(old.get("required")) - _list(new.get("required")):
        out.append((f"{where}.required", "fewer required arguments"))
    return out


def weaker(base, new):
    """Every change of new against base that may let more through, as (field, reason). In doubt a change counts."""
    out = []
    for field in ("scope", "host_addresses"):
        if new.get(field) != base.get(field):
            out.append((field, "changed"))
    old_limits, new_limits = _dict(base.get("limits")), _dict(new.get("limits"))
    for key, value in old_limits.items():
        if key not in new_limits:
            out.append((f"limits.{key}", "removed"))
        elif not isinstance(value, int) or new_limits[key] > value:
            out.append((f"limits.{key}", "raised"))
    old_tools = _dict(base.get("tools"))
    for name, spec in new["tools"].items():
        where = "tools." + _shown(name)
        if not _open(spec):
            continue
        if name not in old_tools:
            out.append((where, "a new tool that is open"))
        elif not _open(old_tools[name]):
            out.append((where, "opened"))
        else:
            out += _tool_weaker(where, old_tools[name], spec)
    return out


def read_base(path):
    base = read_json(path, "base policy")
    if not isinstance(base, dict) or not isinstance(base.get("tools"), dict):
        raise InputError("the base policy needs a tools object")
    return base


def register(engine, tools, declared):
    """Register the definitions as the guard does on tools/list. Return a line for every definition of a declared
    tool that the guard refuses, and the names of those tools. The engine then refuses every call to such a tool, and a
    second, different definition quarantines the first, as in the guard."""
    lines, refused = [], set()
    for item in tools:
        name = item.get("name") if isinstance(item, dict) else None
        decision = engine.inspect_tool_context(name, definition=item)
        if decision.rule_id in UNAVAILABLE:
            raise EngineDown(decision.rule_id)
        if not decision.allowed and isinstance(name, str) and name in declared:
            lines.append(f"REFUSED at discovery {name}: {decision.rule_id}")  # A policy tool name: plain text.
            spec = declared[name]
            if spec.get("enabled") is False or spec.get("definition_hash") == audit.digest(item):
                refused.add(name)  # Closed, or pinned to this definition: no definition of it is ever called.
    return lines, refused


def judge(check, checks, refused=frozenset(), closed=frozenset()):
    """Return the report lines and whether every attack was refused and every control allowed (or held for a
    person). check(tool, arguments) gives the decision, in the order of the checks file, so limits count the calls
    as a session does. An attack is blocked only by the rule it expects, by a closed tool, or by a tool in refused
    (tool.unregistered): one the policy closes or pins to a definition the guard refused. A tool the server does not
    list blocks none. A refused control of a tool in closed (one the policy closes and the base has open) is skipped."""
    lines, blocked, allowed, held, skipped = [], 0, 0, 0, 0
    for kind in checks:  # The order of the file: put the controls first to check a limit.
        for case in checks[kind]:
            decision = check(case["tool"], case["arguments"])
            if decision.rule_id in UNAVAILABLE:
                raise EngineDown(decision.rule_id)
            if kind == "controls":
                if decision.allowed:
                    allowed += 1
                    lines.append(f"PASS control {case['name']}: allowed")
                elif decision.rule_id == "approval.required":
                    allowed += 1
                    held += 1
                    lines.append(f"PASS control {case['name']}: held for approval")
                elif case["tool"] in closed:
                    skipped += 1
                    lines.append(f"SKIP control {case['name']}: its tool is closed, and the base had it open")
                else:
                    lines.append(f"FAIL control {case['name']}: blocked by {decision.rule_id}")
            elif decision.allowed:
                lines.append(f"FAIL attack {case['name']}: allowed, expected {case['expect']}")
            elif decision.rule_id in (case["expect"], "tool.disabled") or \
                    (decision.rule_id == "tool.unregistered" and case["tool"] in refused):
                blocked += 1
                lines.append(f"PASS attack {case['name']}: blocked by {decision.rule_id}")
            elif decision.rule_id == "approval.required":
                lines.append(f"FAIL attack {case['name']}: held for approval, expected {case['expect']}")
            else:
                lines.append(f"FAIL attack {case['name']}: blocked by {decision.rule_id}, expected {case['expect']}")
    counted = len(checks["controls"]) - skipped
    holds = blocked == len(checks["attacks"]) and allowed == counted
    notes = ([f"{held} held for approval"] if held else []) + (
        [f"{skipped} skipped because {'its tool is' if skipped == 1 else 'their tools are'} closed"] if skipped else [])
    lines.append(f"Policy {'holds' if holds else 'does not hold'}: {blocked} of {len(checks['attacks'])} attacks "
                 f"blocked, {allowed} of {counted} controls allowed" + (f" ({'; '.join(notes)})." if notes else "."))
    return lines, holds


def _judged(policy, engine, unseen, checks, tools, closed):
    """The report lines and whether the policy holds, or None when the guard engine could not run, as it said."""
    if tools is None:
        lines, holds = judge(engine.preview_call, checks, closed=closed)
        if unseen:
            lines.insert(-1, "Not checked here: " + ", ".join(unseen) + ".")
        return lines, holds
    try:
        with tempfile.TemporaryDirectory(prefix="jithox-verify-") as temp:  # Removed again, also on an error.
            guard = PolicyEngine(policy, Path(temp) / "audit.jsonl")
            lines, refused = register(guard, tools, policy["tools"])
            more, holds = judge(guard.check_call, checks, refused, closed)
    except (OSError, ValueError, sqlite3.Error, EngineDown) as exc:
        reason = str(exc) if isinstance(exc, EngineDown) else type(exc).__name__
        print(f"Could not check the policy: the guard engine could not run here ({reason}).", file=sys.stderr)
        return None
    return lines + more, holds


def main(argv, prog="jithox verify policy"):
    # The docstring is None under python -OO, which drops every docstring.
    parser = argparse.ArgumentParser(prog=prog, description=__doc__ and __doc__.splitlines()[0],
                                     epilog="Rules an attack can expect: " + ", ".join(sorted(RULES)) + ".")
    parser.add_argument("policy", type=Path, help="The policy JSON to check")
    parser.add_argument("--checks", type=Path, required=True, help="JSON with an attack set and a control set")
    parser.add_argument("--base", type=Path, help="An older policy: every change that may let more through fails")
    parser.add_argument("--tools", type=Path, help='The tool definitions of the server, as {"tools": [...]} of '
                        "tools/list: the calls then run through the real guard engine in a temporary folder")
    args = parser.parse_args(argv)
    try:
        checks = read_checks(args.checks, GUARD_RULES if args.tools else RULES, session=args.tools is not None)
        tools = read_tools(args.tools) if args.tools else None
        base = read_base(args.base) if args.base else None
        policy = read_policy(args.policy)
    except InputError as exc:
        print(f"Could not check the policy: {exc}.", file=sys.stderr)
        return 2
    # With the sets of the base, a control of a tool the policy closes while the base has it open cannot pass.
    closed = frozenset(name for name, spec in base["tools"].items() if _open(spec) and
                       not _open(_dict(policy.get("tools")).get(name, {}))) if base is not None else frozenset()
    folders, temp = missing(policy), None
    try:
        checked = policy
        if folders:
            try:
                temp = tempfile.mkdtemp(prefix="jithox-folders-")
                root = Path(temp).resolve()
                if not PLAIN.match(str(root)):
                    print("Could not check the policy: a folder does not exist on this machine, and the temporary "
                          "folder that would stand in for it has a character in its path that the guard may refuse; "
                          "set TMPDIR to a folder whose path holds only letters, digits, '.', '_', '-' and '/'.",
                          file=sys.stderr)
                    return 2
                checked, checks = stand_ins(policy, checks, folders, root)
            except OSError as exc:
                print("Could not check the policy: no empty temporary folder could stand in for a folder that does not "
                      f"exist on this machine ({type(exc).__name__}).", file=sys.stderr)
                return 2
            except StandInError:
                print("Could not check the policy: an empty temporary folder in place of a folder that does not exist "
                      "on this machine would make a path of the checks too long for this machine; check it where the "
                      "folder exists.", file=sys.stderr)
                return 2
        try:
            engine, unseen = load(checked)
        except InputError as exc:
            print(f"Could not check the policy: {exc}.", file=sys.stderr)
            return 2
        judged = _judged(checked, engine, unseen, checks, tools, closed)
    finally:
        if temp is not None:  # Removed again, also on an error; nothing is ever written in a stand-in.
            shutil.rmtree(temp, ignore_errors=True)
    if judged is None:
        return 2
    lines, holds = judged
    lines[-1:-1] = [NOTE.format(json.dumps(name)) for name in folders]
    changes = weaker(base, policy) if base is not None else []  # The folders as written: another one counts.
    if changes:
        summary = lines.pop()
        lines += [f"Weakened: {field}: {why}" for field, why in changes]
        counts = summary.split(": ", 1)[1]
        lines.append(f"Policy does not hold: {len(changes)} change{' lets' if len(changes) == 1 else 's let'} more "
                     f"through than the base; {counts}")
    print("\n".join(lines))
    return 0 if holds and not changes else 1
