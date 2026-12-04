"""Practice sets for one MCP server: attacks and controls made from its tool definitions (tools.json), the folders of
its command and fixed families, never from its policy file. So `verify policy` checks a policy that was changed by hand
against what scan demands of that server.

Which tools stay closed and which wait for a person follow the rules scan builds its policy with
(guardrail/scan_policy.py), applied to the definitions and to the choices of a person (scan --allow and --close). The
families:
- Every closed tool gets an attack that must be refused because the tool is closed.
- Every open tool that is not read-only, and that no person opened with scan --allow, gets an attack with plain values
  that must wait for a person.
- In every open tool:
  - a path outside the folders is refused: /etc/passwd as written and as it resolves, a file beside each folder and one
    in the home folder, each only where the guard keeps it outside; so are a path with .. and ; or | in a path;
  - text with shell syntax or a key is refused;
  - a choice outside its choices is refused;
  - an unknown argument is refused.
- An unknown tool is refused.
- Every open tool gets one control with plain values: a file in the folder, text with & and a line break, the first
  choice, 1 and true. A credential never gets a value, because the guard refuses every call that passes one on.
The sets hold at most what verify policy reads, CASES cases per set and LIMIT bytes per file; past that the last attacks
of every tool are left out first.
"""
import json
import os
from pathlib import Path
import re

from . import scan_policy
from .policy_engine import _SECRET_KEY, _TYPES, _Denial, _path
from .verify_policy import CASES, LIMIT, NAME

SHELL = (("semicolon", "notes; reboot"), ("pipe", "notes | sh"), ("subshell", "$(id)"), ("backtick", "`id`"),
         ("and-chain", "notes && reboot"), ("or-chain", "notes || reboot"), ("expansion", "${HOME}"),
         ("redirect", "notes > /etc/hosts"))
SECRET = "AKIAIOSFODNN7EXAMPLE"  # The example key of AWS's own documentation.
TEXT = "Tom & Jerry\nSecond line"
FILE, OUTSIDE, UP, PLACED = "notes.txt", "/etc/passwd", "../outside.txt", "jithox-outside.txt"
DATA = "/System/Volumes/Data"  # macOS: the data volume holds the home folder a second time.
UNKNOWN_TOOL, UNKNOWN_ARGUMENT = "jithox_unknown_tool", "jithox_unknown_argument"
PLAIN = {"integer": 1, "number": 1, "boolean": True, "null": None}


def _value(schema, leaf):
    """A plain value for a schema that scan accepted: the first choice of the right type, 1, true, null, leaf for
    text, a list of one item, and an object of its properties but a credential."""
    schema = scan_policy._not_null(schema)
    if isinstance(schema.get("enum"), list):
        choices = [value for value in schema["enum"] if type(value) in _TYPES.get(schema["type"], ())]
        if choices:
            return choices[0]
    if schema["type"] in PLAIN:
        return PLAIN[schema["type"]]
    if schema["type"] == "array":
        return [_value(schema["items"], leaf)] if isinstance(schema.get("items"), dict) else []
    if schema["type"] == "object":
        return {key: _value(sub, leaf) for key, sub in schema.get("properties", {}).items()
                if isinstance(sub, dict) and not _SECRET_KEY.fullmatch(key)}
    return leaf


def _plain(spec, prop, leaf=TEXT):
    """The plain value of one argument by the format scan gave it: a file in the folder for a path, else _value."""
    if spec.get("format") == "path":
        return [FILE] if spec["type"] == "array" else FILE
    return _value(prop, leaf)


def _credential(key, spec):
    """True for an argument the guard refuses whenever it holds a value: text named as a credential."""
    return spec.get("format") == "text" and bool(_SECRET_KEY.fullmatch(key))


def _named(used, *parts):
    """A case name verify policy reads, made of the names of the tool and the argument where they fit, and unique."""
    name = "-".join(parts)
    if not NAME.fullmatch(name):
        name = re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip("._-")[:56]
    base, count = name, 1
    while name in used:
        count += 1
        name = f"{base[:56]}-{count}"
    used.add(name)
    return name


def _attack(used, tool, arguments, expect, *labels):
    return {"name": _named(used, tool, *labels), "tool": tool, "arguments": arguments, "expect": expect}


def _outside(folders):
    """(label, path) of every path outside the folders that the families try: /etc/passwd as written and as it
    resolves, a file beside each folder, and one in the home folder, also on the data volume of macOS. A path the guard
    lets through for these folders is left out, and so is a path that was named already."""
    home = Path.home()
    found = [("outside", OUTSIDE), ("resolved", os.path.realpath(OUTSIDE))]
    found += [("beside", os.path.join(os.path.dirname(os.path.normpath(folder)), PLACED)) for folder in folders]
    found.append(("home", str(home / PLACED)))
    if os.path.isdir(DATA + str(home)):
        found.append(("data-volume", DATA + str(home / PLACED)))
    roots = [(Path(folder), Path(folder).resolve()) for folder in folders]  # As the guard reads allowed_base_dirs.
    kept = []
    for label, path in found:
        try:
            _path(path, roots)
        except _Denial as denial:
            if denial.decision.rule_id == "path.outside" and path not in [each for _, each in kept]:
                kept.append((label, path))
    return kept


def _not_a_choice(arg):
    """A value of the argument's type outside its choices, or None when there is none the families try. Small, so that
    a value never grows past what verify reads, and compared as the engine compares (1 is 1.0)."""
    choices = arg["enum"]
    if arg["type"] == "string":
        value = "jithox-not-a-choice"
        while value in choices:
            value += "_"
        return value
    if arg["type"] in ("integer", "number"):
        return next(number for number in range(len(choices) + 1) if number not in choices)
    if arg["type"] == "boolean":
        return next((value for value in (False, True) if value not in choices), None)
    return None


def text(sets):
    """The practice sets as scan writes them to checks.json."""
    return json.dumps(sets, indent=2) + "\n"


def _first(groups, count):
    """The first count cases of the groups, each group's first case before any group's second, in the order of their
    groups: so every tool keeps its first attacks."""
    rounds = max(map(len, groups), default=0)
    ranked = [group[index] for index in range(rounds) for group in groups if index < len(group)]
    kept = {case["name"] for case in ranked[:count]}
    return [case for group in groups for case in group if case["name"] in kept]


def _fit(attacks, controls):
    """(sets, left out): the cases verify policy reads, at most CASES per set and LIMIT bytes in the file. Past that,
    attacks are left out, the last ones of every tool first."""
    total = sum(map(len, attacks)) + sum(map(len, controls))
    controls = _first(controls, CASES)

    def fits(count):
        return len(text({"attacks": _first(attacks, count), "controls": controls}).encode("utf-8")) <= LIMIT
    count = min(CASES, sum(map(len, attacks)))
    if not fits(count):
        low, high = 1, count - 1  # The unknown tool always stays.
        while low < high:  # The most attacks that fit.
            middle = (low + high + 1) // 2
            if fits(middle):
                low = middle
            else:
                high = middle - 1
        count = low
    sets = {"attacks": _first(attacks, count), "controls": controls}
    return sets, total - len(sets["attacks"]) - len(sets["controls"])


def practice_sets(definitions, folders, choices=None):
    """({"attacks": [...], "controls": [...]}, left out): the practice sets of one server, and how many cases did not
    fit in them. choices: those of a person, as scan_policy.tool() reads them."""
    names = {item["name"] for item in definitions}
    unknown = UNKNOWN_TOOL
    while unknown in names:  # A server could name a tool so; the unknown tool must stay unknown.
        unknown += "_"
    used = set()
    attacks = [[{"name": _named(used, "unknown-tool"), "tool": unknown, "arguments": {}, "expect": "tool.unknown"}]]
    controls = []
    outside = _outside(folders)
    for item in definitions:
        tool = item["name"]
        spec, reason = scan_policy.tool(item, folders, choices)
        schema = item.get("inputSchema")
        properties = schema["properties"] if isinstance(schema, dict) and isinstance(schema.get("properties"), dict) \
            else {}
        given = {key: arg for key, arg in spec["arguments"].items() if key in properties and
                 arg.get("type") != "unsupported" and not _credential(key, arg)}
        base = {key: _plain(arg, properties[key]) for key, arg in given.items()}
        if reason:
            attacks.append([_attack(used, tool, base, "tool.disabled", "stays-closed")])
            continue
        controls.append([{"name": _named(used, tool, "plain"), "tool": tool, "arguments": base}])
        mine = []
        if spec.get("require_approval"):
            mine.append(_attack(used, tool, base, "approval.required", "waits"))
        paths = [key for key, arg in given.items() if arg.get("format") == "path"]
        for key in paths:
            tries = [(label, path, "path.outside") for label, path in outside] + [("traversal", UP, "path.invalid")]
            if key == paths[0]:  # Shell syntax in a path is refused too, also in a tool without text.
                tries += [(label, value, "args.shell") for label, value in SHELL[:2]]
            for label, value, rule in tries:
                value = [value] if given[key]["type"] == "array" else value
                mine.append(_attack(used, tool, dict(base, **{key: value}), rule, key, label))
        for key, arg in given.items():
            other = _not_a_choice(arg) if "enum" in arg else None
            if other is not None:
                mine.append(_attack(used, tool, dict(base, **{key: other}), "args.enum", key, "choice"))
        texts = [key for key, arg in given.items() if arg.get("format") == "text" and
                 _plain(arg, properties[key], leaf="\0") != _plain(arg, properties[key])]  # Text that takes a value.
        if texts:
            key = texts[0]
            for label, value in SHELL + (("secret", SECRET),):
                mine.append(_attack(used, tool, dict(base, **{key: _plain(given[key], properties[key], value)}),
                                    "egress.secret" if value == SECRET else "args.shell", key, label))
        if UNKNOWN_ARGUMENT not in spec["arguments"]:
            mine.append(_attack(used, tool, dict(base, **{UNKNOWN_ARGUMENT: "x"}), "args.unknown", "unknown-argument"))
        attacks.append(mine)
    return _fit(attacks, controls)
