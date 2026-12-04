"""The policy that scan builds for one server, from its tool definitions and the folders its command gives it.

Every argument gets the kind that classify.kind() finds. A path stays inside the folders (format path, also each path
of a list); text may hold a single & and line breaks but no other shell syntax (format text); a choice keeps its
choices; a number, a boolean or null keeps its type. An argument that may be null, as pydantic writes an optional one
(anyOf X or null, or a type [X, "null"]), is checked as X, so null itself is refused and the model leaves it out.

A tool that only reads, as its server says and its name does not contradict, is open. A name contradicts it with a
word that writes or destroys (write, delete, also in one word such as deletefile or writer), but not where a reading
verb comes first (get_commit, list_merge_requests), unless and, or or then puts the word first again
(get_or_create_note). Any other tool waits for a person's approval of every call. A tool is closed, with one line of
reason, when it runs commands or code, reaches an address, has an input schema or an argument the guard cannot check
(also one that may hold anything: no type, an object without properties or with additionalProperties true, a list
without items), holds text that steers the model, says it reaches the outside world, moves or copies between paths (as
its name, or the source and destination among its paths, say), destroys something (as its server or its name says)
unless it writes content the guard checks, or works with files while the server command names no absolute folder. A
closed tool keeps its approval and its folders, so whoever opens it by hand still has both.

A person chooses with scan --allow and --close (the choices of tool() and build()). A closed choice closes the tool. An
allowed tool is open, without approval, as long as its definition is the one that was allowed: a changed definition
closes it, and it opens again for a new definition that is allowed, or when the server is back at the allowed one. No
choice opens a tool the guard cannot keep: one it cannot check (an input schema, an argument or choices it cannot
read), one that runs commands or code or reaches addresses, one that needs a credential as text (which the guard
refuses to pass on), one whose definition steers the model, or one that works with files without a folder
(blocked()). A number, a choice or a path is no credential the guard looks for, whatever its name.

Every definition is pinned, under a scope that holds the name of the server and a digest of all its definitions: a
tool that changes is refused until scan runs again, and a new scan of a changed server is a new trust baseline.

The folders are the absolute arguments of the server command, with ~ read as the home folder. Each must be a folder on
this machine, and none may hold the home folder in any spelling (on macOS /USERS and /System/Volumes/Data hold it
too): a path tool would then reach every file of the user. Nor may one lie in a special folder of macOS (/.vol, /.resolve
and /.nofollow), through which a path reaches every file by its number or its name.
"""
import json
import os
from pathlib import Path
import re

from . import audit
from .classify import kind, path_kind, words
from .discover import tool_spec
from .policy_engine import _IDENT, _SECRET_KEY, _SHELL, _TYPES, _shown, inspect_output

NOTES = frozenset({"title", "description", "default", "examples", "$comment", "$schema", "deprecated", "readOnly",
                   "writeOnly"})
BOUNDS = frozenset({"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength",
                    "maxLength", "pattern", "format", "minItems", "maxItems", "uniqueItems", "minProperties",
                    "maxProperties"})  # The server checks these; the guard does not need to.
SHAPE = frozenset({"type", "enum", "items", "properties", "required", "additionalProperties"})
TOP = frozenset({"type", "properties", "required", "additionalProperties"})
DEPTH = 8
# A tool whose name holds one of these words may change something, whatever its server says.
WRITE_WORDS = frozenset({"write", "edit", "create", "delete", "remove", "move", "copy", "rename", "update", "set", "put",
                         "post", "append", "insert", "upload", "save", "mkdir", "rm", "rmdir", "patch", "replace",
                         "drop", "truncate", "send", "modify", "change", "add", "make", "new", "commit", "push",
                         "merge", "apply", "install", "uninstall", "kill", "run", "exec", "execute", "start", "stop",
                         "restart", "reset", "revoke", "grant", "purge", "erase", "wipe", "destroy", "unlink",
                         "terminate", "publish", "deploy", "approve", "close", "archive", "import", "sync",
                         "overwrite", "rewrite", "download", "store", "trash", "transfer", "duplicate", "backup",
                         "clone"})
# A tool whose name holds one of these words destroys something, whatever its server says.
DESTROY_WORDS = frozenset({"delete", "remove", "rm", "rmdir", "unlink", "drop", "truncate", "destroy", "purge",
                           "erase", "wipe", "kill", "terminate", "uninstall", "revoke", "trash"})
# Also at the start of one word: deletefile, deletes_note, writer, uploads.
WRITE_STEMS = ("write", "delete", "remove", "create", "update", "append", "insert", "upload", "replace", "rename",
               "truncate", "destroy", "erase", "purge", "unlink", "modify", "download", "overwrite")
DESTROY_STEMS = ("delete", "remove", "destroy", "erase", "purge", "unlink", "truncate", "uninstall", "terminate",
                 "revoke", "trash")
# After one of these verbs a write word names a thing (get_commit, list_workflow_runs), unless a join puts it first.
READ_VERBS = frozenset({"get", "list", "read", "search", "find", "show", "view", "describe", "fetch", "lookup", "count",
                        "inspect", "browse", "preview", "retrieve", "query", "check", "diff", "compare", "explain",
                        "summarize", "analyze", "validate"})
JOINS = frozenset({"and", "or", "then"})
# A tool with two paths or more moves or copies between them when its name says so, or one of them is a source or a
# destination; git_add (repo_path, files) does not.
MOVE_WORDS = frozenset({"move", "copy", "rename", "mv", "cp", "transfer", "sync", "duplicate", "backup", "clone"})
SOURCE_WORDS = frozenset({"source", "src", "from", "destination", "dest", "dst", "target"})
DATA = "/System/Volumes/Data"
# macOS: /.vol/DISK/NUMBER reaches every file by its number, /.resolve/FLAGS/PATH and /.nofollow/PATH every path, and
# realpath leaves such a path as it is. The disk ignores case.
SPECIAL = frozenset({".vol", ".resolve", ".nofollow"})
_KEYWORD = re.compile(r"\$?[A-Za-z][A-Za-z0-9_]{0,63}\Z")  # Shown by name: $defs and $ref too, never other text.
# A tool that destroys stays open for approval only when it writes content the guard checks: write_file, edit_file.
CONTENT_WORDS = frozenset({"write", "edit", "append", "create", "save", "update", "put", "insert", "replace", "patch",
                           "set", "add", "upload"})


class Refused(ValueError):
    """No policy can be built for this server; the text says why."""


def expand_home(args, home):
    """The arguments with ~ and ~/... read as the home folder, as a server that expands them reads them. ~NAME, and a
    ~ inside an argument, stay as they are."""
    return [str(home) + arg[1:] if arg == "~" or arg.startswith("~/") else arg for arg in args]


def _homes():
    """The home folder as HOME gives it, and as the user database gives it: with HOME at another folder, the files of
    the user are still in the second."""
    found = [Path.home()]
    try:
        import pwd
        found.append(Path(pwd.getpwuid(os.getuid()).pw_dir))
    except (ImportError, KeyError, OSError):
        pass
    return found


def _holds_home(folder):
    """Whether the folder is a home folder or holds one, by identity and not by spelling: whether the folder, joined
    with the rest of the path of the home folder (as written, as resolved, or on the data volume of macOS, which holds
    it a second time under /System/Volumes/Data), is the home folder itself."""
    for home in _homes():
        try:
            target = os.stat(home)
        except OSError:
            continue  # No such folder, nothing of it to reach.
        spellings = (home, home.resolve(), Path(DATA + str(home)), Path(DATA + str(home.resolve())))
        for parts in (spelling.parts for spelling in spellings):
            for start in range(1, len(parts) + 1):
                try:
                    if os.path.samestat(os.stat(os.path.join(folder, *parts[start:])), target):
                        return True
                except OSError:
                    continue
    return False


def _special(path):
    """Whether path lies in a special folder of macOS (SPECIAL), in any case."""
    return len(path.parts) > 1 and path.parts[1].lower() in SPECIAL


def folders(args):
    """The folders the server command gives its server: every absolute argument that is a folder on this machine. An
    absolute argument that does not exist, holds .., holds the home folder, lies in a special folder of macOS, or holds a
    character the guard refuses in a path (& and other shell syntax) is refused; a file is no folder."""
    found = []
    for arg in args:
        if not arg.startswith("/"):
            continue
        named = json.dumps(arg, ensure_ascii=True)
        if ".." in Path(arg).parts or any(ord(char) < 32 or char == "\x7f" for char in arg):
            raise Refused(f"the folder {named} of the server command holds .. or a control character")
        special = Refused(f"the folder {named} of the server command is a special folder of macOS through which a tool "
                          "could reach every file; give the server a narrower folder")
        if _special(Path(arg)):
            raise special
        try:
            real = Path(arg).resolve(strict=True)
            is_folder = real.is_dir()  # Python 3.9 resolves a few odd paths it then cannot test, such as /.resolve/1.
        except (OSError, RuntimeError, ValueError):  # ValueError: a lone surrogate, which no path on disk holds.
            raise Refused(f"the folder {named} of the server command does not exist on this machine") from None
        if _special(real):  # Behind a link.
            raise special
        if not is_folder:
            continue  # A file, such as a database, gives no folder.
        if any(_SHELL.search(text) or "&" in text for text in (arg, str(real))):  # As the guard checks every path.
            raise Refused(f"the folder {named} of the server command holds & or another shell character, which the "
                          "guard refuses in every path; give the server a folder without one")
        if _holds_home(str(real)):
            raise Refused(f"the folder {named} of the server command holds the whole home folder, so a tool could "
                          "reach every file; give the server a narrower folder")
        folder = os.path.normpath(arg)
        if folder not in found:
            found.append(folder)
    return found


def _null(schema):
    return isinstance(schema, dict) and schema.get("type") == "null" and not schema.keys() - NOTES - {"type"}


def _not_null(schema):
    """The schema of an argument that may be null, as pydantic writes an optional one, without the null: anyOf X or
    null is X, and a type [X, "null"] is X. Any other schema stays as it is."""
    if not isinstance(schema, dict):
        return schema
    kinds = schema.get("type")
    if isinstance(kinds, list) and len(kinds) == 2 and kinds.count("null") == 1:
        return dict(schema, type=next(each for each in kinds if each != "null"))
    for key in ("anyOf", "oneOf"):
        options = schema.get(key)
        if isinstance(options, list) and len(options) == 2 and not schema.keys() - NOTES - {key} and \
                sum(map(_null, options)) == 1:
            return next(each for each in options if not _null(each))
    return schema


def _unchecked(schema, depth=1):
    """What in the schema of one argument the guard cannot check, or None. The caller takes the null away first, once
    per level, so that the schema checked here is the one the policy is built from."""
    if schema is True or isinstance(schema, dict) and not schema.keys() - NOTES:
        return "a schema that allows any value"
    if not isinstance(schema, dict):
        return "a schema that is no object"
    if depth > DEPTH:
        return "a schema nested too deep"
    extra = sorted(schema.keys() - NOTES - BOUNDS - SHAPE)
    if extra:
        return _keyword(extra[0])
    if not isinstance(schema.get("type"), str) or schema["type"] not in _TYPES:
        return "no single plain type"
    if not isinstance(schema.get("format", ""), str):
        return "a format that is no text"
    if schema["type"] == "object" and (schema.get("additionalProperties") is True or (
            "additionalProperties" not in schema and not schema.get("properties"))):
        return "an object that may hold anything"
    if schema["type"] == "array" and "items" not in schema:
        return "a list that may hold anything"
    subs = [schema["items"]] if "items" in schema else []
    if "properties" in schema:
        if not isinstance(schema["properties"], dict):
            return "properties that are no object"
        subs += list(schema["properties"].values())
    if isinstance(schema.get("additionalProperties"), dict):
        subs.append(schema["additionalProperties"])
    return next((trouble for trouble in (_unchecked(_not_null(sub), depth + 1) for sub in subs) if trouble), None)


def _keyword(name):
    return "the keyword " + (name if _KEYWORD.match(name) else "(not shown)")


def _says(said, wanted, stems=()):
    """Whether the words of a tool name say one of the wanted words, also as the stem that starts one word. After a
    reading verb (the first verb of the name: github_get_commit) a word counts only where and, or or then comes
    just before it (get_or_create_note)."""
    reading = next((word in READ_VERBS for word in said if word in READ_VERBS or word in WRITE_WORDS), False)
    return any((word in wanted or word.startswith(stems)) and (not reading or before in JOINS)
               for before, word in zip(("",) + tuple(said), said))


def _argument(tool, key, prop):
    """(spec, problem): the policy of one argument, and why its tool has to close (else None); no person can overrule
    such a problem."""
    named = _shown(key)
    prop = _not_null(prop)
    trouble = _unchecked(prop)
    if trouble:
        return {"type": "unsupported"}, f"its argument {named} uses {trouble}, which the guard cannot check"
    spec = {"type": prop["type"]}
    found = kind(tool, key, prop)
    if found == "command":
        return dict(spec, format="outbound"), f"it runs commands or code (argument {named})"
    if found == "url":
        return dict(spec, format="url" if prop["type"] == "string" else "outbound"), \
            f"it reaches addresses on the network (argument {named}), and scan allows none"
    if found == "path":
        if path_kind(tool, key, prop) not in ("path", "paths"):
            return {"type": "unsupported"}, \
                f"its argument {named} holds a path inside a list or an object, which the guard cannot keep in a folder"
        return dict(spec, format="path"), None
    if "enum" in prop:
        choices = prop["enum"] if isinstance(prop["enum"], list) else []
        values = [value for value in choices if type(value) in _TYPES.get(prop["type"], ())]
        if not values:
            return {"type": "unsupported"}, f"its argument {named} has choices the guard cannot check"
        return dict(spec, enum=values), None
    if prop["type"] in ("string", "array", "object"):
        return dict(spec, format="text"), None
    return spec, None


def _built(item, folders):
    """(spec, reasons, blocks): the policy of one tool by the rules of scan, without enabled, every reason to close it
    in order, and those of them no person can overrule."""
    try:
        base = tool_spec(item)  # The checks of init: a plain name, and a schema and required names it can read.
    except ValueError:
        if not isinstance(item.get("name"), str) or not _IDENT.fullmatch(item["name"]):
            raise
        why = "its input schema or its hints cannot be read"
        return dict(arguments={}, required=[], deny_shell_metachars=True, require_approval=True,
                    definition_hash=audit.digest(item)), [why], [why]
    name, schema, hints = item["name"], item["inputSchema"], item.get("annotations", {})
    found, arguments, paths, texts, moving = [], {}, [], [], False  # found: (reason, whether it blocks)
    extra = sorted(schema.keys() - NOTES - TOP)
    if extra:
        found.append((f"its input schema uses {_keyword(extra[0])}, which the guard cannot check", True))
    for key, prop in schema.get("properties", {}).items():
        arguments[key], problem = _argument(name, key, prop)
        if problem:
            found.append((problem, True))
        if arguments[key].get("format") == "path":
            paths.append(_shown(key))
            moving = moving or bool(set(words(key)) & SOURCE_WORDS)
        elif arguments[key].get("format") == "text":
            texts.append(key)
            if key in base["required"] and _SECRET_KEY.fullmatch(key):
                found.append((f"it needs a credential (argument {_shown(key)}), and the guard never passes a "
                              "credential on", True))
    said = words(name)
    read_only = hints.get("readOnlyHint") is True and hints.get("destructiveHint") is not True and \
        not _says(said, WRITE_WORDS, WRITE_STEMS)
    if not inspect_output(name, item).allowed:
        found.append(("its definition holds text that steers the model", True))
    if hints.get("openWorldHint") is True:
        found.append(("its server says it reaches the outside world", False))
    if len(paths) > 1 and not read_only and (moving or _says(said, MOVE_WORDS)):
        found.append((f"it moves or copies between paths ({', '.join(paths)}), and what it moves never passes "
                      "the guard", False))
    if (hints.get("destructiveHint") is True or _says(said, DESTROY_WORDS, DESTROY_STEMS)) and \
            not (set(said) & CONTENT_WORDS and texts):
        found.append(("it destroys or removes something, and writes no content the guard can check", False))
    if paths and not folders:
        found.append(("it works with files, and the server command names no absolute folder", True))
    spec = {"arguments": arguments, "required": base["required"]}
    if paths and folders:
        spec["allowed_base_dirs"] = list(folders)
    spec["deny_shell_metachars"] = True
    if not read_only:
        spec["require_approval"] = True
    spec["definition_hash"] = base["definition_hash"]
    return spec, [why for why, _ in found], [why for why, blocks in found if blocks]


CLOSED = "it was closed with scan --close"
CHANGED = "its definition changed after it was allowed with scan --allow; check it and allow it again"


def blocked(item, folders):
    """Why no person can open this tool with scan --allow, or None when a person can."""
    return next(iter(_built(item, folders)[2]), None)


def tool(item, folders, choices=None):
    """(spec, reason): the policy of one tool, and one line of reason when it is closed (else None). choices are those
    of a person: {"allow": {name: the digest of the definition that was allowed}, "close": [name, ...]}."""
    spec, reasons, blocks = _built(item, folders)
    choices = choices or {}
    allowed = choices.get("allow", {}).get(item["name"])
    if item["name"] in choices.get("close", ()):
        reasons = [CLOSED]
    elif allowed is not None and not blocks:
        if allowed != spec["definition_hash"]:
            reasons = [CHANGED]
        else:
            reasons = []
            spec.pop("require_approval", None)
    digest = spec.pop("definition_hash")
    if reasons:
        spec["enabled"] = False
    spec["definition_hash"] = digest
    return spec, (reasons[0] if reasons else None)


def build(scope, definitions, folders, choices=None):
    """(policy, reasons): the policy of one server, and the one line of reason of every closed tool by its name."""
    tools, reasons = {}, {}
    for item in definitions:
        tools[item["name"]], reason = tool(item, folders, choices)
        if reason:
            reasons[item["name"]] = reason
    name = scope if isinstance(scope, str) and _IDENT.fullmatch(scope) else "server"
    return {"scope": name[:100] + "-" + audit.digest(definitions)[:12], "tools": tools}, reasons
