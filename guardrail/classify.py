"""Which arguments of an MCP tool hold a file path, from their names, JSON types and formats; and, stricter, what kind
each argument is: a command, an address (url), a path or plain text.

The description is never read, because the server writes it. A name counts by its words: readFile, read_file,
read-file and file2 all give read and file. A word made of two, such as dirpath, outdir or logfile, counts too, but
profile and xpath do not. Folder, root and attachment count only as the last word: targetFolder, projectRoot and
attachments are paths, folderId and rootCause are not. Source, destination, target, from and to count only as the whole
name, and only in a tool whose own name says it works with files: copy_file.source is a path, while send_email.to and
translate_file.source_lang are not. A number, a boolean or null is never a path.

A path deeper inside a list or an object is one the guard cannot keep in a folder. So is everything it cannot look
through: a reference ($ref), a schema deeper than DEPTH levels, or more than BUDGET schemas in one argument.

kind() is the stricter sorting that scan uses; init keeps path_kind(). A command word anywhere in a name (cmd, script,
sql, expression, snippets and others, also in one word such as shellcmd), code alone or straight after a language
(code, pythonCode, src_code, but not zipCode or ts_code), or a language alone (javascript) makes a command. So do the
query, statement, function, source and args of a tool whose own name says it runs code (execute_sql, write_query,
browser_evaluate, append_execute_code_cell), but not of one that searches; and every argument of a tool whose name
says it is a shell or an interpreter (shell, bash, terminal, evaluate, python), but for a number or a name for
something such as terminal_id. An address word anywhere (url, uri,
endpoint, webhook, host, ip, proxy, dsn, also URLs and baseurl), two words that name one (connection_string, apiBase,
smtpServer), link, domain, site, callback or redirect as the last word (rootDomain, but not siteId), or an address
format (uri, hostname, ipv4, pydantic's ipvanyaddress and multi-host-uri) makes a url. A command or address word only
names something when an identifier ends the name: programId, evalSet, executeAt and hostId are text, while commandId
stays a command, because a tool that takes it runs that command. A path is what path_kind() finds. A list or an object
takes the most dangerous kind of its own name and of everything it holds: command, then url, then path, then text. A
number, a boolean or null is text whatever its name, also when it may be null (int | None). What cannot be looked
through, and what may hold anything (true, no type, an object without properties or with additionalProperties true, a
list without items), is a path at least, while the name of what it is still counts.
"""
import re

PATH_WORDS = frozenset({"filename", "filenames", "pathname", "pathnames", "dirname", "dirnames", "directory",
                        "directories", "cwd"})
PATH_ENDINGS = ("path", "paths", "dir", "dirs", "file", "files")  # path, dirpath, outdir, logfile, logfiles.
NOT_PATH_WORDS = frozenset({"profile", "profiles", "xpath", "jsonpath"})
LAST_ENDINGS = ("folder", "folders", "root", "roots", "attachment", "attachments")
ENDPOINT_WORDS = frozenset({"source", "sources", "src", "srcs", "destination", "destinations", "dest", "dst", "target",
                            "targets", "from", "to"})
FILE_TOOL_WORDS = frozenset({"folder", "folders", "fs", "copy", "move", "rename"})  # Besides the path words.
PATH_FORMATS = ("path", "file-path", "directory-path")  # pydantic's Path, FilePath and DirectoryPath.
SCALARS = ("integer", "number", "boolean", "null")
REFERENCES = ("$ref", "$dynamicRef", "$recursiveRef")
DEPTH, BUDGET = 8, 4096
NAMED = ("properties", "patternProperties")  # Schemas under a name.
MAPS = ("dependentSchemas", "dependencies", "$defs", "definitions")  # Schemas under a key that is no name.
UNNAMED = ("items", "additionalProperties", "additionalItems", "unevaluatedItems", "unevaluatedProperties",
           "contains", "propertyNames", "not", "if", "then", "else")
LISTS = ("prefixItems", "items", "anyOf", "oneOf", "allOf")  # Lists of schemas.
KINDS = ("command", "url", "path", "text")  # The most dangerous first.
COMMANDS = frozenset({"command", "commands", "cmd", "cmds"})  # A command also when an identifier follows: commandId.
COMMAND_WORDS = COMMANDS | {"cmdline", "cmdlines", "commandline", "commandlines", "script", "scripts", "shell",
                            "shells", "exec", "execs", "execute", "eval", "evals", "expression", "expressions", "expr",
                            "exprs", "argv", "argvs", "sql", "sqls", "program", "programs", "bash", "powershell",
                            "snippet", "snippets", "executable", "executables", "entrypoint", "entrypoints"}
LANGUAGES = frozenset({"javascript", "js", "typescript", "python", "py", "applescript", "vbscript", "lua", "ruby",
                       "perl", "php"})  # Alone as a name: code to run.
CODE_WORDS = LANGUAGES | {"source", "src", "node", "go", "run", "r"}  # Straight before code: sourceCode, src_code.
# A tool whose name holds one of these runs code: execute_sql, run_gcloud_command, browser_evaluate, write_neo4j_cypher.
# So does a tool whose name ends in query (read_query, write_query), but none that searches.
RUN_TOOL_WORDS = frozenset({"exec", "execute", "eval", "evaluate", "run", "shell", "terminal", "command", "commands",
                            "cmd", "script", "scripts", "sql", "cypher", "repl", "kernel", "cell", "cells", "notebook",
                            "interpreter", "sqlite", "postgres", "postgresql", "mysql", "mariadb", "neo4j", "db",
                            "database", "duckdb", "bigquery", "snowflake", "clickhouse", "mongo", "mongodb"})
# A tool whose name holds one of these is a shell or an interpreter: everything it takes is what it runs, but for a
# number or a name for something (shell.input, evaluate.input, terminal.keys; not terminal_id).
SHELL_TOOL_WORDS = frozenset({"exec", "execute", "eval", "evaluate", "shell", "bash", "sh", "zsh", "powershell", "pwsh",
                              "terminal", "repl", "interpreter", "subprocess", "python", "javascript", "applescript",
                              "osascript"})
# What such a tool runs: its query, statement, function, cell source or arguments.
RUN_ARGUMENT_WORDS = frozenset({"query", "queries", "statement", "statements", "stmt", "function", "func", "source",
                                "cell", "cells", "args", "arguments"})
URL_WORDS = frozenset({"url", "urls", "uri", "uris", "href", "hrefs", "endpoint", "endpoints", "webhook", "webhooks",
                       "host", "hosts", "hostname", "hostnames", "ip", "ips", "ipv", "proxy", "proxies", "dsn", "dsns",
                       "socket", "sockets"})  # ipv: ipv4 and ipv6 without their digits.
URL_LAST = frozenset({"link", "links", "domain", "domains", "site", "sites", "website", "websites", "callback",
                      "callbacks", "redirect", "redirects"})  # Only as the last word: rootDomain, but not siteId.
URL_PAIRS = frozenset({("connection", "string"), ("conn", "str"), ("conn", "string"), ("api", "base"),
                       ("server", "address"), ("domain", "name"), ("domain", "names"), ("redirect", "to"),
                       ("smtp", "server"), ("imap", "server"), ("pop", "server"), ("ftp", "server"),
                       ("sftp", "server"), ("mail", "server"), ("ldap", "server"), ("dns", "server"), ("db", "server"),
                       ("database", "server")})  # Two words in a row that name an address.
URL_FORMATS = ("uri", "url", "uri-reference", "iri", "iri-reference", "uri-template", "hostname", "idn-hostname",
               "ipv4", "ipv6", "ipvanyaddress", "ipvanyinterface", "ipvanynetwork", "ipv4network", "ipv6network",
               "ipv4interface", "ipv6interface", "multi-host-uri")  # The last ones are pydantic's.
# As the last word, an identifier makes a command or address word a name for something: programId, evalSet, hostId.
COMMAND_LABELS = frozenset({"id", "ids", "key", "keys", "name", "names", "set", "sets", "at", "type", "types", "count",
                            "counts"})
URL_LABELS = frozenset({"id", "ids", "key", "keys", "email", "emails", "secret", "secrets", "type", "types", "count",
                        "counts"})  # Not name: hostName is an address.
DECLARES = ("enum", "const", "anyOf", "oneOf", "allOf", "properties", "patternProperties", "items", "prefixItems",
            "format")  # A schema without a type that holds one of these says what it holds.


def words(name):
    """The lowercase words of a name: readFile, read_file, read-file and file2 all give read and file. The split takes
    a time in proportion to the name, also for a long name in capitals."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", name))
    return [word for word in re.split(r"[^a-z]+", spaced.lower()) if word]


def _path_word(word):
    return word not in NOT_PATH_WORDS and (word in PATH_WORDS or word.endswith(PATH_ENDINGS))


def file_tool(tool):
    """Whether the name of a tool says it works with files: copy_file, list_dir, fs_copy or move."""
    return any(_path_word(word) or word in FILE_TOOL_WORDS for word in words(tool))


def _says_path(files, name, schema):
    """Whether the name or the format of one schema says path, without looking inside it. files: whether the tool
    works with files."""
    if schema.get("type") in SCALARS:
        return False
    said = words(name)
    return (schema.get("format") in PATH_FORMATS or any(_path_word(word) for word in said)
            or bool(said and said[-1].endswith(LAST_ENDINGS))
            or bool(files and said and set(said) <= ENDPOINT_WORDS))


def _subschemas(schema):
    """The schemas one schema holds, each with its name, or "" where it has none."""
    subs = []
    for key in NAMED:
        if isinstance(schema.get(key), dict):
            subs += [(str(name), sub) for name, sub in schema[key].items()]
    for key in MAPS:
        if isinstance(schema.get(key), dict):
            subs += [("", sub) for sub in schema[key].values()]
    for key in UNNAMED:
        if key in schema and not isinstance(schema[key], list):  # A list of items is one of LISTS.
            subs.append(("", schema[key]))
    for key in LISTS:
        if isinstance(schema.get(key), list):
            subs += [("", sub) for sub in schema[key]]
    return subs


def _inside(files, schema, depth, budget):
    """Whether a path may lie inside a schema: yes for what cannot be looked through. budget: [schemas left]."""
    budget[0] -= 1
    if depth > DEPTH or budget[0] < 0 or any(key in schema for key in REFERENCES):
        return True
    return any(isinstance(sub, dict) and (_says_path(files, name, sub) or _inside(files, sub, depth + 1, budget))
               for name, sub in _subschemas(schema))


def path_kind(tool, name, schema):
    """How one argument holds a path: "path" for a string, "paths" for a list of strings, "nested" for a path deeper in
    a list or an object, which the guard cannot keep in a folder, or None."""
    if not isinstance(schema, dict):
        return None
    files, budget = file_tool(tool), [BUDGET]
    named = _says_path(files, name, schema)  # Never for a number, a boolean or null.
    if schema.get("type") == "string":
        return "path" if named or _inside(files, schema, 1, budget) else None
    items = schema.get("items", {})  # A list without a type for its items holds strings or is refused, item by item.
    rest = {key: value for key, value in schema.items() if key != "items"}
    if schema.get("type") == "array" and isinstance(items, dict) and items.get("type", "string") == "string" \
            and not _inside(files, items, 1, budget) and not _inside(files, rest, 1, budget):
        return "paths" if named or _says_path(files, "", items) else None
    return "nested" if named or _inside(files, schema, 1, budget) else None


def _scalar(schema):
    """Whether a schema holds only numbers, booleans or null: also int | None, as pydantic writes it."""
    kinds = schema.get("type")
    if isinstance(kinds, str):
        return kinds in SCALARS
    if isinstance(kinds, list):
        return bool(kinds) and all(isinstance(each, str) and each in SCALARS for each in kinds)
    for key in ("anyOf", "oneOf"):
        if isinstance(schema.get(key), list) and schema[key]:
            return all(isinstance(each, dict) and each.get("type") in SCALARS for each in schema[key])
    return False


def _open(schema):
    """Whether a schema lets anything through: no type and nothing that says what it holds, an object without
    properties or with additionalProperties true, or a list without items."""
    kinds = schema.get("type")
    if kinds is None:
        return not any(key in schema for key in DECLARES)
    kinds = kinds if isinstance(kinds, list) else [kinds]
    if "object" in kinds and (schema.get("additionalProperties") is True or not any(
            key in schema for key in ("properties", "patternProperties", "additionalProperties"))):
        return True
    return "array" in kinds and not any(key in schema for key in ("items", "prefixItems"))


def _command(said, runs, shells):
    found = set(said)
    if found & COMMANDS:
        return True
    if shells and said and said[-1] not in COMMAND_LABELS - {"key", "keys"}:
        return True  # In a shell, keys are what is typed.
    if said and said[-1] in COMMAND_LABELS:
        return False  # programId, evalSet, executeAt: a name for something, not what runs.
    return bool(found & COMMAND_WORDS or said == ["code"] or (len(said) == 1 and said[0] in LANGUAGES)
                or any(before in CODE_WORDS and word == "code" for before, word in zip(said, said[1:]))
                or any(word.endswith(("cmd", "cmds")) or (word.endswith("code") and word[:-4] in CODE_WORDS)
                       for word in said)
                or (runs and found & RUN_ARGUMENT_WORDS))


def _url(said, schema):
    if isinstance(schema.get("format"), str) and schema["format"] in URL_FORMATS:
        return True
    if said and said[-1] in URL_LABELS:
        return False  # hostId, webhookId, host_email: a name for something, not an address.
    return bool(set(said) & URL_WORDS or (said and (said[-1] in URL_LAST or said[-1].endswith(("domain", "domains"))))
                or any(pair in URL_PAIRS for pair in zip(said, said[1:]))
                or any(word.endswith(("url", "urls", "uri", "uris")) for word in said))


def _named_kind(name, schema, runs, shells=False):
    """command or url as the name and the format of one schema say it, without looking inside it; else None. runs:
    whether the tool runs code, so that its query, function or args is what it runs; shells: whether the tool is a
    shell or an interpreter, so that whatever it takes is what it runs."""
    if _scalar(schema):
        return None
    said = words(re.sub(r"(?<=[A-Z]{2})s(?![a-z])", "S", name))  # URLs and CMDs: one word each, not ur and ls.
    return "command" if _command(said, runs, shells) else "url" if _url(said, schema) else None


def kind(tool, name, schema):
    """command, url, path or text for one argument: the most dangerous kind that its own name and format give, or that
    a schema inside it gives. A number, a boolean or null is text; what cannot be looked through, or may hold anything,
    is a path at least, and the name of what it is still counts."""
    said = words(tool)
    runs = bool(set(said) & RUN_TOOL_WORDS or (said and said[-1] in ("query", "queries"))) and "search" not in said
    shells = bool(set(said) & SHELL_TOOL_WORDS) and "search" not in said
    found, budget, todo = set(), BUDGET, [(name, schema, 0)]
    while todo:
        if budget <= 0:
            found.add("path")  # More schemas than can be looked through.
            break
        budget -= 1
        sub_name, sub, depth = todo.pop()
        if sub is False:
            continue  # Nothing may be given.
        sub = {} if sub is True else sub  # Anything may be given.
        if not isinstance(sub, dict):
            found.add("path")  # A schema that is no schema says nothing about what it holds.
            continue
        found.add(_named_kind(sub_name, sub, runs, shells))
        if _scalar(sub):
            continue
        if depth >= DEPTH or any(key in sub for key in REFERENCES) or _open(sub):
            found.add("path")
            continue
        todo += [(inner_name, inner, depth + 1) for inner_name, inner in _subschemas(sub)]
        if "contentSchema" in sub:  # What a string holds as JSON, as pydantic's Json[...] writes it.
            todo.append(("", sub["contentSchema"], depth + 1))
    if isinstance(schema, dict) and not _scalar(schema) and path_kind(tool, name, schema):
        found.add("path")  # A number that may be null is no path either, whatever its name.
    return next((each for each in KINDS if each in found), "text")
