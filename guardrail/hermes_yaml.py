"""Read the top-level mcp_servers block of a Hermes config (~/.hermes/config.yaml) without a YAML library.

The rest of the file is only followed far enough to know where each top-level key starts. Anything this reader
does not surely understand is refused with its line number, never with a value: anchors, aliases and tags, text or
a [...] list over more than one line, more than one document, a tab, nesting deeper than 64 levels, keys longer than
1024 characters, and the YAML 1.1 forms that other readers take differently (yes, on, 012, 1:20, 2026-12-03 ...).
Inside mcp_servers it reads block mappings, lists of single values, one-line [...] and {...} of single values, plain
or quoted text on one line, true, false, null, and whole or decimal numbers.
"""
import json
import re

BREAK = re.compile(r"\r\n|\r|\n")
# YAML allows printable characters only. U+0085, U+2028 and U+2029 are line breaks in YAML 1.1 (PyYAML, which
# Hermes uses) but not in 1.2, so the two would split the lines differently.
FORBIDDEN = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff\ufffe\uffff]")
PLAIN_KEY = re.compile(r"[^\s#'\"\[\]{},&*!|>%@`?:-][^#]*?(?=:(?: |\Z))|[-?:][^\s#'\"\[\]{},][^#]*?(?=:(?: |\Z))")
QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\']|\'\')*\'')
BLOCK_SCALAR = re.compile(r"[|>](?:[1-9][-+]?|[-+][1-9]?)?(?: +#.*)?\Z")
TRUE, FALSE, NULL = ("true", "True", "TRUE"), ("false", "False", "FALSE"), ("", "~", "null", "Null", "NULL")
INT = re.compile(r"[-+]?(?:0|[1-9][0-9]*)\Z")
DIGITS, KEY, DEPTH = 1000, 1024, 64  # An integer of more digits, a longer key or deeper nesting is refused.
SURROGATE = re.compile(r"\\(u[dD][89a-fA-F][0-9a-fA-F]{2}|.)")  # Escapes from the left: a pair \\ is one escape.
DECIMAL = re.compile(r"[-+]?(?:0|[1-9][0-9]*)\.[0-9]+\Z")
# Plain values that YAML 1.1 and 1.2 readers turn into different things, or that only a full reader resolves.
# Hermes reads its config as YAML 1.1, where ._5 is 0.5 and +_1 is 1.
AMBIGUOUS = re.compile(r"""(?x)
    (?:y|Y|yes|Yes|YES|n|N|no|No|NO|on|On|ON|off|Off|OFF|=|<<)\Z
  | [-+]?(?:\.[0-9_]|[0-9][0-9_]*[.:_eExXoObB]|0[0-9])
  | [-+]_
  | [-+]?\.(?:inf|Inf|INF|nan|NaN|NAN)\Z
  | [0-9]{4}-[0-9]{1,2}-[0-9]{1,2}
""")


class YamlError(ValueError):
    """Text names a line and a reason, never a value from the file."""

    def __init__(self, line, why):
        super().__init__(f"line {line}: {why}")
        self.line = line


def _quoted(text, number):
    """The value and the rest of the line for text that starts with a quote; one line only."""
    if text[0] == '"':
        match = re.match(r'"(?:[^"\\]|\\.)*"', text)
        if not match:
            raise YamlError(number, "text over more than one line is not supported")
        if any(len(escape) > 1 for escape in SURROGATE.findall(match.group(0))):
            raise YamlError(number, "an escape of half a character in double-quoted text is not supported")
        try:  # The escapes JSON shares with YAML; any other escape is refused.
            value = json.loads(match.group(0))
        except ValueError:
            raise YamlError(number, "an escape in double-quoted text that this reader does not support") from None
    else:
        match = re.match(r"'(?:[^']|'')*'", text)
        if not match:
            raise YamlError(number, "text over more than one line is not supported")
        value = match.group(0)[1:-1].replace("''", "'")
    return value, text[match.end():]


def _plain(text, number):
    if text[:1] in tuple("&*!"):
        raise YamlError(number, "anchors, aliases and tags are not supported")
    if text[:1] in tuple("|>"):
        raise YamlError(number, "text over more than one line (| or >) is not supported")
    if text[:1] in tuple("[]{},#%@`'\"") or text[:2] in ("- ", "? ", ": ") or text in ("-", "?", ":"):
        raise YamlError(number, "a value this reader does not support")
    if ": " in text or text.endswith(":") or " #" in text:
        raise YamlError(number, "a value with ': ' or ' #' must be quoted")
    if text in TRUE or text in FALSE:
        return text in TRUE
    if text in NULL:
        return None
    if INT.match(text):
        if len(text.lstrip("+-")) > DIGITS:
            raise YamlError(number, "a number this reader does not support")
        return int(text)
    if DECIMAL.match(text):
        return float(text)
    if AMBIGUOUS.match(text):
        raise YamlError(number, "a value that YAML readers disagree on; put it in quotes")
    return text


def _end(rest, number):
    """After a value only spaces and a comment may follow."""
    rest = rest.lstrip(" ")
    if rest and not rest.startswith("#"):
        raise YamlError(number, "unexpected text after a value")


def _value(text, number):
    """One value on one line, without its comment."""
    if text[:1] in ("'", '"'):
        value, rest = _quoted(text, number)
        _end(rest, number)
        return value
    if text[:1] in ("[", "{"):
        return _flow(text, number)
    cut = text.find(" #")  # A comment starts after a space.
    return _plain((text if cut < 0 else text[:cut]).rstrip(" "), number)


def _items(body, number):
    """Split the inside of a one-line [...] or {...} at its commas, outside quoted text; no nesting.

    As for YAML readers, a quote opens quoted text only at the start of an entry, or after a : that marks a value (a :
    followed by a space, or one right after a quoted key); anywhere else it is plain text. Only a space is a space.
    """
    items, start, i = [], 0, 0
    empty, quoted_key, colon, after_key, spaced = True, False, False, False, False
    while i < len(body):
        c = body[i]
        if c == " ":
            spaced = True
        elif c in "'\"" and (empty or (colon and (spaced or after_key))):
            quoted = QUOTED.match(body, i)
            quoted_key, empty, colon, spaced = empty, False, False, False
            i = quoted.end() if quoted else len(body)
            continue
        elif c in "[]{}":
            raise YamlError(number, "a list inside a list is not supported")
        elif c == "?":  # Inside [...] or {...} a ? is a key indicator, even inside a word.
            raise YamlError(number, "a ? inside [...] or {...} must be quoted")
        elif c == "#" and (i == 0 or body[i - 1] == " "):
            raise YamlError(number, "a comment inside [...] or {...} is not supported")
        elif c == ",":
            items.append(body[start:i])
            start = i + 1
            empty, quoted_key, colon, after_key, spaced = True, False, False, False, False
        else:
            colon, after_key = c == ":", c == ":" and quoted_key
            quoted_key, empty, spaced = False, False, False
        i += 1
    items.append(body[start:])
    items = [item.strip(" ") for item in items]
    if len(items) > 1 and not items[-1]:
        items.pop()  # One trailing comma.
    if any(not item for item in items):
        raise YamlError(number, "an empty entry in [...] or {...}")
    if any(item[:1] == ":" for item in items):  # Inside [...] or {...} a : at the start is a value indicator.
        raise YamlError(number, "a value this reader does not support")
    return items


def _flow(text, number):
    close = "]" if text[0] == "[" else "}"
    # A closing quote is never followed by another, so '' inside quotes is read one way only.
    match = re.match(r"(\[|\{)((?:[^\]\}\"']|\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'(?!'))*)(\]|\})", text)
    if not match or match.group(3) != close:
        raise YamlError(number, "a [...] or {...} over more than one line is not supported")
    _end(text[match.end():], number)
    body = match.group(2)
    if not body.strip(" "):
        return [] if close == "]" else {}
    if close == "]":
        return [_value(item, number) for item in _items(body, number)]
    out = {}
    for item in _items(body, number):
        key, value = _flow_pair(item, number)
        if value[:1] == ":":
            raise YamlError(number, "a value this reader does not support")
        _put(out, key, _value(value, number) if value else None, number)
    return out


def _flow_pair(text, number):
    """The key and the raw value of one {...} entry; after a quoted key the : may follow at once, as in JSON."""
    if text[:1] in ("'", '"'):
        key, rest = _quoted(text, number)
        rest = rest.lstrip(" ")
        if rest.startswith(":"):
            return key, rest[1:].strip(" ")
    else:
        pair = _pair(text, number)
        if pair is not None:
            return pair
    raise YamlError(number, "an entry in {...} needs key: value")


def _pair(text, number):
    """The key and the raw value text of `key: value`, or None when text holds no key."""
    if text[:1] in ("'", '"'):
        key, rest = _quoted(text, number)
        if not rest.startswith(":") or rest[1:2] not in ("", " "):
            return None
        if len(text) - len(rest) > KEY:
            raise YamlError(number, f"a key longer than {KEY} characters is not supported")
        return key, rest[1:].strip(" ")
    match = PLAIN_KEY.match(text)
    if not match:
        return None
    if match.end() > KEY:
        raise YamlError(number, f"a key longer than {KEY} characters is not supported")
    key = _plain(match.group(0).rstrip(" "), number)
    if not isinstance(key, str):
        raise YamlError(number, "a key must be text")
    return key, text[match.end() + 1:].strip(" ")


def _put(mapping, key, value, number):
    if key in mapping:
        raise YamlError(number, "a key appears twice")
    mapping[key] = value


def _lines(text):
    """(number, indentation, content without comment) for every line with content."""
    if text.startswith("\ufeff"):
        text = text[1:]
    if "\ufeff" in text:  # Hermes' loader skips one at the start of any line; PyYAML keeps it as text.
        raise YamlError(len(BREAK.findall(text[:text.index("\ufeff")])) + 1,
                        "a byte order mark inside the file is not supported")
    bad = FORBIDDEN.search(text)
    if bad:
        raise YamlError(len(BREAK.findall(text[:bad.start()])) + 1, "a character that YAML does not allow")
    out = []
    for number, raw in enumerate(BREAK.split(text), 1):
        content = raw.lstrip(" ")
        if content.startswith("\t"):
            raise YamlError(number, "a tab in the indentation")
        if content and not content.startswith("#"):
            if "\t" in content:  # YAML readers differ on where a tab may stand.
                raise YamlError(number, "a tab outside the indentation is not supported")
            out.append((number, len(raw) - len(content), content.rstrip(" ")))
    return out


def _top_level(lines):
    """{key: position in lines} of the top-level keys; refuses what could hide where a key starts."""
    skip = 1 if lines and lines[0][1] == 0 and re.match(r"---(?:\s|\Z)", lines[0][2]) else 0
    if len(lines) > skip and lines[skip][1]:  # Only then are the lines in the first column the top-level keys.
        raise YamlError(lines[skip][0], "the top-level keys must start in the first column")
    keys, block, first = {}, None, True
    for position, (number, indent, content) in enumerate(lines):
        if block is not None and indent > block:
            continue  # Inside a | or > block outside mcp_servers: its quotes and colons are plain text.
        block = None
        if indent == 0:
            if content.startswith("%"):
                raise YamlError(number, "YAML directives are not supported")
            if re.match(r"(?:---|\.\.\.)(?:\s|\Z)", content):
                if not (first and content.startswith("---") and not content[3:].strip(" ").lstrip("#")):
                    raise YamlError(number, "more than one document is not supported")
                first = False
                continue
            pair = _pair(content, number)
            if pair is None:
                raise YamlError(number, "the file must be a mapping of top-level keys")
            if pair[0] in keys:
                raise YamlError(number, "a top-level key appears twice")
            keys[pair[0]] = position
            rest, column = pair[1], 0
        else:
            rest = content
            while rest.startswith("- ") or rest == "-":
                rest = rest[2:].lstrip(" ")
            column = indent + len(content) - len(rest)  # Where the key or value after the dashes starts.
            pair = _pair(rest, number) if rest[:1] not in ("[", "{") else None
            if pair is not None:
                rest = pair[1]
        first = False
        if BLOCK_SCALAR.match(rest):
            block = column if indent else 0
        elif rest[:1] in ("|", ">"):
            raise YamlError(number, "text over more than one line (| or >) is not supported")
        elif rest[:1] in ("&", "*", "!"):
            raise YamlError(number, "anchors, aliases and tags are not supported")
        elif rest[:1] in ("'", '"'):
            _end(_quoted(rest, number)[1], number)
        elif rest[:1] in ("[", "{"):
            _flow(rest, number)
        elif rest.startswith("? "):
            raise YamlError(number, "complex keys are not supported")
    return keys


def _block(lines, pos, indent, end, depth=1):
    """A block mapping or list whose lines start at exactly `indent`, up to position `end`."""
    number, _, content = lines[pos]
    if depth > DEPTH:
        raise YamlError(number, f"nesting deeper than {DEPTH} levels is not supported")
    if content.startswith("- ") or content == "-":
        out = []
        while pos < end and lines[pos][1] == indent and (lines[pos][2].startswith("- ") or lines[pos][2] == "-"):
            number, _, content = lines[pos]
            item = content[2:].strip(" ")
            if not item or item.startswith("#") or _pair(item, number) is not None or item.startswith("- "):
                raise YamlError(number, "only single values are supported in a list")
            out.append(_value(item, number))
            pos += 1
        return out, pos
    out = {}
    while pos < end and lines[pos][1] == indent:
        number, _, content = lines[pos]
        pair = _pair(content, number)
        if pair is None:
            raise YamlError(number, "expected key: value")
        key, raw = pair
        pos += 1
        if raw == "" or raw.startswith("#"):
            following = lines[pos] if pos < end else None
            if following and (following[1] > indent or (following[1] == indent and following[2][:1] == "-"
                                                         and (following[2][:2] == "- " or following[2] == "-"))):
                value, pos = _block(lines, pos, following[1], end, depth + 1)
            else:
                value = None
        else:
            value = _value(raw, number)
        _put(out, key, value, number)
    if pos < end and lines[pos][1] > indent:
        raise YamlError(lines[pos][0], "unexpected indentation")
    return out, pos


def mcp_servers(text):
    """The mcp_servers mapping of a Hermes config: {} when it is empty, None when the file has no such key."""
    lines = _lines(text)
    keys = _top_level(lines)
    if "mcp_servers" not in keys:
        return None
    start = keys["mcp_servers"]
    end = min([p for p in keys.values() if p > start] + [len(lines)])
    number, _, content = lines[start]
    raw = _pair(content, number)[1]
    if raw and not raw.startswith("#"):
        value = _value(raw, number)
        if start + 1 < end:
            raise YamlError(lines[start + 1][0], "unexpected indentation")
    elif start + 1 < end:
        value, pos = _block(lines, start + 1, lines[start + 1][1], end)
        if pos != end:
            raise YamlError(lines[pos][0], "unexpected indentation")
    else:
        value = None
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise YamlError(number, "mcp_servers must be a mapping of server names")
    return value
