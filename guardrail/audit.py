"""Canonical SHA-256 JSONL chain with a separately retained, crash-safe local head."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

if __package__ == "jithox_cli.guardrail":
    from ..scripts.atomic_jsonl import atomic_writer
else:
    from scripts.atomic_jsonl import atomic_writer

ZERO = "0" * 64
HASH = re.compile(r"[0-9a-f]{64}")
LIMIT = 16 * 1024  # Records contain bounded metadata and digests, never payloads.
BATCH = 8  # Records one append writes at most, so the checkpoint that holds them stays small.


class Kept(OSError):
    """An append that failed while or after it saved its checkpoint. The checkpoint may hold its records, and the
    next append writes them, so the caller must not write them again."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)


def private_open(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW, 0o600)


def save_head(path, head):
    with atomic_writer(path) as stream:
        stream.write(canonical(head))


def read_head(path, *, opener=private_open):
    with open(path, "rb", opener=opener) as stream:
        raw = stream.read((BATCH + 1) * LIMIT + 1)
    if len(raw) > (BATCH + 1) * LIMIT:
        raise ValueError("oversized audit checkpoint")
    head = decode(raw)
    if (not isinstance(head, dict) or type(head.get("seq")) is not int or head["seq"] < 0
            or type(head.get("size")) is not int or head["size"] < 0 or not is_hash(head.get("hash"))):
        raise ValueError("invalid audit checkpoint")
    return head


def is_hash(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def checked_row(raw, number, previous=None):
    if not raw.endswith(b"\n") or len(raw) > LIMIT:
        raise ValueError(f"line {number}: incomplete or oversized record")
    try:
        row = decode(raw)
        if not isinstance(row, dict):
            raise ValueError
        expected = row.pop("entry_hash", None)
        if type(row.get("seq")) is not int or row["seq"] != number:
            raise ValueError("sequence mismatch")
        if previous is not None and row.get("prev_hash") != previous:
            raise ValueError("previous hash mismatch")
        if not all(is_hash(row.get(k)) for k in ("args_hash", "policy_hash", "prev_hash")):
            raise ValueError("missing or invalid digest")
        if not is_hash(expected) or digest(row) != expected:
            raise ValueError("entry hash mismatch")
        # Reject changes to wire bytes, including whitespace-only edits.
        if raw != (canonical(dict(row, entry_hash=expected)) + "\n").encode("ascii"):
            raise ValueError("noncanonical encoding")
        return expected
    except (ValueError, RecursionError, TypeError) as exc:
        raise ValueError(f"line {number}: {exc or 'invalid record'}") from None


def verify(path, *, visit=None, opener=private_open):
    path = Path(path)
    with open(path, "rb", opener=opener) as stream:
        fcntl.flock(stream, fcntl.LOCK_SH)
        seq, previous = 0, ZERO
        for line in iter(lambda: stream.readline(LIMIT + 1), b""):
            seq += 1
            previous = checked_row(line, seq, previous)
            if visit is not None:
                visit(decode(line))
        head = read_head(Path(str(path) + ".head"), opener=opener)
        try:
            ending = pending(head)[1:]
        except ValueError:
            ending = None
        if (seq, previous, stream.tell()) != ending:
            raise ValueError(f"after line {seq}: log does not match the saved checkpoint (truncated or incomplete)")
        return seq, previous


def archive_legacy(stream, path):
    """Preserve pre-chain logs byte-for-byte before starting a new sequence."""
    stream.seek(0)
    checksum = hashlib.sha256()
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".jithox-legacy-") as archive:
        for line in iter(lambda: stream.readline(LIMIT + 1), b""):
            if len(line) > LIMIT or not line.endswith(b"\n"):
                raise ValueError("invalid historical audit log")
            row = decode(line)
            if (not isinstance(row, dict) or type(row.get("allowed")) is not bool
                    or not {"check", "rule_id", "reason"} <= row.keys()
                    or row.keys() & {"entry_hash", "args_hash", "prev_hash"}):
                raise ValueError("missing checkpoint for existing audit log")
            archive.write(line)
            checksum.update(line)
        archive.flush()
        os.fsync(archive.fileno())
        destination = path.with_name(path.stem + ".legacy-" + checksum.hexdigest() + ".jsonl")
        try:
            os.link(archive.name, destination)
        except FileExistsError:
            with open(destination, "rb", opener=private_open) as saved:
                existing = hashlib.sha256()
                for block in iter(lambda: saved.read(65536), b""):
                    existing.update(block)
            if existing.digest() != checksum.digest():
                raise ValueError("historical archive mismatch")
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    stream.truncate(0)
    os.fsync(stream.fileno())


def check_tail(stream, head):
    size = head["size"]
    if not size:
        if head["seq"] or head["hash"] != ZERO:
            raise ValueError("invalid genesis checkpoint")
        return
    stream.seek(max(0, size - LIMIT - 1))
    tail = stream.read(size - stream.tell()).splitlines(keepends=True)
    if not tail or checked_row(tail[-1], head["seq"]) != head["hash"]:
        raise ValueError("audit tail differs from the saved checkpoint")


def pending(head):
    """The records a checkpoint holds and the sequence number, hash and size of the log that ends with them.
    A checkpoint holds the records of the latest append (an older one at most one, or none)."""
    rows = head.get("pending", [])
    rows = [rows] if isinstance(rows, dict) else rows
    if not isinstance(rows, list) or len(rows) > BATCH:
        raise ValueError("invalid audit checkpoint")
    raw, seq, current = b"", head["seq"], head["hash"]
    for row in rows:
        line = (canonical(row) + "\n").encode("ascii")
        seq += 1
        current = checked_row(line, seq, current)
        raw += line
    return raw, seq, current, head["size"] + len(raw)


def complete(stream, head, raw=None):
    """Make the log end with the records of a checkpoint, writing what an interrupted append left out, and
    return the checkpoint of that ending. The fsync also covers bytes that an interrupted append wrote.
    The caller that just built the records passes their bytes, so they are not decoded again."""
    if raw is None:
        raw, seq, current, size = pending(head)
    else:
        rows = head["pending"]
        seq, current, size = head["seq"] + len(rows), rows[-1]["entry_hash"], head["size"] + len(raw)
    stream.seek(head["size"])
    suffix = stream.read(len(raw) + 1)
    if not raw.startswith(suffix):
        raise ValueError("unexpected data following the saved checkpoint")
    remaining = raw[len(suffix):]
    if remaining and stream.write(remaining) != len(remaining):
        raise OSError("incomplete audit write")
    os.fsync(stream.fileno())
    return dict(seq=seq, size=size, hash=current)


def append(path, fields):
    """Build one record under the same cross-process lock as the sequence."""
    return append_rows(path, [fields])[0]


def append_rows(path, builders):
    """Build up to BATCH records under the same cross-process lock as the sequence and publish them with one
    checkpoint and one fsync. The checkpoint is saved first and keeps the records, so the next append completes
    an interrupted one, and verification accepts it once the log ends with them."""
    if not 1 <= len(builders) <= BATCH:
        raise ValueError("invalid audit batch")
    checkpoint = Path(str(path) + ".head")
    with open(path, "a+b", buffering=0, opener=private_open) as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        size = stream.seek(0, os.SEEK_END)
        try:
            head = read_head(checkpoint)
        except FileNotFoundError:
            if size:
                archive_legacy(stream, path)
                size = 0
            head = dict(seq=0, size=0, hash=ZERO)
        if size < head["size"] or (size != head["size"] and "pending" not in head):
            raise ValueError("audit size differs from the saved checkpoint")
        check_tail(stream, head)
        head = complete(stream, head)
        rows, lines, previous = [], [], head["hash"]
        for seq, fields in enumerate(builders, head["seq"] + 1):
            row = dict(fields(seq), prev_hash=previous)
            row["entry_hash"] = previous = digest(row)
            lines.append((canonical(row) + "\n").encode("ascii"))
            # What checked_row would refuse in a record built here, before anything is saved.
            if len(lines[-1]) > LIMIT or not all(is_hash(row.get(k)) for k in ("args_hash", "policy_hash")):
                raise ValueError("invalid audit record")
            rows.append(row)
        head = dict(head, pending=rows)
        try:
            save_head(checkpoint, head)
            complete(stream, head, b"".join(lines))
        except (OSError, ValueError) as exc:
            raise Kept("audit append interrupted after its checkpoint") from exc
        return rows
