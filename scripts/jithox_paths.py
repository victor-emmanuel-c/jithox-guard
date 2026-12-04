"""Filesystem defaults shared by the standalone Jithox entry points."""
import os
from pathlib import Path
import re

PROJECT_ROOT = Path(__file__).resolve().parents[1]
# The checkout launcher is intentionally absent from wheels.
INSTALLED = not (PROJECT_ROOT / "scripts/jithox").is_file()
GUARD_PACKAGE = "jithox_cli.guardrail" if INSTALLED else "guardrail"
USER_STATE = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "jithox"
DATA_ROOT = Path(os.environ.get("JITHOX_DATA_ROOT") or (USER_STATE if INSTALLED else PROJECT_ROOT)).expanduser().resolve()
DEFAULT_DB = DATA_ROOT / "hub" / "hub.db"


def audit_project(base):
    explicit = os.environ.get("JITHOX_AUDIT_DIR")
    if explicit:
        return Path(explicit).expanduser().resolve()
    return DATA_ROOT if INSTALLED or os.environ.get("JITHOX_DATA_ROOT") else Path(base).parent / "jithox-audit"


AUDIT_PROJECT = audit_project(PROJECT_ROOT)
SOURCE = re.compile(r"(?:lab|open-source)(?::[a-z0-9][a-z0-9_-]{0,62})?|client:[a-z0-9][a-z0-9_-]{0,62}")


def trace_directories(base):
    base = Path(base).resolve()
    paths = [base / "traces", base / "traces-lab"]
    if base == PROJECT_ROOT or base.name == "jithox-agent-patterns" or os.environ.get("JITHOX_AUDIT_DIR"):
        sibling = audit_project(base) / "traces-lab"
        if sibling not in paths:
            paths.append(sibling)
    paths.extend(p for p in sorted((base / "trace-sources").glob("*")) if p.is_dir() and not p.is_symlink())
    return paths


def client_data_root():
    root = Path(os.environ.get("JITHOX_DATA_ROOT") or USER_STATE).expanduser().resolve()
    if root.is_relative_to(PROJECT_ROOT):
        raise ValueError("Client mode requires a data root outside the checkout.")
    return root


def audit_path(source, client_mode=False, explicit=None):
    if not isinstance(source, str) or not SOURCE.fullmatch(source):
        raise ValueError("Invalid trace source.")
    if explicit is None:
        root = client_data_root() if client_mode else DATA_ROOT
        folder = {"lab": "traces-lab", "open-source": "traces"}.get(source, "trace-sources/" + source)
        path = root / folder / "guard/audit.jsonl"
    else:
        path = Path(explicit).expanduser()
    if client_mode:
        # The JSONL, checkpoint and SQLite pin files are writable.
        for candidate in (path, Path(str(path) + ".head"), *(path.with_name(path.name + ".pins.sqlite3" + ext) for ext in ("", "-journal", "-wal", "-shm"))):
            if candidate.resolve().is_relative_to(PROJECT_ROOT) or candidate.is_symlink() or (candidate.exists() and candidate.stat().st_nlink > 1):
                raise ValueError("Client mode requires private storage outside the checkout.")
    return path.resolve()
