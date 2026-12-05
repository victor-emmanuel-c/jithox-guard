"""jithox demo: verify policy on two changes of the example policy in this folder, without a server.

Each change is checked against base.json, the policy as it was, with the attacks and controls of checks.json and the
tool definitions of tools.json. Removing the approval of write_note must be named as a weakening (exit 1), and closing
write_note must hold (exit 0). The two checks, and what they print, are those of try.sh of the first-run kit without
its first line (the kit's checksum check of its wheel)."""
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import sys
import traceback

HERE = Path(__file__).resolve().parent
WEAKENED = "Weakened: tools.write_note.require_approval: off"


def demo(verify, folder=HERE):
    """verify: the main of verify policy, which returns its exit code. Returns 0 when both changes are judged as
    expected, else 1 at the first that is not; what the verifier wrote to stderr goes to stderr."""
    for name, expected in (("approval-removed", 1), ("write-closed", 0)):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = verify([str(folder / (name + ".json")), "--checks", str(folder / "checks.json"),
                               "--tools", str(folder / "tools.json"), "--base", str(folder / "base.json")])
            except SystemExit as stop:  # As the interpreter ends a process: None is 0, a number itself, else 1.
                code = stop.code
                if code is None:
                    code = 0
                elif not isinstance(code, int):
                    print(code, file=sys.stderr)
                    code = 1
            except Exception:  # An error ends a process with its traceback and exit code 1; Ctrl-C stops the demo.
                traceback.print_exc()
                code = 1
        print(f"\n{name}: verifier exit {code}\n{out.getvalue()}", end="", flush=True)
        sys.stderr.write(err.getvalue())
        if code != expected or (name == "approval-removed" and WEAKENED not in out.getvalue().splitlines()):
            sys.stderr.write("DEMO FAILED: unexpected result; do not treat as verified.\n")
            return 1
    print("\nDEMO PASSED: removing approval was flagged; closing the tool was accepted.")
    return 0
