# Jithox Guard: catch MCP permission changes before release
From commit `9ef3dee`, packaged as `0.2.0rc1` to avoid confusing it with the older `0.1.0`. This developer preview includes the guard sources and an offline policy comparison. No account, Docker or model required for this policy comparison. The demo does not start a live server.

## First result in one command

Did a change let an MCP tool write without human approval? On macOS with Python 3.9.6+ and venv/pip available, unzip and run this from the extracted folder:

```sh
sh try.sh
```

This checks the wheel checksum, temporarily installs the bundled wheel without fetching packages, and compares two synthetic policies. Look for `Weakened: tools.write_note.require_approval: off`. Two ordinary checks can say PASS and the verifier can still reject the policy. `DEMO PASSED` means the harness saw both the expected refusal and the accepted stricter policy; it is not the exit status to use for gating a real PR. No agent config, model, credentials or Docker required. The demo removes its own temporary environment. If you have an older Jithox installation, this demo does not use or replace it.

## Use the verifier with your own test files (persistent install)
Unzip the kit, then from the folder containing this README run:
```sh
shasum -a 256 -c SHA256SUMS
python3 -m venv .venv
.venv/bin/python -I -m pip --disable-pip-version-check install --no-index --no-deps ./jithox-0.2.0rc1-py3-none-any.whl
```
Stop if the checksum fails. The bundled checksum checks integrity, not the identity of the publisher.

## Review a candidate policy
`example/base.json` is the approved baseline; `example/checks.json` and `example/tools.json` are trusted fixtures. For each candidate, substitute its path below for CANDIDATE. Use the actual process exit status, not just the individual PASS lines.
```sh
.venv/bin/jithox verify policy CANDIDATE --checks example/checks.json --tools example/tools.json --base example/base.json
```
Compare `example/approval-removed.json` and `example/write-closed.json` separately with the same baseline. Exit 0 means these checks pass without a reported widening, 1 means checks failed or the policy widened, 2 means invalid/uncheckable input. Nothing runs against a real MCP server. For coding agents, see `skills/jithox-policy-check/SKILL.md`.


## Make your own change
Copy `example/base.json` to a new file. Edit the copy, not the baseline. For example, to allow reading only notes 1, 2 and 3, replace the `id` argument under `tools.read_note.arguments` with `{"type":"integer","enum":[1,2,3]}`. The [complete candidate](example/read-ids.json) is included. `minimum` and `maximum` from JSON Schema are not supported here. An argument accepts `type`, optionally `format` and `enum`. Unknown fields give exit 2, not a pass. At tool level, `enabled: false` closes the tool; `require_approval: true` requires approval.

```sh
.venv/bin/jithox verify policy example/read-ids.json --checks example/checks.json --tools example/tools.json --base example/base.json
```

Did you try it on your own test policy? Use the first-run issue form to report the first step where you had to guess. Share synthetic inputs only. A second use on another policy change is more useful feedback than a star.
