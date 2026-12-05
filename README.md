# Jithox Guard

Jithox Guard watches over AI agents that run unattended. Every tool call goes through your policy, and no AI takes part in that decision.

```sh
uvx --from git+https://github.com/victor-emmanuel-c/jithox-guard jithox demo
```

This needs [uv](https://docs.astral.sh/uv/) and git.

The demo compares two changes to a small example policy. Removing a human approval is flagged (`Weakened: tools.write_note.require_approval: off`, exit 1). Closing the tool passes (exit 0). After the install, the demo needs no server, Docker, network or account.

## What it does

- It sits between an agent and its MCP tools and checks every call before the server sees it.
- It refuses what your policy does not allow: a closed tool, a path outside the allowed folders, shell syntax in an argument, a value outside a fixed list, or a credential in outgoing data.
- It makes a call wait for a person when your policy says so.
- It writes every decision to a hash-chained audit log that `jithox verify-log` checks.
- It tells you in CI when a policy change lets more through than before.

It needs Python 3.9.6 or later and uses only the standard library.

It does not stop a model from making mistakes. It only protects calls that go through it, and it cannot prevent misuse of what your policy allows.

## Check a policy change

Install once with `uv tool install git+https://github.com/victor-emmanuel-c/jithox-guard` (or `pipx install git+https://github.com/victor-emmanuel-c/jithox-guard`), clone this repository and run from its folder:

```sh
jithox verify policy examples/demo/read-ids.json --checks examples/demo/checks.json --tools examples/demo/tools.json --base examples/demo/base.json
```

`base.json` is the approved policy. `checks.json` holds attacks that must be refused and calls that must pass, and `tools.json` holds the tool definitions of the server. Exit 0 means the checks pass and nothing was widened. Exit 1 means a check failed or the policy lets more through than the base. Exit 2 means the input could not be checked, for example because of an unknown field. Go by the exit code, not by the individual PASS lines.

`read-ids.json` allows `read_note` only for notes 1, 2 and 3: its `id` argument is `{"type": "integer", "enum": [1, 2, 3]}`. An argument accepts `type`, and optionally `format` and `enum`. At tool level, `enabled: false` closes a tool and `require_approval: true` makes every call wait for a person.

## Put the guard in front of a server

`jithox quickstart` runs a bundled echo server through the guard: one allowed call, one blocked shell delimiter, and the audit log. `jithox scan --config FILE` reads your MCP client config, starts nothing, and shows which servers run without the guard.

## Feedback and security

Tried it on a policy of your own? The first-run issue form asks where you had to guess. Use made-up data only. A second use on another policy change tells us more than a star. Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

MIT licensed.
