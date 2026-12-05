---
name: jithox-policy-check
description: Check whether an MCP policy change grants more access than a trusted baseline. Use for local policy review before release.
---
Follow the README of this repository: run `uvx jithox ...` or install with `uv tool install jithox`. Use only a trusted baseline, checks and tool definitions. Check each candidate separately. Report its exit code and the actual rule or reason, and tell an input error (exit 2) apart from a policy failure (exit 1). Do not edit policies, grant approvals, start an MCP server, push commits, or send logs elsewhere. This is a policy comparison, not proof of runtime enforcement or of a hosted CI run.
