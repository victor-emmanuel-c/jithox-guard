---
name: jithox-policy-check
description: Check whether an MCP policy change grants more access than a trusted baseline. Use for local policy review before release.
---
Follow the installation and verifier instructions in the kit README. Use only a trusted wheel, baseline, checks and tool definitions. Check each candidate separately. Report its exit code and the actual rule/reason, distinguishing an input error from a policy failure. Do not edit policies, grant approvals, start an MCP server, push commits, or send logs elsewhere. This is a policy comparison, not proof of runtime enforcement or of a hosted CI run.
