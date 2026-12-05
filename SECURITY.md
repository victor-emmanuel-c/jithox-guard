# Security policy

Jithox Guard is a security tool, so we treat reports about it with priority.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting for this repository: open the Security tab and choose "Report a vulnerability".

Include the Guard version, the policy (made-up data is fine) and the smallest tool call that shows the problem. We will confirm receipt, keep you informed, and credit you in the release notes unless you prefer otherwise.

## In scope

- A tool call that goes through the guard and gets a decision the policy does not allow.
- An audit log that `verify-log` accepts after it was changed.
- `jithox verify policy` reporting a policy as unchanged or stricter when it became weaker.

## Out of scope

- Agents or MCP servers whose traffic does not go through the guard.
- Attacks that require control of the operator's own user account. The guard runs as that user; see the README for this limit.
- Harm from actions the policy explicitly allows.

## Supported versions

Only the latest preview release receives fixes.
