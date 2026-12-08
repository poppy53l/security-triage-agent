# Security policy

## What this project is

Security Triage Agent is a local reference implementation. It reads JSONL event
data, detects threshold-based patterns, and proposes response actions. Execution
is simulated; the project does not connect to cloud, identity, or network
systems.

It is not a production incident-response platform and should not be treated as
one. Reports are advisory, and every action requires an explicit decision.

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories:

https://github.com/poppy53l/security-triage-agent/security/advisories/new

Do not open a public issue for an exploitable bug. Include the affected version,
a minimal reproduction, and the impact you believe it has.

There is no bug bounty. Reports are handled on a best-effort basis.

## Scope

In scope:

- bypasses of the approval or critical-action guard;
- audit-chain verification failures that are not explained by deliberate
  tampering with both the log and the head file;
- HTML or terminal injection through event data, configuration, or findings;
- denial of service through malformed event streams;
- path traversal or unintended file writes through CLI options.

Out of scope:

- the simulated executor performing real actions (it cannot);
- detection quality on data other than the sample corpus;
- the absence of integrations that the README lists as out of scope;
- vulnerabilities in Python, the standard library, or the host operating system.

## Supported versions

The latest release is supported. Older versions may receive fixes only when the
issue is trivial to backport.
