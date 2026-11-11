# Security policy

The code in this repository protects people's private conversations, so we
take reports about it seriously and are grateful for them.

## Reporting a vulnerability

Report privately, through either channel:

- **GitHub:** [open a private security advisory](https://github.com/synvora-xyz/e2ee/security/advisories/new)
  for this repository (preferred).
- **Email:** support@synvora.xyz, with "Security" in the subject.

Please do not open a public issue, pull request or discussion for a
security problem.

A useful report says which component is affected (core, web or mobile
module, protocol design), what an attacker can achieve, and how to
reproduce it: a failing test, a sequence of messages, or a proof of concept.

## What to expect

- We acknowledge the report within a few working days.
- We keep you updated while we investigate and fix.
- We agree with you on when the issue is disclosed, and credit you in the
  advisory unless you prefer otherwise.

## Scope

In scope:

- the Rust core (`crates/synvora-e2ee`) and its WASM and C bindings;
- the client modules under `web/` and `mobile/`;
- the protocol and claims described in [docs/protocol.md](docs/protocol.md).

The Synvora service itself (servers, website, accounts) is covered by the
[security policy at synvora.xyz](https://synvora.xyz/security).

Already documented and therefore not vulnerabilities on their own: the
limitations listed under "Known limitations" in docs/protocol.md, such as
server-visible metadata and server-asserted group membership.

## Safe harbor

We will not pursue legal action against research done in good faith that
respects this policy: test only against accounts you own or have permission
to use, do not access other people's data, and do not degrade the service
for others.

## Supported versions

Only the current `main` branch, which matches what the Synvora apps ship.
