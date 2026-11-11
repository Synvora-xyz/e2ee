# Architecture decision records

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-e2ee-envelope-not-mls.md) | Per-recipient envelope (v2) instead of MLS | Superseded for new messages by 0002 |
| [0002](0002-e2ee-olm-megolm-vodozemac.md) | Olm + Megolm via vodozemac (v3) | Accepted, shipped |
| [0003](0003-verification-sync-across-own-devices.md) | Cross-signing to share verification across own devices | Accepted, shipped |

The records were written in the Synvora monorepo. Paths to code published
here have been updated; other paths (server crates, app screens) refer to
code that is not part of this repository.
