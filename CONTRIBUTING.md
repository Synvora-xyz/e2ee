# Contributing

Thank you for looking into Synvora's encryption. Reviews, questions and bug
reports are the most valuable contributions to this repository.

## How this repository works

Synvora is developed in a private monorepo, and this repository is
generated from it automatically. Every commit here is an `Update from
upstream …` sync, so `main` always matches the code the apps ship.

Because of that, **pull requests are not merged here directly.** If a change
is accepted, we apply it upstream (crediting you in the commit) and it
reaches this repository with the next sync; the pull request is then closed
with a link to that commit.

## Issues

- **Security problems:** never in a public issue. Follow
  [SECURITY.md](SECURITY.md).
- **Bugs:** use the bug report form, with the commit you looked at and, if
  possible, a failing test.
- **Questions about the design:** use the protocol question form and link
  the file, ADR or section of [docs/protocol.md](docs/protocol.md).

## Pull requests

Small, focused changes are easiest to review. Before opening one:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked
scripts/build-wasm.sh && (cd web && npm test)   # when the core or web/ changed
```

Changes to a wire format or to the signing input must update the vectors in
`test-vectors/` (`node scripts/generate-e2ee-test-vectors.mjs`) and keep both
clients passing them. Changes to the protocol itself need a design record in
`docs/adr/` first.

## License of contributions

By submitting a contribution you agree that it is licensed under the
[Apache License 2.0](LICENSE), the license of this repository (section 5 of
the license).

## Code of conduct

Everyone taking part is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).
