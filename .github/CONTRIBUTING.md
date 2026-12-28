# Contributing to Wirelend

Thank you for helping. You do not need to write code: testing with a network adapter or a Windows version that nobody has
tried yet is just as useful.

By taking part, you agree to follow the [code of conduct](CODE_OF_CONDUCT.md).

## Report a bug

1. Search the [existing issues](https://github.com/Omeynu/wirelend/issues).
2. If it is new, [open a bug report](https://github.com/Omeynu/wirelend/issues/new/choose) and fill in every required field.

Report security problems [privately](SECURITY.md).

## Suggest a feature

Open a feature request and describe what you are trying to do before proposing a solution.

## Send a pull request

Open an issue first for anything larger than a small fix, so we can agree on the approach.

- Fix one thing per pull request, and link its issue.
- Follow the style of the surrounding code, and keep the change small. Code comments are in French; English is fine too.
- Add a test when you change the logic in `etat.rs`, `suivi.rs`, `memoire.rs` or `vue.rs`.
- Run `cargo test --lib`, then say what you tested by hand and on which Windows version.

[Building from source](../docs/building.md) covers the setup and the code layout.

Contributions are licensed under the [GPL v3](../LICENSE).
