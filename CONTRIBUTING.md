# Contributing to TreasureFace

Thanks for helping. TreasureFace is early (Phase 0 / W0) and governed by the
constitution and decisions in the TreasureFace specification (v3.0.3). Read
§7 and §9 of the spec before proposing protocol-facing changes.

## Workflow: PR branches only

- Work on a feature branch and open a pull request against `main`.
- Never push directly to `main` and never force-push.
- Writers do not self-merge; a separate reviewer merges once CI is green.
- Keep changes scoped and include evidence (test output or gate output) in the
  PR description.

## Quality gate: Rust-TOPS `parser-codec`

This workspace adopts Rust-TOPS at the workspace root as the `parser-codec`
class (`D49`). Before opening a PR, run:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo tops gate
```

`cargo tops gate` must pass on the Rust-TOPS tiers enabled in
`rust-tops.yaml` (format/lint, unit, doc, integration, coverage, CRAP,
diff-scoped mutation, property tests, and `cargo-deny`). `not-evaluated` is
not a pass. Tool versions are pinned in `rust-tops.lock`; a silent tool
upgrade is a methodology change.

CI (`.github/workflows/rust-tops.yml`) mirrors the gate and adds the
`parser-codec` fuzz-smoke job. Heavy builds and gates run on remote build
hosts (`apiary` first), never on a laptop.

## Constitution (§7) and framing rule (`D39`)

Every contribution must respect the six constitution rules:

1. No party holds funds.
2. No global exclusion list — each operator publishes their own `kind:1985`
   policy.
3. No ranking, priority order, or recommendation — the board sorts by `btmh`
   only.
4. No token.
5. No promise of resistance.
6. No maintainer custody or protocol rake (`M20`).

For Rule 5 and `D39`, **keep the nouns, police the verbs**. Names such as
`Lazarus`, `Extinction Detector`, `Tombstone`, and the four-tier ladder
(`DEAD`, `ENDANGERED`, `VULNERABLE`, `IMMORTAL`) may stay in code and docs.
Do not write sentences claiming the protocol defeats, circumvents, overrides,
or guarantees survival against a removal, and do not present a tier name as a
literal promise. Describe the corpus's measured condition, not the protocol's
power. `IMMORTAL` is an operationally thresholded tier label, not a literal
permanence claim.

## Maintainer posture (`D33`, `M20`)

Maintainers are **named and boring** (`D33`): a public repository, public
identity, and public gate results make Rule 6 checkable. `M20` requires zero
paid custody claims by maintainers, `protocol_fee_bps == 0`, and zero admin
override keys; CI checks are expected to enforce each clause. Do not add a
maintainer payout path, fee, or override key.

## Privacy guard (`D11`)

Telemetry and measurements are aggregate-only. Never commit raw peer IP
ledgers, personal data, tokens, or secrets. Secrets belong in the local
environment, never in the repository or Atrium notes.
