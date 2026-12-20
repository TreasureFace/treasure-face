# TreasureFace Maintainers — Named and Boring Posture (`D33` / `M20`)

**Version 1.0.0 · 2026-12-18 · Grounded in Spec v3.0.5 §7, `D33`, `M20`, and Hard Gate Rule 3**

TreasureFace maintainers are **named and boring** (`D33`). A public repository, public
identity, public key, and public gate results make the `M20` assertions checkable by
anyone. This document is the operating runbook for the key ceremony, the three-clause
`M20` verification guide, and the exact `G5` pre-publish flip.

Both the **`D33` human key ceremony (effective 2026-12-20)** and the **upstream `D43`
NIP/registry PRs are complete** and live for upstream review
([`nostr-protocol/nips#2587`](https://github.com/nostr-protocol/nips/pull/2587),
[`nostr-protocol/registry-of-kinds#26`](https://github.com/nostr-protocol/registry-of-kinds/pull/26)).
The repository ships in the **active publish-ready posture**:

- `governance/MAINTAINERS.json`: `schema: "treasureface.maintainers.v1"`,
  `status: "active"`, `publish_ready: true`, one named maintainer entry recorded with
  `effective_date: "2026-12-20"` (`legal_or_public_name: "Evan Eugene Pincham"`,
  `github_handle: "VirtualMachinist"`, public BIP-340 `pubkey_hex`, matching BIP-173
  `npub`, public `contact`), `d43_nip_pr_url:
  "https://github.com/nostr-protocol/nips/pull/2587"`, `protocol_fee_bps: 0`, and
  `hard_gate_rule_3: { requires_named_maintainer: true, requires_d43_nip_pr: true }`.
- `governance/relay-manifest.json`: `admin_override_keys: []`,
  `supports_claim_mutation: false`, `global_exclusion_list: false`,
  `ranking_enabled: false`, `sort_order: "btmh-asc"`, `protocol_fee_bps: 0`, and
  `supported_kinds: [1985, 2032, 30004, 32030, 32031]`.

The ceremony entry records only public identity and public key material; no private key
material is stored in this repository. `M20` Clauses 1–3 are green against the live
manifest, and `docs/NIP-TREASUREFACE-DRAFT.md` remains honestly marked **DRAFT — not yet
registered** while the upstream PRs remain open for review.

## 1. `D33` posture

Maintainers accept a public identity and a public BIP-340 x-only public key so that a
stranger can check the `M20` claims without trusting a slogan or an anonymous set:

- **Named:** each entry in `governance/MAINTAINERS.json` records a real
  `legal_or_public_name`, `github_handle`, `pubkey_hex`, `npub`, `contact`, and
  `effective_date`.
- **Boring:** no party holds sponsor funds, no protocol fee is taken, and no relay or
  maintainer key has special power to alter a `CLAIM`, publish a global exclusion list,
  or add a popularity signal.
- **Accountable, not privileged:** maintainer keys run the repository and release
  process; they are never operator payout keys and are disjoint from paid `CLAIM`
  public keys (`M20` Clause 1).
- **Fail-closed:** before the ceremony the manifest has zero maintainers and
  `publish_ready: false`. The schema rejects `publish_ready: true` unless
  `status: "active"`, `maintainers` has at least one entry, and `d43_nip_pr_url` is a
  non-null URL.

## 2. Key ceremony runbook

The ceremony is a human-executed event. It produces public entries only; private key
material never enters the repository, pull requests, CI, chat, or documentation.

### 2.1 Preconditions

1. Confirm the maintainer is willing to be publicly named and to publish a public
   contact and BIP-340 x-only public key.
2. Confirm the maintainer will not use the maintainer key as a paid operator or storage
   `CLAIM` payout key.
3. Record the intended `effective_date` in ISO `YYYY-MM-DD` form.
4. Ensure the ceremony is performed by the named maintainer, on a trusted offline or
   hardware-backed environment, with no screen sharing or terminal history capture.

### 2.2 Generate the keypair offline

1. Generate a fresh BIP-340 secp256k1 keypair on an offline/air-gapped machine or
   hardware signer using reviewed tooling.
2. Keep the 32-byte secret key in hardware or an encrypted vault. Never commit it, paste
   it into an issue or pull request, export it to CI, or place its Bech32 secret form in
   any repository file.
3. Export only the public 32-byte x-only public key as 64 lowercase hexadecimal
   characters for `pubkey_hex`.

### 2.3 Derive and check the public `npub`

1. Derive the public Bech32 form with human-readable part `npub`, constant `1`,
   32-byte payload, and a valid BIP-173 checksum. This is the only key form stored in
   `npub`.
2. Decode the `npub` locally and verify that its 32-byte payload equals `pubkey_hex`
   byte-for-byte.
3. Reject mixed-case strings, wrong human-readable parts, tampered checksums, and any
   secret-key form. Record the public `npub` only; never record a secret key.

### 2.4 Populate the manifest entry

Add each real maintainer as one object in `maintainers` with exactly these fields:

| Field | Required value |
|---|---|
| `legal_or_public_name` | Real legal or public name; no placeholder or pseudonym |
| `github_handle` | Public GitHub handle for the named maintainer |
| `pubkey_hex` | 64 lowercase hex characters, exact x-only BIP-340 public key |
| `npub` | Valid public `npub` encoding matching `maintainers.schema.json` and decoding to `pubkey_hex` |
| `contact` | Public, non-empty contact channel for the named maintainer |
| `effective_date` | Date the entry becomes effective, ISO `YYYY-MM-DD` |

The `maintainers.schema.json` schema also enforces `protocol_fee_bps: 0` and the
Hard Gate Rule 3 flags. Every field except `maintainers` is required at the root.

### 2.5 Verify before committing

Run the repository governance checks (the schema validation and `M20` verifier are part
of the W8 governance gate and CI):

1. Validate `governance/MAINTAINERS.json` against
   `governance/schemas/maintainers.schema.json`.
2. Confirm every `npub` decodes with BIP-173 to its exact `pubkey_hex`.
3. Confirm `M20` Clauses 1–3 below pass.
4. Confirm the Rule 5/`D39` voice scan reports no banned verbs, no legacy project name,
   and no private paths or secret material.
5. Keep the secret key offline; evidence and pull requests contain public keys only.

## 3. `M20` three-clause verification guide

`M20` is Constitution Rule 6: no maintainer custody or protocol fee. The CI gate checks
all three clauses against repository data and the published manifest.

### Clause 1 — Maintainer public keys are disjoint from paid `CLAIM` public keys

**Assertion:** `maintainer pubkeys ∩ paid CLAIM pubkeys = ∅`.

1. Collect the set of `pubkey_hex` values from every active entry in
   `governance/MAINTAINERS.json`.
2. Collect the set of author public keys from signature-verified paid `CLAIM` events
   (`kind:32031`) and settlement inputs.
3. Require the intersection to be empty. A maintainer public key may not appear as a
   paid `CLAIM` operator key, and a maintainer may not receive sponsor settlement
   through the maintainer key.
4. During the pre-ceremony state `maintainers` is empty; the gate treats that as not
   ready rather than silently trusting an empty intersection, so `publish_ready` cannot
   become true until the ceremony is complete.

### Clause 2 — `PROTOCOL_FEE_BPS == 0`

**Assertion:** every payment carries zero protocol fee (`0 bps`).

1. Require `protocol_fee_bps` in `governance/MAINTAINERS.json` to be the integer `0`
   (schema `const: 0`).
2. Require `crates/tf-probe/src/payment.rs` to declare
   `pub const PROTOCOL_FEE_BPS: u16 = 0;`.
3. Require the compile-time assertion in `crates/tf-probe/src/monero.rs` to hold and
   require zero `relay_tx` calls in that module, so the repository contains no
   automatic relay or fee-taking transaction path.
4. The payment builder and settlement path add no fee output, no treasury output, and
   no fourth object.

### Clause 3 — Zero admin override keys and no relay special powers

**Assertion:** `governance/relay-manifest.json` exposes no key or switch that can alter
a `CLAIM`, publish a global exclusion list, or add a popularity signal.

Verify all of the following fields exactly:

| Field | Required value |
|---|---|
| `schema` | `"treasureface.relay-manifest.v1"` |
| `admin_override_keys` | `[]` (zero keys) |
| `supports_claim_mutation` | `false` |
| `global_exclusion_list` | `false` |
| `ranking_enabled` | `false` |
| `sort_order` | `"btmh-asc"` |
| `protocol_fee_bps` | `0` |
| `supported_kinds` | `[1985, 2032, 30004, 32030, 32031]` |

The relay declares only the five listed event kinds, preserves addressable event
semantics, and sorts by `btmh` only. Operators choose their own local
`kind:1985` policies; there is no global list, no editorial order, and no special key.

## 4. Exact `G5` pre-publish flip steps

The `D33` human key ceremony and upstream `D43` NIP/registry PRs are complete and live
for review (`nips#2587`, `registry-of-kinds#26`); `governance/MAINTAINERS.json` is
`status: "active"`, `publish_ready: true`, with
`d43_nip_pr_url: "https://github.com/nostr-protocol/nips/pull/2587"` and `M20` Clauses
1–3 green. Before any first public `CLAIM` / wire publish or live Monero spend, observe
these steps:

1. **Open the upstream `D43` NIP pull request** against `nostr-protocol/nips` (with the
   matching `registry-of-kinds` rows) and copy its URL into `d43_nip_pr_url`.
   *(Completed: [`nips#2587`](https://github.com/nostr-protocol/nips/pull/2587) and
   [`registry-of-kinds#26`](https://github.com/nostr-protocol/registry-of-kinds/pull/26)
   are live for review and `d43_nip_pr_url` is set. The draft NIP at
   `docs/NIP-TREASUREFACE-DRAFT.md` remains marked **DRAFT — not yet registered** until
   upstream merge.)*
2. **Complete the key ceremony** for every named maintainer and populate `maintainers`
   with real entries containing `legal_or_public_name`, `github_handle`, `pubkey_hex`,
   `npub`, `contact`, and `effective_date` (minimum one entry). *(Completed for the
   named maintainer on 2026-12-20; repeat for any future maintainer entry.)*
3. **Set `status` to `"active"`** only after every maintainer entry passes the schema
   and BIP-173 `npub` decode check. *(Completed 2026-12-20 after `npub` binding
   verification.)*
4. **Keep `protocol_fee_bps: 0`** and the `hard_gate_rule_3` flags `true`; keep the
   relay manifest at zero admin override keys and the exact Clause 3 values above.
   *(Completed: protocol fee is `0 bps` and the relay manifest Clause 3 values are
   green.)*
5. **Set `publish_ready` to `true`** only after steps 1–4 pass. The schema is
   fail-closed: `publish_ready: true` requires `status: "active"`, `maintainers` with
   `minItems: 1`, and a non-null `d43_nip_pr_url`. Never set `publish_ready: true` with
   an empty registry or without the NIP PR URL. *(Completed 2026-12-20: the manifest is
   `active` with `publish_ready: true` after steps 1–4.)*
6. **Run the full governance gate and CI**: validate `MAINTAINERS.json` against
   `maintainers.schema.json`, run the `M20` three-clause verifier and `npub` decoder,
   run the Rule 5/`D39` voice scan and site constitution tests, and require all CI
   checks green at the exact head.
7. **Observe the remaining G5 execution gates before first public publish:** upstream
   `D43` PRs merged, Field Guide deployment (GitHub Pages + Blossom `nsyte`), and the
   first live funded permissive archive (`4–10 GB` decimal) with the live sponsorship
   preflight satisfied. A `publish_ready: true` manifest records that the `D33`/`D43`
   preconditions are satisfied; the upstream review merge and G5 execution remain ahead.

## 5. Current audit status

- `D33`: the human key ceremony is complete (2026-12-20); `governance/MAINTAINERS.json`
  records the named maintainer with a public BIP-340 x-only `pubkey_hex` and matching
  BIP-173 `npub` binding under `status: "active"` and `publish_ready: true`.
- `D43`: upstream NIP/registry PRs are complete and live for review at
  [`nips#2587`](https://github.com/nostr-protocol/nips/pull/2587) and
  [`registry-of-kinds#26`](https://github.com/nostr-protocol/registry-of-kinds/pull/26);
  `d43_nip_pr_url` is set to the NIP PR URL and the NIP draft remains honestly marked
  **DRAFT — not yet registered** until upstream merge.
- `M20` Clauses 1–3: green against the live manifest and repository — Clause 1
  maintainer/paid-`CLAIM` disjointness is live against the single named maintainer key,
  Clause 2 locks `protocol_fee_bps: 0` and zero `relay_tx`, and Clause 3 relay manifest
  declares zero admin override keys, no claim mutation, no global list, no ranking,
  `btmh-asc` order, zero fee, and the five supported kinds.
- `Hard Gate Rule 3`: preconditions are satisfied — `status: "active"`,
  `publish_ready: true`, named maintainer recorded, and non-null https
  `d43_nip_pr_url`. Active G5 execution is Field Guide deployment (GitHub Pages +
  Blossom `nsyte`) and the first live funded permissive archive (`4–10 GB` decimal).
