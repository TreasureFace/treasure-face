# NIP-TF: TreasureFace Storage Claims, Attestations, and Parity Sidecars

**Status: DRAFT — not yet registered.** This document is an upstream-ready draft for
`nostr-protocol/nips` and `nostr-protocol/registry-of-kinds`, currently open for upstream
review in [`nostr-protocol/nips#2587`](https://github.com/nostr-protocol/nips/pull/2587)
and [`nostr-protocol/registry-of-kinds#26`](https://github.com/nostr-protocol/registry-of-kinds/pull/26).
Kind numbers below are candidate assignments checked for collisions on 2026-12-15; they
are **not registered** and MUST NOT be published to public relays as TreasureFace events
until the upstream NIP pull request and kind-registry update are merged. The vocabulary
freezes at first public publish, not at first commit.

## Abstract

TreasureFace coordinates direct, quarterly storage payments for open-weight AI archives.
It uses three new Nostr event kinds plus existing NIP-32 and NIP-51 kinds:

- `kind:32030` — witnessed parity sidecar for BEP-52 hybrid archives.
- `kind:32031` — operator-signed storage `CLAIM` offer.
- `kind:2032` — immutable 40-challenge probe `ATTESTATION` transcript.
- `kind:1985` — NIP-32 per-operator storage policy labels.
- `kind:30004` — NIP-51 attributed curation sets, used as third-party lenses.

All events are NIP-01 events signed with BIP-340 Schnorr over the canonical event id.
The only trust root for an archive is its BEP-52 manifest hash; relay clients verify
events locally and never rely on an operator-held balance, treasury, or global list.

## Event kind allocation

| Kind | Range | Type | Candidate use |
|---:|---|---|---|
| `32030` | 30000 ≤ n < 40000 | addressable | Witnessed parity sidecar (`d = <btmh>:<witness_pubkey>`) |
| `32031` | 30000 ≤ n < 40000 | addressable | Storage `CLAIM` offer (`d = <btmh>:<superblock_index>:<shard_index>`) |
| `2032` | 1000 ≤ n < 10000 | regular | Immutable 40-challenge probe transcript |
| `1985` | 1000 ≤ n < 10000 | regular | Existing NIP-32 per-operator policy labels |
| `30004` | 30000 ≤ n < 40000 | addressable | NIP-51 attributed curation lens |

`kind:32030` and `kind:32031` are addressable events keyed by kind, pubkey, and `d` tag.
`kind:32030` records are keyed by archive `btmh` and witness public key; `kind:32031`
records are keyed by archive `btmh`, superblock index, and shard index so an operator can
publish updates in place. `kind:2032` is a regular event and is immutable: relays and
clients MUST NOT treat it as replaceable, because quarterly settlement needs the full
90-day history of round transcripts. `kind:1985` labels are scoped to the signing
operator's pubkey; `kind:30004` lists are third-party curation lenses, not global
exclusions. `kind:2003` (NostrFace manifests), `kind:30001` (deprecated NIP-51 pin list),
and `kind:1985` are distinct vocabulary and MUST NOT be repurposed.

### Registry-of-kinds rows

Ready-to-paste rows for the upstream kind registry (candidate rows collision-checked
against the registry on 2026-12-15; recheck at submission time):

| Kind | Event type | Description |
|---:|---|---|
| `32030` | addressable | TreasureFace witnessed parity sidecar for BEP-52 hybrid archives |
| `32031` | addressable | TreasureFace operator-signed storage CLAIM offer |
| `2032` | regular | TreasureFace immutable 40-challenge probe attestation transcript |
| `1985` | regular | Existing NIP-32 labels; used by operators as local TreasureFace storage policy |
| `30004` | addressable | NIP-51 curation sets; used as attributed third-party archive lenses |

## Common NIP-01 envelope

All TreasureFace events use the canonical NIP-01 envelope:

```json
{
  "id": "<64 lowercase hex: SHA-256 of canonical [0,pubkey,created_at,kind,tags,content]>",
  "pubkey": "<64 lowercase hex x-only public key>",
  "created_at": 1693103364,
  "kind": 32030,
  "tags": [["<name>", "<value>"]],
  "content": "<string; JSON text for kinds 32030 and 2032, empty for 32031>",
  "sig": "<128 lowercase hex BIP-340 Schnorr signature over the 32-byte id>"
}
```

Event ids MUST match the canonical NIP-01 serialization and signatures MUST verify
against `pubkey`. Tags are two-element string arrays (`["name", "value"]`); the order of
tags is not significant unless a kind states otherwise. The pinned wire vectors in
`spec/vectors/wire/` use synthetic pubkeys and all-zero `sig` placeholders; a zero
signature is a fixture placeholder, never a valid production event.

## `kind:32030` — witnessed parity sidecar

`kind:32030` is an addressable event published by a witness for a BEP-52 hybrid archive.
It carries the witnessed parity commitment needed to verify parity probes the same way
as systematic probes. It is strictly outside the torrent `info` dictionary and never
replaces `btmh`/`btih` identity.

### Tags

Exactly four tags are required:

| Tag | Value | Meaning |
|---|---|---|
| `d` | `<btmh>:<witness_pubkey>` | Addressable id; canonical lowercase `btmh` and 64-hex witness pubkey |
| `archive` | `<btmh>` | Canonical BEP-52 `1220` + 64-hex archive hash |
| `witness` | `<witness_pubkey>` | 64-hex x-only pubkey of the witnessing operator |
| `t` | `parity-sidecar` | Event type marker |

The event `pubkey`, the `witness` tag, and the final component of `d` MUST be equal; the
`archive` tag and first component of `d` MUST equal the content `btmh`. All hashes and
keys are lowercase hexadecimal.

### Content

`content` is a JSON text object with `schema: "treasureface.parity-sidecar.v1"`:

- `btmh`: canonical BEP-52 archive hash (`1220` prefix plus 64 lowercase hex chars).
- `parity_matrix`: object with `field: "GF(2^8)"`, `primitive_polynomial: "0x11d"`,
  `form: "block-transposed Cauchy (M14′)"`, `k`, `m`, and `cell_bytes_by_L` mapping
  admissible power-of-two piece lengths `L` (`256 KiB ≤ L ≤ 256 MiB`) to
  `cell_bytes = 16,384 / (L / 16,384)`. The layout is M14′ block-transposed
  Reed–Solomon over GF(2^8).
- `parity_piece_layers`: object `{entries, piece_length}` describing the BEP-52 tree
  layering for parity pieces; `piece_length` is an admissible `L`.
- `parity_roots`: ordered array of 64-hex Merkle roots, one per parity row in stored
  order (length `m`). These are BEP-52 Merkle roots, not flat blob digests.
- `piece_layout`: `"per-file piece-aligned sequence (D45); final partial piece of each
  file zero-padded to L before RS encode"`.
- **Optional D50 `blob_hashes`:** an array of lowercase 64-hex flat `SHA-256(raw_bytes)`
  digests for serving pieces on Blossom `BUD-01` `GET /<sha256>`. It is separate from
  BEP-52 Merkle `piece_layers`/`parity_roots` and MUST NOT be conflated with them.
  `blob_hashes` covers full systematic pieces (`L` bytes), short final tails and
  single-piece files (exact unpadded file-slice length), and M14′ parity pieces
  (`L` bytes, transposed `[cell][block]` order). The pinned v3.0.3 vector omits this
  optional field for compatibility; D50-aware sidecars MAY include it. Clients serving
  from Blossom verify both the flat blob digest and the committed BEP-52 Merkle tree or
  parity root.

D45 maps each real file's pieces 1:1 to BEP-52 piece layers and zero-pads every partial
final piece to `L` before parity encoding. Clients MUST reject parity matrices or roots
that do not match the authenticated manifest geometry. A sidecar does not establish
availability or a payment obligation by itself.

## `kind:32031` — storage `CLAIM` offer

`kind:32031` is an addressable operator-signed offer to store a shard for a sponsor.
It is an offer, not a registration and not a custody claim. The payout destination is
only obtained from a signature-verified `CLAIM`; no raw payout-address input is accepted
by the settlement builder.

### Tags

Exactly ten tags are required:

| Tag | Value | Meaning |
|---|---|---|
| `d` | `<btmh>:<superblock_index>:<shard_index>` | Addressable id; canonical lowercase `btmh` and decimal indices |
| `archive` | `<btmh>` | BEP-52 archive hash |
| `superblock` | decimal integer string | Superblock index, starting at `0` |
| `shard` | decimal integer string | Shard index within the superblock |
| `piece_range` | `<start>-<end>` | Inclusive piece range, decimal start ≤ end |
| `commitment_root` | 64 lowercase hex | Merkle commitment root for the claimed range |
| `payout` | rail address | Direct Monero subaddress (`monero:`) or BOLT12 offer (`lno1`/`lightning:lno1`) |
| `rate_accepted` | positive decimal | Integer micro-USD per decimal TB-month, up to 6 fractional digits |
| `funded_through_round` | decimal integer string | Operator-signed funding assertion (M19) |
| `t` | `claim` | Event type marker |

The first three components of `d` MUST match the `archive`, `superblock`, and `shard`
tags. `rate_accepted` is a positive finite decimal (`$1.00 = 1000000` micro-USD) and is
clamped to the sponsor policy rate band at settlement. `payout` MUST name one of the M8
settlement rails `{xmr, bolt12}`: `xmr` is a direct Monero subaddress with the `monero:`
prefix (default), and `bolt12` is a direct BOLT12 offer with an `lno1` or
`lightning:lno1` prefix (opt-in). Mint rails, Cashu, external custodians, and empty
payloads are rejected. `funded_through_round` is explicitly an **operator-signed assertion**, not a
proof of funding; clients coarsen it into 1,000-round buckets for visibility (M19) and
may redirect to unfunded slots without changing the offer.

`content` MUST be the empty string. A `CLAIM` is an offer only; republishing with the
same `d` replaces it in place, and the event signature is verified before any payout
destination is exposed. First public `CLAIM` publishing is blocked by the project's
registration and named-maintainer preconditions.

## `kind:2032` — probe `ATTESTATION` transcript

`kind:2032` is a regular, immutable NIP-01 event carrying one 40-challenge probe-round
transcript. It is not addressable and MUST NOT be replaceable: a later round MUST NOT
overwrite an earlier round's transcript, because quarterly arrears require at least
90 days of round history to remain replayed and auditable. Relays and clients MUST
preserve each round as a separate event.

### Tags

Exactly six tags are required:

| Tag | Value | Meaning |
|---|---|---|
| `d` | `<btmh>:<shard_index>:<round>` | Transcript locator tag; must agree with content |
| `archive` | `<btmh>` | BEP-52 archive hash |
| `shard` | decimal integer string | Shard index |
| `round` | decimal integer string | Probe round number |
| `drand_round` | decimal integer string | Public drand Quicknet round number |
| `t` | `attestation` | Event type marker |

The `round`, `shard`, `archive`, and `drand_round` tags MUST agree with the content
fields (`round`, `shard_index`, `archive_btmh`, `drand_round`).

### Content

`content` is a JSON text object with `schema: "treasureface.attestation-transcript.v1"`:

- `archive_btmh`, `shard_index`, `round`, `drand_round`: as above.
- `seed_sha256_hex`: 64-hex SHA-256 seed derived from the Quicknet signature;
- `operator_signature`: 128-hex operator transcript signature field (the pinned fixture
  uses a zero placeholder; outer NIP-01 signature verification is mandatory);
- `challenge_count`: exactly `40`;
- `challenges`: exactly 40 objects `{block, index, kind, passed, piece, response_time_ms}`
  where `index` covers `0..39` exactly once, `kind` is `"sweep"` or `"spot"`, `block` and
  `piece` are non-negative integers, `passed` is boolean, and `response_time_ms` is in
  `1..=5000` (the per-probe 5 second deadline);
- `passed_challenges`: integer count of challenges with `passed == true`;
- `round_passed`: boolean, true **only** when all 40 challenges passed (`40/40`).

The transcript is binary at round level (M15): `≤ 39/40` passes does NOT earn a passing
round. Quarterly aggregation (D47) is applied separately by the sponsor client across
the quarter's passing rounds, subject to the ≥90% quarterly floor. A client MUST reject a
transcript whose counts or `round_passed` disagree, whose tag/content fields disagree, or
whose 40 challenge indices are duplicated, missing, or outside `0..39`.

## `kind:1985` — per-operator policy labels

`kind:1985` is the existing NIP-32 label event kind used for a per-operator storage
policy. It is not a new kind assignment. Labels are scoped to the signing operator's
`pubkey`, never global:

- `["L", "treasureface.operator-policy"]` declares the label namespace;
- `["l", "store" | "skip" | "review", "treasureface.operator-policy"]` records the local
  policy decision for a target; and
- `["btmh", "<archive btmh>"]` identifies the target archive.

A policy event is valid only for actions by its own signer. Clients filter locally using
the operator's own policy and MUST NOT interpret any `kind:1985` event as a global ban,
global allowlist, administrator override, or pooled fund. The complete schema and
copy-paste template are governance artifacts maintained alongside this draft.

## `kind:30004` — attributed curation lenses

`kind:30004` is the existing NIP-51 curation-set kind, used as a third-party lens over
archive hashes. Curators publish attributed choices under their own key; clients that
subscribe to a lens inherit the curator's disclosed editorial choices and must keep the
attribution visible. The board itself sorts by `btmh` only and offers no editorial
ordering, priority order, or popularity signal. `kind:30001` is the deprecated NIP-51
pin/bookmark list and MUST NOT be used as curation. Empty or missing lenses do not
change archive identity or settlement eligibility.

## Validation and security considerations

- Validate canonical NIP-01 event ids and BIP-340 Schnorr signatures before trusting any
  field, including `payout`, `parity_roots`, or attestation content.
- Published JSON Schemas use Draft 2020-12 and describe the inner `content` object under
  `$defs.content` for `kind:32030` and `kind:2032`; NIP-01 `content` itself remains a
  JSON text string.
- `kind:32030` sidecars and `kind:32031` claims are scoped by `d`; implementations must
  enforce tag/content agreement and reject malformed hex, non-canonical indices, and
  unsupported rail prefixes.
- A `kind:2032` event is immutable history. Replacing or truncating a stored round
  invalidates auditability; clients must retain all rounds for the arrears window.
- No event authorizes an administrator override, a protocol fee, a treasury, a mint, or
  a global exclusion list. Settlement remains direct sponsor-to-operator in integer
  micro-USD with zero protocol fee and no custodian.

## Reference registration checklist

Before first public publish, upstream maintainers must merge this NIP (or an equivalent
accepted NIP) and add the new `32030`, `32031`, and `2032` rows to the kind registry.
The open upstream PRs are
[`nostr-protocol/nips#2587`](https://github.com/nostr-protocol/nips/pull/2587) and
[`nostr-protocol/registry-of-kinds#26`](https://github.com/nostr-protocol/registry-of-kinds/pull/26).
Until both are merged this document remains a **DRAFT — not yet registered**.
