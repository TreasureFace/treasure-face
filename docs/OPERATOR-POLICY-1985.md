# TreasureFace Per-Operator Policy Labels (`kind:1985`)

**Version 1.0.0 · 2026-12-18 · Grounded in Spec v3.0.5 §2.5, §7, `D2`, Rule 2, `D43`**

TreasureFace has no central exclusion list. Rule 2 and `D2` dissolved the former global
list into signed, per-operator NIP-32 `kind:1985` label events. Each storage operator
publishes its own local policy under its own key; clients read those policies and filter
locally. Nothing is globally removed and nothing is globally permitted.

This document explains the operator-local policy model, the exact event shape, how an
operator publishes `store`, `skip`, or `review` labels for an archive `btmh`, and how
clients apply the labels locally without a central authority.

## 1. Why `D2` dissolved the global list

A global exclusion list needs a party to decide what is excluded for everyone. That
would imply a central authority, a shared enforcement point, and a privileged override
surface that the rest of TreasureFace does not have: there is no treasury, no fourth
object, no protocol fee, and no admin override key.

`D2` therefore dissolved the global list. The policy mechanism is instead the set of
NIP-32 `kind:1985` label events signed by each storage operator:

- Every operator decides which archives it is willing to store, skip, or review.
- The decision is scoped to the signing operator's own `pubkey`, never to all
  operators.
- A client chooses which operators' policies to read and applies those local labels to
  its own view or selection.
- No event, maintainer key, relay, or maintainer manifest can create a global
  exclusion list, a global allowlist, or an administrator-controlled policy switch.
- Archive ordering remains `btmh` only; policy labels are local filters, not a
  popularity order or a promoted set.

This is Rule 2 in practice: each operator publishes its own policy and chooses which
archives it will hold; clients filter locally.

## 2. NIP-32 `kind:1985` event shape

A policy event is a canonical NIP-01 event with `kind: 1985` and an empty `content`
string. The three required tags are:

| Tag | Value | Meaning |
|---|---|---|
| `L` | `["L", "treasureface.operator-policy"]` | Declares the label namespace |
| `l` | `["l", "store" \| "skip" \| "review", "treasureface.operator-policy"]` | Records the operator's local decision with the namespace mark |
| `btmh` | `["btmh", "<1220-plus-64-lowercase-hex>"]` | Identifies the target archive by canonical BEP-52 `btmh` |

The root envelope requires `id`, `pubkey`, `created_at`, `kind`, `tags`, `content`, and
`sig`. The `id` is the 64-lowercase-hex SHA-256 of the canonical NIP-01 serialization;
`pubkey` is the operator's 64-lowercase-hex x-only public key; `sig` is the
128-lowercase-hex BIP-340 Schnorr signature over the event id; `created_at` is an
integer Unix timestamp; and `kind` is exactly `1985`.

The three decisions are local meanings only:

- **`store`** — this operator is willing to store and serve this archive.
- **`skip`** — this operator declines to store this archive under its own policy.
- **`review`** — this operator wants a local review before making a `store` or `skip`
  decision.

`skip` is not a global removal, `store` is not a global permission, and `review` is not
a relay instruction. Each label applies only to the signing operator's own `pubkey`.

### Operator-local scope and rejected fields

The schema is strict and rejects anything outside this local event shape:

- `additionalProperties: false` on the root rejects extra fields such as global-ban,
  global-allowlist, or admin override controls.
- Exactly three tags are allowed. Extra tags, a `p` target for another operator, a
  global policy marker, or a relay instruction are rejected.
- The `L` namespace is exactly `treasureface.operator-policy`.
- The `l` decision is exactly `store`, `skip`, or `review`, marked with
  `treasureface.operator-policy`.
- The `btmh` target must match `^1220[0-9a-f]{64}$`.
- `content` must be the empty string, so policy meaning cannot be hidden in free text.
- The signing `pubkey` is the sole scope of the policy; there is no separate global
  authority or admin key field.

## 3. Operator publish steps

1. Decide the local policy for one archive: `store`, `skip`, or `review`.
2. Use your own operator key. Do not sign with another operator's key or a maintainer
   key, and never commit the secret key.
3. Copy `governance/templates/operator-policy-1985.template.json` and replace every
   placeholder marker with real values:
   - `<64-lowercase-hex-sha256-of-canonical-nip01-event>` with the canonical event id;
   - `<64-lowercase-hex-operator-x-only-pubkey>` with your own public key;
   - `<unix-timestamp-seconds>` with the integer creation timestamp;
   - `<store|skip|review>` with exactly one decision;
   - `<1220-plus-64-lowercase-hex-archive-btmh>` with the target archive `btmh`;
   - `<128-lowercase-hex-bip340-schnorr-signature>` with the BIP-340 signature over
     the event id.
4. Set `kind` to `1985` and leave `content` as `""`.
5. Compute the canonical NIP-01 event id and sign it with your operator key.
6. Validate the finished event against
   `governance/schemas/operator-policy-1985.schema.json`, then publish it to relays.
7. To change your local decision later, publish a newer valid `kind:1985` event for
   the same archive under your own key. Other operators' policies are unaffected.

The repository template is placeholder-only. It contains no fabricated signature,
public key, `npub`, or secret key; an operator replaces placeholders only after
performing real local signing.

## 4. Client-side local filtering

Clients do not treat `kind:1985` as a global authority feed. A client:

1. Chooses which operator public keys it will follow for local policy.
2. Verifies every candidate event's canonical NIP-01 id and BIP-340 signature against
   its `pubkey` before reading tags.
3. Validates the exact schema: namespace `treasureface.operator-policy`, a single
   `store`/`skip`/`review` label, a canonical `btmh` target, and empty `content`.
4. Keeps the policy scoped to that operator key. For each archive `btmh`, the client may
   use the newest valid label from that operator to decide how to show or select the
   archive for that operator.
5. Applies the result locally:
   - `store` makes the archive an eligible storage choice for that operator's own view;
   - `skip` hides or excludes it only from that operator's local filtered view;
   - `review` marks it for local review instead of silently accepting or globally
     rejecting it;
   - no valid label means the client makes no policy claim for that operator.
6. Never converts one operator's `skip` into a global ban, never converts one
   operator's `store` into a global allowlist, and never lets another operator's label
   change an unrelated operator's policy.

Because each client chooses its operator set and filters locally, no central authority
is needed and no global list exists. The `btmh` sort order of the archive set is not
changed by any `kind:1985` label.

## 5. Validation checklist

- `kind` is exactly `1985`.
- `content` is `""`.
- `tags` contains exactly the namespace `L`, one `l` decision
  (`store`/`skip`/`review`), and one canonical `btmh` target.
- `id`, `pubkey`, and `sig` are lowercase hex of lengths 64, 64, and 128.
- The event is signed by the operator whose `pubkey` scopes the policy.
- No global-ban, global-allowlist, admin-override, or extra policy fields exist.
- The finished event validates against
  `governance/schemas/operator-policy-1985.schema.json`.
