# TreasureFace Sponsor Kit

**Version 1.0.0 · 2026-12-17 · Direct storage sponsorship without a treasury or token**

TreasureFace lets a sponsor pay independent storage operators directly for keeping verified backups of open-weight AI archives. Payments go from the sponsor to the operator in quarterly arrears; there is no token, no protocol fee (`0 bps`), no shared balance, and no fourth object. This kit explains what the money buys, how to adopt an archive, how to preflight small pilots, and the safety and provenance rules that ship with the software. Nothing here is legal or financial advice.

---

## 1. What 25.375 cents per archive-month buys

The reference economics come from `crates/tf-manifest/tests/quantities.rs` using **decimal TB** (`M23`: `1 TB = 1000 GB = 10^12 bytes`, never binary TiB).

| Measure | Exact value | Basis in `tests/quantities.rs` |
|---|---:|---|
| Average archive size | **113.75 GB** (`0.11375` decimal TB) | Reference geometry |
| Shard rate — parity | **$3.00 / decimal TB-month** | 1 parity shard = `2.625¢` per month (`0.00875 TB × $3`) |
| Shard rate — systematic | **$2.00 / decimal TB-month** | 10 systematic shards = `1.75¢` each per month (`0.00875 TB × $2`) |
| Weighted archive-month | **25.375¢ exact** | `3 × 2.625¢ + 10 × 1.75¢`; not `3 × 2.63¢` |
| Full reference corpus (1,200 archives) | **$304.50 / month** | `25.375¢ × 1,200` |
| Annual storage | **$3,654 / year** | `$304.50 × 12` |
| Annual all-in | **$4,842 / year** | Storage plus `$99/month` overhead (`$1,188/year`) |

One **25.375 cent archive-month** is a direct storage-retainer payment for an average 113.75 GB archive across 13 shards (3 parity, 10 systematic) for one month. The sponsor's software verifies possession with 40-challenge `drand` quicknet rounds and pays only for passing rounds, pro-rata, in quarterly arrears with a ≥90% quarterly pass-rate floor (`D47`). It is a storage payment — not a token, not a financial product, and not a warranty of future availability.

`M17` batches payouts at **≤15 payees per transaction** within the 16-output consensus cap; the reference 8,884-slot corpus maps to 198 quarterly transactions (1.24% quarterly fee drag in the test model). A single-archive sponsor's 13 payees fit in one 15-payee transaction per quarter (roughly 2.5% monthly-equivalent fee drag in the test model), with a **$0.02 minimum output**.

## 2. Adopt your own model: step by step

1. **Browse or curate.** Browse open archives ordered by `btmh` only (an arbitrary, stable hash order), or load an attributed third-party `kind:30004` curation list and inherit that curator's disclosed choices. The board has no editorial ordering.
2. **Pick an archive you want to fund.** Check its license, size, and `D46` tier in the dated census (baseline measured 2026-12-15: 2,320 unique archives / 195.981 decimal TB; see [`docs/G1-EVIDENCE.md`](./G1-EVIDENCE.md)). Do not fund pickle-flagged archives for a G5 pilot.
3. **Inspect operator `CLAIM`s.** Operators publish signed `kind:32031` offers with `d = <btmh>:<superblock_index>:<shard_index>` and an acceptance rate. Only verified `CLAIM` events become payment recipients.
4. **Preflight the pilot.** For G5, use the **4–10 GB decimal** small permissive pilot range and run `preflight_pilot` before sponsoring. The 90% `D47` floor must clear `$0.02` at the accepted rate (§3).
5. **Configure sponsor policy.** Set the monthly spend cap, rate band, human-tap-approved `(archive_btmh, operator_pubkey)` pairings, M13 distinct-ASN/provider quorum floor per archive, and sub-minimum policy. All four §5.6 auto-pilot controls are fail-closed (§4).
6. **Probe and verify.** `tf-probe` derives 40 challenges from public `drand` quicknet, checks BEP-52 proofs over standalone TCP with `RETRY` and per-IP token buckets, and replays immutable `kind:2032` transcripts. `M15` passes a round only at 40/40.
7. **Settle directly in quarterly arrears.** After the quarter, compute passing rounds against the exact `>= 90%` `D47` floor and pay operators directly (Monero default; Lightning opt-in) via the `M17` ≤15-payee batcher. Keep surplus in the sponsor wallet or redirect it at payment time; no third party stores sponsor funds.

## 3. G5 4–10 GB pilot preflight and `$0.02` no-IOU rule (Issue #15)

The payment builder uses exact integer micro-USD: `MICRO_USD_PER_USD = 1_000_000`, `MIN_OUTPUT_MICROUSD = 20_000` (`$0.02`), and decimal bytes `1_000_000_000_000` per TB. A zero-round quarter returns zero; a claim earns zero when `passed_rounds * 10 < total_rounds * 9`; otherwise:

`quarterly_payout_micro_usd = floor(rate_micro_usd * shard_bytes * 3 * passed_rounds / (10^12 * total_rounds))`

The 90% pilot-floor preflight uses 9 passing rounds out of 10:

| Pilot archive (decimal GB) | Rate | 90% floor payout | `$0.02` floor result |
|---:|---:|---:|---|
| 2 GB | `$2.00 / TB-mo` | `$0.0108` (`10,800` micro-USD) | shortfall `$0.0092` (`9,200` micro-USD); does not clear |
| 4 GB | `$2.00 / TB-mo` | `$0.0216` (`21,600` micro-USD) | clears by `$0.0016` |

The G5 pilot rule therefore uses **4–10 GB decimal** to clear the `$0.02` output floor at the minimum qualifying 90% pass rate. At settlement, the builder never emits a dust output below `$0.02` and never creates a carry-over IOU or balance:

- **`RoundUpWithinCap` (default):** a qualifying sub-`$0.02` output is rounded up to `$0.02` only when the sponsor's configured monthly spend cap has room; the rounded amount is counted against the cap, with no carry-over state and a micro-gift of at most 1.9¢.
- **`SkipStrictCap`:** never rounds up; the output is skipped with an explicit warning and zero dust.
- A failed or forfeited round pays `0`; if the cap cannot fit a round-up, the claim is skipped with a warning rather than overrunning the cap.

## 4. All four §5.6 auto-pilot safety constraints

`tf-probe::payment::build_payment_batch` enforces all four constraints before producing a batch:

| Constraint | Behavior | Error when violated |
|---|---|---|
| Monthly spend-asset cap | Sum of emitted outputs (including round-ups) must stay `<= monthly_spend_cap_micro_usd`; fails closed | `SpendCapExceeded` |
| Published rate band | Each claim's accepted rate is clamped to `[min_rate_micro_usd, max_rate_micro_usd]` and paid at the clamped rate | `InvalidPolicy` for an invalid band |
| First-pairing human tap | Payment requires the exact `(archive_btmh, operator_pubkey)` pairing in the sponsor's approved set; automatic first payments are refused | `HumanTapRequired` |
| M13 quorum | Each archive needs the configured minimum distinct operator ASNs and providers from settlement facts; missing quorum fails closed | `QuorumIncomplete` |

Supporting rules: every recipient is a `&VerifiedClaim` (no raw payout string input), batching caps at 15 outputs per transaction and never merges distinct recipients, and the protocol fee is always `0 bps`.

## 5. Signed-CLAIM-only payout address lock

The payout destination can only be obtained through `verify_claim`, which verifies the canonical NIP-01 event id (`SHA-256` of the serialized `[0, pubkey, created_at, kind, tags, content]`) and the BIP-340 Schnorr signature over that id using the event's public key.

- `PayoutAddress` and `VerifiedClaim` have private fields; `verify_claim` is their sole constructor.
- `kind:32031` tags are validated (`d = <btmh>:<superblock_index>:<shard_index>`, `archive`, `superblock`, `shard`, `piece_range`, `commitment_root`, `payout`, `rate_accepted` as a positive exact decimal, `funded_through_round`, `t=claim`; content must be empty).
- Tampered, unsigned, forged, or wrong-signer `CLAIM` events are rejected before any payout destination exists.
- `build_payment_batch` accepts only `&[VerifiedClaim]` plus non-address `ClaimFacts`; there is no API that accepts a raw payout address string.
- `funded_through_round` is an operator assertion coarsened to 1,000-round buckets (`M19`: round `99,600` → bucket `99`), not a proof of funding.
- `protocol_fee_bps == 0` on every payment, and maintainer keys are disjoint from paid `CLAIM` keys (`M20`).

## 6. Opt-in sponsor badge spec (verified-CLAIM-only provenance)

A sponsor may optionally display a static, neutral badge on its own site to disclose that its payment flow uses only verified `kind:32031` `CLAIM` destinations. The badge is opt-in and carries no certification of archive health, operator performance, or legal/financial status.

**Required badge text (or exact equivalent):** `TreasureFace sponsor · verified-CLAIM payments only`

**Minimal static snippet (no scripts, trackers, or external calls):**

```html
<a class="tf-sponsor-badge"
   data-tf-badge="verified-claim-only"
   data-tf-spec="docs/SPONSOR-KIT.md"
   href="docs/SPONSOR-KIT.md">TreasureFace sponsor · verified-CLAIM payments only</a>
```

**Disclosure rules:**

- Display only if the sponsor's configured payment flow consumes `tf-probe`-verified `CLAIM` outputs for payout destinations and does not accept raw payout addresses.
- Keep the badge and its `data-tf-spec` link to `docs/SPONSOR-KIT.md` visible; do not use it to imply that TreasureFace approves the sponsor, directs funds, or orders archives by popularity. The badge is not a directory entry and carries no editorial ordering.
- The badge discloses only verified-CLAIM provenance, `0 bps` protocol fee, and direct sponsor-to-operator settlement. It must not be combined with token, yield, treasury, or future-availability language, and must not include remote scripts, pixels, or tracking.
- A sponsor who stops using verified-CLAIM-only payouts must remove the badge. Sponsors may add their own dated disclosure link, but the badge itself stays static and offline-readable.

---

*Quick links: [`docs/CHARTER.md`](./CHARTER.md) · [`docs/VOICE.md`](./VOICE.md) · [`docs/G1-EVIDENCE.md`](./G1-EVIDENCE.md) · [`docs/OPERATOR-FIELD-CARD.md`](./OPERATOR-FIELD-CARD.md) · [`docs/ROADMAP.md`](./ROADMAP.md).*
