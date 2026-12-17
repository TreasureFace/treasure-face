# TreasureFace Operator Field Card

**Version 1.0.0 · 2026-12-17 · Operator one-pager for G5/G6 storage pilots**

TreasureFace pays independent storage operators directly, in quarterly arrears, to keep backup copies of open-weight AI archives. This card is the operator summary of what you commit to, how you prove it, and how payment works. Nothing here is legal or financial advice.

---

## 1. What you do

- Choose the archives you are willing to store and publish your own NIP-32 `kind:1985` policy. There is no global exclusion list and no global mandate.
- Keep the assigned systematic and parity pieces available for `tf-probe` challenge rounds. Each round is derived from public `drand` quicknet randomness and must complete within the 5 second per-probe deadline (`D23`).
- Publish signed `kind:32031` `CLAIM` offers for the archive shards you serve. A `CLAIM` is an offer, not a registration.
- Get paid directly by the sponsor in quarterly arrears: sponsor → operator, with no token, no protocol fee (`protocol_fee_bps == 0`), and no fourth object.

## 2. Retainer tiers (`M16`, decimal TB)

All storage rates use **decimal TB** (`M23`: `1 TB = 1000 GB = 10^12 bytes`).

| Tier | Rate | Unit |
|---|---:|---|
| Parity shard | **$3.00** | per decimal TB-month |
| Systematic shard | **$2.00** | per decimal TB-month |
| Floor retainer | **$1.28** | per decimal TB-month |

The weighted reference for an average 113.75 GB archive across 13 shards (3 parity + 10 systematic) is exactly **25.375 cents per archive-month** (`3 × 2.625¢ + 10 × 1.75¢`), matching `crates/tf-manifest/tests/quantities.rs`.

## 3. Quarterly arrears, exact 90% `D47` floor, binary `M15`

- Payment settles in **quarterly arrears**, pro-rata by passing rounds.
- Each 40-challenge round is binary (`M15`): a round passes only at **40/40**; 39/40 fails the round and does not count toward the quarter.
- A quarter qualifies only when `passed_rounds * 10 >= total_rounds * 9` (exactly **90%** or better). For a 66-round quarter, 60 passing rounds qualify (`60 × 10 >= 66 × 9`); 59 do not (`59 × 10 < 66 × 9`).
- Below the 90% floor, the quarterly payout for that claim is **$0**. Above it, payout is the exact integer micro-USD pro-rata amount for the passing rounds.
- The `$0.02` minimum output rule (`M17`) means the sponsor never emits a dust output below `$0.02`: a qualifying sub-minimum amount is either rounded up to `$0.02` within the sponsor's configured cap (default `RoundUpWithinCap`) or skipped with an explicit warning (`SkipStrictCap`). There is no IOU, balance, or rollover.

## 4. `M12` SLA: 4 wake-ups per slab-year, `$0` rescue jackpot

Waking a `DEAD` archive from cold storage is an included SLA duty: up to **4 wake-ups per slab-year** (`M12`). There is **no rescue jackpot** — restoring a cold archive is normal operator work, not a bonus event. This removes the incentive to let a swarm starve to trigger a payout (the Arsonist–Firefighter failure mode). Egress beyond the included wake-ups, paid downloads, and optional commercial pinning can be priced separately by the operator with Blossom `BUD-07` (see §7).

## 5. Probe traffic cap (`M21` / `D38`)

Probe traffic is capped at **≤ 0.2 GB per archive-month** (decimal GB = `10^9 bytes`) under the hybrid weekly-full-round + spot cadence. The normative quantity test uses a 16 MiB reference piece length (`668,160` bytes per 40-challenge round) and checks `0.192363264 GB/archive-month <= 0.2 GB/archive-month`. Keep enough inbound TCP availability for parallel 40-challenge rounds within 5 seconds (`D23`).

## 6. `kind:32031` `CLAIM` and `M19` assertion bucket

- The addressable `CLAIM` event is `kind:32031`; its `d` tag format is exactly:
  `<btmh>:<superblock_index>:<shard_index>`
- Required tags include `d`, `archive`, `superblock`, `shard`, `piece_range`, `commitment_root`, `payout`, `rate_accepted`, `funded_through_round`, and `t=claim`; content is empty.
- `funded_through_round` is an **operator assertion**, not a proof. `M19` coarsens it into 1,000-round buckets by integer floor division: `funded_through_bucket = funded_through_round / 1_000` (for example, `99,600` maps to bucket `99`).
- `verify_claim` is the sole constructor of `VerifiedClaim` and `PayoutAddress`: it checks the canonical NIP-01 event id and BIP-340 Schnorr signature against the event public key. The payment builder only accepts `VerifiedClaim` values, never raw payout address strings.
- There is no protocol fee (`0 bps`), and no admin key can alter or steer a `CLAIM`.

## 7. `D44` cold vaults vs `C3` best-effort slots

- **Optional `D44` personal-insurance vault (`tf-lazarus`, W5):** cloud-agnostic encrypted cold storage with pluggable `local`, S3-compatible, Blossom `BUD-01`, and `rclone crypt` backends. It uses 4 GiB encrypted chunks and 64 KiB `Range` reads, runs with zero retainer as personal insurance, and never serves live swarms directly.
- **Paid consumer-cloud `C3` slots:** any paid consumer-cloud slot is **best-effort (`C3`)**, labeled as such, never serves live swarms directly, and must obey multi-provider diversity (`D10` / `M4`: at least 2 distinct providers/ASNs).

## 8. `D50` Blossom `BUD-07` is operator-side and separate from verified retention

- Operators may run Blossom servers natively: `BUD-01` `GET /<sha256>`, `BUD-03` `kind:10063` server lists, and `BUD-07` (`HTTP 402 Payment Required` with `X-Lightning` / `X-Cashu`, operator's choice) for paid downloads, excess egress beyond the `M12` tail, and optional commercial pinning. TreasureFace runs no mint and no central payment processor.
- Blossom addresses flat `SHA-256(raw_bytes)` blobs; `kind:32030` sidecars publish `blob_hashes` outside the torrent `info` dictionary, distinct from BEP-52 Merkle `piece_layers`. Clients verify both the flat blob digest and the committed BEP-52 root.
- Operator-trusted Blossom `BUD-07` egress/pinning is **separate from `tf-probe`-verified quarterly arrears custody** (`M17`). `BUD-07` is up-front and operator-side; it does not replace `tf-probe` `M15`/`D47` verification or the quarterly direct `CLAIM` → `PAYMENT` path.

---

*Operator checklist: publish your `kind:1985` policy; serve real blocks and proofs on time; keep `CLAIM` tags and `funded_through_round` accurate; keep a cold-restore path for the `M12` SLA; label any `C3` slots; price only extra `BUD-07` services separately.*
