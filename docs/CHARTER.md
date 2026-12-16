# TreasureFace Charter

**Version 1.0.0 · Grounded in Spec v3.0.4 §7 & `D32`–`D50`**

TreasureFace is an economic permanence and rescue layer for open-weight AI. It funds **other people's storage** directly—nothing more, and nothing hidden.

This charter states the six rules TreasureFace will never violate, the two things you have to trust, and the things the project explicitly refuses to become. If a future version breaks one of the six rules, it is a different project.

---

## 1. The Six Constitutional Rules

Each rule is written so a stranger can test it, not merely admire it.

1. **No party holds funds.**
   Not a foundation, not a DAO, not a multisig, not an escrow, not a bond, and not a shared balance. The entire economic layer is three objects: an operator-signed **`CLAIM`** (`kind:32031`), a public **`ATTESTATION`** transcript (`kind:2032`), and a direct **`PAYMENT`** from sponsor to operator in quarterly arrears. There is no fourth object.

2. **No global exclusion list.**
   Nothing is globally removed and nothing is globally mandated. Every storage operator publishes and enforces their own NIP-32 `kind:1985` policy and chooses which archives they are willing to hold.

3. **No ranking, priority order, or recommendation.**
   The TreasureFace board publishes a set of claims, attestations, and open quorum gaps sorted by **`btmh` only**—an arbitrary, stable hash order uncorrelated with popularity, size, recency, or maintainer preference. Anyone who wants a curated view subscribes to an attributed third-party `kind:30004` curation list and inherits that curator's public editorial choices.

4. **No token.**
   Not for access, not for governance, not for staking, and not for signalling. Sponsors pay in existing money (Monero by default; Lightning opt-in).

5. **No promise of resistance.**
   TreasureFace preserves bytes an operator chooses to hold and a funder chooses to pay for. It takes no position on *why* an archive became unavailable, makes no promise of permanence or immunity, and offers one narrower operational guarantee: **funded redundancy targets are met, or the funding stops.**

6. **No maintainer custody or protocol rake (`M20`).**
   - **Zero paid custody claims by maintainers:** the set of maintainer public keys and the set of paid `CLAIM` public keys must remain disjoint.
   - **Zero protocol fee:** `protocol_fee_bps == 0` on every payment.
   - **Zero admin override keys:** no relay, board, or client exposes a key that can alter or steer a `CLAIM`.
   - Before first public publish (`G5`), maintainers adopt a **named and boring** public posture (`D33`) so these claims are verifiable by anyone rather than unfalsifiable slogans.

---

## 2. What You Must Trust (And What You Never Have To)

**You trust exactly two things:**
1. **The manifest hash** (`btmh`, `pieces_root`, `parity_roots`), witness-cosigned and daily-anchored via OpenTimestamps—not operated by anyone.
2. **`drand` quicknet**, a public, unpredictable, offline-verifiable randomness beacon used to derive probe challenges.

**You do not need to trust:**
- **Operators** — your own client probes random 16 KiB leaves against committed roots and pays only in quarterly arrears after passing rounds (`M15`, `D47`).
- **The board or relays** — they publish a `btmh`-sorted set with visible gaps; they cannot rank or quietly steer funds.
- **Maintainers** — `M20` is a CI-enforced check, not an honor system.
- **Third-party curators or attestors** — strictly optional, disclosed delegation; clients must state when they rely on a third-party transcript or `kind:30004` list.

---

## 3. What TreasureFace Will Never Do

- **Will not train models, serve inference, or host original uploads.** TreasureFace backs up and rescues mirrors; it does not replace model hubs.
- **Will not pool sponsor money or operate a treasury.** Surplus money stays in the sponsor's wallet, redirects at payment time to an unfunded shard, or pays a named infrastructure provider's invoice directly—never a protocol pool (`D41`).
- **Will not pay rescue jackpots.** Waking up a `DEAD` archive from cold storage is an included SLA duty (up to 4 wake-ups per slab-year, `M12`), removing the incentive to starve a swarm to trigger a payout.
- **Will not keep a peer surveillance ledger.** Swarm telemetry is aggregate cardinality only (HyperLogLog), retained for at most one hour and auto-purged (`D11`).
- **Will not treat consumer cloud accounts as a single point of failure.** Optional encrypted cold vaults (`tf-lazarus`, `D44`) are cloud-agnostic personal insurance; any paid consumer-cloud slot is labeled best-effort (`C3`), never serves live swarms directly, and must satisfy multi-provider diversity (`D10`, `M4`).
- **Will not run a mint or central payment processor.** Operators who want to charge for on-demand downloads, excess egress (`M12` tail), or commercial hosting may use standard Nostr **Blossom `BUD-07` (`HTTP 402`)** directly on their own servers (`D50`), while verifiable long-term custody stays direct quarterly arrears (`M17`). TreasureFace never holds funds or operates a mint.
- **Will not claim legal or financial sufficiency.** Nothing in TreasureFace is legal or financial advice.
