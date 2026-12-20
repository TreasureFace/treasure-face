# TreasureFace — Gate-Based Roadmap

**Version 1.9.0 · 2026-12-20 · Gate-based (G0–G4 DONE; W4 DONE; W5 DONE; W6 DONE; W7 DONE; W8 repo-side governance + D33 human key ceremony DONE 2026-12-20; pre-G5 dry run DONE — upstream D43 NIP/registry PR and first live funded archive remain open G5 blockers; G5–G6 pending)**

Source of truth: [`docs/SPEC.md`](./SPEC.md) **v3.0.5** (`D1`–`D50`, `M1`–`M23` with `M22` deleted) and [`docs/G1-EVIDENCE.md`](./G1-EVIDENCE.md). Where this roadmap disagrees with the spec, the spec wins; where `crates/tf-manifest/tests/quantities.rs` disagrees with the spec, the test wins.

Repository: [`github.com/TreasureFace/treasure-face`](https://github.com/TreasureFace/treasure-face) (`MIT`, Rust-TOPS `parser-codec` from day 1 per `D49`).

---

## 1. Executive Summary

**Mission.** TreasureFace is an economic permanence and rescue layer for open-weight AI. It funds **other people's storage** directly—starting from the NostrFace/OpenFace open-weight catalog, where ~82% of bytes still rely on centralized webseeds (`cdn.hf.co`). There is **no fourth object, no treasury, no DAO, no token, no bond, and no custodian**: only signed `CLAIM` offers (`kind:32031`), immutable `ATTESTATION` transcripts (`kind:2032`), and direct `PAYMENT` transfers in quarterly arrears (Monero default, ≤15 payees/tx within the 16-output consensus cap, $0.02 minimum output; Lightning opt-in). Full-corpus storage retainers sit near **$304.50/month ($3,654/year; $4,842/year all-in)**—about **25.375¢ per archive-month**.

**Existential risk.** The primary failure mode is not technical scale; it is **"nobody funds it."** Every product deliverable (Field Guide, Sponsor Kit, Lazarus Run, Census Report) exists to make caring specific, transparent, and cheap—while strictly honoring the §7 Constitution (no ranking, `btmh`-only ordering, no promise of resistance, `IMMORTAL` explicitly framed as an operational tier label).

**What ships in the first gate horizon (G0 → G5).**
- **G0–G1 (Measure first — DONE):** Rust-TOPS `parser-codec` workspace spine + CI, live `D17` CGNAT reachability measurement on NostrFace DHT peers (`39.0%` top-swarm / `30.4%` long-tail), and dated public corpus census (2,320 archives, 195.98 TB).
- **G2 (Verify bytes — DONE):** Standalone BEP-52 hybrid packer (`tf-manifest`) reproducing `openface pack` byte-identically on 3 real repos with `M14′` block-transposed Cauchy parity, `M11` 7-rule GGUF gate, `tests/quantities.rs`, and pure-`std` `tface` CLI.
- **G3 (Live probing — DONE; PRs #21–#25, Issues #12 & #15 closed):** `tf-probe` now proves single-piece (`len ≤ L`) possession proofs (#12), deterministic `drand` Quicknet 40-challenge scheduling, standalone TCP `RETRY` + per-IP token bucket transport, a live loopback 40-challenge round completing in ~10.25 ms (≤ 5 s) across multi-piece, single-piece, and `M14′` parity data, independent `kind:2032` transcript replay, deliberate-deletion `39/40` failure proof yielding `$0` payout, `kind:32031` BIP-340 claim verification and constrained payment building (#15), and `M21` `≤ 0.2 GB/archive-month` guardrails.
- **W8 repo-side governance + D33 human key ceremony (DONE; upstream D43 and first live archive remain open for G5):** `docs/NIP-TREASUREFACE-DRAFT.md` (`DRAFT — not yet registered`) + 3 wire-event schemas, `D33`/`M20` maintainer runbook with the active post-ceremony manifest (fail-closed until `D43`) and relay manifest, `kind:1985` per-operator policy guide/schema/template, and zero-dependency Bun governance verifier/tests/CI (`governance-check.yml`). **D33 human key ceremony completed 2026-12-20** populating `governance/MAINTAINERS.json` with the named maintainer under `status: "active"`, `publish_ready: false`, and `d43_nip_pr_url: null`; `M20` Clause 1 is live against that manifest. **Still open for G5:** the upstream `D43` NIP/registry PR and the first live funded archive.
- **G4 End-to-End Rescue (DONE — PRs #44, #45; W5 DONE):** `tf-lazarus` (`D44` cold vault, restore, re-quorum) and `tf-rescue` (`BUD-07` + flat `blob_hashes`) pass the deterministic local rescue drill in `crates/tf-lazarus/tests/g4_rescue.rs`: 3-ASN `DEAD` gate, `D44` `LocalStore` + `M14′` Cauchy parity reconstruction into `0o700` staging, byte-identical `btih`/`btmh`/per-file `pieces_root`, `M12` 4-wake allowance + 5th-decline `Requorum`/suspension + 7-day hold + funded excess wake, and offline `BUD-07` `HTTP 402` dual-verified Lightning/Cashu retries. This is a local fixture proof, not live custody.
- **Pre-G5 six-crate live-socket dry run (DONE — PRs #48–#50):** [`docs/DRY-RUN.md`](./DRY-RUN.md) is the reproducible operator rehearsal runbook for `crates/tface/tests/e2e_dry_run.rs`, which drives the compiled `tface` binary over real `127.0.0.1:0` loopback sockets across all six crates: `tf-manifest` GGUF/pack/parity, `tf-scanner` 3-ASN `DEAD`/`IMMORTAL` classification, `tf-probe` live 40-challenge round 100000 plus BIP-340 `kind:32030`/`32031`/`2032`/`1985` events over a pure-`std` NIP-01 WebSocket relay with pure-Rust governance schema checks, `tf-lazarus` paid `D44` seal/restore (`0o700`, key isolation, byte-identical `btih`/`btmh`) and `M12` SLA, `tf-rescue` flat `blob_hashes` plus `BUD-07` 402 Lightning/Cashu loopback retries, and `tf-probe` dry-run settlement/`M20` (`15+1` batches, `D47` 90% floor, disjoint/colliding maintainer checks). PR #48 wired `tface` dependencies and made `pay.rs` accept W8 `governance/schemas/maintainers.schema.json` object entries (`maintainers[].pubkey_hex`) alongside legacy string arrays; PR #49 added `tface lazarus`/`rescue`; PR #50 added the connected dry run. This proves loopback behavior only; the `D33` human key ceremony is complete (2026-12-20, `M20` Clause 1 live against `governance/MAINTAINERS.json`), while **the upstream `D43` NIP/registry PR and first live funded archive remain open G5 blockers.**
- **G5 (First Funded Archive — upstream D43 and first live archive pending):** the `D33` human key ceremony is complete (2026-12-20) with `M20` Clause 1 live against `governance/MAINTAINERS.json`; G5 still requires the upstream `D43` NIP/registry PR before first public `CLAIM`/wire publish or live Monero spend, then the first live funded permissive archive, static Field Guide + Sponsor Kit, and direct quarterly Monero arrears settlement.

---

## 2. Workstreams (W0–W8)

Estimates use effort classes (`S` ≈ days, `M` ≈ 1–2 weeks, `L` ≈ multi-week), not calendar dates. All code lands via feature PR branches passing all CI checks (`rust-tops.yml`, `site-check.yml`, `governance-check.yml`) with independent review before merge.

| # | Workstream | First Artifact | Gate | Exit Criteria (Summary) | Depends On | Est. | Status |
|---|---|---|---|---|---|---|---|
| **W0** | Repo & release spine | Cargo workspace (`tf-manifest`, `tf-probe`, `tf-scanner`, `tf-lazarus`, `tf-rescue`, `tface`), Rust-TOPS `parser-codec` (`D49`), CI, `CONTRIBUTING.md` | **G0** | `main` seeded, workspace green under `cargo tops gate` + GitHub Actions CI | — | S | **DONE** |
| **W1** | Measurement (`D17` + Census) | Live `D17` inbound TCP dialability measurement + dated public corpus census | **G1** | `D17` measured before any storage spend (`39.0%` / `30.4%` clears `≥30%`); `R* = 3` & `IMMORTAL margin = 3` calibrated | — | S | **DONE** |
| **W1b** | *(Conditional on `D17 < 30%`)* Relay & hole-punching | Reachability relay/hole-punch architecture delta + cost table | **G1b** | Only activated if `D17 < 30%` dialable | W1 | M | **PARKED** (`D17 ≥ 30%`) |
| **W2** | `tf-manifest` + `tface` CLI | Standalone canonical bencode + hybrid BEP-52 packer (`D45`, `D46`), `M14′` Cauchy codec + full-dispersion tests, `M11` 7-rule GGUF gate, path sanitizer, `spec/vectors/`, `tests/quantities.rs`, pure-`std` `tface` CLI | **G2** | Byte-identical `btih`/`btmh` vs `openface pack` on 3 real repos; dispersion green across `L ∈ [256 KiB, 256 MiB]`; all 9 GGUF fixtures exact; `quantities.rs` matches §10 | W0 | M–L | **DONE** |
| **W3** | `tf-probe` | `drand` quicknet → 40 challenges vector + standalone TCP/QUIC prober (`D3` non-BEP-10, RFC 9000 `RETRY`, per-IP token bucket) + replayable `kind:2032` transcript | **G3** | Real 40-challenge round passes against live fixture seeder in ≤5 s; deliberate-deletion run fails; probe budget ≤0.2 GB/archive-mo (`M21`/`D38`) | W2 | M | **DONE (PRs #21–#25; Issues #12 & #15 closed)** |
| **W4** | `tf-scanner` + ladder | `hf_xet`/Ollama zero-copy inode indexer (`redb` cache) + 4-tier Extinction Detector (`DEAD`/`ENDANGERED`/`VULNERABLE`/`IMMORTAL`) + HLL telemetry guard (`D11`) | **G3/G4** | Fixture census classifies all 4 states cleanly; HTTP `404`/`410` vs `403`/`429`/`451` fixtures pass (`M3`); ≥3 observers / ≥2 ASNs ordinary & ≥3 ASNs both zero rounds for auto-wake; ≤1 h idle-purging HLL enforced | W1, W2 | M | **DONE** (PR #18) |
| **W5** | `tf-lazarus` + `tf-rescue` | Pluggable cloud-agnostic cold vault (`local`, S3/`C1`, Blossom `BUD-01`, `rclone crypt` insurance mode per `D44`), cold-piece proof, reconstruction + re-quorum path; `tf-rescue` Blossom `BUD-07` (`HTTP 402`) adapter (`D50`) | **G4** | `DEAD` fixture reconstructs from cold vault to local staging SSD and verifies against `pieces_root`; 4 wake-up/yr SLA counter (`M12`) + re-quorum tested; `D10`/`M4` provider diversity enforced | W2, W3 | M | **DONE** (PRs #27, #31, #34, #42, #43; Issues #20 & #13 closed; G4 End-to-End Rescue PASSED — local deterministic fixture drill via PRs #44, #45; `tface lazarus`/`rescue` CLI via PR #49; connected six-crate live-socket dry run and `docs/DRY-RUN.md` via PR #50) |
| **W6** | Settlement path (`tf-probe` payer) | Signed-`CLAIM` address verification test, 4 auto-pilot constraints (§5.6), quarterly pro-rata aggregator with ≥90% floor (`D47`), 15-payee Monero batcher (`M17`, $0.02 output floor), `M20` CI checks | **G5** | Stagenet/testnet 15-payee batch tx green; fee drag & dust floor asserted; `tf-probe` cannot construct payout address outside verified `CLAIM`; `M20` checks pass against named maintainer | W2–W5, W8 | S–M | **DONE** (settlement core, `M20` constitution gate, 15-payee Monero dry-run adapter + `monero_rpc` fuzz target, pure-`std` `tface` CLI wiring via PRs #32, #33, #35, plus G3 CLI exit gate; `pay.rs` W8 `governance/schemas/maintainers.schema.json` object-entry compatibility via PR #48 and connected live-socket dry run via PRs #49–#50) |
| **W7** | Product & narrative (fixture-first) | Charter + Voice Guide (**DONE**) → Field Guide IA + static site (GitHub Pages + Blossom `nsyte`) → Sponsor Kit → Lazarus Run → Operator Field Card → Census Report template | **G5/G6** | Zero Rule 5 violations; `btmh`-only ordering; `kind:30004` attributed lenses; Sponsor Kit reads signed `CLAIM`s only; Field Guide builds cleanly off W1 fixtures | W1 fixtures | S–M each | **DONE** (PRs #26, #28, #29, #30) |
| **W8** | Governance, ops & legal | Repo-side NIP draft/schemas (`D43`: `32030`, `32031`, `2032`), `D33`/`M20` maintainers/relay manifests + runbook, `kind:1985` per-operator policy guide/schema/template, zero-dep Bun governance verifier/tests/CI | **G5** | Repo-side governance DONE (PRs #38, #39, #40 + G3 verifier/CI); **`D33` human key ceremony DONE 2026-12-20** populating `governance/MAINTAINERS.json` with the named maintainer (`status: "active"`, `publish_ready: false`, `d43_nip_pr_url: null`; `M20` Clause 1 live); **G5 blockers still open:** upstream `D43` NIP/registry PR and first live funded archive | — | S–M | **DONE (repo-side governance + D33 ceremony)** — upstream `D43` G5 blocker pending |

---

## 3. Gate Table (G0–G6)

| Gate | Name | Exit Criteria | Unlocks |
|---|---|---|---|
| **G0** | **Workspace & Spine *(DONE — PR #1 `3a55c73`)*** | Spec v3.0.4 locked; Cargo workspace, Rust-TOPS `parser-codec` (`D49`), and 7-job GitHub Actions CI green | All parallel engineering & product tracks |
| **G1** | **Measured *(DONE — `D17` 39.0% / 30.4% long-tail; [`docs/G1-EVIDENCE.md`](./G1-EVIDENCE.md) + PR #2 `b8616a6`)*** | `D17` run on 100 NostrFace peers + 23 long-tail peers; dated public census captured (2,320 archives, 195.98 TB); `R* = 3` & `IMMORTAL margin = 3` calibrated; zero storage money spent; `W1b` relays parked | Honest sponsor ask; W2 conformance; W4 classifier calibration; W7 Field Guide fixtures |
| **G2** | **Manifest Conformance *(DONE — PRs #4–#8 `6ea8341`)*** | `tf-manifest` standalone packer passes byte-identical `btih`/`btmh` against `openface pack` on 3 real repos (+ PirateFace cross-check); `M14′` round-trip & full-dispersion green across `L ∈ [256 KiB, 256 MiB]` (`D45`/`D46`); `M11` rejects all 7 malicious GGUF/pickle rule classes (`9/9` fixtures); pure-`std` `tface` CLI wired; `tests/quantities.rs` green and matches §10 | `tf-probe`, `tf-scanner`, `tf-lazarus`, `tf-rescue` can consume frozen `tf-manifest` APIs |
| **G3** | **First Live Probe *(DONE — PRs #21–#25 `32e5219`; Issues #12 & #15 closed)*** | One real 40-challenge `drand`-seeded round completed over standalone TCP/QUIC (`D3`, `RETRY`, token bucket) against a live fixture seeder in ≤5 s; `kind:2032` transcript independently replayed; deliberate-deletion run fails (`M15`); probe bandwidth verified `≤ 0.2 GB/archive-mo` (`M21`) | `M15` demonstrated; Lazarus Run recording; W5 cold-vault verification |
| **G4** | **End-to-End Rescue *(DONE — PRs #44, #45; local deterministic fixture drill)*** | A deterministic local `DEAD` fixture reconstructs from encrypted `D44` `LocalStore` cold custody via `tf-lazarus::restore` (surviving systematic + `M14′` parity pieces) into `0o700` staging, verifying byte-identical `btih`/`btmh`/per-file `pieces_root`; `tf-scanner` 3-ASN `DEAD` wake gate plus review-latch and narrow-network negative blocks; `M12` 4-wake SLA + 5th-decline `Requorum`/suspension + 7-day `Idle` + `Funded` excess wake; offline `BUD-07` `HTTP 402` dual-verified Lightning preimage + Cashu NUT-24 retries; the downstream pre-G5 six-crate live-socket rehearsal (`docs/DRY-RUN.md`, `crates/tface/tests/e2e_dry_run.rs`, PRs #48–#50) exercises the CLI path over loopback only while the upstream `D43` NIP/registry PR and first live archive remain open for G5 (`D33` ceremony DONE 2026-12-20) | Rescue claim demonstrated locally; pre-G5 launch prep |
| **G5** | **First Funded Archive** | **Pre-G5 blocker (still open): upstream `D43` NIP/registry PR live before first public `CLAIM` publish or live Monero spend.** The W8 `D33` human key ceremony is **DONE (2026-12-20)** with `governance/MAINTAINERS.json` active for the named maintainer and `M20` Clause 1 live (`publish_ready: false`, `d43_nip_pr_url: null` until upstream registration). Also required: static Field Guide + Sponsor Kit live; first small permissive archive (`4–10 GB` decimal, Apache-2.0/MIT from `docs/G1-EVIDENCE.md` clearing the `$0.02` `M17` floor at `≥90%`) has signed `CLAIM`s, passing probes, and first direct Monero quarterly arrears settlement (15-payee batcher & ≥90% floor verified) | Live sponsorship model; 90-day retention clock starts |
| **G6** | **First Quarter Review** | 90 days of live retention & probe data; quarterly Census Report / Red List published; formal **Kill-Criteria Review** against §11 thresholds (`≥99.5%` scoped survival, `<25%/q` churn, `<$25/TB-mo` cost) | Explicit **Scale / Pause / Stop** decision |

### Hard Gate Rules (Non-Negotiable)
1. **No storage spend before G1.** *(Cleared.)*
2. **No sponsor pricing claim before G1.** *(Cleared.)*
3. **No first public `CLAIM` / wire publish or live Monero spend before the W8 `D33` maintainer key ceremony (`M20`) and the upstream `D43` NIP/registry PR are complete.** *(D33 maintainer key ceremony completed 2026-12-20; upstream `D43` NIP/registry PR remains open.)*
4. **No scale-up beyond the initial G5 archive(s) before G6 passes.**
5. **No `rqbit` dependency in BEP-52 creation (`tf-manifest` is standalone); no `clap` bloat in `tface`.**
6. **No direct pushes to `main`; no force-push; no self-merging by authors.**

---

## 4. Critical Path and Parallel Tracks

```mermaid
flowchart LR
    subgraph TrackA["Track A: Measurement (G1 — DONE)"]
        W1["W1: D17 Probe + Census"] --> G1{"G1: D17 >= 30%?"}
        G1 -->|Yes: 39.0% / 30.4%| StoragePath["Storage Retainer Path"]
        G1 -->|No| W1b["W1b: Parked"]
    end

    subgraph TrackB["Track B: Core Rust Critical Path"]
        W0["W0: Workspace + Rust-TOPS (G0 DONE)"] --> W2["W2: tf-manifest + tface (G2 DONE)"]
        W2 --> W3["W3: tf-probe (G3 DONE)"]
        W2 --> W4["W4: tf-scanner + Ladder"]
        W3 --> W5["W5: tf-lazarus + tf-rescue (G4 DONE)"]
        W4 --> W6["W6: Settlement & 15-Payee Batch"]
        W5 --> W6
    end

    subgraph TrackC["Track C: Product (Fixture-First)"]
        W7a["W7: Charter + Voice (DONE)"] --> W7b["W7: Field Guide (Static + nsyte)"]
        W7b --> W7c["W7: Sponsor Kit + Field Card"]
        W7c --> W7d["W7: Lazarus Run v2.0.0 (G3 + G4 local DONE)"]
    end

    subgraph TrackD["Track D: Governance & Pre-Publish"]
        W8a["W8: Repo Governance + D33 Ceremony (DONE: D33/M20, kind:1985, CI)"] --> W8b["W8: Upstream D43 NIP PR (G5 blocker)"]
    end

    W1 --> W4
    W1 --> W7b
    StoragePath --> G5["G5: First Funded Archive"]
    W6 --> G5
    W7d --> G5
    W8b --> G5
    G5 --> G6["G6: First Quarter Census & Kill-Criteria Review"]
```

---

## 5. Metrics & Kill-Criteria Guardrails

| Metric | Target / Guardrail | Measurement Source | First Active Gate |
|---|---|---|---|
| **Funded archives** | ≥1 at G5; track growth post-G6 | Verified `CLAIM`s with complete quorum + settled `PAYMENT` | G5 |
| **Quorum completeness** | 100% of funded archives at `≥ k` distinct-ASN/provider slots (`M13`) | `tf-probe` client quorum predicate + Field Guide gap view | G5 |
| **90-day retention (survival)** | **≥99.5%** for ≥2-provider slabs (kill criterion #1 if <50% hold at day 90) | 90-day `ATTESTATION` (`kind:2032`) replay log | G6 |
| **Operator retainer churn** | **<25% / quarter** (kill criterion #6) | Quarter-over-quarter active `CLAIM` operator retention | G6 |
| **Cost per TB-month** | **<$25/TB-mo** kill ceiling; target $3/$2/$1.28 tiered (`M16`) | Sum of settled quarterly payouts + direct infra invoices / coded TB | G5 / G6 |
| **Probe detection** | **98.5%** per 40-challenge weekly full round at `f = 10%` (`1 − 0.9^40`) | `tests/quantities.rs` + live `ATTESTATION` replay | G2 / G3 |
| **Probe bandwidth / archive** | **≤0.2 GB / archive-month** (`M21`, `D38`; ~0.19 GB target) | `tests/quantities.rs` CI assertion + `tf-probe` byte counters | G2 / G3 |

---

## 6. Decision Log Summary (`D1`–`D50`)

All decisions from [`docs/SPEC.md`](./SPEC.md) §9.2 remain locked with **no silent reversals**:

| Range | Domain | Disposition |
|---|---|---|
| **`D1`–`D2`** | Entity & exclusion policy | Resolved as stance (no entity holds funds; per-operator `kind:1985` policy only) |
| **`D3`** | BEP-10 extension ID | **Closed** — deliberately non-BEP-10; standalone TCP/QUIC (`RETRY` + token bucket) |
| **`D4`–`D16`** | Rails, RS coding, OTS, placement, diversity, Lazarus repair | Locked (`XMR` default / `LN` opt-in; no bonds; systematic RS; daily OTS; ≥2 providers; ≤1 h HLL telemetry; R2 piece-only; Lazarus repair) |
| **`D17`** | Disk vs. CGNAT reachability | **MEASURED (`G1` closed):** 39.0% top-swarm, 30.4% long-tail (ex-AS4134 30.5%). Clears ≥30% → stay on storage retainer track (`W1b` parked) |
| **`D18`–`D30`** | `drand`, 5 s deadline, SLA cap, `M14′`, `M15`, `M16`, 30% budget | Locked (`drand` quicknet; 5 s parallel; exclude `IMMORTAL`; 4 wake-ups/yr; block-transposed Cauchy; $3/$2/$1.28; single 30% MDS fraud budget) |
| **`D31`–`D32`** | Sponsorship model & §7 Constitution | Locked (no treasury/DAO/token/escrow; 6 testable constitutional rules) |
| **`D33`** | Named & boring maintainer posture | **DONE:** repo-side manifest/schema/runbook (PR #39); **human key ceremony completed 2026-12-20** populating `governance/MAINTAINERS.json` with the named maintainer under `status: "active"`, `publish_ready: false`, `d43_nip_pr_url: null`; `M20` Clause 1 live against that manifest |
| **`D34`–`D42`** | Batching, dust, hybrid probe, framing, rename, over-funding, ladder | Locked (quarterly + ≤15 payees/tx; $0.02 output floor; 0.2 GB/archive-mo cap; `D39` keep nouns/police verbs; `D40` TreasureFace; `D41` `M19` visibility; `D42` 4-tier ladder) |
| **`D43`** | Nostr wire event kinds | Assigned (`CLAIM` `kind:32031` with `d = <btmh>:<superblock_index>:<shard_index>`, parity sidecar `kind:32030`, `ATTESTATION` `kind:2032`); zero NIP collisions confirmed; NIP draft + 3 schemas DONE (PR #38), upstream NIP/registry PR remains an open G5 blocker before first publish |
| **`D44`** | Lazarus cloud-agnostic cold vault & insurance mode | Locked — pluggable `local`/S3/Blossom/`rclone crypt` backend; optional zero-retainer personal insurance; paid consumer-cloud slots labeled `C3` & bound by `D10`/`M4` |
| **`D45`–`D49`** | Edge-case locks | Locked — `D45` per-file piece-aligned RS mapping; `D46` normalized 16 MiB tiering key; `D47` quarterly pro-rata with ≥90% pass floor; `D48` superseded by `D50`; `D49` Rust-TOPS `parser-codec` workspace class |
| **`D50`** | Blossom native integration (`BUD-01`/`03`/`07` + `nsyte`) | Locked — Retention stays `CLAIM` + `tf-probe` (`M14′`) + Monero quarterly arrears (`M17`); Serving, `M12` excess egress, paid downloads (retiring custom `M6` swap), optional Blossom cold backend, and `nsyte` Field Guide hosting use native Blossom (`GET /<sha256>` over flat `blob_hashes` in the `kind:32030` sidecar, distinct from BEP-52 Merkle `piece_layers`, verified against both; `BUD-07` `HTTP 402` operator-side, zero TreasureFace mint) |
