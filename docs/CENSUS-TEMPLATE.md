# TreasureFace Quarterly Census Report / Red List Template

**Version 1.0.0 · Template date: 2026-12-17 · Reusable for G6 and later quarters**

This is the reusable template for the quarterly TreasureFace Census Report / Red List. Every catalog figure must carry its measurement date and its source snapshot; every economic calculation uses `M23` decimal TB (`1 TB = 1000 GB = 10^12 bytes`). Reports are aggregate-only: no raw peer IP addresses or peer ledgers are recorded (`D11`).

> **What this does not prove**
> - Census counts and proxy tiers describe one dated snapshot window only. They do not establish future availability, operator performance, or retention beyond the observed window.
> - `VULNERABLE` and `DEAD` terms in the baseline are proxy classifications from seeder counts plus webseed presence/tag; they are not live `M3` HTTP `404`/`410` + multi-ASN auto-wake determinations.
> - `ENDANGERED` decline requires longitudinal observations across windows; `IMMORTAL` is an operational threshold tier label (reachable seeders `>= 6` with `R* = 3` and provider diversity), not a literal promise of indefinite availability.
> - The report does not record raw peer IPs/ports or a peer surveillance ledger (`D11`), and it is not legal or financial advice.
> - Losses, recoveries, and Tombstone entries are recorded only when evidence exists; an empty baseline log is not evidence that no archive was ever lost before the observation window.

---

## 1. Snapshot provenance and dated units

Fill one row per source snapshot; keep the exact fetch times, byte sizes, and SHA-256 digests with the published report.

| Source | URL / endpoint | Fetch start (UTC) | Fetch end (UTC) | HTTP Date / generatedAt | Bytes | SHA-256 |
|---|---|---|---|---:|---|
| `openface_catalog` | `<endpoint>` | `<YYYY-MM-DDTHH:MM:SSZ>` | `<...>` | `<...>` | `<bytes>` | `<sha256>` |
| `openface_stats` | `<endpoint>` | `<...>` | `<...>` | `<...>` | `<bytes>` | `<sha256>` |
| `nostrface_stats` | `<endpoint>` | `<...>` | `<...>` | `<...>` | `<bytes>` | `<sha256>` |
| `nostrface_catalog` | `<endpoint>` | `<...>` | `<...>` | `<...>` | `<bytes>` | `<sha256>` |
| `nostrface_discover` | `<endpoint>` | `<...>` | `<...>` | `<...>` | `<bytes>` | `<sha256>` |

**Reporting period:** `<YYYY-MM-DD>` · **Snapshot window (UTC):** `<YYYY-MM-DDTHH:MM:SSZ>`–`<YYYY-MM-DDTHH:MM:SSZ>` · **Units:** `M23` decimal TB = `1000 GB = 10^12 bytes` · **Dedup key:** `btmh` first, fallback `btih`, then source+title; first-seen record wins.

**Dated baseline example — measured 2026-12-15** (snapshot `2026-12-16T02:55:14Z`–`2026-12-16T02:55:22Z` UTC; sources `openface.co` and `nostrface.co`; full checksums and derivation in [`docs/G1-EVIDENCE.md`](./G1-EVIDENCE.md)):

| Metric | Dated baseline (2026-12-15) | Next quarter `<YYYY-MM-DD>` |
|---|---:|---:|
| Unique archives | **2,320** | `<count>` |
| Total bytes / decimal TB | **195,980,612,072,950 B / 195.981 decimal TB** | `<bytes> / <TB>` |
| `VULNERABLE` proxy | **1,854 (79.91%)** | `<count / %>` |
| `DEAD` proxy | **20 (0.86%)** | `<count / %>` |
| `ENDANGERED` | **380** | `<count>` |
| `IMMORTAL` (operational tier) | **66 (2.84%)** | `<count>` |
| Pickle-flagged records | **513 (22.11%)** | `<count / %>` |

Baseline source totals for reference (dated 2026-12-15): OpenFace 2,191 archives / 176.074 TB; NostrFace 2,137 archives / 171.823 TB; union dedup 2,320 archives / 195.981 TB. `IMMORTAL` is always presented as an operational threshold tier label (`R* = 3`; `IMMORTAL` margin = 3, so `reachable seeders >= 6` plus no single-provider dependency), never as a literal promise of indefinite availability.

## 2. Red List / four-tier ladder table

Use the operational definitions verbatim when the four tiers appear; tie every label to its measured criterion and date.

| Tier | Operational definition | Baseline count (measured 2026-12-15) | Current count (`<YYYY-MM-DD>`) | Change |
|---|---|---:|---:|---:|
| `DEAD` | `0` reachable seeders across `N` consecutive multi-ASN rounds AND webseed dead (`M3` `404`/`410`); baseline uses proxy `0 seeders ∧ no webseed tag` | 20 proxy | `<count>` | `<+/- >` |
| `ENDANGERED` | Reachable seeders below durability threshold `R* = 3` and declining | 380 | `<count>` | `<+/- >` |
| `VULNERABLE` | `0` reachable P2P seeders while an upstream webseed remains alive; baseline uses proxy `0 seeders ∧ webseed present/tag` | 1,854 proxy | `<count>` | `<+/- >` |
| `IMMORTAL` *(threshold label only)* | Reachable seeders `>= R* + margin` (6 at baseline) with no single-provider dependency; not paid a retainer | 66 | `<count>` | `<+/- >` |

## 3. Losses and recoveries

Record only verified transitions between comparable dated snapshots. Quote the exact snapshot dates and evidence link for each archive; do not infer a loss or recovery from a single unreplicated observation.

| Archive `btmh` | Title / type | Prior tier / date | Current tier / date | Classification | Evidence link | Notes |
|---|---|---|---|---|---|
| `<btmh>` | `<title>` | `<tier> / <date>` | `<tier> / <date>` | `Loss` / `Recovery` / `No change` | `<relative link>` | `<observation>` |

**Quarter summary:** losses `<n>` · recoveries `<n>` · net change `<+/-n>` · observation-window caveat `<...>`.

## 4. Tombstone notice log

A **Tombstone** is a factual public record that an archive became unavailable or lost quorum. It is not a global exclusion list: each operator publishes and enforces its own NIP-32 `kind:1985` policy and chooses which archives it will store. Record recoveries against the original notice.

| Notice date (UTC) | Archive `btmh` | Title | Reported condition | Evidence link | Recovery date / link | Notes |
|---|---|---|---|---|---|---|
| `<YYYY-MM-DD>` | `<btmh>` | `<title>` | `<unavailable / lost quorum / other factual condition>` | `<relative link>` | `<date or open>` | `<scope: operator-local, no global removal>` |

Baseline status (measured 2026-12-15): no historical quarter log is backfilled in this template; an empty Tombstone log means no notice has been recorded in this reporting process yet.

## 5. Churn and survival metrics

Report the cohort definition, denominator, and dates alongside each rate. G5 funding starts the 90-day clock; baseline pre-G5 rows are marked `N/A (pre-G5)` rather than zero.

| Metric | Definition / formula | Guardrail | Baseline (2026-12-15) | Current `<YYYY-MM-DD>` |
|---|---|---:|---|---:|
| Scoped survival (90-day) | `retained archives in cohort / starting cohort` × 100, scoped to `>= 2`-provider slabs | **>= 99.5%** | N/A (pre-G5) | `<percent>` |
| Operator retainer churn | `operators lost during quarter / operators starting quarter` × 100, measured from active `CLAIM`s | **< 25% / quarter** | N/A (pre-G5) | `<percent>` |
| Cost per decimal TB-month | `(settled quarterly payouts + direct infrastructure invoices) / (coded decimal TB × 3 months)`; state currency and period | **< $25 / TB-month** | N/A (pre-G5) | `<$ / TB-month>` |
| Funded archives | Archives meeting quorum and settlement evidence at report date | `>= 1` at G5; scale only after G6 | 0 (no live funding) | `<count>` |
| Quorum completeness | Funded archives meeting `>= k` distinct-ASN/provider slots (`M13`) | 100% | N/A | `<percent>` |

## 6. G6 kill-criteria review table

Complete this table at the first-quarter review (G6), using the same dated snapshot and settlement ledger as the report. Record one explicit outcome: **Scale / Pause / Stop**.

| Criterion | Threshold | Observed value | Pass / Fail | Evidence source |
|---|---:|---:|---|---|
| 90-day scoped survival (`>= 2`-provider slabs) | **>= 99.5%** | `<percent>` | `<Pass/Fail>` | `<attestation replay + settlement ledger>` |
| Operator retainer churn | **< 25% per quarter** | `<percent>` | `<Pass/Fail>` | `<CLAIM operator cohort>` |
| Cost per decimal TB-month | **< $25 / TB-month** | `<$ / TB-month>` | `<Pass/Fail>` | `<settled payouts + direct invoices / coded TB-months>` |
| Probe bandwidth / archive | **<= 0.2 GB / archive-month** (`M21`) | `<GB/archive-month>` | `<Pass/Fail>` | `<tf-probe byte counters>` |
| Probe detection | **98.5% per weekly full round** (`f = 10%`) | `<percent>` | `<Pass/Fail>` | `<40-challenge replay>` |

**Decision rule:**

- **Scale:** all kill-criteria rows pass and the G6 review is complete; growth stays within the next gate’s scope.
- **Pause:** any threshold fails or evidence is incomplete (including a missing snapshot/checksum or insufficient settlement history); keep scale-up paused, document the remediation, and re-measure at the next dated review.
- **Stop:** the review shows the funded model is not viable under the criteria; stop further retention funding and record the decision with the dated evidence.

**Recorded decision:** `<Scale | Pause | Stop>` · **Date:** `<YYYY-MM-DD>` · **Reviewers:** `<role/seat names, no private paths>` · **Evidence bundle SHA-256:** `<digest>`.

## 7. Disclosure and source links

- Baseline source: [`docs/G1-EVIDENCE.md`](./G1-EVIDENCE.md), which points to the dated `W1-census-2026-12-15.jsonl` snapshot; quote only dated aggregates.
- Economics and quantities follow `crates/tf-manifest/tests/quantities.rs` (`M23`, `M16`, `M17`, `M21`, `D47`); if report prose disagrees with the test, fix the prose.
- Public wording follows [`docs/CHARTER.md`](./CHARTER.md) and [`docs/VOICE.md`](./VOICE.md), including the required “What this does not prove” disclosure.
- Catalog numbers in the baseline are **measured 2026-12-15**; every later edition must replace the date and recompute from its own frozen snapshot.
