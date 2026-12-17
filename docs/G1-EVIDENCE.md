# TreasureFace G1 Evidence — `D17` Reachability & W1 Corpus Census Calibration

**Date:** 2026-12-16 · **Status:** G1 closed (aggregate-only public record; zero peer IDs, raw IPs, or peer ledgers per `D11`)
**Units:** `M23` decimal TB (`10^12` bytes) throughout.

---

## 1. `D17` CGNAT / Inbound TCP Reachability Measurement

### 1.1 Summary & Cohorts

| Metric | Cohort A: Top-swarm baseline | Cohort B: Long-tail (1–5 seeder swarms) |
|---|---|---|
| **Sampling window (UTC)** | `2026-12-16T01:58:43Z` – `02:02:43Z` | `2026-12-16T02:59:15Z` – `03:00:57Z` |
| **Torrent selection** | Top 60 NostrFace `/discover` swarms by reported seeders (60 UDP tracker announces + top 40 BEP-5 DHT lookups) | 11 low-seeder swarms (1–3 reported seeders in W1 census) |
| **Distinct public IPv4 peers discovered** | 524 | 23 |
| **Denominator (tested distinct public IPs)** | **100** (uniform random sample, `seed = 17`, deduplicated by IP keeping lowest advertised port) | **23** (all 23 distinct public peers tested) |
| **Success definition** | Plain inbound TCP `connect()` completes within **4.0 s** (64 workers, no payload, immediate close) | Plain inbound TCP `connect()` completes within **4.0 s** (no payload, immediate close) |
| **Dialable TCP** | **39 / 100 (39.0%)** | **7 / 23 (30.4%)** |
| **Refused (TCP RST)** | 8 / 100 (8.0%) | 3 / 23 (13.0%) |
| **Timeout / unreachable** | 53 / 100 (53.0%) | 13 / 23 (56.5%) |
| **Discovery source mix (tracker-only / DHT-only / both)** | 20 / 44 / 36 | 6 / 10 / 7 |
| **Median dialable connect latency** | ~229 ms | ~143 ms |
| **Ex-AS4134 sensitivity calculation** | Excluding `AS4134` (`18` tested, `14` dialable): `(39 - 14) / (100 - 18) = 25 / 82 = 30.5%` | Zero `AS4134` peers present: `7 / 23 = 30.4%` |

### 1.2 Top ASN Aggregates (Team Cymru Origin ASN Lookup)

**Cohort A (top-swarm, `n = 100`, 63 distinct ASN rows including `unknown`):**
- `AS4134` (CHINANET-BACKBONE, CN): 18 tested, 14 dialable (77.8%)
- `unknown` (no DNS answer within timeout): 5 tested, 2 dialable (40.0%)
- `AS7018` (AT&T, US): 4 tested, 1 dialable (25.0%)
- `AS14593` (SpaceX Starlink, US): 4 tested, 0 dialable (0.0%)
- `AS212238` (Datacamp, GB): 3 tested, 1 dialable (33.3%)
- `AS7922` (Comcast, US): 3 tested, 1 dialable (33.3%)
- Remaining 57 ASNs: 1–2 peers each (63 tested, 20 dialable, 31.7%).

**Cohort B (long-tail 1–5 seeder swarms, `n = 23`, 20 distinct ASNs):**
- `AS46844` (Sharktech, US): 4 tested, 0 dialable (0.0%)
- 7 single-peer ASNs dialable (`AS11878`, `AS12322`, `AS16125`, `AS208959`, `AS209`, `AS216158`, `AS6206`): 7/7
- 12 single-peer ASNs non-dialable (3 refused, 9 timeout/unreachable): 0/12.

### 1.3 Caveats & `W1b` Reopening Trigger

- **Sample sensitivity:** Cohort A (`n = 100`) has a ~±9.6 pp 95% binomial CI (`~29–49%`). Cohort B (`n = 23`, `7/23 = 30.4%`) sits directly on the `30%` boundary — a single additional non-dialable observation (`7/24 = 29.2%`) drops the point estimate below `30%`. Both cohorts ran from a single residential macOS vantage over IPv4 TCP only (no uTP/QUIC hole-punching tested).
- **Decision (`G1`):** Both cohorts clear `≥ 30%`, so TreasureFace remains on the storage-retainer track and keeps `W1b` (relay/hole-punching) parked.
- **Explicit `W1b` reopening rule:** Reopen `W1b` before any post-G5 scale-up if either (a) a follow-up multi-vantage (`≥ 2` distinct ASNs) long-tail reachability measurement with `n ≥ 100` distinct public peers measures `< 30%` inbound TCP/QUIC dialability, or (b) >30% of live G5/G6 volunteer operators fail inbound `tf-probe` handshakes solely due to CGNAT.
- **Privacy (`D11`):** Raw peer IP:port pairs existed only in transient probe-process memory and were never written to disk, committed, or archived.

---

## 2. W1 Corpus Census & Snapshot Provenance

**Snapshot window:** `2026-12-16T02:55:14Z` – `02:55:22Z` UTC (`openface.co` + `nostrface.co`).

| Source | Fetch (UTC) | Bytes | SHA-256 |
|---|---|---:|---|
| `openface_catalog` (`/api/v1/snapshot/catalog.jsonl`) | `02:55:14Z–02:55:17Z` | 41,042,057 | `889d968ab32721699d756028d19574d324c81039b64f73a2ce21b165ceb50065` |
| `openface_stats` (`/api/v1/stats`) | `02:55:17Z` | 448 | `ad628137d1fc2371b77244d7cd2bc50bc0dd6ce14bda8c76976876b37c393014` |
| `nostrface_stats` (`/api/stats.json`) | `02:55:17Z–02:55:20Z` | 2,244,166 | `e8b9c173149ec07275b0d6411e8a6a5643bda53904f012e303326719a0a5e825` |
| `nostrface_catalog` (`/api/catalog.json`) | `02:55:20Z–02:55:21Z` | 25,439,695 | `0dee5b9b12fcfe0ce34ea9ffecdef82eea57e2708efa70bb756bf6693b43a406` |
| `nostrface_discover` (`/discover`) | `02:55:21Z–02:55:22Z` | 1,837,628 | `6d0423528e0c1438c1df356858e6420ed96550d801e006fdc90e16c37c8c979c` |

### 2.1 Aggregate Distribution

| Metric | OpenFace | NostrFace | Union (`btmh`-deduped) |
|---|---:|---:|---:|
| Archives | 2,191 | 2,137 | **2,320** |
| Models / Datasets | 1,961 / 230 | 2,012 / 125 | 2,084 / 236 |
| **Total TB (decimal, 10^12 B)** | 176.074 | 171.823 | **195.981** |
| `VULNERABLE` (`0` seeders ∧ webseed present) | 1,771 (80.83%) | 1,686 (78.90%) | **1,854 (79.91%)** |
| `DEAD` proxy (`0` seeders ∧ no webseed tag) | 0 (0.00%) | 28 (1.31%) | 20 (0.86%) |
| Pickle files present | 474 (21.63%) | 507 (23.72%) | 513 (22.11%) |

### 2.2 Seeder Buckets & `D46` Tiers (Union = 2,320 Archives)

| Seeder Bucket | Union Count | Share | `D46` Size Tier | Union Count | Share |
|---|---:|---:|---|---:|---:|
| `0` | 1,874 | 80.78% | `< 16 GiB` (`P_norm < 1024`) | 991 | 42.72% |
| `1–2` | 324 | 13.97% | `16–64 GiB` (`1024 ≤ P_norm < 4096`) | 741 | 31.94% |
| `3–5` | 56 | 2.41% | `≥ 64 GiB` (`P_norm ≥ 4096`) | 588 | 25.34% |
| `6–10` | 44 | 1.90% | | | |
| `11+` | 22 | 0.95% | | | |

---

## 3. Ladder Calibration (`R* = 3`, `IMMORTAL margin = 3`)

The two `D42` parameters combine empirical corpus buckets with a durability/headroom policy rule:

1. **Durability threshold `R* = 3`:** At `p_shard = 0.05` annual loss per independent holder, all-lost annual probability drops from `5.0%` (`n = 1`) and `0.25%` (`n = 2`) to **`0.0125%/yr` (`99.9875%` retention)** at `n = 3` — a 20× jump over 2 holders. Empirically, `3` sits at the distribution knee: only `122 / 2,320` (`5.26%`) of the union corpus reaches `≥ 3` seeders, while `324` (`13.97%`) sit in the fragile `1–2` bucket.
2. **`IMMORTAL margin = 3` (`IMMORTAL ⇔ reachable seeders ≥ 6` + attested holder/provider diversity):** Policy margin providing 3-holder failure headroom above `R* = 3` so losing half the swarm still leaves `R* = 3` independent holders and room for `≥ 2` distinct providers/ASNs. Empirically, only `66 / 2,320` (`2.84%`) of the union corpus clears `≥ 6` seeders (`63` OpenFace, `59` NostrFace).
3. **Sensitivity grid (OpenFace, `n = 2,191`):**
   - `(R*=2, margin=2)` → `91` `IMMORTAL`, `329` `ENDANGERED`
   - `(R*=3, margin=2)` → `72` `IMMORTAL`, `348` `ENDANGERED`
   - **`(R*=3, margin=3)` (selected)** → **`63` `IMMORTAL`, `357` `ENDANGERED`, `1,771` `VULNERABLE`, `0` `DEAD`** (Union: `66` / `380` / `1,854` / `20`)
   - `(R*=4, margin=3)` → `52` `IMMORTAL`, `368` `ENDANGERED`

*(Note: `IMMORTAL` is an operationally thresholded tier name only and carries no permanence guarantee per `§7` Rule 5 / `D39`.)*

---

## 4. Shortlist for `G3` / `G5` Pilot Archive

Filtered for `Apache-2.0` / `MIT`, `4–10 GB` decimal (clearing the `M17` `$0.02` quarterly output floor at `≥ 90%` pass rate per `docs/SPEC.md` §6.3), zero pickle files, live on both OpenFace and NostrFace:

| # | Repo | License | Size (decimal GB) | `btih` | `btmh` | Seeders (OF/NF) |
|---:|---|---|---:|---|---|---:|
| 1 | `Qwen/Qwen3-4B` | Apache-2.0 | 8.061 | `0c10389aacff653e61dcf1c07a73bb926f9bcd0f` | `122008ba1feb712e4ee2b6b73c348c4769ec2c1d0d857b94600e7f2a42dca50f9c23` | 10 / 9 |
| 2 | `Nanbeige/Nanbeige4.3-3B` | Apache-2.0 | 8.362 | `a4b48595c9a2377f7b3ae8943895000a5ab9b233` | `1220f55f5ccd56e7a6b246be1f84cf20eb1e05c2e373bcfa64c091f651294af61989` | 7 / 8 |
| 3 | `Qwen/Qwen3.5-4B-Base` | Apache-2.0 | 9.343 | `5ea0f9ae9f7ea580584b03857ef1340917dce224` | `1220a093f1f897e092c085dc31ac39cfebe9e9754b995d6acc5ba2768102eedde468` | 5 / 3 |
| 4 | `Qwen/Qwen3-TTS-12Hz-1.7B-VoiceDesign` | Apache-2.0 | 4.520 | `c0ea1074ab118cb47e477632cfdf66b45c791566` | `12206f63720a4a02022ce8e5691e0dfccebe266c8229e066454ee6e98c4cec6118b1` | 3 / 4 |
| 5 | `Qwen/Qwen3-4B-Instruct-2507` | Apache-2.0 | 8.061 | `56fa720b65cccf2ea86b5e6db606d3835b846eaa` | `12205e42b14cc07ca06251029cee1b086bea0a701b06555989c3cc1928594429bb32` | 3 / 3 |
