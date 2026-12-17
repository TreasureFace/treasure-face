# TreasureFace — Specification

**Version 3.0.5 · 2026-12-17 · build substrate**

This document is the **current state only**. Every prior document is a superseded delta, kept on disk as the audit record of how each decision was reached. Where an older document disagrees with this one, this one wins. Where a test in `tests/quantities.rs` disagrees with this one, **the test wins and this document is a bug**.

The project was named CypherFace through v2.4. It is **TreasureFace** forward (`D40`): `github.com/CypherFace` is an empty squatted org, and `github.com/TreasureFace` and `github.com/treasureface` were claimed empty on 2026-12-15. Prose, crate prefix (`tf-`), and the `tface` CLI use the new name; **no wire artefact contains the project name**, so nothing on the wire changes. The rename ledger is Appendix A.

Two conventions used throughout:

- **`M#`** is a normative mechanism; **`D#`** is a locked decision. Both are indexed in §9 with the test or check that enforces them. `M22` is deleted (`D39`).
- **Decimal TB = 1000 GB** everywhere (`M23`). No quantity is written without a unit and the expression it came from.

---

## 0. Scope, ground truth, non-goals

### 0.1 What this is

An economic permanence and rescue layer for open-weight AI. It funds **other people's storage** — it does not train, serve inference, host originals, or mint anything. The corpus it protects is the NostrFace/OpenFace open-weight catalog, whose bytes are overwhelmingly held alive by a single central webseed.

### 0.2 Ground truth (measured 2026-12-15)

| Metric | Value | Source |
|---|---|---|
| NostrFace archives | 1,540 (1,441 models, 123 datasets), 128 TB | nostrface.co, 2026-12-15 |
| Live seeders / leechers | 1,349 / 5,575 → **S:L 0.24:1** | same |
| P2P vs webseed share | **18% / 82%** | same |
| Endangered swarms (1–2 seeders) | **178** (≈16 TB) | same |
| OpenFace catalog | 1,435 models, 128 datasets | openface.co, 2026-12-14 |
| OpenFace witness keys in use | **1** (`openface-worker-1`: 219 of 223 signatures) | independent test, 2026-12-11 |
| At-risk scope | ~1,200 webseed-only archives ≈ **105 TB** | derived |
| Coded corpus (avg archive 87.5 GB × 1.3) | **136.5 TB** (rounded 137 TB) | `0.11375 × 1,200` |
| License mix | 652 Apache-2.0 · 266 other · 184 MIT · 148 unknown · 56 CC-BY-NC-4.0 | OpenFace catalog |
| Repos containing pickle weights | **371** | OpenFace catalog |

**Three facts that shape every section below:**

1. **The at-risk set is small.** 105 TB at risk, 136.5 TB coded, roughly $4,842/year all-in. This is not a scaling problem; it is a coordination and verification problem.
2. **The webseeds are the load-bearing wall, and they point at Hugging Face.** 82% of bytes come from `cdn.hf.co`. The catalog is hostage to the hub it was built to survive. A webseed-alive archive is *deferred*, not preserved.
3. **The web of trust is currently one key.** TreasureFace's audit layer has real work to do here.

### 0.3 Non-goals

- Replacing Hugging Face as an upload target. TreasureFace mirrors; it does not host originals.
- Serving weights over I2P at usable speed for multi-hundred-GB archives. Red-tier is for small high-value archives and metadata; bulk transfer over clearnet for operators who accept the exposure.
- Guaranteeing any specific archive is always available. The guarantee is narrower: **funded redundancy targets are met, or the funding stops.**
- Anonymity for maintainers. Operators and funders are pseudonymous; maintainers are **named and boring** (`D33`, §7).
- Removing content. It routes funding away from content no operator will host (`§14.2`, now per-operator `kind:1985`).

### 0.4 The governing sentence

> **Keep the nouns, police the verbs.** `Lazarus`, `Extinction Detector`, `Arsonist–Firefighter`, `Tombstone`, and the four-tier ladder may stay in the code and docs. What may not appear is a sentence claiming the protocol *defeats*, *circumvents*, *overrides*, or *guarantees survival against* a removal, or claiming a tier name is literally true. The words describe the corpus's condition — a fact — not the protocol's power.

This is `D39` and it is constitutional Rule 5 (`§7`).

---

## 1. Three objects, and the no-fourth-object rule

The whole economic layer is three objects. There is no balance, pool, claim on a fund, receivable, or IOU.

```
CLAIM         operator-signed: archive id (btmh), shard index, piece range,
              commitment root, payout address (Monero subaddress or BOLT12 offer),
              rate accepted, funded_through_round (assertion — M19)
              ← an offer, not a registration

ATTESTATION   probe round r: drand round, 40 challenges derived from sig_r,
              per-challenge pass/fail, response times, operator signature
              over the transcript
              ← public, replayable, no secret

PAYMENT       funder → operator, direct. Monero default; Lightning opt-in.
              Quarterly, batched, in arrears (M17)
              ← never transits a third party
```

> **There is no fourth object.** If a design discussion produces one, it has reintroduced the treasury (`D31`, `§7` Rule 1). The no-fourth-object rule is tested by a schema inventory: every persisted economic record must type as `CLAIM`, `ATTESTATION`, or `PAYMENT`.

Two consequences read directly off the three objects:

- **`CLAIM` is the offer, not a registration.** Nothing admits an operator to the system; a claim is published and a funder chooses to pay it.
- **`ATTESTATION` is a transcript, not a verdict.** The funder's own client derives the challenge from the beacon, fetches the blocks, verifies the Merkle leaves against the manifest root, and decides. Co-signed attestations from another party are an optional convenience (§5.6).

---

## 2. Manifest and identity

### 2.1 `btmh` and BEP-52 (normative interop)

`btmh` is the **SHA-256 of the canonical bencoded info dictionary** (BitTorrent v2, BEP-52). It commits to the per-file Merkle roots in `file tree` and to the piece hashes in `piece layers`. It is not a single Merkle root over all data.

Consequences for every probe response and manifest:

- A file entry's `pieces root` **is** the file's Merkle root over its 16 KiB blocks (`pieces_root` ≡ `file_root`); files in one torrent have different roots. The intermediate layer of piece roots is not in the info dictionary: a top-level `piece layers` dictionary (outside `info`, so it does not affect either infohash) maps each `pieces root` to the one tree layer whose hashes each cover `piece length` bytes, verified against `pieces root` when the manifest is loaded.
- A 16 KiB block's inclusion proof therefore terminates at the **piece-layer hash** — depth `log2(L / 16 KiB)` from the leaf (10 hashes at `L = 16 MiB`) — not all the way up to `pieces_root` (which is 20+ levels deep on large files). A possession response carries `(btmh, file_index, piece_index, block_index, merkle branch of depth log2(L / 16 KiB))`; the verifier checks the branch against the already-validated piece-layer hash. For parity, `parity_roots` / `parity_piece_layers` play the same role.
- Response size is `16,384 + 32·log2(L / 16 KiB)` bytes: **16,704 B at `L = 16 MiB`**, 16,512 B at 256 KiB, 16,832 B at 256 MiB. The 668,160 B / 16,704 B figures elsewhere in this document are the reference `L = 16 MiB` values.
- BEP-52 verifies single **16 KiB blocks**; a BEP-3 `request` block is **16 KiB**, not a 16 MiB piece. `piece length L` is a power of two ≥ 16 KiB and is laid out as `L / 16 KiB` blocks.

### 2.2 Compatibility invariants (normative)

> **Interop wins.** Any deviation from OpenFace's packing forks the swarm and destroys the project's only advantage.

1. **Piece length schedule.** Identical deterministic power-of-two schedule supporting both OpenFace legacy v1.0 (`L ∈ [256 KiB, 16 MiB]`, bare `.pad/<len>`) and live OpenFace/PirateFace Packing Standard v1.1 (`L ∈ [256 KiB, 256 MiB]`, indexed `.pad/<1-based-index>-<len>`), applied after sorting files lexicographically by UTF-8 relative path (`openface-ai/openface@d5d0af3d`, verified 2026-12-15).
2. **Hybrid dual tagging.** Every manifest advertises `btih` (v1, 40 hex) and `btmh` (v2, `1220` + 64 hex).
3. **Padding.** BEP-47 padding files present as OpenFace emits them.
4. **Conformance gate.** CI packs real repos and asserts byte-identical `infohash_v2` against `openface pack` output for the same commit. **This test is a release blocker.** Nothing else matters if it fails.

**Ecosystem note (verified 2026-12-15).** PirateFace published its Canonical Packing Standard (v1.0 on 2026-12-13; the live `PACKING_SPEC.md` is v1.1) — a size-only piece-length schedule from **256 KiB to 256 MiB**, a fixed six-key `info` dictionary, and both padding-path conventions in live torrents: indexed `[".pad", "{n}-{pad}"]` and bare `[".pad", "{pad}"]`. OpenFace's exact schedule remains the conformance target; `tf-manifest` parameterizes `L` and the pad naming so it can reproduce either convention, and CI should cross-check the pirateface vectors (`DeepNarra/Paham`, `unsloth/Qwen4-35B-A3B-GGUF`) as a second opinion.

### 2.3 TreasureFace extension fields

`tf-manifest` commits, alongside the BEP-52 manifest:

```
parity_matrix       Cauchy over GF(2^8), primitive polynomial 0x11d,
                    C[i][j] = 1 / (x_i + y_j), x_i, y_j distinct
                    (every square submatrix invertible by construction — the MDS property)
parity_roots        [root_k … root_{k+m−1}], one Merkle root per parity piece
parity_piece_layers BEP-52 layering for parity pieces
piece_layout        per-file piece-aligned sequence (D45): each file's pieces map 1:1
                    to BEP-52 piece layers; every file's final partial piece (and any
                    file < L) is zero-padded to piece length L before RS encoding
```

Published as a **witness-cosigned Nostr sidecar event** so a parity probe is verified identically to a systematic one.

### 2.4 Anchoring and trust

Once per day, aggregate all witnessed `btmh` roots and audit signatures into a Global Catalog Merkle tree, and anchor the **32-byte root** via OpenTimestamps (or a Taproot key-path tweak). Publish the root with the dataset. This timestamps and tamper-evidences the *catalog*; it does not provide availability, and no document may imply that it does.

> **The only trust root is the manifest hash, anchored by OTS and witness-cosigned, not operated by anyone** (`§4.3` of the proposal; §8 here).

### 2.5 Identity, ordering, and curation

- **`btmh` is the identity and the sort key.** The board is ordered by `btmh`: arbitrary, stable, uncorrelated with recency, size, popularity, or maintainer preference. It is a lookup order, not a taxonomy — adjacent keys are unrelated, and the UI should say so once.
- **A funder cannot find "the unseeded ones" on the board.** That is intended. A funder who wants that view subscribes to a **third-party `kind:30004` curation list** and takes responsibility for the selection it inherits. The board does not select; a curator does, in public, with a name on it.
- **Event kinds (`D43`).** Operator policy is NIP-32 `kind:1985`; curation sets are **`kind:30004`** (`kind:30001` is a deprecated pin/bookmark list — never curation); NostrFace manifests are `kind:2003`. The TreasureFace wire kinds are fixed by NIP-01 ranges: `CLAIM` = **`kind:32031`** (addressable, `d = <btmh>:<superblock_index>:<shard_index>`, e.g. `<btmh>:0:0`..`<btmh>:0:12` — same operator republishes and `M19` updates replace in place, unambiguous for multi-superblock archives `>320 GiB`); witnessed parity sidecar = **`kind:32030`** (addressable, `d = <btmh>:<witness_pubkey>`); `ATTESTATION` = **`kind:2032`** (regular, stored and immutable — **must not be replaceable**, because quarterly arrears (`D34`) requires 90 days of round transcripts to persist and round `r+1` must not overwrite round `r`). NIP-01: regular is `1000 ≤ n < 10000`, addressable is `30000 ≤ n < 40000`. Register the kinds in a NIP and check for collisions before first publish; **the vocabulary freezes at first publish, not at first commit**.

### 2.6 Manifest gate (`M11`)

Reject a GGUF (or archive) when:

```
1. tensor_data_end != file_size                  → trailing payload
2. alignment padding != declared value            → padding smuggling
3. alignment region not all-zero                  → padding payload
4. any negative-zero scale present                → zero-block smuggling
5. file is simultaneously a valid ZIP             → polyglot
6. chat_template differs from base model's
   and contains a URL, shell verb, or branch
   on message content                             → template poisoning
7. extension in {.pt, .pkl, .bin} without
   weights_only provenance                        → pickle execution
```

Filename sanitisation stays (Zip Slip is real; `CVE-2026-58474` in `whichllm < 0.5.16` is a local code-injection bug from interpolating a filename into Python). It is not the payload defence — the structural gate is. Both are required; they defend different surfaces.

### 2.7 Zero-copy local mapping

Hugging Face's cache changed with `hf_xet`:

```
<CACHE>/blobs/<2-hex>/<xet_hash>          real bytes, content-addressed by Xet hash
<CACHE>/blobs/<2-hex>/<xet_hash>.refs     manifest of referring repo blobs
<CACHE>/models--org--repo/blobs/<etag>    relative symlink into the shared store
```

- Zero-copy still works and one physical file can back many repo paths (1:N).
- The indexer keys on `(dev, inode)`, resolves symlinks, and handles filesystems without symlinks.
- Ollama is unchanged: `~/.ollama/models/blobs/sha256-<hex>`.
- **Size is a pre-filter, never an identity.** Fast-path match must terminate in a hash comparison against the manifest's `pieces_root`.

---

## 3. Storage geometry

### 3.1 Units and sizes (`M23`)

Decimal TB = 1000 GB everywhere.

```
archive          113.75 GB coded  = 0.11375 TB      (87.5 GB avg × 1.3 RS)
shard            0.00875 TB                         (0.11375 / 13)
corpus           136.5 TB                           (0.11375 × 1,200)
```

### 3.2 Tiering by normalized 16 MiB piece count `P_norm` (`D46`)

Keyed on normalized 16 MiB piece count `P_norm = ceil(total_bytes / 16 MiB)` (fixed byte thresholds, independent of the torrent's variable piece length `L` and never on `P_shard`, which is circular before `k` is chosen):

```
P_norm < 1024 (< 16 GiB)              →  k=1, whole archive, 2 distinct-provider replicas     (2 slots)
1024 ≤ P_norm < 4096 (16–64 GiB)      →  4-of-6 systematic, cycle = ⌈(P_actual/4)/32⌉ epochs  (6 slots)
P_norm ≥ 4096 (≥ 64 GiB)              →  10-of-13 per ≤320 GiB super-block                    (13 slots)
sweep draw                            =  min(32, P_shard)   (no panic on small archives)
```

Across ~1,200 archives: flat 10-of-13 needs 15,600 slots; tiered needs **8,884** (`356×2 + 400×6 + 444×13`), saving 6,716. This figure is asserted in `tests/quantities.rs`.

### 3.3 Systematic Reed–Solomon, and why systematic

`10-of-13` systematic over BEP-52 piece ranges. The first `k = 10` shards **are original bytes**; the last `m = 3` are parity.

| Kind | Free? | Seedable? | Verifiable against `pieces_root`? |
|---|---|---|---|
| BEP-52 per-file roots | yes | yes | yes — natively |
| Piece-range slabs | yes | yes | yes |
| Erasure-coded, **systematic** | yes | yes | yes (against `parity_roots` / `pieces_root`) |
| Erasure-coded, arbitrary parity | no | no | only via committed `parity_roots` |

Parity buys **durability**, not availability: any 10 of 13 reconstruct; instant serving requires all 10 systematic shards up.

### 3.4 `M14′` — block-transposed Cauchy (load-bearing, not hardening)

```
piece = 16 MiB = 1,024 blocks × 1,024 cells × 16 B
stored  Q_m[p][j][i] = Σ_s C_{m,s} · D_s[p][i][j]      (block and cell indices transposed)
```

- **Sound.** A permutation of symbol positions applied identically to every shard: any `k` pieces still reconstruct; every square submatrix of the Cauchy matrix is still invertible. No MDS property moves.
- **Cell size is forced, and the layout generalizes to every admissible `L`.** For piece length `L` with `B = L / 16,384` blocks per piece, one stored 16 KiB block must draw one cell from each input block, so `cell_bytes = 16,384 / B`. The `1,024 × 1,024 × 16 B` form is the **`L = 16 MiB` reference** (`B = 1,024`, `cell_bytes = 16`, `u128` framing). Over `L ∈ [256 KiB, 256 MiB]`, `B ∈ [16, 16,384]` and `cell_bytes ∈ [1, 1024]`:

| Piece length `L` | Blocks/piece `B` | `cell_bytes = 16,384 / B` |
|---|---|---|
| 256 KiB | 16 | 1,024 |
| 1 MiB | 64 | 256 |
| **16 MiB (reference)** | **1,024** | **16** |
| 64 MiB | 4,096 | 4 |
| 256 MiB | 16,384 | 1 |

- **Full-dispersion assertion.** Every stored 16 KiB block draws at least one symbol from each of the `B` input blocks. This is a property to test, not assume: the encoder asserts it on every stripe, and `tests/dispersion.rs` runs over a vector for every admissible `L` — parameterized by `B`, not fixed at 1,024.

**Why it is required.** Without transposition, a cheater keeps leaf hashes for 678 pieces (21.2 MiB at `L = 16 MiB`), fetches 40 probes × 10 shards × 16 KiB = 6.25 MiB from `cdn.hf.co` in 5 s (10.49 Mbps — 10% of a VPS uplink), and fakes parity with zero parity stored. In equilibrium `f_par → 1`, `m_eff → 0`, the 30% tolerance collapses to **0%**, and stripe annual **loss** at `p_shard = 0.05/yr` rises from ~0.3%/yr to ~40%/yr (survival 99.7% → 59.9%) with every dashboard green. `M14′` is what makes the 30% tolerance exist.

**Three costs, stated — each scales with `B` and `L`:**

1. **Block-level repair amplification `B×`.** Repairing one 16 KiB block needs `L` bytes from each of `k` shards: at the reference `L = 16 MiB` that is 1,024× (16 MiB × 10 = 160 MiB total vs 160 KiB vertical); at `L = 256 KiB` it is 16×; at `L = 256 MiB` it is 16,384× (256 MiB × 10 = 2.56 GiB). Whole-piece repair is unaffected; this is the cold path.
2. **Encoder memory `O(k × L)`** — 160 MiB at the reference (`k = 10`), 2.5 GiB at `L = 256 MiB`, or `B` strided `cell_bytes` reads per shard. Not zero steady-state cost, but zero on the probe path.
3. **Decode transpose is unnecessary.** Decoding in the permuted domain yields the permuted original; do not add an `L`-sized transpose step at any `L`. A tiled transpose is single-digit ms, not sub-ms.

**Why the trade is correct.** Cheat floor at the reference is unchanged (6,400 MiB/round = 10.74 Gbps); in general it is `40 × k × L / 5 s` per round (≈168 Mbps at `L = 256 KiB`, ≈171.8 Gbps at `L = 256 MiB`), so the `parity_cheat_ratio > 100` assert is evaluated **per `(L, archive size, k)` fixture**, not at a single hard-coded bitrate. Honest cost is 40 × 16 KiB (222–267 ms on a single-actuator HDD) instead of 40 × `L` (~2.9 s at 16 MiB), and the verifier keeps a standard Merkle leaf+branch. Probing runs four times a day forever; block repair runs when a disk misbehaves. Optimise the hot path.

### 3.5 Complete quorum (`M13`) and the 30% budget

> **No retainer is paid on an archive with fewer than `k` active, distinct-ASN shard commitments.**

- Enforcement lives at the edge: **every funder's client refuses to pay** an archive with fewer than `k` distinct claims (distinct ASN, provider, operator identity); **operators refuse uncovered slots** because a slot in an under-quorum archive will not be paid. No ledger `CHECK` exists because there is no ledger. This is a softer invariant than a database constraint — a modified client can fund an incomplete quorum — and it is bounded by arrears: the funder loses a quarter of their own money, not the corpus.
- A quorum below `k` enters `AT_RISK`: retainer suspended, not clawed back; re-quorum is the top scheduling priority.
- If funds exceed volunteer recruitment, park the long tail as **1.0× whole-archive cold copies** on multi-TB storage (8 slots for the 77 TB tier) and shard into 10-of-13 only as complete 13-slot cohorts assemble.
- **One total fraud budget, not per class (`D30`):** `k_real = 10(1 − f_sys) + 3(1 − f_par) ≥ 10`. With `M14′` (`f_par → 0`), `f_sys ≤ 0.30`; with no real parity, `f_sys = 0`. Three per-class tolerances would sum to ~39% of recoverability and silently exceed the MDS limit.

### 3.6 The provable set (`M10′`, `D24`)

| Shard class | Live upstream source? | Possession provable? | Retainer basis |
|---|---|---|---|
| Parity, any class, with `M14′` | never | **yes** — 10.74 Gbps to synthesise at `L = 16 MiB` (scales with `L`); economic ratio > 2,700× | verified possession (rate $3/TB-mo) |
| Systematic, archive `DEAD` (0 seeders ∧ 0 webseeds) | no | **yes** — nothing to re-fetch from | verified possession (floor/tiered) |
| Systematic, archive `ENDANGERED` (≥1 seeder) | yes — BEP-3 `request` is 16 KiB | **no** — 1.05 Mbps | priced bet (rate $2/TB-mo) |
| Systematic, archive `VULNERABLE` / `IMMORTAL` | yes — webseed | **no** — 1.07 Mbps | `VULNERABLE`: priced bet; `IMMORTAL`: not paid |

> **The retainer is a priced bet on almost the entire corpus**, bounded by the 30% MDS tolerance. The bet is safe only because `m = 3` is real, and `m = 3` is real only with `M14′`. The deadline (5 s) is a filter against slow proxies, not a possession proof; possession comes from "a Merkle leaf against a committed root" plus "the absence of a source".

### 3.7 Redundancy, durability, placement

- **Availability vs durability.** Instant availability is `P(all k systematic shards up)`, not the binomial `k-of-n`.
  - **HOT (popular):** 2/1 policy → 97.5% instant (95% per-holder uptime), TTFP < 180 s.
  - **COLD (endangered, rare):** 1/1 policy → 99.69% retrievable with repair, TTFP ≤ 2 h.
- **Stripe annual loss probability** — *not* survival; test constants are named `STRIPE_ANNUAL_LOSS_M3` / `STRIPE_ANNUAL_LOSS_M0` — at `p_shard = 0.05` loss per shard-year: `m = 3` real → `C(13,4)·0.05^4·0.95^9` ≈ **0.28%/yr** (≥4-loss tail ≈ 0.31%/yr; survival ≈ 99.7%/yr); `m = 0` → `1 − 0.95^10` ≈ **40.13%/yr** loss (survival 59.87%/yr).
- **Placement.** Cloud = cold custody only (never serve from cloud except R2 at piece granularity). Local = the live tier, free to serve, unreliable to hold. R2 is reinstated as a zero-egress webseed, served at **16 MiB piece granularity only** — block-granularity serving is ~1,000× the operation cost. R2 beats B2 above **0.9× monthly turnover** (3.9× with 3× free egress), i.e. the crossover is a turnover ratio, not a TB figure.
- **Repair operator:** Lazarus nodes (they already hold cold copies; same reconstruction path).
- **Cloud-agnostic cold vault & insurance mode (`D44`):** `tf-lazarus` exposes a pluggable cold-storage driver (`local`, S3-compatible `C1`, Blossom `BUD-01` `GET`/`PUT /<sha256>`, and `rclone crypt` over any supported cloud backend — Google Drive/One, Dropbox, Proton Drive, OneDrive, Box, NAS, etc. — using 4 GiB sequential encrypted chunks and 64 KiB `Range` reads). Primary posture is **optional zero-retainer personal insurance**: operators with idle cloud quota can privately back up models they care about and restore to local staging SSD if a swarm goes `DEAD`, with no commercial storage resale. If an operator opts to back a paid slot with consumer cloud, it stays explicitly labeled as best-effort (`C3`), never serves live swarms directly from cloud, and remains strictly bound by provider diversity (`D10`, `M4`: ≥2 distinct providers and ASNs).
- **Blossom piece-native serving (`D50`):** Blossom (`BUD-01` `GET /<sha256>`) addresses blobs by **flat `SHA-256(raw_bytes)`**, whereas BEP-52 `piece layers` store **16 KiB Merkle tree roots** — these digests are distinct and MUST NOT be conflated. To serve TreasureFace pieces on any Nostr Blossom server (`BUD-03` `kind:10063`) with zero changes to Blossom or to torrent `btih`/`btmh`, the witnessed parity sidecar (`kind:32030`, strictly outside the torrent `info` dictionary) publishes flat `blob_hashes` alongside `piece_layers`/`parity_roots`: full systematic pieces (`L` bytes), short final tails and single-piece files (`len ≤ L`, exact unpadded file-slice byte length), and `M14′` parity pieces (`L` bytes, transposed `[cell][block]` order). Clients fetching from Blossom verify **both** the flat `SHA-256` blob digest and the committed BEP-52 Merkle tree / `pieces_root` (or `parity_roots`). Blossom does **not** replace `tf-probe` + `M17` quarterly arrears for verifiable ongoing custody (because `BUD-07` is pay-upfront and `BUD-01` permits upstream proxying/redirects), but complements it cleanly for serving, excess egress, and optional operator-trusted commercial pinning.
- **Diversity:** Axis 1 one replica slot per `(slab, pubkey, /24, /48, ASN)`; Axis 2 distinct ASN and distinct provider per replica. RTT is a cheap classifier only; the enforcement is attested provenance + operator identity.

---

## 4. The Extinction Detector ladder (`D42`)

Four tiers, IUCN Red List structure with bytes substituted for individuals. **`IMMORTAL` is locked and is flavor, not literal** — it is a tier name, operationally thresholded like the other three, and carries no promise of permanence (`§7` Rule 5).

```
IUCN                      TreasureFace   operational criterion
EW  Extinct in the Wild   DEAD           0 reachable seeders across N consecutive rounds; webseed dead;
                                          bytes exist only in cold storage (tf-lazarus)
CR/EN Endangered          ENDANGERED     reachable seeders below durability threshold, and declining
VU  Vulnerable            VULNERABLE     reachable seeders == 0 ∧ webseed alive, i.e. survives only while
                                          intervention (the hub) continues
LC  Least Concern         IMMORTAL       reachable seeders ≥ durability threshold + margin, and no
         (no analogue)                    single-holder / single-provider dependency; self-sustaining
```

- **Thresholds are calibrated, not invented here.** `R* = 3` (durability threshold) and `IMMORTAL margin = 3` (`IMMORTAL ⇔ ≥ 6` reachable seeders + attested holder/provider diversity) are calibrated from the W1 census (see [`docs/G1-EVIDENCE.md`](./G1-EVIDENCE.md)); the *definitions* above are normative. Flavor with a threshold under it is a metric; flavor without one is a mood. `tests/quantities.rs` and `crates/tf-scanner` assert the state-transition predicates on fixture censuses.
- **State transitions** require unanimous agreement from **≥3 distinct observers across ≥2 distinct ASNs**; automatic `DEAD` recovery (`tf-lazarus` wake-up) additionally requires **≥3 distinct ASNs across both consecutive zero rounds** and zero unresolved `401`/`403`/`451` review latches (`M3`).
- **Extinction detection (`M3`):**
  - `404`/`410` only for upstream death; escalate at 72 h continuous with 2 checks ≥24 h apart.
  - `403`/`429`/`5xx` are transient — not extinction; retry with backoff, escalate at 14 days.
  - `401`/`403`/`451` (gated or legal) → human review, never auto-wake.
  - `VULNERABLE` (webseed alive) ≠ `DEAD`.
- **Telemetry guard (`D11`):** aggregate cardinality only (HyperLogLog seeder count), ≤1 h retention, auto-purged. No peer ledger, ever.
- **What the states mean for money:** the retainer is paid only for `ENDANGERED` and `VULNERABLE` archives, never `IMMORTAL` (`D20`); parity is paid at every eligible class; `DEAD` archives are a rescue path (SLA duty, no jackpot).
- **`DEAD` is the trigger for `tf-lazarus`**, the captive-breeding programme — the literal `EW` state: survives only in cold storage.

### 4.1 No ranking

The board publishes a **set**, never an order or a recommendation. Publish open claims, attestations, quorum status (uncovered shards, gaps), and a non-binding rate band. It does not publish a priority list, ranking, exclusion list, approved-funder list, or anything "recommended". **The moment it ranks, it has selected.** A ranked list is an editorial decision with a signature on it. Gaps are visible so a funder can close one.

---

## 5. Probe (`tf-probe`)

### 5.1 Schedule and challenge derivation

```
epoch start     drand quicknet round r fetched (3 s period, unchained)
                seed = SHA256(signature_r)
schedule        incremental Fisher-Yates over U_t keyed by seed
probes          32 sweep from U_t (without replacement)
                 8 spot  from S_t (already-swept set)
                 = 40 challenges, parallel, per-probe deadline 5 s (D23)
response        a 16 KiB leaf + branch of depth d = log2(L / 16 KiB)
                = 16,384 + 32·d bytes (16,704 B at L = 16 MiB)
                checked against the piece-layer hash already validated
                against pieces_root (or parity_roots)
partial or late = miss
audit           anyone replays rounds r_0 … r_63 from the immutable beacon
```

No secret exists at any point: the schedule is re-derivable by anyone, and the beacon round is immutable and cannot be rolled back. `D18`: drand quicknet, not Bitcoin block hashes (10-min Poisson, reorg surface).

**Why spot probes come from `S_t`:** a global draw lands mostly in the pool the sweep already covers, leaving the swept set open to "delete and restore before the sweep returns". The sweep guarantees every piece once per cycle; the spot set closes the restore window.

### 5.2 The deadline and the unrefetchable class

`M10′` (corrected): **5 s per probe, parallel.** Honest costs: 20 Mbps uplink = 267.3 ms; 5 Mbps uplink = 1,069.1 ms; single-actuator HDD 40 random 16 KiB reads at QD32 = 222–267 ms — all comfortably inside 5 s. The original 250 ms was simultaneously too strict (failed honest 20 Mbps custodians) and too loose (passed a cheater re-fetching from a CDN).

A deadline cannot separate honest from cheating whenever any source for the bytes exists: HTTP Range re-fetch costs 1.07 Mbps, BitTorrent `request` (16 KiB block) 1.05 Mbps. The proof is the **Merkle leaf against the committed root plus the absence of a source**. For parity under `M14′` the nearest source is another custodian, so at the reference `L = 16 MiB` the floor is `40 × 10 × 16 MiB / 5 s = 6,400 MiB / 5 s = 10.74 Gbps` (in general `40 × k × L / 5 s`; see §3.4).

### 5.3 Transport and amplification

At the reference `L = 16 MiB` the probe request is ~200 B (piece index, block list) and the response is 668,160 B (40 × 16,704) → **3,341× amplification** (response size varies with `L`: `40 × (16,384 + 32·log2(L/16 KiB))`). A spoofable UDP source would make this a reflection amplifier in the DNS/NTP band. Therefore, normative:

- **TCP or QUIC; no raw UDP.**
- **RFC 9000 `RETRY`** for source validation before any allocation.
- **Per-IP token bucket** at the operator's socket.
- A TCP handshake adds an RTT before the first byte, which also removes a class of cheat from the probe's honesty argument.

### 5.4 Round-gated payment (`M15`)

> **The retainer is released only on a fully passing probe round. No partial credit within a round.**

Detection for one shard in one 40-challenge round: `P(all 40 miss) = (1−f)^40`:

```
f =  1%  → 33.1% caught
f =  5%  → 87.2%
f = 10%  → 98.5%
f = 25%  → ~100%
```

Per-probe credit would make a cheater synthesising 99% of a shard collect 99% of the retainer while storing 1%. `40` is not decorative: it is the probe count that makes `f = 10%` a 98.5% detection. If a future revision changes the probe count for any reason, **the detection table is re-derived — not the deadline.**

**Quarterly aggregation (`D47`):** Inside each 40-challenge round, `M15` remains strictly binary (40/40 passes; ≤39/40 earns $0 for that round). Across the quarterly arrears window (`D34` + `D36`, ~66 probed rounds/quarter), `tf-probe` settles **pro-rata per passing round** subject to a **≥90% quarterly round pass-rate floor** (below 90%, the quarter's payout forfeits to $0). This preserves strict anti-cheating inside every round without causing residential operator churn from brief ISP outages.

### 5.5 Probe budget (`M21`, `D36`, `D38`)

The edge prober moved verification from one shared oracle to one prober per funder. Priced naively that is invisible in the retainer:

```
per round, all 13 shards      13 × 668,160 B       = 8.69 MB
per archive, 4 rounds/day     8.69 MB × 120        = 1.042 GB/mo
at $0.09/GB egress             1.042 × 0.09        = 9.4¢ = +37% of 25.4¢
56 archives                                         = 58.3 GB/mo
```

**`D36`: hybrid cadence — one weekly full round (all 13 shards) + spot 2-of-13 between.**

```
weekly full       4.3/mo × 8.69 MB                  =  37 MB
spot 2-of-13      116/mo × 1.34 MB                  = 155 MB
                                                      192 MB/mo = 0.19 GB
at $0.09/GB                                          1.7¢ = +7%
56 archives                                          11 GB/mo
```

- **Cap (`D38`):** `0.2 GB/archive-month`, i.e. `0.8 GB` per dollar of retainer. It composes across funders, scales with the thing checked, and fails CI if a probe change blows the budget. A per-funder cap capped usefulness, not cost.
- **Detection cost is stated, not absorbed.** The conservative lower bound from spot rounds alone is `1 − 0.9^18.5` = **86% per month** at f = 10%; in practice each shard also receives the weekly full 40-challenge round, so the per-shard monthly challenge count is far higher and detection is effectively ~100%. The floor to rely on is **98.5% per weekly full round**; the 86% figure is retained only as the spot-only bound. Re-derive both from `tests/quantities.rs` if cadence changes.
- **Co-signed transcripts** from other funders restore 98.5% *if you trust them*. That re-enters a trust assumption through the back door: acceptable when the trusting party's money is at risk, unacceptable as a silent default. Offer both; **the client must state which mode it used.**
- **Why 3,341× matters economically, not just in bandwidth:** the house rule is that every economic defence states the **ratio of attack cost to payment at stake**, not the bitrate (bitrate is a consequence re-derived annually; the ratio is the security property). Parity synthesis costs `120 rounds × 6.71 GB × $0.09 = $72.48/month` to steal a shard that earns `0.00875 TB × $2 = $0.0175/month` (≈4,100×) or at parity rate `$0.02625` (≈2,760×). CI asserts `parity_cheat_ratio > 100`.

### 5.6 Edge prober and payment builder

```
challenge   H(drand round r) → 40 (piece, block) pairs   [public, unpredictable, unfetchable in advance]
response    funder fetches 16 KiB + branch of depth log2(L/16 KiB) directly
            from the operator; verifies leaf against the validated piece-layer
            hash; measures time on own clock
decision    pays iff the round passes and the quorum is complete
```

**`tf-probe` now builds payment instructions, so the prober is the payer.** A compromised prober can pay the wrong address. Mitigation is structural and is a test: **the address is read from `CLAIM` and verified against the operator's signature; `tf-probe` never constructs an address and has no code path that can.** That is a signed-input test, not a review habit.

**The auto-pilot is a drain primitive.** A wallet that pays automatically on a remote-signed input (`CLAIM.rate accepted`) needs four constraints in the payment builder, not in the wallet hook:

1. **Budget cap denominated in the spend asset** (sats / XMR) per month — never in "archives" or "shards".
2. **Rate validated against the published band and CLAMPED**, not merely warned.
3. **First payment to a new pairing requires a human tap** (manual for the first micro-cycle; autonomous thereafter).
4. **Fail closed on quorum-incomplete.**

Without (1) and (2), an operator who publishes `rate accepted: 500` drains the pocket at 200× the intended rate and the cap never fires because the cap was in the wrong unit.

---

## 6. Settlement, sponsorship, and the money layer

### 6.1 The sponsorship model (`D31`)

**No treasury; funders pay operators directly; retainer in arrears.** The atomic unit of funding is **one archive for one month: 25.375¢ under `M16` (shown 25.38¢)** (22.75¢ flat; originally quoted as 22¢ before the unit and tiering corrections). No ledger, treasury, allocation engine, IOU fallback, or batching service. The remaining money layer is: read `CLAIM` → verify signature → sum rate → emit one batched transfer.

Why no entity, no DAO: a fund is a body with a survival instinct; a DAO is a treasury with a different voting mechanism (still pools and allocates), an unwrapped DAO is an unincorporated association (Ooki DAO: joint-and-several exposure for members), token voting is plutocratic *selection* (a whale permanently deciding which archive survives), and a token price creates an orthogonal constituency. Venice's `VVV` carries **no governance rights** — the best crypto-AI precedent avoided this too. Non-custodial prior art is **GitHub Sponsors** and **NIP-57 zaps** (publish an address, receive directly). Monero CCS is the *cautionary* case, not the model: Core Team escrow, **2,675.73 XMR drained 2023-09-01**, disclosed 2023-11-04, General Fund covered it; the community meeting after converged on direct funding to workers' wallets — *"Core needs to use that GF to deal with infra; they don't need to be bank tellers."*

**No bonds — bonds are custody.** Arrears is the only clawback. Pay after the round passes: an operator who takes payment and deletes the data has cost the funder at most **one quarter** (moved from one month by `D34`'s quarterly cadence) and must hold the bytes the whole time to keep passing probes — at which point they are functionally honest.

### 6.2 Retainer rates (`M16`, `D29`) and arithmetic

No class may be paid below **$1.28/TB-mo homelab marginal**, because below marginal an operator volunteers storage for free. The premium is on **provability**:

```
rate, $/TB-mo      parity $3.00  ·  systematic $2.00  ·  floor $1.28
per shard-month    parity 2.625¢ ·  systematic 1.75¢  ·  floor 1.12¢

archive-month      3 × 2.625 + 10 × 1.75           = 25.375¢  (shown 25.38¢; flat 22.75¢, +11.5%)
retainer           1,200 × 0.25375                 = $304.50/mo = $3,654/yr
all-in             + $99/mo overhead               = $4,842/yr

exact intermediates only: 2.625¢ → 25.375¢ → $304.50/mo; round for displays, never for asserts
```

Unprovable systematic custody (live-source `ENDANGERED`/`VULNERABLE`) is the **priced bet**, bounded by 30% (§3.5); parity is the only provable class across every archive, and `DEAD`-systematic is the only other provable class.

### 6.3 Settlement batching (`M17`, `D34`, `D35`)

> **Quarterly arrears, ≤15 payees per transaction (≤16 consensus outputs including change), minimum output value `$0.02`, no per-recipient floor.**

Why batching and not a lottery: Monero fees are **per byte, not per value** — a 2-output tx (~1.5 kB) costs the same to send 1.75¢ as $175.

```
2-output tx, 1,500 B × ~23,333 piconero/B   = 0.000035 XMR
@ $340/XMR                                  = $0.0119
  fee as % of a parity / sys / floor shard   = 45% / 68% / 106%
@ $500/XMR  (0.000035 × 500 = $0.0175)      = 67% / 100% / 156%
monthly cadence, 8,884 slots × $0.0119      = $106/mo = 35% of the $304.5/mo retainer
```

The mechanism gets worse exactly as Monero succeeds. **Consensus caps total outputs at 16** — `BULLETPROOF_PLUS_MAX_OUTPUTS = 16` and `FCMP_PLUS_PLUS_MAX_OUTPUTS = 16` in Monero's `src/cryptonote_config.h` — **including the sender's mandatory change output**, so `MAX_PAYEES_PER_TX = 15`; passing 16 destinations to `monero-wallet-rpc` makes a 17-output transaction that rejects or splits via `transfer_split`. Quarterly + 15-payee batching:

```
MAX_PAYEES_PER_TX               15 (15 recipients + 1 change = 16 outputs)
quarterly, 15 payees per tx    ceil(8,884 / 15) / 3 = 198 tx/mo
16-output tx ~2.4 kB            fee 0.000056 XMR = $0.01904 @ $340
                                198 × 0.01904 = $3.77/mo = 1.24% of the retainer
per recipient                   $0.01904 / 15 = $0.00127
tx reduction                    8,884 / 198 = 44.9×   (was 48× at 16 payees)
unpaid-storage exposure         3 months (vs 6 expected for a 1-of-13 lottery)
```

**The `$0.50` per-recipient floor is rejected.** It is 14 months of accumulation for a two-shard operator (3.5¢/mo) and reintroduces the non-payment it was meant to prevent. The real floor is on the **output**: a payout creates a UTXO the operator must later spend at ~$0.012 (1-in/2-out ~1.5 kB). At $0.02 an output is worth spending; at $0.005 it is a liability delivered as a gift. At the systematic rate `$0.02 / $0.0175 = 1.14 shard-months`, so the floor binds only below one shard.

**Small-archive preflight and sub-`$0.02` no-IOU rule:** For a single-archive, single-claim sponsor funding a small whole-archive systematic replica (`$2/TB-mo × 3 mo = $6/TB-quarter`), clearing `$0.02` even at the minimum qualifying `D47` pass floor (`90%`) requires `≥ 3.71 GB` decimal (**`≥ 4 GB`** pilot floor; e.g. a 2 GB replica earns only `$0.012` at 100%). Before sponsorship, the client MUST preflight each claim's lowest qualifying quarterly payout against `$0.02` and display any shortfall. At settlement time, consistent with Rule 1 (no IOU, balance, or rollover): a client NEVER emits a dust UTXO `< $0.02`; if a qualifying (`≥ 90%`) recipient's total batched output in that transaction falls below `$0.02`, the default policy rounds that output up to `$0.02` when within the funder's configured monthly spend-asset cap (a bounded micro-gift of at most `1.9¢`, zero carry-over state), or skips settlement with an explicit warning if strict-cap mode or the spend cap prohibits rounding up.

**The lottery (rejected as default, `M18` fallback only).** A uniform `winner = SHA256(drand_sig ‖ btmh ‖ epoch) mod 13` gives every shard EV `T/13 = 1.95¢`: parity **−26%**, systematic **+12%**, floor **+74%** — a flat price that silently repeals `M16`. The rate-weighted version preserves EV exactly (`u = SHA256(drand_sig ‖ btmh ‖ epoch) mod Σr`, walk shards in `btmh` order accumulating `r_i`, winner is first accumulator > `u`; `EV_i = r_i`), needs no new object, and is documented as the escape hatch if tx count ever needs to fall another 10×. It is **dominated**: 22× tx reduction at 6 months' exposure versus batching's 44.9× at 3 months. The lottery pays its reduction in variance — a one-shard operator waits 13 months *if* the funder is still solvent; batching pays 15 operators per transaction.

### 6.4 Rails

| Rail | Role | Facts that decide it |
|---|---|---|
| **Monero** (subaddress, `8…`) | **default** | fee per byte amortises across 16 outputs; subaddress per claim |
| **Lightning** (BOLT12 offer `lno1…`) | **opt-in** | each payment is its own HTLC; per-hop base fee (1 sat/hop default) on an 18-sat payment = 11% at 2 hops, 17% at 3, 22% at 4 — **un-amortisable**, comparable to the Monero fee it escapes. BOLT12 offer needs the payee reachable during payment (onion messages); BOLT12 static invoices are still draft |

- **BIP-353 is not a Lightning fallback.** It is *DNS Payment Instructions*: DNSSEC TXT records mapping `₿user@domain` to a **BIP-21 URI**. If that URI carries `lno=`, the payer still needs BOLT12. It is useful for publishing an operator's payout destination discoverably; note its own warning — BOLT12 offers expire, so DNS TTL must be shorter than the offer lifetime or payers cache a dead offer. That is a constraint on `CLAIM`. LND users without BOLT12 fall back to **BOLT11 / LNURL (LUD-16)**.
- **`htlc_minimum_msat` is not the constraint** (1 sat floor; 18 sats clears it by 18×). The wall is the additive per-hop base fee above.
- No mint, no Cashu in v3. `M8` remains: direct BOLT12 + Monero subaddress per claim.

### 6.5 `M19` — `funded_through_round`, visibility, and over-funding (`D41`)

```
CLAIM
  archive id · shard index · piece range · commitment root
  payout address · rate accepted
  funded_through_round        ← operator-signed, replaceable, assertion
```

- **It is the only non-verifiable field in the ontology.** Every other field is a signature over a fact; this one is a signature over a claim about revenue only the payer can check. Label it `assertion` in schema and docs, or the ontology's "no unverifiable field" claim becomes false. An operator can overstate it to attract co-tenants; the lie is bounded by arrears (a quarter of one funder's money) and self-limiting (repeated overstatement gets no repeat payers).
- **It reveals that funding exists** — coarsen to round buckets of ~1,000 rounds (≈3.5 days) so the paid amount is not derivable from the timestamp. Leak becomes "someone paid recently", not "someone paid $0.28".
- **Replaceable means retractable.** Republishing an older round makes the slot look worse than it is (harmless); publishing a newer one looks better (bounded by the first point).
- **Over-funding is permitted, never prevented.** No mechanism prevents two sponsors paying the same archive, and adding one means an allocator, which `D31` deleted. `M19`'s job is **visibility**: a sponsor's client sees `funded_through_round` ahead of the current round and may redirect to an unfunded slot **inside the same batched transaction** `M17` already builds — one extra output, not one extra transaction. The client can filter for unfunded locally; the board never ranks by funding gap.
- **"Surplus can benefit the protocol"** has a real but strict meaning: **there is no "the protocol" that can hold money.** Code and a hash cannot own a wallet. A surplus is in exactly one of four places:

```
1. the operator's wallet          default. No mechanism, no policy, no accounting. A gift.
2. a different operator's wallet  redirect at payment time, chosen by the sponsor's client. Zero custody.
3. a named provider's invoice     relays, attestation hosting, the board, the $99/mo overhead,
                                  and the probe-bandwidth cost of §5.5. Paid directly, per invoice.
4. a pool                         ← this is a treasury. Rule 1. No.
```

  The protocol's **costs** are payable; its **balance** is not. Conservation funding is pathologically skewed toward charismatic megafauna (the panda gets an endowment, the snail gets a paragraph); a pool makes that worse because its allocator decides which panda. Visibility plus per-sponsor redirect keeps the decision distributed and the gap public. Two second-order effects to hold in view: **herding** (a funded archive looks safer and attracts more; making the herd visible is what lets a client break it) and **moral hazard at the margin** (long prepayment gives an operator no near-term reason to keep the shard once money stops; arrears bounds it to a quarter, doesn't remove it). Long prepayment is the one form of over-funding genuinely worse than none.

### 6.6 `M12` — SLA bounded, with no fund

```
included    4 wake-ups per slab-year, serving until the swarm holds ≥ target/2 for 7 continuous days
beyond      the custodian may decline without forfeiting the retainer; the funder decides whether
            to pay the egress; declining triggers a re-quorum
penalty     retainer suspended for the wake-up window; no clawback
```

Suspension rather than clawback keeps the mechanism adjudicable without a bond and is a measurable event rather than a disputed one. No jackpot exists, so `A1`/`A2` are retired — there is no arson payoff to gate. Operators who want to monetize excess egress beyond the 4 included wake-ups (or paid ad-hoc piece downloads) may put standard **Blossom `BUD-07` (`HTTP 402 Payment Required` with `X-Lightning` / `X-Cashu`, operator's choice)** on `GET /<sha256>` (`D50`) — zero custom swap crypto and zero TreasureFace mint.

### 6.7 Degraded operation

The invariant survives from v1.0: **no dependency outage may destroy accrued value. Pause is acceptable; forfeiture is not.** In the sponsorship model:

| Dependency down | Behaviour | User sees | Money at risk? |
|---|---|---|---|
| drand beacon / probe source | No round seed → no probe → round not passed → payment waits for next passing round | `probe_pending` | No — obligation not yet earned |
| One attestor or relay | Use another relay / direct DHT / probe locally | `discovery_degraded` | No |
| Trackers | DHT only | `trackers_down` | No |
| DHT eclipsed | Probes fail; round does not pass; `unreachable` badge | `unreachable` | No — not yet paid |
| Payout rail (XMR / LN) | Queue and retry; operator may switch rail in a new `CLAIM` | `payout_pending` | No — obligation is unpaid, not lost |
| Funder offline at settlement | Arrears simply accrue; operator not paid for the missing rounds; no forfeiture | `settlement_delayed` | No — operator keeps the slot or republishes |
| Clock skew > 30 s | Round buckets quantised; reconcile to beacon round | `clock_skew` | No |

---

## 7. The constitution (normative, `D32`)

Six rules the protocol must never violate, each stated so it can be tested rather than admired. If a future version breaks one, it is a different project.

1. **No party holds funds.** Not a foundation, not a DAO, not a multisig, not an escrow, not a bond.
2. **No global exclusion list.** Each operator publishes their own `kind:1985` policy; nothing is globally removed or globally permitted. `D2` is dissolved: the per-operator policy is the whole mechanism.
3. **No ranking, priority order, or recommendation.** Publish the set and the gaps; the board sorts by `btmh` only.
4. **No token.** Not for access, not for governance, not for signalling.
5. **No promise of resistance.** The protocol preserves bytes an operator chooses to keep and a funder chooses to pay for. It takes no position on *why* something became unavailable, and must never be framed as defeating a removal. *Keep the nouns, police the verbs.*
6. **No maintainer custody or protocol rake** (`M20`): **zero paid custody claims, 0 bps fee on any payment, zero admin override keys.**

```
"zero paid custody claims"   maintainer npubs ∩ paid CLAIM npubs = ∅        CI grep
"0 bps"                      protocol_fee_bps == 0                          CI assert
"zero admin override keys"   relay exposes no key that can alter a CLAIM     manifest
```

**Note what makes Rule 6 testable: `D33`.** Under pseudonymity "maintainer npubs" is not a computable set, so the first clause is unfalsifiable and the rule is a slogan. **Named and boring** maintainers convert `M20` into an assertion a stranger can check. The posture is operational, not moral: a public repo, a CI runner with secrets, a domain, a relay, and a funding path each leak cumulatively. Anonymity makes the central custody claim ("we hold no funds") unfalsifiable and converts a civil question into a seizure question.

**`D1` is a stance, not an entity choice:** no party holds funds; no party publishes a global list. The third option (no entity) is the only coherent one.

---

## 8. Trust roots

**You must trust exactly two things:**

1. **The manifest hash** (`btmh` / `pieces_root` / `parity_roots`), anchored by OpenTimestamps and witness-cosigned — not operated by anyone.
2. **drand quicknet** as a public, unpredictable, unbiasable randomness beacon, verifiable offline.

**You must not trust, and do not need to:**

| Party | What they could get wrong | Why you don't trust them |
|---|---|---|
| Operator | claims custody without storing | you probe the leaves against the committed root; possession is provable for parity and `DEAD` systematic |
| Board / relay | ordering, omission, ranking | it publishes a set sorted by `btmh`; gaps are visible; no ranking is permitted |
| Hosted oracle / prober | false attestation, payment steering | the funder runs `tf-probe` at the edge and pays from its own wallet |
| Maintainers | custody claims, fee taking | `M20` is a CI-checked assertion because they are named (`D33`) |
| Attestors / curators | wrong transcripts, biased selection | optional, disclosed delegation — the client must state which mode it used |

The cost of this trust model is real and belongs in the table: moving the prober to the edge duplicates it per funder, which is why probe bandwidth is a 7% surcharge under `M21` and was 37% before it. There is no "the protocol" that holds a balance to pay for it; a sponsor pays a named provider's invoice directly (`D41` option 3).

---

## 9. Invariants and decisions (index with tests)

### 9.1 Mechanisms `M1`–`M23`

| # | Statement | Test / enforcement |
|---|---|---|
| **M1** | Payment surface: live seeding $0; cold readiness retainer (tiered, `M16`); rescue = SLA duty $0 jackpot; pull bounty direct | `tests/wire.rs` payment-surface matrix; `payment_surface_live_seed_is_zero` |
| **M2** | Arson defence: no jackpot exists; retainer paid regardless; A1/A2 retired | schema test — no rescue-jackpot event type exists |
| **M3** | Extinction detection: 404/410 only; 401/403/451 human review; ≥3 observers across ≥2 ASNs for ordinary transitions and ≥3 ASNs across both zero rounds for auto-wake; 2 checks ≥24 h apart; 72 h continuous; webseed-alive ≠ DEAD | `crates/tf-scanner/tests/classifier.rs` fixtures for each HTTP code |
| **M4** | Custody disjointness: Axis 1 one replica slot per `(slab, pubkey, /24, /48, ASN)`; Axis 2 distinct ASN and distinct provider per replica | `tests/quorum.rs` distinct-ASN/provider predicate |
| **M5** | Probe schedule: drand quicknet round at epoch start; seed = SHA256(sig); 32 sweep from `U_t` without replacement + 8 spot from `S_t`; 40 parallel; 5 s per probe; replayable by anyone | `tests/probe.rs` replay fixture; deterministic schedule vector |
| **M6** | Rescue / pull-bounty settlement *(retired custom atomic swap → superseded by Blossom `BUD-07` `HTTP 402`, `D50`)*: `DEAD` SLA restoration runs via `tf-lazarus` ($0 jackpot, no swap); paid downloads, pull bounties, and excess `M12` egress use standard Blossom `BUD-07` (`402` + `X-Lightning`/`X-Cashu`, operator-side) on `GET /<sha256>` | `tf-lazarus` SLA restore test; `tf-rescue` Blossom `BUD-07` client adapter (`D50`); zero custom swap crypto or protocol mint |
| **M7** | Local scanning: canonicalise symlinks; inode-keyed index; size is pre-filter, hash is identity; Merkle pass cached (redb), incremental | `tests/scanner.rs` inode/symlink fixtures |
| **M8** | Settlement rail: direct BOLT12 + Monero subaddress per `CLAIM`; no mint; Cashu deferred | schema test — rail enum {xmr, bolt12}; no custodian record |
| **M9** | Placement & sharding: cloud cold only (R2 piece-granularity webseed); local live; systematic RS over BEP-52 piece ranges; parity cold-only; policy per archive class | `tests/placement.rs`; tiering table assertions |
| **M10′** | Possession probe: 16 KiB leaf + branch of depth `log2(L/16 KiB)` (16,704 B per probe, 668,160 B for 40 at `L = 16 MiB`); deadline 5 s; cheat cost 1.05–1.07 Mbps with any source; transposed parity 10.74 Gbps at `L = 16 MiB` | `quantities.rs`: `probe_response_bytes(L) = 16_384 + 32·log2(L/16_384)`, `probe_round_bytes(L)`, `parity_synth_gbps(L, k)` |
| **M11** | Manifest gate: seven GGUF reject rules (trailing payload, padding, negative zero, polyglot, template diff, pickle) + filename sanitisation | `tests/gguf_gate.rs` against the five known malicious GGUFs and sanitised forms |
| **M12** | SLA cap: 4 wake-ups per slab-year included; beyond, custodian may decline, funder decides egress, re-quorum; retainer suspended for window, no clawback | `tests/sla.rs` wake-up counter/window fixture |
| **M13** | Complete-quorum funding invariant: no retainer paid below `k` active distinct-ASN shard commitments; `AT_RISK` suspends; enforced by funder-client predicate + operator refusal | `tests/quorum.rs`: `refuse_below_k`, `funder_predicate`; no DB CHECK (no ledger) |
| **M14** | `parity_roots` + committed Cauchy matrix (GF(2^8), poly 0x11d) + parity piece layers + padding note | manifest round-trip test; parity proof verifies against `parity_roots` |
| **M14′** | Block-transposed Cauchy, parameterized by `L`: `B = L/16,384` blocks/piece, `cell_bytes = 16,384/B` (16 MiB reference: 1,024 × 1,024 × 16 B); full-dispersion assertion on every stripe | `tests/dispersion.rs`: every stored block draws ≥1 symbol from each of `B` input blocks, vector per admissible `L`; round-trip encode/decode; `quantities.rs`: `STRIPE_ANNUAL_LOSS_M3` / `_M0` named as **loss**, `survival = 1 − loss` |
| **M15** | Round-gated payment: retainer released only on a fully passing 40-probe round; no partial credit within a round; quarterly settlement pro-rata per passing round with ≥90% quarterly pass floor (`D47`) | `tests/settlement.rs`: 39/40 pays zero; quarterly floor <90% pays zero; detection table fixture |
| **M16** | Provability-tiered retainer: parity $3, systematic $2, floor $1.28 /TB-mo; price 25.375¢/archive-mo (shown 25.38¢), exact intermediates only | `quantities.rs`: `archive_month_cents = 25.375` (`3 × 2.625 + 10 × 1.75`), `parity_cents = 2.625`, `sys_cents = 1.75`, `floor_cents = 1.12` |
| **M17** | Batched quarterly settlement: arrears, **≤15 payees/tx** (`MAX_PAYEES_PER_TX = 15`; ≤16 outputs including change), min output $0.02, no per-recipient floor | `tests/payment.rs`: batch cap, dust floor, `tx_count == 198/mo`, fee drag 1.24%; `quantities.rs` fee tests |
| **M18** | Rate-weighted lottery (documented fallback only): `u = H(sig‖btmh‖epoch) mod Σr`; walk `btmh` order; `EV_i = r_i` | `tests/settlement.rs`: `lottery_weighted_ev_equals_rate`; default path off |
| **M19** | `funded_through_round`: operator-signed replaceable **assertion**, round buckets ~1,000 rounds (≈3.5 d); visibility for redirect, never a board ranking | schema test field marked `assertion`; bucket width test |
| **M20** | Constitution Rule 6: zero paid custody claims (maintainer npubs ∩ paid CLAIM npubs = ∅); `protocol_fee_bps == 0`; zero admin override keys | CI grep + `tests/constitution.rs` asserts + relay manifest check |
| **M21** | Probe budget: weekly full round + spot 2-of-13; 0.19 GB/archive-month; cap 0.2 GB/archive-month (`D38`) | `quantities.rs`: `hybrid_bandwidth_gb <= 0.2`; CI fails on regression |
| **M22** | *(deleted by `D39`)* — no rename, no wire change, no compat shim | n/a |
| **M23** | Decimal TB = 1000 GB convention; every quantity carries unit, expression, and a unit test; `tests/quantities.rs` is normative | `tests/quantities.rs` — test wins over prose |

### 9.2 Decisions `D1`–`D50` — final disposition

| # | Subject | Final state |
|---|---|---|
| **D1** | Entity / jurisdiction | **Resolved as stance** — no party holds funds, no party publishes a global list; no entity is the coherent choice (`D31`) |
| **D2** | Global exclusion list | **Dissolved** — per-operator `kind:1985` policy is the whole mechanism |
| **D3** | BEP-10 extension ID allocation | **Closed — deliberately non-BEP-10** — `tf-probe` runs as a standalone TCP/QUIC protocol with RFC 9000 `RETRY` and per-IP token bucket (§5.3), decoupled from BitTorrent extension handshakes |
| **D4** | Reward asset split | **Settled** — Monero default, Lightning opt-in (§6.4) |
| **D5** | Retention bond length | **Withdrawn** — no bonds; bonds are custody; arrears is the only clawback |
| **D6** | Tier-P encoding | **Systematic Reed–Solomon**, tiered 1 / 4-of-6 / 10-of-13 by `P` (§3.2) |
| **D7** | On-chain anchoring | **OTS** once per day for the catalog root (or Taproot tweak); commits the root, not availability |
| **D8** | Cashu threshold | **Moot** — no mint, no treasury in v3 |
| **D9** | Retainer rate | **Superseded by `M16`** — tiered $3/$2/$1.28 per TB-mo |
| **D10** | Provider-diversity floor | **≥2 providers**; single-provider number published separately |
| **D11** | Telemetry retention | **≤1 h aggregate, auto-purged** (HyperLogLog seeder count); no peer ledger |
| **D12** | Seed custodian | **No custodian** — drand removes the secret |
| **D13** | Dutch auction | **Dropped** — the retainer prices readiness; an auction discovers a price already known |
| **D14** | Redundancy per class | **Tiered** — HOT 2/1 (97.5% instant), COLD 1/1 (99.69% retrievable) |
| **D15** | R2 zero-egress webseed | **Reinstated**, piece granularity only |
| **D16** | Repair-node operator | **Lazarus nodes** |
| **D17** | Is the binding constraint disk or reachability? | **Measured (2026-12-15, `G1` closed):** 39/100 (39.0%) top-swarm dialable TCP; 7/23 (30.4%) long-tail 1–5 seeder swarms (ex-AS4134: 30.5%). Clears ≥30% → stay on storage retainer track (`W1b` relays parked, long-tail margin monitored) |
| **D18** | Randomness source | **drand quicknet** (3 s period, unchained) |
| **D19** | Probe deadline (250 ms) | **Superseded by `D23`** — 5 s |
| **D20** | Retainer eligibility | **Exclude `IMMORTAL`**; pay `ENDANGERED` + `VULNERABLE` only |
| **D21** | SLA inclusion cap | **4 wake-ups per slab-year**; funder pays tail; re-quorum on decline |
| **D22** | Diversity enforcement | **Both** — RTT as cheap classifier, attested provenance + operator identity as rule |
| **D23** | Probe deadline | **5 s flat**, per probe, parallel |
| **D24** | Possession basis for systematic unprovable classes | **Priced bet**, bounded by the 30% MDS tolerance |
| **D25** | Complete-quorum enforcement | **Superseded** — ledger CHECK → funder-client predicate + operator refusal (§3.5) |
| **D26** | Parity matrix | **Cauchy over GF(2^8), poly 0x11d** |
| **D27** | Parity piece layout | **Block-transposed Cauchy (`M14′`)** |
| **D28** | Probe payment gating | **Round-gated** — all 40 or nothing (`M15`) |
| **D29** | Rate across provability classes | **Tiered** — parity highest, systematic middle, floor $1.28 (`M16`) |
| **D30** | 30% tolerance accounting | **Single total budget** — `10(1−f_sys)+3(1−f_par) ≥ 10` |
| **D31** | Sponsorship model | **Adopted** — no treasury, funders pay operators directly, retainer in arrears |
| **D32** | §7 constitution normative | **Adopted** — six invariants, each with a test |
| **D33** | Maintainer posture | **Named and boring** — makes `M20` and the custody claim testable |
| **D34** | Settlement batching | **Quarterly + ≤15 payees (16 outputs incl. change)** — 44.9× fewer txs at 3 months' exposure; lottery fallback only |
| **D35** | Dust floor | **Per output $0.02** — not per recipient $0.50 |
| **D36** | Funder probe cadence | **Hybrid** — weekly full round + spot 2-of-13 between; cost 37% → 7% |
| **D37** | Rename application | **Withdrawn by `D39`** |
| **D38** | Bandwidth cap denominator | **Per archive, 0.2 GB/archive-month** |
| **D39** | Names vs framing | **Keep the names, police the claims** — nouns describe the corpus; verbs must not promise resistance; `M22` deleted |
| **D40** | Project name | **TreasureFace** — prose, `tf-` crate prefix, `tface` CLI move; nothing on the wire moves |
| **D41** | Over-funding | **Permit and make visible** — `M19`; redirect at payment time; surplus goes to named provider invoices, never a pool |
| **D42** | Status ladder | **`DEAD` → `ENDANGERED` → `VULNERABLE` → `IMMORTAL`** — IUCN structure; `IMMORTAL` locked as flavor, defined operationally as `reachable seeders ≥ durability threshold + margin` |
| **D43** | Nostr event kinds | **Assigned** — `CLAIM` `kind:32031` (addressable, `d = <btmh>:<superblock_index>:<shard_index>`), parity sidecar `kind:32030` (addressable, `d = <btmh>:<witness_pubkey>`), `ATTESTATION` `kind:2032` (regular, immutable). NIP-01 ranges confirmed; register before first publish |
| **D44** | Lazarus cloud-agnostic cold vault & insurance mode | **Adopted** — pluggable cold backend (`local`, S3/`C1`, `rclone crypt` over any consumer/enterprise cloud) with 4 GiB encrypted chunks + 64 KiB `Range` reads. Positioned as optional zero-retainer personal insurance rather than primary storage backbone; any paid consumer-cloud slot stays labeled best-effort (`C3`), never serves live, and must satisfy `D10`/`M4` provider diversity |
| **D45** | Multi-file BEP-52 → RS piece layout | **Per-file piece-aligned sequence** — each file's pieces map 1:1 to BEP-52 `piece layers`; every file's final partial piece (and files `< L`) is zero-padded to `L` before `M14′` RS encoding, avoiding cross-file slicing and BEP-47 pad contamination |
| **D46** | Tiering key vs variable `L` | **Normalized 16 MiB piece count** `P_norm = ceil(total_bytes / 16 MiB)` (`<16 GiB` `k=1`, `16–64 GiB` `4-of-6`, `≥64 GiB` `10-of-13`), independent of the manifest's variable `L` |
| **D47** | Quarterly arrears aggregation | **Pro-rata per passing round with ≥90% quarterly pass floor** — `M15` stays strictly binary inside each 40-challenge round; across the ~66-round quarter, ≥90% passing rounds pays pro-rata for passed rounds, <90% forfeits the quarter |
| **D48** | `M6` (`tf-rescue`) atomic swap scope | **Superseded by `D50`** — custom BitTorrent-ciphertext atomic swap retired entirely in favor of standard Blossom `BUD-07` (`HTTP 402`) for paid downloads, pull bounties, and `M12` excess egress; `tf-lazarus` handles `DEAD` SLA restores ($0 jackpot) |
| **D49** | Rust-TOPS workspace class | **`parser-codec` at workspace root from day 1** — enforces untrusted-input/codec/fuzzing, coverage, CRAP, and mutation gates across the workspace |
| **D50** | Blossom native integration (`BUD-01`/`03`/`07` + `nsyte`) | **Adopted** — two-layer split: (1) **Retention** stays `CLAIM` + `tf-probe` (`M14′` + `drand`) + Monero quarterly arrears (`M17`); (2) **Serving, egress, & board** use native Blossom: flat `SHA-256(raw_bytes)` blob digests (`blob_hashes`) are published in the `kind:32030` sidecar (outside torrent `info`, distinct from BEP-52 Merkle `piece_layers`) for `GET /<sha256>` webseeds with dual verification against BEP-52 roots, `tf-lazarus` supports Blossom as a `D44` cold backend, `BUD-07` (`HTTP 402` + `X-Lightning`/`X-Cashu`, operator-side, zero TreasureFace mint) replaces custom `M6` swaps & prices `M12` excess egress / optional commercial pinning, and W7 Field Guide/Census publish as an `nsyte` alongside GitHub Pages |

---

## 10. Numbers

Every row carries its expression. `tests/quantities.rs` asserts each computable row; if prose disagrees, the test wins.

| Quantity | Value | Expression |
|---|---|---|
| Archive, coded | 113.75 GB = 0.11375 TB | `87.5 × 1.3` |
| Shard | 0.00875 TB | `0.11375 / 13` |
| Per shard-month, parity / systematic / floor | **2.625¢** (shown 2.63¢) **/ 1.75¢ / 1.12¢** | `0.00875 × $3 / $2 / $1.28` |
| Per archive-month, `M16`-weighted | **25.375¢** (shown 25.38¢) | `3 × 2.625 + 10 × 1.75` (exact; not `3 × 2.63`) |
| Per archive-month, flat | 22.75¢ | `0.11375 × $2` |
| `M16` uplift | +11.5% | `25.375 / 22.75` |
| Retainer | **$304.50/mo · $3,654/yr** | `1,200 × 0.25375` |
| All-in | **$4,842/yr** | `+ $99/mo` overhead |
| Corpus, coded | 136.5 TB decimal | `0.11375 × 1,200` |
| Monero fee, 2-output | 0.000035 XMR = **$0.0119 @ $340** | `1,500 B × ~23,333 p/B` |
| Fee as % of shard @ $340 | **45 / 68 / 106%** | `0.0119 / rate` |
| Fee as % of shard @ $500 | **67 / 100 / 156%** | `0.000035 × 500 = $0.0175` |
| Monthly settlement drag | **$106/mo = 35%** @ $340 | `8,884 × 0.0119` |
| Quarterly, 15-payee batch, drag | **$3.77/mo = 1.24%** | `198 × 0.000056 × $340` (ceil `8,884 / 15 / 3` = 198) |
| Batched per-recipient fee | $0.00127 | `0.000056 × $340 / 15` |
| Tx reduction, quarterly + batch | **44.9×** | `8,884 / 198` |
| Monero max outputs / payees per tx | **16 total incl. change → 15 payees** | `BULLETPROOF_PLUS_MAX_OUTPUTS = FCMP_PLUS_PLUS_MAX_OUTPUTS = 16` |
| Uniform-lottery EV error | parity **−26%**, sys **+12%**, floor **+74%** | `T/13 = 1.95¢ vs r_i` |
| Lottery exposure | **6 months** | `(13 − 1)/2` |
| Arrears exposure | **3 months** | quarterly cadence `D34` |
| Probe response, one shard (`L = 16 MiB`) | 16,704 B · 668,160 B for 40 | `16,384 + 32·log2(L/16 KiB)` · `40 × 16,704` (branch depth `d = log2(L/16 KiB)`) |
| Probe amplification | **3,341×** @ 200 B | `668,160 / 200` |
| Funder bandwidth, full | **1.042 GB/archive-mo** = +37% of 25.4¢ | `13 × 668,160 × 120` |
| Funder bandwidth, hybrid | **0.19 GB/archive-mo** = +7% | weekly full + spot 2-of-13 |
| 56 archives, full / hybrid | **58.3 / 11 GB-mo** | `× 56` |
| Bandwidth cap | **0.2 GB/archive-month** | `0.8 GB per $ of retainer` |
| Honest upload, 20 / 5 Mbps | 267.3 / 1,069.1 ms | `668,160 × 8 / 20e6` (and 5e6) |
| HDD, 40 random 16 KiB, QD32 | 222–267 ms | `40 / 150–180 IOPS`, single actuator |
| Cheat cost, HTTP Range / BitTorrent | 1.07 / 1.05 Mbps | `652.5 KiB / 5 s` |
| Cheat cost, transposed parity (`M14′`) | **10.74 Gbps** | `40 × 10 × 16 MiB / 5 s` |
| Parity cheat economics | **$72.48/mo to steal $0.0175–0.0263/mo** | `120 × 6.71 GB × $0.09` → ratio ≈ 2,760–4,140× |
| Detection, 40 challenges in a round | **98.5%** @ f = 10% | `1 − 0.9^40` |
| Detection, spot-only lower bound | **86%/mo** @ f = 10% | `1 − 0.9^18.5` (floor); weekly full round raises in practice |
| Tiered slots | **8,884** vs 15,600 flat | `356×2 + 400×6 + 444×13` |
| Fake-systematic tolerance | **30%** with real parity · **0%** without | `10(1−f)+3 ≥ 10` |
| Stripe annual **loss** (not survival), `p_shard = 0.05/yr` | **~0.28%/yr** (tail ~0.31%) at m=3 · **40.13%/yr** at m=0 | `C(13,4)·0.05^4·0.95^9` · `1−0.95^10`; survival = 1 − loss |
| Transposed cell size | 16 B | `16,384 ÷ 1,024` |
| R2/B2 crossover | 0.9× · 3.9× monthly turnover | `(15−6)/10` · `+3` free egress |
| Minimum output value | **$0.02** | `> 1-in/2-out spend fee ~$0.012` |

---

## 11. Failure modes and kill criteria

| Failure | Severity | Mitigation / honest answer |
|---|---|---|
| A 12-of-13 quorum sits unfunded because no one takes the last slot | Medium | Gaps visible and addressable; a funder can sponsor exactly the gap |
| Donor attention doesn't scale | Low at this size | $4,842/yr needs ~30 people; it does not need a movement |
| No legal shield for maintainers | **High, irreducible** | The cost of the ethos; named and boring (`D33`) is the better posture |
| Funders don't probe and trust the board | Medium | Attestations are transcripts anyone can replay; not fully solvable |
| A modified client funds an incomplete quorum | Medium | Arrears bounds it to one quarter of one funder's money |
| Self-dealing: funder is also operator | Low | It is their own money and the bytes still get held — Rule 6 was rewritten (`M20`) |
| An operator overstates `funded_through_round` | Low | Assertion field; bounded by arrears; self-limiting |
| Long prepayment (moral hazard) | Medium | Arrears bounds to a quarter; client warns on >12-month prepay |
| Probe bandwidth unaccounted in price | **Medium (open)** | `M21` brings 37% → 7%; no payer in the price itself (`D41` option 3: sponsor pays invoice) |
| **Nobody funds it** | **Existential** | Then the interest genuinely wasn't there; that is information rather than a failure |

**Kill criteria** — abandon or fundamentally redesign if, by end of Phase 2:

1. **Retention does not hold.** <50% of funded pools maintain target at day 90 after three attempts at reward sizing.
2. **Parity is unachievable.** `openface pack` output cannot be reproduced byte-identically across three real repos.
3. **`VULNERABLE` never decreases.** After 12 months the webseed-dependent share of the catalog has not fallen — the archive is decorated, not decentralized.
4. **Cost per TB-month exceeds $25.** The economics stop being trivially fundable.
5. **A legal event.** Any operator charged, or any entity compelled to produce records, before the posture is settled.
6. **Retainer churn > 25%/quarter.**

---

## 12. Open items and build order

### 12.1 Open, in priority order

1. **`D17` — CGNAT reachability measurement — DONE (`G1`, 2026-12-16).** Measured `39/100` (`39.0%`, ex-AS4134 `25/82 = 30.5%`) top-swarm and `7/23` (`30.4%`) long-tail inbound TCP dialable; aggregate record and `W1b` reopening rule published in [`docs/G1-EVIDENCE.md`](./G1-EVIDENCE.md).
2. **Conformance vectors & `tf-manifest` (`G2`) — DONE (`v0.0.1`).** Standalone canonical bencode, hybrid BEP-52 packer (3/3 byte-identical `openface pack` live conformance), `M14′` Cauchy parity + `D45` layout, `M11` 7-rule GGUF gate, path sanitizer, `spec/vectors/`, `tests/quantities.rs`, and `tface` CLI shipped (`rqbit` is not in the creation path). **Remaining W2→W3 bridge (#12):** define and implement direct `pieces_root` possession proofs for single-piece files (`len ≤ L`) that omit BEP-52 `piece layers`.
3. **Ladder calibration (`R* = 3`, `IMMORTAL margin = 3`) & `tf-scanner` (`W4`) — DONE.** Calibrated from the dated W1 census (`docs/G1-EVIDENCE.md`) and implemented in `crates/tf-scanner` (zero-copy `hf_xet`/Ollama indexer, `redb` cache, 4-tier Extinction Detector, `M3` HTTP classifier, hourly-purged `D11` HLL).
4. **Event kinds — assigned (`D43`) & collision-checked:** `CLAIM` `kind:32031`, parity sidecar `kind:32030`, `ATTESTATION` `kind:2032` confirmed zero collisions in `nostr-protocol/registry-of-kinds` and `nostr-protocol/nips`. **Open before first publish:** submit NIP registration PR; vocabulary freezes at first publish.
5. **Named maintainer posture (`D33`, `M20`) — open before `G5`.** Lock public maintainer identity + npub and enable `M20` CI checks prior to first live funded archive.

### 12.2 Build order

1. **`tf-manifest`**: own standalone canonical bencode + hybrid packer (SHA-1 `btih` / SHA-256 `btmh`, BEP-47 pad conventions, dynamic `L`); encode a piece → `parity_matrix` → `parity_roots` → verify round-trip encode/decode + the **full-dispersion assertion** on every stored block for a representative `L` vector (256 KiB → 256 MiB). Then the conformance gate against `openface pack` on three real repos, cross-check against the pirateface vectors, and `tests/quantities.rs`. `rqbit` is not in the creation path.
2. **`tf-probe`**: drand derivation (quicknet round → seed → 40 challenges), 40-challenge round against a fixture seeder, QUIC/TCP with RFC 9000 `RETRY` and token bucket, transcript signing and replay, payment instruction builder with the four auto-pilot constraints (§5.6).
3. **`tf-scanner`**: Xet-aware snapshots canonicaliser, inode index, redb Merkle cache, Extinction Detector ladder (`DEAD`/`ENDANGERED`/`VULNERABLE`/`IMMORTAL`), classifier fixtures.
4. **`tf-lazarus`** + **`tf-rescue`**: pluggable cloud-agnostic cold vault (`local` / S3 / Blossom / `rclone crypt` personal insurance mode, `D44`), cold-piece custody proofs (never funds), restore orchestration, re-quorum path, and optional Blossom `BUD-07` (`402`) piece-download adapter (`D50`).
5. **D17 measurement first**; if <30% dialable, add relays before any storage-purchase guidance.

### 12.3 Lock conditions (v3.0)

1. `D17` measured.
2. Conformance gate passes on three real repos (`infohash_v2` byte-identical to `openface pack`).
3. `tf-manifest` standalone packer reproduces OpenFace byte-identically on three real repos (and the pirateface vectors as a cross-check); BEP-52 creation no longer depends on `rqbit`.
4. One real probe round demonstrated: 40 challenges, 5 s deadline, transcript verified, deliberate-deletion run fails.
5. Manifest gate rejects all five known malicious GGUFs and passes sanitised forms.
6. `tests/quantities.rs` green and the §10 table agrees with it.
7. Event kinds registered (`D43`: `32031`, `32030`, `2032`) before first publish.

Everything else is implementation.

---

## Appendix A — Rename ledger (`D40`)

```
github.com/CypherFace    Organization, created 2024-02-20, 0 repos, 0 followers   ← squatted, empty
github.com/TreasureFace  Organization, created 2026-12-15, 0 repos               ← claimed, empty
github.com/treasureface  Organization, created 2026-12-15, 0 repos               ← claimed, empty
```

| Layer | Moves? | Why |
|---|---|---|
| Prose, titles, README | **Yes** | CypherFace → TreasureFace everywhere forward |
| Crate prefix `cf-` → `tf-` | **Yes** | Build-time only; nothing on the wire references a crate name |
| CLI `tface` | **Yes** | New surface; no compatibility to preserve |
| Consolidated spec filename | **Yes** — `treasureface_SPEC.md` | Born under the new name |
| Wire: event kinds, tags, enum values, `btmh`, manifest hash | **No** | None contains the project name |
| Historical documents 0.9–2.4 and their filenames | **No** | They are the record of what was decided under what name; each carries a rename banner |

Crate mapping (§7 of v2.4): `tf-manifest` (was `cf-manifest`), `tf-scanner`, `tf-lazarus` (+`cf-custody`), `tf-probe` (+`cf-oracle`, `cf-payout`), `tf-rescue`. Each crate owns the invariants listed in §9; `tf-probe` owns `M15`, `M21`, and the payment instruction builder with the signed-input test.

> A rename is a decision plus a forward pointer, not a find-and-replace across the archive.

---

## Appendix B — Changelog chain

The historical documents are the audit trail; they remain on disk unchanged except for the rename banner. This document is the current state.

| Version | Document | Contribution |
|---|---|---|
| 0.9.0 | `cypherface_master_architecture_technical_specification.md` | Original draft (475 lines), kept for diffing |
| 1.0.0 | `…specification.v1.0.md` | First audit rewrite: btmh correction, GGUF gate, legal/abuse §14, SLOs, kill criteria; `REVIEW.md` records 3 fatal / 7 high / 4 medium / 1 low findings |
| 2.1.0 | `cypherface_v2.0_delta.md` | Arson defence, retainer model ($0 live seeding, retainer for cold readiness), sharding §10 (systematic RS 10-of-13, tiering, CGNAT hypothesis `D17`), rescue as SLA duty, drand beacon, possession probe |
| 2.3.0 | `cypherface_v2.2_addendum.md` | Unit audit, RS quorum invariant (`M13`), `parity_roots`, tiering keyed on `P`, `M14′` block-transposed Cauchy + full-dispersion assertion, `M15` round-gated payment, `M16` provability-tiered retainer, economic-ratio house rule, `D23`–`D30` |
| 2.4.0 | `cypherface_v2.4_delta.md` | Sponsorship adopted (`D31`–`D33`), dust wall and batching (`M17`, `D34`–`D35`), probe bandwidth and hybrid cadence (`M21`, `D36`, `D38`), `M19` funded_through_round, `M20` Rule 6, `kind:30004`, CCS corrected, rename map withdrawn (`D39`), TreasureFace rename (`D40`), over-funding (`D41`), four-tier ladder (`D42`) |
| **3.0.0** | **`treasureface_SPEC.md`** | **This document** — consolidated current state, all deltas superseded, IMMORTAL locked as flavor with an operational threshold, and three arithmetic slips fixed during consolidation (see Appendix C) |
| **3.0.1** | **`treasureface_SPEC.md`** | Pre-flight implementation corrections: `MAX_PAYEES_PER_TX = 15` (16 consensus outputs incl. change → 198 tx/mo, 44.9×, 1.24%), `M14′` generalized over `L ∈ [256 KiB, 256 MiB]`, BEP-52 proof termination at the validated piece-layer hash, standalone hybrid packer (`rqbit` transport only), `D43` event kinds, `STRIPE_ANNUAL_LOSS_*` naming, exact `2.625¢ → 25.375¢` arithmetic |
| **3.0.2** | **`treasureface_SPEC.md`** | `D44` — `tf-lazarus` cloud-agnostic encrypted cold vault (`local` / S3 / `rclone crypt`) resurrected as optional personal-insurance / secondary cold layer (never primary backbone, strictly subject to `D10`/`M4` diversity if used in paid slots) |
| **3.0.3** | **`treasureface_SPEC.md`** | Pre-W0 edge-case lock (`/grill-me`): `D3` closed (standalone TCP/QUIC, non-BEP-10), `D43` `CLAIM` `d`-tag widened to `<btmh>:<superblock_index>:<shard_index>`, `D45` per-file piece-aligned RS mapping, `D46` normalized 16 MiB tiering key, `D47` quarterly pro-rata with ≥90% floor, `D48` `M6` atomic swap deferred to Phase 2 / v3.1, `D49` Rust-TOPS `parser-codec` class |
| **3.0.4** | **`treasureface_SPEC.md`** | `D50` Blossom native integration (`BUD-01` piece-native `GET /<sha256>` webseeds, `BUD-07` `HTTP 402` retiring custom `M6` swap & pricing `M12` excess egress, `nsyte` Field Guide hosting); `D17` marked measured (`G1` closed: 39.0% top-swarm, 30.4% long-tail); OpenFace v1.1 `256 MiB` piece ceiling verified (`openface-ai/openface@d5d0af3d`) |
| **3.0.5** | **`docs/SPEC.md`** | Post-G2/W4 reconciliation: separated Blossom flat `SHA-256(raw_bytes)` `blob_hashes` in `kind:32030` sidecar from BEP-52 Merkle `piece_layers` (#13); locked G5 pilot `≥ 4 GB` floor and sub-`$0.02` no-IOU preflight/rounding policy (#15); harmonized §4 (`≥ 2` ASNs ordinary) vs `M3` (`≥ 3` ASNs both zero rounds for auto-wake); reconciled §12.1 and published aggregate-only [`docs/G1-EVIDENCE.md`](./G1-EVIDENCE.md) (#17) |

**Consolidation corrections (3.0.0):**

- **Monero fee expression.** `1,500 B × 20,000 piconero/B` was 0.00003 XMR, not 0.000035. The fee figure used everywhere (`$0.0119 @ $340`) implies **~23,333 piconero/B** at 1,500 B (`35,000,000 / 1,500`), and the 16-output figure (`0.000056 XMR` at ~2.4 kB) is consistent with that rate. The rate, not the dollar figure, is what was misprinted; all downstream numbers stand.
- **Spot-cadence detection.** `1 − 0.9^18.5 = 86%/month` is the **spot-only lower bound** if one counts 18.5 challenges; with 40 challenges per probed shard-round, a shard receives far more, and the weekly full round alone gives 98.5% per week. The 86% is retained only as a floor; the earlier "~99.97% per quarter" is withdrawn (the spot-only reading gives `1 − 0.1424^3 ≈ 99.7%`).
- **Parity cheat ratio in decimal units.** v2.3's `~3,500×` divided a GiB shard by 1,024 against a decimal rate; at `0.00875 TB/shard` the ratio is ~2,760× at parity rate and ~4,140× at systematic rate. The CI assert `parity_cheat_ratio > 100` is unchanged.
- **`IMMORTAL` locked** as the tier name (flavor, not literal), defined operationally as reachable seeders ≥ durability threshold + margin with no single-holder dependency.

**3.0.1 — pre-flight implementation corrections (2026-12-15):**

- **`M17` payee cap.** Monero consensus caps total outputs at 16 (`BULLETPROOF_PLUS_MAX_OUTPUTS = 16`, `FCMP_PLUS_PLUS_MAX_OUTPUTS = 16`), including the sender's change output. `MAX_PAYEES_PER_TX = 15`; tx count becomes `ceil(8,884 / 15) / 3 = 198 tx/mo`; fee drag **$3.77/mo = 1.24%**; tx reduction **44.9×**; per-recipient fee **$0.00127**. All prior `≤16 outputs` / `185 tx/mo` / `48×` / `1.2%` / `$0.00119` figures are superseded.
- **`M14′` generalized.** The cell layout is parameterized: `B = L / 16,384`, `cell_bytes = 16,384 / B` (`L ∈ [256 KiB, 256 MiB]` → `B ∈ [16, 16,384]`, `cell_bytes ∈ [1, 1024]`). The three costs scale with `B`/`L`: repair amplification `B×` (16×–16,384×), encoder memory `O(k × L)`, decode transpose unnecessary at any `L`. The dispersion and cheat-ratio tests are per-`L` fixtures.
- **BEP-52 proof termination.** A file's `pieces root` **is** the file root; the piece-layer hash is validated against it from the top-level `piece layers` dictionary (outside `info`). A probe branch has depth `log2(L/16 KiB)` (10 hashes at 16 MiB) and terminates at the validated piece-layer hash; response size is `16,384 + 32·depth` (16,704 B at `L = 16 MiB`). Earlier "path → file_root and path → pieces_root" wording is superseded.
- **Standalone packer.** `rqbit` BEP-52 creation is in flight (issue #546, Phase 4 of a 16-PR stack; PR #562 = 2/16) and follows libtorrent conventions. `tf-manifest` writes its own canonical bencode + hybrid builder; `rqbit` is a transport client only.
- **Event kinds (`D43`).** `CLAIM` `kind:32031` (addressable, `d = btmh:shard_index`), parity sidecar `kind:32030` (addressable, `d = btmh:witness_pubkey`), `ATTESTATION` `kind:2032` (regular, immutable — required for 90-day quarterly arrears).
- **Naming and precision guardrails.** "Stripe survival" was mislabeled in v3.0.0 for v2.3; the figures are **loss** probabilities (`STRIPE_ANNUAL_LOSS_M3 ≈ 0.28%`, `STRIPE_ANNUAL_LOSS_M0 = 40.13%`; survival = 1 − loss). `tests/quantities.rs` locks exact intermediates (`2.625¢ → 25.375¢ → $304.50/mo`), never display-rounded values.

**Audit scoreboard (fourth–sixth passes, recorded for honesty):** 20 findings — 9 the auditor's errors, 8 genuine architectural gaps, 2 overclaims inside a fix, 1 catch that was itself wrong (`htlc_minimum_msat`). The architecture has not needed a structural change since v2.1; the arithmetic has needed a dozen corrections. That ratio is the evidence that the method works, not a mark against it.

---

## Appendix C — Sources

**Fetched and verified (this session / consolidated record):**

- **Monero `src/cryptonote_config.h` (fetched 2026-12-15):** `BULLETPROOF_PLUS_MAX_OUTPUTS = 16`, `FCMP_PLUS_PLUS_MAX_OUTPUTS = 16`, `FCMP_PLUS_PLUS_MAX_INPUTS = 128`.
- **BEP-52 (fetched 2026-12-15):** `pieces root` is the root hash of the file's Merkle tree over 16 KiB blocks; `piece layers` is outside `info`, maps each `pieces root` to one layer whose hashes each cover `piece length` bytes; `piece length` is a power of two ≥ 16 KiB.
- **rqbit (GitHub API, 2026-12-15):** issue #546 ("BEP 52 (BitTorrent v2) support — implementation design", open) lists Torrent Creation as Phase 4; PR #562 is titled "feat: SHA-256 foundation + BEP 52 error types" and is described as "BEP 52 (2/16)"; the create-torrent PR (#750) is open. BEP-52 creation is not a dependency.
- **PirateFace `docs/PACKING_SPEC.md` (fetched 2026-12-15, live v1.1):** piece length 256 KiB–256 MiB from total size alone; six `info` keys; indexed `[".pad", "{n}-{pad}"]` vs bare `[".pad", "{pad}"]` conventions; test vectors `DeepNarra/Paham` and `unsloth/Qwen4-35B-A3B-GGUF`.
- **Blossom `hzrd149/blossom` `README.md`, `BUD-01`, `BUD-07` (fetched 2026-12-15):** content-addressed `GET`/`PUT /<sha256>`, `kind:10063` server lists (`BUD-03`), `kind:24242` auth (`BUD-11`), `HTTP 402 Payment Required` with `X-Lightning` (BOLT-11) / `X-Cashu` (NUT-24) and extensible `X-{payment_method}` headers (`BUD-07`); `BUD-01` allows `307`/`308` proxying/redirection (confirming why `tf-probe` + `M14′` remain required for custody proofs).
- **OpenFace `openface-ai/openface@d5d0af3d` (fetched 2026-12-15):** live v1.0 legacy (`[256 KiB, 16 MiB]`, bare `.pad/<len>`) and v1.1 (`[256 KiB, 256 MiB]`, indexed `.pad/<idx>-<len>`, matching PirateFace v1.1); verified against 3 live permissive repos in `spec/vectors/openface/`.
- **NIP-01 (fetched 2026-12-15):** regular `1000 ≤ n < 10000`; replaceable `10000 ≤ n < 20000`; ephemeral `20000 ≤ n < 30000`; addressable `30000 ≤ n < 40000` keyed by kind, pubkey, `d` tag.

- **GitHub API, 2026-12-15:** `github.com/CypherFace` Organization created 2024-02-20, 0 repos; `TreasureFace` and `treasureface` Organizations created 2026-12-15, 0 repos.
- **NIP-51 (fetched):** `kind:30001` is a deprecated pin/bookmark/communities list; curation sets are `kind:30004` (articles/notes), `kind:30005` videos, `kind:30006` pictures; `kind:1985` is NIP-32 labels (operator policy) ✓.
- **BIP-353 (fetched):** *DNS Payment Instructions* — DNSSEC TXT records encoding a BIP-21 URI under `₿user@domain`; does not waive BOLT12 when the URI uses `lno=`.
- **Monero CCS:** Core Team escrow; main wallet drained of 2,675.73 XMR on 2023-09-01, disclosed 2023-11-04, secondary wallet (~244 XMR) untouched, General Fund covered the loss; community meeting converged on direct funding to workers' wallets.
- **CISA SB26-243 (re-verified):** weekly vulnerability bulletin, released 2026-08-31; relevant row `CVE-2026-58474`, `whichllm < 0.5.16`, CVSS 8.6 (not `CVE-2026-32476`, which is an unrelated WordPress XSS).
- **BEP-3 / BEP-52 (fetched):** `request` block length is 16 KiB; BEP-52 verifies single 16 KiB blocks; `btmh` is SHA-256 of the bencoded info dict.
- **Venice (fetched):** `VVV` is an ERC-20 on Base (contract `0xacfE6019Ed1A7Dc6f7B508C02d1b04ec88cC21bf`), FAQ states *"VVV carries no governance rights"*; $65M Series A at $1B led by Dragonfly; >30M of ~81M `VVV`.
- **Maple AI:** `Maple Privacy Labs Inc.`, from Mutiny Wallet → OpenSecret; AWS Nitro Enclaves + confidential-computing GPUs; no token; "Don't trust, verify."

**Carried, not re-verified this session:**

- OpenFace packing internals (`piece length schedule`, hybrid tagging, BEP-47 padding, `infohash_v2` conformance) — from the v1.0 audit.
- Ooki DAO (CFTC, 2022) as the unincorporated-association reference.
- Bitcoin core funding via Brink / OpenSats / Chaincode / Spiral.
- drand quicknet parameters (3 s period, unchained) and RFC 9000 `RETRY` semantics.
- NostrFace/OpenFace catalog counts (2026-12-15 snapshot; re-fetch before quoting in a public document).

**Deliberately not claimed:** that the sponsorship model is legally sufficient; that "no entity" removes risk; that any of this is legal or financial advice. It is an architecture argument. The exposure that remains is the exposure of the people whose names are on it, and no structure deletes that.
