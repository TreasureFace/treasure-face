<p align="center">
  <a href="https://github.com/TreasureFace/treasure-face">
    <img src="assets/treasure-banner.jpeg" alt="TreasureFace" width="840" />
  </a>
</p>

<h1 align="center">TreasureFace</h1>

<p align="center">
  <strong>An economic permanence and rescue layer for open-weight AI.</strong><br>
  Direct sponsorship for verifiable storage — no treasury, no token, no custodian.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2AB5A5?style=flat&colorA=0E1A2B" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/Spec-v3.0.5-C9894B?style=flat&colorA=0E1A2B" alt="Specification v3.0.5">
  <img src="https://img.shields.io/badge/Status-G0%E2%80%93G4%20%2B%20W4%E2%80%93W5%20Complete-2AB5A5?style=flat&colorA=0E1A2B" alt="G0–G4, W4 and W5 Complete">
  <img src="https://img.shields.io/badge/Language-Rust-F46623?style=flat&colorA=0E1A2B&logo=rust&logoColor=white" alt="Rust">
</p>

<p align="center">
  <a href="#in-plain-english">In plain English</a> ·
  <a href="#three-objects">Three objects</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#constitution">Constitution</a> ·
  <a href="#workspace">Workspace</a> ·
  <a href="docs/SPEC.md">Specification</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a> ·
  <a href="docs/G1-EVIDENCE.md">G1 Evidence</a> ·
  <a href="docs/SPONSOR-KIT.md">Sponsor Kit</a> ·
  <a href="docs/OPERATOR-FIELD-CARD.md">Operator Field Card</a> ·
  <a href="docs/LAZARUS-RUN.md">Lazarus Run</a> ·
  <a href="docs/CENSUS-TEMPLATE.md">Census Template</a> ·
  <a href="docs/CHARTER.md">Charter</a> ·
  <a href="docs/VOICE.md">Voice Guide</a> ·
  <a href="#status">Status</a>
</p>

---

## In plain English

TreasureFace is a way for people to chip in and pay independent volunteers around the world to keep backup copies of free, open AI models safe. Right now, even though thousands of open AI models are meant to be shared freely by the public, most of them still rely on a single big website to stay downloadable, so if that site goes down or stops hosting a file, it can quietly vanish. TreasureFace helps fix that by making it cheap and straightforward for sponsors to fund independent backups of at-risk models—around twenty-five cents a month to back up a typical model.

Instead of relying on one host, the planned software splits each large model into pieces along with a few mathematical backup pieces, so the full model can still be rebuilt even if several hosts go offline. Anyone with extra hard-drive space can offer to hold a piece, and anyone who wants to keep a model around can choose to fund it. To make sure hosts are actually storing the files, the sponsor's software runs surprise spot-checks driven by a public random timer, asking each host to prove they have tiny random slices of the file within a few seconds. Because the backup pieces are woven together across the entire file, a host cannot fake owning them by quickly grabbing data from the internet at the last moment.

Payments go straight from the sponsor to the storage hosts—with no company, central pool, or middleman ever holding the money—and are only sent after the hosts pass their checks for the quarter. Meanwhile, a built-in monitor tracks how many public copies of each model are still active, flagging models that are running low like endangered species and letting backup hosts restore a model if live copies dry up. There is no special coin, no central gatekeeper, and no guarantee of forever—just a plain, verifiable deal where hosts prove they are still holding the data, or the payments stop.

Anyone with unused cloud storage they already pay for—whether Google One, Dropbox, Proton Drive, or a home NAS—can also use TreasureFace's optional encrypted "cold vault" mode as personal insurance for models they care about. Your files are encrypted with your own key and tucked away in large chunks—never served live out of the cloud—and only pulled back to a local drive if public copies vanish and need to be restored. It works as an optional extra safety net alongside independent home and server hosts, never as a single point of failure.

For public downloads and web hosting, TreasureFace plugs straight into **Blossom**—the open Nostr file-hosting standard where anyone can run a storage server on their own terms, free or pay-per-download, with no central foundation. That way, TreasureFace handles verifiable long-term backup storage in arrears while Blossom handles open piece mirrors, optional paid downloads, and decentralized static hosting for the Field Guide and Census.

> **Status:** **G0** (workspace + Rust-TOPS `parser-codec` + CI), **G1** (`D17` reachability + dated corpus census), **G2** (`tf-manifest` conformance + `tface` CLI, released as **`v0.0.1`**), **G3** (`tf-probe` single-piece proofs + live 40-challenge loopback round, PRs #21–#25; Issues #12 and #15 closed), **G4** (`tf-lazarus` + `tf-rescue` local deterministic rescue drill, PRs #44–#45), and **W4** (`tf-scanner`) are complete (specification **v3.0.5**); **W5 (`tf-lazarus` + `tf-rescue`)** is done and **W7 (product & narrative)** continues against local fixtures. No storage funding is live yet: G5 still requires the `D33` human key ceremony and the upstream `D43` NIP/registry PR, and Nostr wire kinds freeze only at first publish after NIP registration. Nothing in this repository is legal or financial advice.

## What this is

TreasureFace funds **other people's storage** for open-weight AI archives — starting with the NostrFace / OpenFace catalog, where most swarms still depend on centralized webseeds.

It does **not** train models, serve inference, host originals, pool funds, run a mint, or mint tokens. Its narrower guarantee is operational: **funded redundancy targets are met, or the funding stops.**

## Three objects

The entire retention economy consists of three objects. There is no fourth object — no balance, pool, escrow, bond, receivable, or IOU.

| Object | Kind | Role |
|---|---|---|
| **`CLAIM`** | `kind:32031` (addressable, `d = <btmh>:<superblock_index>:<shard_index>`) | Operator-signed offer: archive `btmh`, shard index, piece range, commitment root, payout address (Monero subaddress or BOLT12 offer), rate accepted, and `funded_through_round` (assertion). An offer, not a registration. |
| **`ATTESTATION`** | `kind:2032` (regular, immutable) | Public, replayable transcript of a `drand`-seeded 40-challenge possession probe round. A transcript, not a verdict. |
| **`PAYMENT`** | Direct transfer | Funder → operator settlement in **quarterly arrears** (pro-rata per passing round with a ≥90% quarterly pass-rate floor). Monero default (≤15 payees per transaction within the 16-output consensus cap, $0.02 minimum output); Lightning opt-in. Never transits a third party. |

Parity commitments are published as witness-cosigned Nostr sidecar events (`kind:32030`, addressable) alongside NostrFace `kind:2003` manifests.

## Architecture

TreasureFace separates **verifiable long-term retention** from **on-demand serving and egress**:

| Layer | Job | Protocol |
|---|---|---|
| **Retention (Storage over time)** | Prove operators still hold bytes across quarters without proxying upstream hubs | `CLAIM` (`kind:32031`) + `tf-probe` (`M14′` + `drand`) + Monero quarterly arrears (`M17`) |
| **Serving, Egress & Board** | Decentralized piece webseeds, paid downloads / excess `M12` egress, `tf-lazarus` cold chunks, static Field Guide | **Blossom** (`BUD-01` `GET /<sha256>`, `BUD-03` `kind:10063`, `BUD-07` `HTTP 402`, `nsyte`) |

Key mechanisms:

- **BEP-52 native interop (`tf-manifest`):** `btmh` (SHA-256 of the canonical bencoded `info` dictionary) is both identity and board sort key. `tf-manifest` implements a standalone canonical bencode and hybrid BEP-52 packer supporting OpenFace legacy v1.0 (`256 KiB`–`16 MiB`, bare pads) and OpenFace/PirateFace v1.1 (`256 KiB`–`256 MiB`, indexed pads), with byte-identical `infohash_v2` conformance tests.
- **Systematic Reed–Solomon with block-transposed Cauchy parity (`M14′`):** Tiered by normalized 16 MiB piece count `P_norm` (`<16 GiB` `k=1`, `16–64 GiB` `4-of-6`, `≥64 GiB` `10-of-13` per ≤320 GiB super-block) over per-file piece-aligned BEP-52 sequences. Transposing blocks and cells within parity pieces forces full-piece synthesis to fake parity, backing the 30% MDS tolerance with provable custody.
- **Deterministic edge probing (`tf-probe`):** Each round derives 40 parallel challenges (32 sweep + 8 spot) from `drand` quicknet with a 5 s deadline over standalone TCP/QUIC (RFC 9000 `RETRY` + per-IP token bucket). Payment is round-gated (all 40 or nothing inside a round; quarterly pro-rata with ≥90% pass-rate floor), under a hybrid cadence capped at `0.2 GB/archive-month`. The payment builder reads payout addresses exclusively from verified operator-signed `CLAIM`s under spend-asset budget caps and rate clamping.
- **Blossom native serving & egress (`D50`):** The witnessed `kind:32030` sidecar publishes flat `SHA-256(raw_bytes)` blob digests (`blob_hashes`, strictly outside the torrent `info` dictionary and distinct from BEP-52 Merkle `piece_layers`) so any Nostr Blossom server (`BUD-01` `GET /<sha256>`) can mirror and serve pieces as decentralized webseeds or hold encrypted `tf-lazarus` chunks while clients verify both the flat blob digest and the committed BEP-52 root. Operators who want to monetize paid downloads, excess egress past the 4 included SLA wake-ups (`M12`), or commercial pinning use standard **`BUD-07` (`HTTP 402` + `X-Lightning` / `X-Cashu`)** directly on their own servers — zero custom swap crypto and zero TreasureFace mint.
- **Extinction Detector (`tf-scanner`):** Four operationally thresholded corpus tiers following the IUCN Red List structure:
  - **`DEAD`** — zero reachable seeders across `N` consecutive multi-ASN rounds and dead webseed (`M3` `404`/`410`); bytes exist only in cold custody (`tf-lazarus`).
  - **`ENDANGERED`** — reachable seeders below durability threshold (`R* = 3`) and declining.
  - **`VULNERABLE`** — zero reachable seeders while a webseed remains alive.
  - **`IMMORTAL`** — reachable seeders `≥ 6` with no single-holder / single-provider dependency. *(A thresholded tier name, not a literal permanence claim.)*
- **Cloud-agnostic cold vault & personal insurance (`tf-lazarus`, `D44`):** Pluggable cold drivers (`local`, S3-compatible, Blossom, and `rclone crypt` over consumer/enterprise cloud) using 4 GiB encrypted chunks and 64 KiB `Range` reads. Positioned primarily as zero-retainer personal insurance; any paid consumer-cloud slot stays labeled best-effort (`C3`), never serves live swarms directly, and obeys multi-provider diversity (`≥2` distinct providers/ASNs).
- **Structural manifest gate (`M11`):** Rejects GGUF trailing payloads, alignment-padding smuggling, negative-zero scales, ZIP polyglots, modified chat templates with suspicious directives, and unverified pickle weights, paired with filename sanitization.
- **Trust roots:** Exactly two — the anchored, witness-cosigned manifest hash (`btmh` / `pieces_root` / `parity_roots` + daily OpenTimestamps catalog root) and `drand` quicknet.

## Constitution

Six testable invariants define the project (see [docs/CHARTER.md](docs/CHARTER.md) and [docs/VOICE.md](docs/VOICE.md)):

1. **No party holds funds.** No foundation, DAO, multisig, escrow, or bond.
2. **No global exclusion list.** Each operator publishes their own NIP-32 `kind:1985` policy; nothing is globally removed or globally permitted.
3. **No ranking, priority order, or recommendation.** The board publishes the set and open quorum gaps sorted by `btmh` only. Third-party curation lives in attributed `kind:30004` sets.
4. **No token.** Not for access, governance, or signalling.
5. **No promise of resistance.** TreasureFace preserves bytes an operator chooses to store and a funder chooses to pay for. It takes no position on why an archive became unavailable and makes no claim of permanence or immunity.
6. **No maintainer custody or protocol rake (`M20`).** Zero paid custody claims by maintainers, `0 bps` protocol fee, and zero admin override keys.

## Workspace

Built in Rust (edition 2024, MSRV 1.99.1, `unsafe_code = "forbid"`) with **Rust-TOPS `parser-codec`** quality gates from day one:

| Crate | Responsibility |
|---|---|
| `crates/tf-manifest` | Standalone canonical bencode + hybrid BEP-52 packer, `M14′` Cauchy parity encoder/verifier, GGUF structural gate (`M11`), normative `tests/quantities.rs` |
| `crates/tf-probe` | `drand` quicknet challenge derivation, standalone TCP/QUIC edge prober, transcript signing/replay, constrained payment instruction builder |
| `crates/tf-scanner` | Zero-copy local indexer (`hf_xet` + Ollama aware), `redb` Merkle cache, Extinction Detector ladder |
| `crates/tf-lazarus` | Pluggable cloud-agnostic cold vault (`local` / S3 / Blossom / `rclone crypt`), reconstruction, and re-quorum orchestration |
| `crates/tf-rescue` | Optional Blossom `BUD-07` (`HTTP 402`) piece-download and excess-egress client adapter |
| `crates/tface` | CLI entry point |

## Status

Gate-based milestones (specification v3.0.5):

- **W0 (`G0` — complete):** Repository spine, branding, MIT license, Rust-TOPS `parser-codec` workspace, 7/7 CI green, Phantom index.
- **W1 (`G1` — complete):** `D17` CGNAT reachability measured (`39.0%` top-swarm / `30.4%` long-tail inbound TCP — clears `≥30%`), dated public corpus census ([`docs/G1-EVIDENCE.md`](docs/G1-EVIDENCE.md)), `R* = 3` / `IMMORTAL ≥ 6` calibration, conformance vectors (`spec/vectors/`), and normative `tests/quantities.rs`.
- **W2 (`G2` — complete, `v0.0.1`):** `tf-manifest` standalone canonical bencode + BEP-52 hybrid packer (`openface pack` 3/3 byte-identical live conformance + PirateFace golden), `M14′` block-transposed Cauchy + full-dispersion tests across all 11 admissible `L ∈ [256 KiB, 256 MiB]`, `M11` 7-rule GGUF structural gate (9/9 fixtures + path sanitizer + 4 fuzz targets), and pure-`std` `tface` CLI (`pack`, `verify-gguf`, `parity-check`).
- **W3 (`G3` — complete, PRs #21–#25; Issues #12 and #15 closed):** Single-piece (`len ≤ L`) possession proof extension (#12), deterministic `drand` Quicknet 40-challenge scheduling, standalone TCP `RETRY` + per-IP token bucket transport, live loopback 40-challenge round completing in ~10.25 ms (≤ 5 s) across multi-piece, single-piece, and `M14′` parity data, independent `kind:2032` transcript replay, deliberate-deletion `39/40` failure proof yielding `$0` payout, `kind:32031` BIP-340 claim verification and constrained payment building (#15), and `M21` `≤ 0.2 GB/archive-month` bandwidth guardrail.
- **W4 (`tf-scanner` — complete):** Zero-copy `hf_xet`/Ollama `(dev, inode)` indexer (`redb` cache, streaming 256 KiB BEP-52 root verification), 4-tier Extinction Detector ladder, `M3` HTTP classifier, and hourly-purging `D11` HyperLogLog telemetry guard.
- **W5 (`G4` — complete, PRs #27, #31, #34, #42, #43; G4 PRs #44–#45):** `tf-lazarus` (`D44` encrypted cold vault, `LocalStore` cold custody, `ColdPiece` proofs, restore + `M12` wake/re-quorum) and `tf-rescue` (`BUD-07` 402 adapter + flat `blob_hashes`) are implemented. `crates/tf-lazarus/tests/g4_rescue.rs` passes the local deterministic G4 end-to-end rescue drill with byte-identical `btih`/`btmh`/per-file `pieces_root`; it is a local fixture proof, not live G5 custody or funding.
- **W6–W8 (`G5`–`G6` — pending live blockers):** the quarterly 15-payee Monero settlement path and repo-side governance are implemented in fixtures/CI; G5 still requires the `D33` human key ceremony, the upstream `D43` NIP/registry PR, and the first funded archive (`4–10 GB` decimal) in quarterly arrears.
- **W7 (product & narrative — active):** Charter, Voice Guide, and G0 docs ([`docs/SPONSOR-KIT.md`](docs/SPONSOR-KIT.md), [`docs/OPERATOR-FIELD-CARD.md`](docs/OPERATOR-FIELD-CARD.md), [`docs/LAZARUS-RUN.md`](docs/LAZARUS-RUN.md), [`docs/CENSUS-TEMPLATE.md`](docs/CENSUS-TEMPLATE.md)) complete; static Field Guide + `nsyte` site next.

## License

Licensed under the [MIT License](LICENSE).
