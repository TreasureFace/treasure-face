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
  <img src="https://img.shields.io/badge/Spec-v3.0.1-C9894B?style=flat&colorA=0E1A2B" alt="Specification v3.0.1">
  <img src="https://img.shields.io/badge/Status-Phase%200%20%E2%80%94%20Pre--alpha-3B6BA5?style=flat&colorA=0E1A2B" alt="Phase 0 Pre-alpha">
  <img src="https://img.shields.io/badge/Language-Rust-F46623?style=flat&colorA=0E1A2B&logo=rust&logoColor=white" alt="Rust">
</p>

<p align="center">
  <a href="#what-this-is">What this is</a> ·
  <a href="#three-objects">Three objects</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#constitution">Constitution</a> ·
  <a href="#planned-workspace">Workspace</a> ·
  <a href="#status">Status</a>
</p>

---

# TreasureFace

TreasureFace is a way for people to chip in and pay independent volunteers around the world to keep backup copies of free, open AI models safe. Right now, even though thousands of open AI models are meant to
  be shared freely by the public, most of them still rely on a single big website to stay downloadable, so if that site goes down or stops hosting a file, it can quietly vanish. TreasureFace helps fix that by
  making it cheap and straightforward for sponsors to fund independent backups of at-risk models—around twenty-five cents a month to back up a typical model.

  Instead of relying on one host, the planned software splits each large model into pieces along with a few mathematical backup pieces, so the full model can still be rebuilt even if several hosts go offline.
  Anyone with extra hard-drive space can offer to hold a piece, and anyone who wants to keep a model around can choose to fund it. To make sure hosts are actually storing the files, the sponsor's software runs
  surprise spot-checks driven by a public random timer, asking each host to prove they have tiny random slices of the file within a few seconds. Because the backup pieces are woven together across the entire
  file, a host cannot fake owning them by quickly grabbing data from the internet at the last moment.

  Payments go straight from the sponsor to the storage hosts—with no company, central pool, or middleman ever holding the money—and are only sent after the hosts pass their checks for the quarter. Meanwhile, a
  built-in monitor tracks how many public copies of each model are still active, flagging models that are running low like endangered species and letting backup hosts restore a model if live copies dry up.
  There is no special coin, no central gatekeeper, and no guarantee of forever—just a plain, verifiable deal where hosts prove they are still holding the data, or the payments stop.

   Anyone with unused cloud storage they already pay for—whether Google One, Dropbox, Proton Drive, or a home NAS—can also use TreasureFace's optional encrypted "cold vault" mode as personal insurance for models they care about. Your files are encrypted with your own key and tucked away in large chunks—never served live out of the cloud—and only pulled back to a local drive if public copies vanish and need
  to be restored. It works as an optional extra safety net alongside independent home and server hosts, never as a single point of failure.

> **Status:** Early bootstrap (**Phase 0 / W0**, specification v3.0.1). No storage funding is live yet, and Nostr wire kinds freeze only at first publish after NIP collision checks. Nothing in this repository is legal or financial advice.

## What this is

TreasureFace funds **other people's storage** for open-weight AI archives — starting with the NostrFace / OpenFace catalog, where most swarms still depend on centralized webseeds.

It does **not** train models, serve inference, host originals, pool funds, or mint tokens. Its narrower guarantee is operational: **funded redundancy targets are met, or the funding stops.**

## Three objects

The entire economic layer consists of three objects. There is no fourth object — no balance, pool, escrow, bond, receivable, or IOU.

| Object | Kind | Role |
|---|---|---|
| **`CLAIM`** | `kind:32031` (addressable) | Operator-signed offer: archive `btmh`, shard index, piece range, commitment root, payout address (Monero subaddress or BOLT12 offer), rate accepted, and `funded_through_round` (assertion). An offer, not a registration. |
| **`ATTESTATION`** | `kind:2032` (regular, immutable) | Public, replayable transcript of a `drand`-seeded 40-challenge possession probe round. A transcript, not a verdict. |
| **`PAYMENT`** | Direct transfer | Funder → operator settlement in **quarterly arrears**. Monero default (≤15 payees per transaction within the 16-output consensus cap, $0.02 minimum output); Lightning opt-in. Never transits a third party. |

Parity commitments are published as witness-cosigned Nostr sidecar events (`kind:32030`, addressable) alongside NostrFace `kind:2003` manifests.

## Architecture

- **BEP-52 native interop (`tf-manifest`):** `btmh` (SHA-256 of the canonical bencoded `info` dictionary) is both identity and board sort key. `tf-manifest` implements a standalone canonical bencode and hybrid BEP-52 packer targeting byte-identical `infohash_v2` compatibility with `openface pack` (cross-checked against PirateFace vectors).
- **Systematic Reed–Solomon with block-transposed Cauchy parity (`M14′`):** Tiered by archive size (`k=1` whole archive, `4-of-6`, or `10-of-13` systematic over BEP-52 piece ranges). Transposing blocks and cells within parity pieces forces full-piece synthesis to fake parity, backing the 30% MDS tolerance with provable custody.
- **Deterministic edge probing (`tf-probe`):** Each round derives 40 parallel challenges (32 sweep + 8 spot) from `drand` quicknet with a 5 s deadline over TCP/QUIC (RFC 9000 `RETRY` + per-IP token bucket). Payment is round-gated (all 40 or nothing), under a hybrid cadence capped at `0.2 GB/archive-month`. The payment builder reads payout addresses exclusively from verified operator-signed `CLAIM`s under spend-asset budget caps and rate clamping.
- **Extinction Detector (`tf-scanner`):** Four operationally thresholded corpus tiers following the IUCN Red List structure:
  - **`DEAD`** — zero reachable seeders and dead webseed; bytes exist only in cold custody (`tf-lazarus`).
  - **`ENDANGERED`** — reachable seeders below durability threshold and declining.
  - **`VULNERABLE`** — zero reachable seeders while a webseed remains alive.
  - **`IMMORTAL`** — reachable seeders at or above durability threshold plus margin with no single-holder dependency. *(A thresholded tier name, not a literal permanence claim.)*
- **Structural manifest gate (`M11`):** Rejects GGUF trailing payloads, alignment-padding smuggling, negative-zero scales, ZIP polyglots, modified chat templates with suspicious directives, and unverified pickle weights, paired with filename sanitization.
- **Trust roots:** Exactly two — the anchored, witness-cosigned manifest hash (`btmh` / `pieces_root` / `parity_roots` + daily OpenTimestamps catalog root) and `drand` quicknet.

## Constitution

Six testable invariants define the project:

1. **No party holds funds.** No foundation, DAO, multisig, escrow, or bond.
2. **No global exclusion list.** Each operator publishes their own NIP-32 `kind:1985` policy; nothing is globally removed or globally permitted.
3. **No ranking, priority order, or recommendation.** The board publishes the set and open quorum gaps sorted by `btmh` only. Third-party curation lives in attributed `kind:30004` sets.
4. **No token.** Not for access, governance, or signalling.
5. **No promise of resistance.** TreasureFace preserves bytes an operator chooses to store and a funder chooses to pay for. It takes no position on why an archive became unavailable and makes no claim of permanence or immunity.
6. **No maintainer custody or protocol rake (`M20`).** Zero paid custody claims by maintainers, `0 bps` protocol fee, and zero admin override keys.

## Planned workspace

Built in Rust with Rust-TOPS quality gates from day one:

| Crate | Responsibility |
|---|---|
| `tf-manifest` | Standalone canonical bencode + hybrid BEP-52 packer, `M14′` Cauchy parity encoder/verifier, GGUF structural gate (`M11`) |
| `tf-probe` | `drand` quicknet challenge derivation, TCP/QUIC edge prober, transcript signing/replay, constrained payment instruction builder |
| `tf-scanner` | Zero-copy local indexer (`hf_xet` + Ollama aware), `redb` Merkle cache, Extinction Detector ladder |
| `tf-lazarus` | Cold-storage custody proofs, reconstruction, and re-quorum orchestration |
| `tf-rescue` | Direct pull-bounty and restoration swap path |
| `tface` | CLI entry point |

## Status

Current milestone sequence (gate-based):

- **W0 (active):** Repository spine, branding, license, Rust-TOPS workspace bootstrap, CI.
- **W1 (`G1`):** CGNAT reachability measurement (`D17`) and dated public corpus census — runs before any storage-purchase guidance.
- **W2 (`G2`):** `tf-manifest` standalone packer, `M14′` dispersion tests, `tests/quantities.rs`, and `openface pack` byte-identical conformance gate.
- **W3 (`G3`):** `tf-probe` first live 40-challenge round and deliberate-deletion failure demonstration.
- **W4–W6 (`G4`–`G5`):** `tf-scanner`, `tf-lazarus`/`tf-rescue`, quarterly 15-payee settlement path, NIP kind registration, and first funded archive.

## License

Licensed under the [MIT License](LICENSE).
