# TreasureFace Lazarus Run

**Version 2.0.0 · 2026-12-19 · Run-of-show and narrator script grounded in the W3 G3 proof and G4 local deterministic rescue drill**

> **What this does not prove**
> - **Real public input:** `spec/vectors/wire/drand-quicknet-round-100000.json` supplies the real Quicknet round 100000 beacon signature and seed (`SHA-256(signature)`), and `spec/vectors/wire/probe-schedule-round-100000.json` pins the deterministic 40-challenge schedule.
> - **Synthetic local fixtures:** the archive files, blocks, BEP-52 proofs, loopback TCP server, and operator signing keys used by `crates/tf-probe/tests/probe.rs` are deterministic local test fixtures. The fixture archive btmh identifies a local test shape (multi-piece, single-piece, short single-leaf, and `M14′` parity data); it is not a probe of live external torrent bytes or a public operator. The G4 rescue fixture in `crates/tf-lazarus/tests/g4_rescue.rs` is also synthetic and deterministic: three local files (`model/weights.bin`, `tokenizer.json`, `README.md`), four `M14′` Cauchy parity pieces, two temporary encrypted `LocalStore` directories, and offline mock Blossom `BUD-07` challenges. Its `btih`/`btmh` identify only that local test shape, not live external torrent bytes or a public operator.
> - **No live network or custody event:** no live relay publish and no live custody occurred yet; no public `CLAIM`/wire event was broadcast, no live operator was paid, and no real user cold-vault restore or live Monero/Lightning spend ran. The G4 drill seals and restores only temporary local fixtures.
> - **G4 is local-fixture-only; G5 remains blocked:** **G4 PASSED (local deterministic fixture drill)** proves the cross-crate code path against temporary local fixtures, not live custody or a live funded archive. G5 still requires the `D33` human key ceremony, the upstream `D43` NIP/registry PR, and a first live funded archive; no live relay or Monero spend has occurred.
> - **Payment builder only:** the payment step constructs an offline instruction from a verified `CLAIM`; no Monero or Lightning transaction was signed or broadcast.
> - **Not legal or financial advice.** `IMMORTAL` is an operational threshold tier label, never a literal promise.

---

## 1. Cast and purpose

This run shows two fixture-first proofs. The **G3 live-probe proof** shipped in W3 (`tf-probe`, PRs #21–#25, closing Issues #12 and #15): a real 40-challenge `drand` round 100000 schedule over a standalone loopback TCP `ProbeServer` with stateless `RETRY` tokens and a per-IP token bucket, real block + BEP-52 proof verification across three data kinds, independent `kind:2032` transcript replay, `kind:32031` `CLAIM` verification, and a deliberate-deletion failure proof that ends in a `$0` payout.

The **G4 local deterministic rescue drill** shipped via PRs #44–#45 (`tf-lazarus`, `tf-rescue`, `tf-manifest`, `tf-scanner`): a three-file fixture archive is packed with `M14′` Cauchy parity, sealed into encrypted `D44` `LocalStore` replicas on distinct providers/ASNs, and reconstructed from surviving systematic + parity pieces into a `0o700` staging directory with byte-identical `btih`, `btmh`, and per-file `pieces_root`. It also exercises the 3-ASN `DEAD` wake gate (plus blocked review latches and narrow networks), the `M12` 4-wake allowance + 5th-decline `Requorum` + 7-day hold + funded excess wake, and offline `BUD-07` `HTTP 402` Lightning/Cashu retries verified against both flat blob hashes and BEP-52 roots.

The run is fixture-first and offline by design. It proves the verification, payment-gating, and local cold-vault restoration paths; it does not claim a live public deployment, live funded archive, or live custody.

## 2. Run-of-show

**Preflight — show the real public inputs and the test file.**
- Open `spec/vectors/wire/drand-quicknet-round-100000.json` and `spec/vectors/wire/probe-schedule-round-100000.json`.
- Open `crates/tf-probe/tests/probe.rs` and point to the three tests: `live_40_challenge_round_passes_with_real_proofs_and_settles`, `deliberate_block_corruption_fails_39_of_40_and_pays_zero`, and `m21_bandwidth_and_live_retry_rate_limit_hold`.
- Show the fixture archive shape: multi-piece (`len > L`, `ProofTarget::PieceLayerHash`), single-piece (`len <= L`, `ProofTarget::PiecesRoot`) including a short single-leaf file (`<= 16 KiB`), and real `M14′` (M14-prime) Cauchy parity data generated via `tf_manifest::parity` and hashed with `tf_manifest::merkle::compute_file_hashes`. A `.pad` entry and an empty file are excluded by `pieces_from_files`.

**Beat 1 — three kinds of real data, one deterministic schedule.**
- The round 100000 beacon supplies the seed; `ScheduleState::derive_round` produces 40 challenges (32 sweep + 8 spot) from the fixture’s real pieces.
- The test asserts that the 40 challenges cover the multi-piece, single-piece, short single-leaf, and parity data kinds.

**Beat 2 — live loopback TCP probe round, 40/40 in 10.25 ms.**
- A real loopback `ProbeServer` configured with `RetryConfig` and a per-IP token bucket serves real blocks and BEP-52 proofs. Each challenge performs the `RETRY` exchange before the `Ok` response.
- `run_probe_round` runs all 40 challenges in parallel with `DEFAULT_PROBE_TIMEOUT` (5 s). The recorded run completes in **10.25 ms** (`10.24575 ms` measured; `<= 5 s`), with `result.passed() == true`, `passed_count() == 40`, and `failed_count() == 0`.
- The bandwidth guardrail test verifies `BudgetTracker` and `hybrid_monthly_bytes` stay `<= 200,000,000` bytes (`0.2 GB/archive-month`, `M21`), and verifies live `RETRY` plus third-request per-IP bucket `Rejected` over loopback TCP.

**Beat 3 — independent `kind:2032` transcript replay.**
- The test builds a `TranscriptContent` from the 40 challenge outcomes, signs a `kind:2032` `ATTESTATION` event with BIP-340 Schnorr over the canonical NIP-01 event id via `build_attestation_event`, then independently replays and verifies it through `verify_attestation_event`.
- Replay returns `passed_challenges == 40`, `round_passed == true`, and the full 40-entry challenge list; the event survives a JSON round-trip and verifies again.

**Beat 4 — verified `kind:32031` `CLAIM` and a valid constrained payout.**
- A signed `kind:32031` `CLAIM` is verified with `verify_claim` (the sole constructor of `VerifiedClaim`/`PayoutAddress`).
- `build_payment_batch` consumes only the verified claim and non-address `ClaimFacts`. For the fixture’s claim (4,000,000,000 bytes, 10/10 rounds, accepted rate `2.625` dollars per TB-month = `2,625,000` micro-USD), the batch total is **31,500 micro-USD (`$0.0315`)**, which is at or above `MIN_OUTPUT_MICROUSD` (`$0.02`). No raw payout address string enters the builder.

**Beat 5 — deliberate-deletion failure proof: 39/40 → `$0`.**
- In the second test, one unique challenged block in the fixture seeder is corrupted before the round runs. The loopback round returns `passed_count() == 39` and `failed_count() == 1`, so `result.passed()` is false.
- The signed `kind:2032` transcript replays with `passed_challenges == 39` and `round_passed == false`. Because a round passes only at 40/40 (`M15`), the failed round is 0 passing rounds out of 1.
- Feeding that 0/1 round into `build_payment_batch` with the verified `CLAIM` produces `batch.total_micro_usd == 0` and `batch.transactions.is_empty()`: `D47` forfeits below the 90% floor, yielding a `$0` payout.

**Beat 6 — G4 `DEAD` reconstruction — PASSED (local deterministic fixture drill).**
- **Status: G4 PASSED (local deterministic fixture drill).** `tf-lazarus` (`D44` cloud-agnostic cold vault, restore, re-quorum), `tf-rescue` (`BUD-07` adapter + flat `blob_hashes`), `tf-scanner` (3-ASN `DEAD` gate), and `tf-manifest` (`M14′` Cauchy parity) now run end to end in `crates/tf-lazarus/tests/g4_rescue.rs` (PRs #44–#45). This is a synthetic local fixture proof, not live G5 custody.
- **Fixture and archive:** `tf_manifest::pack_entries` packs three files (`model/weights.bin`, `tokenizer.json`, `README.md`) into `archive_bytes=286214` with piece length `L=262_144` (Small tier `k=1, m=1`). The archive has `pieces=4`, `parity_pieces=4`, `real_blob_hashes=4`, and `parity_blob_hashes=4` flat Blossom addresses; `btih=613164a24fc5d10a8eb7814115b3d82a8b4c8e37` and `btmh=1220bce932127c981e7d1b055e65c9d626bc168b34c85e6bed0e7b74d8feac6195b8`.
- **3-ASN `DEAD` gate:** `tf_scanner::{Webseed, Report, Ladder}` transitions to `Some(Tier::Dead)` with `wake_allowed == true` across three ASNs; `401`/`403`/`451` review latches and fewer than three ASNs yield `Wake::Blocked` without invoking staging.
- **Cold custody and parity reconstruction:** two encrypted `D44` `LocalStore` replicas on distinct providers/ASNs hold `cold_vault_bytes=524358`; `ColdPiece` systematic and parity block proofs verify against the archive. With `erased=2` pieces missing and `surviving=2` systematic pieces plus `M14′` parity available, `tf_lazarus::restore` reconstructs the archive into a `0o700` staging directory; `tf_manifest::pack_directory` confirms byte-identical per-file `pieces_root`, `btih`, and `btmh`, plus the canonical `info` bytes.
- **`M12` wake SLA:** four included wake-ups consume the allowance; the fifth wake under `Excess::Decline` returns `Wake::Requorum` with `retainer_suspended() == true` and no clawback. A continuous seven-day hold restores `Window::Idle`, and an `Excess::Funded` excess wake is exercised.
- **`BUD-07` paid retry delivery:** reconstructed pieces are delivered through `tf_rescue::download::fetch` under offline mock Blossom `HTTP 402` challenges for both `X-Lightning` BOLT-11 preimage retry and `X-Cashu` NUT-24 token retry, with flat SHA-256 and BEP-52/parity root verification.

## 3. Plain-English narrator script

**Opening:**
> “Today we show the TreasureFace probe gate that already works: a public drand round gives us 40 surprise challenges, an independent storage server answers them over a standalone TCP handshake, and the sponsor software verifies every block proof and a signed transcript. Everything after the drand input here runs on a local loopback fixture, so think of this as a careful test of the machinery, not a live public network.”

**Preflight / data shape:**
> “The broadcast is real: round 100000 of drand quicknet is the public random timer. We feed that seed into the scheduler, which picks 40 challenges across three kinds of data we want to be able to check: files bigger than one piece, files that fit in one piece, including a very small single-leaf file, and real mathematical parity pieces. A fake pad file and an empty file are in the archive list too, and you can see the scheduler skips them.”

**Live round:**
> “Now we start a real TCP probe server on loopback. It uses two guards: a stateless RETRY handshake, so a single spoofed request does not get real data, and a per-IP token bucket, so one address cannot flood it. All 40 challenges run in parallel. Each one asks for a 16 KiB block plus its Merkle branch, and the client checks that the block hashes up to the commitment root. On this run all 40 pass in about 10 milliseconds, well under the 5-second limit.”

**Transcript replay:**
> “Next we sign the round as a kind:2032 transcript. We don’t just trust the server that said it passed — we replay the signed event through the verifier and confirm it reports 40 out of 40 and a passing round. That transcript is the receipt that later feeds the quarterly payment math.”

**Claim and payment:**
> “The operator’s offer is a signed kind:32031 CLAIM. Its payout address is only exposed after signature verification — there is no back door to type a raw address into the payment builder. With the verified claim and the settlement facts, the payment builder calculates a payout in integer micro-USD, and the fixture clears the 2-cent output floor.”

**Deletion proof:**
> “Now the important control: a storage server that loses data must not get paid. We corrupt one of the 40 challenged blocks on purpose. This time 39 challenges pass and one fails. Because a round is binary — 40 out of 40 or nothing — the transcript records 39 of 40 and round_passed false. When we feed that 0-for-1 round into the payment builder with the same verified claim, the payout is zero dollars and there are no transactions. That is the deal: funded redundancy targets are met, or the funding stops.”

**G4 rescue close:**
> “The last beat is a local rescue rehearsal. An archive of three files is packed with parity pieces and sealed into two encrypted cold-vault replicas on separate providers. Three independent network observers mark it dead, while review errors and narrow networks stay blocked. We then reconstruct two missing pieces from the surviving pieces and the parity math into a fresh staging folder, and the rebuilt archive matches on both identifiers and every file root. Along the way we show a fifth unscheduled wake asking for voluntary consensus instead of spending more; after a seven-day continuous hold, the included allowance is back to idle. Finally, we fetch reconstructed pieces from an offline Blossom-style paid endpoint, first with a Lightning preimage and then with a Cashu token, and check both against the blob hash and the Merkle root. This is a deterministic fixture drill, not live custody: the D33 human key ceremony, upstream D43 NIP registration, and a first funded live archive are still ahead.”

## 4. Run commands and expected signals

```sh
cargo test -p tf-probe --test probe --locked -- --nocapture
cargo test -p tf-lazarus --test g4_rescue --locked -- --nocapture
```

Expected signals:
- `live_40_challenge_round_passes_with_real_proofs_and_settles ... ok`
- `deliberate_block_corruption_fails_39_of_40_and_pays_zero ... ok`
- `m21_bandwidth_and_live_retry_rate_limit_hold ... ok`
- `live 40-challenge loopback round elapsed: ~10.25ms` (`<= 5 s`)
- 3 passed, 0 failed, 0 ignored.
- `G4 RESCUE DRILL PASS archive_bytes=286214 cold_vault_bytes=524358 files=3 pieces=4 parity_pieces=4 erased=2 surviving=2 real_blob_hashes=4 parity_blob_hashes=4 btih=613164a24fc5d10a8eb7814115b3d82a8b4c8e37 btmh=1220bce932127c981e7d1b055e65c9d626bc168b34c85e6bed0e7b74d8feac6195b8` (with local `elapsed_ms`)
- `test g4_end_to_end_rescue_drill ... ok`
- 1 passed, 0 failed, 0 ignored.

## 5. Source map

- `spec/vectors/wire/drand-quicknet-round-100000.json` — real drand Quicknet round 100000 beacon/signature/seed vector.
- `spec/vectors/wire/probe-schedule-round-100000.json` — deterministic 40-challenge schedule vector.
- `crates/tf-probe/tests/probe.rs` — live loopback passing round, `kind:2032` replay, `kind:32031` claim and payment, deliberate-deletion 39/40 failure proof, `M21`/RETRY/rate-limit check.
- `crates/tf-probe/src/{transcript,claim,payment,transport,schedule}.rs` — verification, payment, transport, and scheduling implementation.
- `crates/tf-lazarus/tests/g4_rescue.rs` — deterministic cross-crate G4 rescue drill: packer/parity, 3-ASN `DEAD` gate, `D44` `LocalStore` seal + `ColdPiece` proofs + restore, `M12` wake SLA, offline `BUD-07` 402 Lightning/Cashu retries.
- `crates/tf-lazarus/src/{archive,restore,piece,placement,sla}.rs` — `D44` encrypted local vault, restore, possession proofs, paid placement, and `M12` SLA state machine.
- `crates/tf-rescue/src/{download,lightning,cashu}.rs` — `BUD-07` retry, BOLT-11 validation, and NUT-24 verification used in the drill.
- `docs/ROADMAP.md` — G3 completed with PRs #21–#25; W5 DONE and G4 PASSED (local deterministic fixture drill) via PRs #44–#45; G5 human blockers remain (`D33` key ceremony + upstream `D43` NIP PR).
