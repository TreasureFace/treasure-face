# TreasureFace Lazarus Run

**Version 1.0.0 · 2026-12-17 · Run-of-show and narrator script grounded in the W3 G3 proof**

> **What this does not prove**
> - **Real public input:** `spec/vectors/wire/drand-quicknet-round-100000.json` supplies the real Quicknet round 100000 beacon signature and seed (`SHA-256(signature)`), and `spec/vectors/wire/probe-schedule-round-100000.json` pins the deterministic 40-challenge schedule.
> - **Synthetic local fixtures:** the archive files, blocks, BEP-52 proofs, loopback TCP server, and operator signing keys used by `crates/tf-probe/tests/probe.rs` are deterministic local test fixtures. The fixture archive btmh identifies a local test shape (multi-piece, single-piece, short single-leaf, and `M14′` parity data); it is not a probe of live external torrent bytes or a public operator.
> - **No live network or custody event:** no live relay publish and no live custody occurred yet; no public `CLAIM`/wire event was broadcast, no live operator was paid, and no actual cold-vault restore ran.
> - **G4 is pending:** `tf-lazarus` and `tf-rescue` are crate stubs on this branch. The G4 `DEAD` reconstruction section below is marked **Pending W5/G4** and has no results to demonstrate yet.
> - **Payment builder only:** the payment step constructs an offline instruction from a verified `CLAIM`; no Monero or Lightning transaction was signed or broadcast.
> - **Not legal or financial advice.** `IMMORTAL` is an operational threshold tier label, never a literal promise.

---

## 1. Cast and purpose

This run shows the **G3 live-probe proof** that shipped in W3 (`tf-probe`, PRs #21–#25, closing Issues #12 and #15): a real 40-challenge `drand` round 100000 schedule over a standalone loopback TCP `ProbeServer` with stateless `RETRY` tokens and a per-IP token bucket, real block + BEP-52 proof verification across three data kinds, independent `kind:2032` transcript replay, `kind:32031` `CLAIM` verification, and a deliberate-deletion failure proof that ends in a `$0` payout.

The run is fixture-first and offline by design. It proves the verification and payment-gating path; it does not claim a live public deployment or completed cold restore.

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

**Beat 6 — G4 `DEAD` reconstruction — Pending W5/G4.**
- **Status: Pending W5/G4.** `tf-lazarus` (`D44` cloud-agnostic cold vault, restore, re-quorum) and `tf-rescue` (`BUD-07` adapter) are stubs on `main` and the W5 implementation is active.
- When W5 lands, this beat will show a `DEAD` fixture reconstructing from cold storage to a local staging SSD, verifying against `pieces_root`, exercising the `M12` 4-wake-up per slab-year SLA counter, and re-entering quorum. No G4 result is shown or claimed today.

## 3. Plain-English narrator script

**Opening:**
> “Today we show the TreasureFace probe gate that already works: a public drand round gives us 40 surprise challenges, an independent storage server answers them over a rainy-day-style TCP handshake, and the sponsor software verifies every block proof and a signed transcript. Everything after the drand input here runs on a local loopback fixture, so think of this as a careful test of the machinery, not a live public network.”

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

**G4 pending close:**
> “One more chapter is still ahead. The cold-storage rescue path — pulling a dead archive back out of an encrypted vault and proving it against the manifest — is part of the W5 implementation and is not running in this demo. We will record that Lazarus Run once W5 lands; today’s proof is the 40-challenge verification and the zero-payout failure case.”

## 4. Run commands and expected signals

```sh
cargo test -p tf-probe --test probe --locked -- --nocapture
```

Expected signals:
- `live_40_challenge_round_passes_with_real_proofs_and_settles ... ok`
- `deliberate_block_corruption_fails_39_of_40_and_pays_zero ... ok`
- `m21_bandwidth_and_live_retry_rate_limit_hold ... ok`
- `live 40-challenge loopback round elapsed: ~10.25ms` (`<= 5 s`)
- 3 passed, 0 failed, 0 ignored.

## 5. Source map

- `spec/vectors/wire/drand-quicknet-round-100000.json` — real drand Quicknet round 100000 beacon/signature/seed vector.
- `spec/vectors/wire/probe-schedule-round-100000.json` — deterministic 40-challenge schedule vector.
- `crates/tf-probe/tests/probe.rs` — live loopback passing round, `kind:2032` replay, `kind:32031` claim and payment, deliberate-deletion 39/40 failure proof, `M21`/RETRY/rate-limit check.
- `crates/tf-probe/src/{transcript,claim,payment,transport,schedule}.rs` — verification, payment, transport, and scheduling implementation.
- `docs/ROADMAP.md` — G3 completed with PRs #21–#25; G4 remains pending W5.
