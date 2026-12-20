# TreasureFace Dry Run

**Version 1.0.0 · 2026-12-20 · Pre-G5 six-crate live-socket operator rehearsal runbook**

> **What this does not prove**
> - **Loopback sockets only:** every socket in `crates/tface/tests/e2e_dry_run.rs` binds to `127.0.0.1:0` or connects to loopback `127.0.0.1`: the TCP `ProbeServer`, the pure-`std` RFC 6455 NIP-01 WebSocket relay, the HTTP/1.1 mock Blossom `BUD-07` server, and the `monero-wallet-rpc` mock. No live network path, public relay, real webseed, or live third-party service is contacted.
> - **Zero live Nostr relay publish:** the BIP-340-signed `kind:32030` parity sidecar, `kind:32031` claim, `kind:2032` attestation, and `kind:1985` operator-policy events are exchanged (`EVENT` -> `OK`, `REQ` -> `EVENT`/`EOSE`) only over the loopback WebSocket relay. Nothing is broadcast to a public Nostr relay.
> - **Zero live Monero/Lightning spend:** `tface pay --dry-run` builds transfer instructions with `do_not_relay: true` and zero `relay_tx` calls against a loopback wallet-RPC mock that returns synthetic tx hashes and fees. No Monero transaction or Lightning/Cashu payment is signed, relayed, or settled.
> - **Zero live custody:** `tface lazarus` seals and restores temporary local fixture files into local `LocalStore` directories with synthetic provider/ASN labels, and `tface rescue` fetches restored fixture pieces from a loopback `HTTP 402` mock. No user archive, real cold-vault replica, or paid storage operator is involved.
> - **G5 human blockers remain open (Hard Gate Rule #3):** **no first public `CLAIM` / wire publish or live Monero spend before the W8 `D33` maintainer key ceremony (`M20`) and the upstream `D43` NIP/registry PR are complete.** G5 still requires the `D33` human key ceremony populating `governance/MAINTAINERS.json` and the upstream `D43` NIP/registry PR; this dry run clears neither blocker.
> - **Synthetic fixture identifiers:** the reported `btih`/`btmh` and flat blob hashes identify only the local fixture archive (`model.gguf` copied from `spec/vectors/gguf/valid_minimal.gguf`, `tokenizer.json`, `README.md`, and multi-piece `weights.bin`), not live external torrent bytes or a public operator. `IMMORTAL` is an operational threshold label, never a literal promise.
> - **Not legal or financial advice.**

---

## 1. Automated rehearsal

Run the connected live-socket E2E test:

```sh
cargo test -p tface --test e2e_dry_run --locked -- --nocapture
```

Expected G2 signal:

```text
G5 E2E DRY RUN PASS btih=f0bf60b3bed94e91343ccf9ae796a73a40245ac8 btmh=122088a2c7a7c34377b53f59950d6e239690311a4463a674ab2162f6cfb2de159722 archive_bytes=266530 files=4 pieces=5 parity_pieces=5 relay_events=4 probe_challenges=40 lazarus_erased=2 rescue_rails=lightning+cashu pay_batches=15+1 elapsed_ms=1766.807
```

Every field before the trailing `elapsed_ms=` is deterministic for the fixture. `elapsed_ms` is local machine timing. The test asserts zero `unwrap`, `expect`, `panic!`, or bracket indexing in the new test file.

## 2. Six-crate loopback pipeline

| Crate | Rehearsal role | Interface used | Asserted evidence |
|---|---|---|---|
| **`tf-manifest`** | `M11` GGUF gate, canonical hybrid pack, `M14′`/`D45` small-tier parity plan | `tface verify-gguf`, `tface pack`, `tface parity-check --piece-length 262144 --tier small --dir` | Fixture has four files and five pieces (`L=262144`); torrent starts `d4:info`; parity reports `k=1 m=1 dispersion=ok pieces=5 stripes=5` |
| **`tf-scanner`** | Persistent local index plus 3-ASN ladder classification | `tface scan --index --classify` over the fixture directory | 3-ASN `DEAD` classifies `wake_allowed: true`; 3-ASN `IMMORTAL` classifies `wake_allowed: false`; `redb` index is non-empty |
| **`tf-probe`** | Live 40-challenge drand round 100000, signed events, transcript verification, dry-run settlement, `M20` | Loopback TCP `ProbeServer` (`127.0.0.1:0`) + `run_probe_round`; `tface probe verify-claim`; `tface probe verify-attestation`; `tface pay --dry-run` | 40/40 challenges pass under the 5 s deadline; signed `kind:2032` transcript replays with 40 challenges; 15+1 batch split, `do_not_relay: true`, zero `relay_tx`, `D47` 9/10 paid vs 89/100 forfeited, M20 disjoint exit 0 vs colliding `MaintainerCustodyForbidden` exit 2 |
| **`tf-lazarus`** | Paid `D44` cold-vault seal/restore, `ColdPiece` proofs, `M12` wake SLA | `tface lazarus seal`, `tface lazarus restore`, `tface lazarus sla-check`, `tface pack` | Two local `LocalStore` replicas on distinct provider/ASN labels; key absent from state JSON/stdout; staging mode `0o700`; restored `btih`/`btmh` match; 4 included wakes, 5th Decline -> `Requorum` + suspension, 7-day `Idle` release, `Funded` wake |
| **`tf-rescue`** | Flat Blossom `blob_hashes` plus `BUD-07` `HTTP 402` retries | `tface rescue blob-hashes`; `tface rescue fetch-402 --dry-run --loopback-http` against loopback `MockBlossom` | Five real + five parity flat hashes; `X-Lightning` BOLT-11 preimage retry and `X-Cashu` NUT-24 retry each make one 402 challenge and one proof retry; returned bytes are byte-identical and marked `verified: true`; zero secret leakage in output |
| **`tface`** | Single compiled CLI binary wiring all subcommands, loopback NIP-01 relay, pure-Rust governance schema checks, W8 maintainers schema compatibility | `CARGO_BIN_EXE_tface`; pure-`std` RFC 6455 loopback relay; real `governance/schemas/{parity-sidecar-32030,claim-32031,attestation-2032,operator-policy-1985}.schema.json`; `pay.rs` accepts `governance/schemas/maintainers.schema.json` object entries | 4 wire events (`32030`, `32031`, `2032`, `1985`) publish and query over the loopback relay; all 4 fetched events pass pure-Rust schema validation; `tface pay` accepts `maintainers[].pubkey_hex` object manifests and tests M20/M17/`D47` |

## 3. Manual operator rehearsal

Prepare a throwaway local fixture (these bytes differ from the automated fixture, so manual hashes will differ from the quoted G2 signal; the fixture shape is identical: four files, five pieces, `L=262144`):

```sh
export WORK="${TMPDIR:-/tmp}/tface-dry-run"
rm -rf "$WORK"
mkdir -p "$WORK/fixture" "$WORK/keys"
cp spec/vectors/gguf/valid_minimal.gguf "$WORK/fixture/model.gguf"
printf '%s\n' '{"version":"1.0","model":{"type":"BPE"}}' > "$WORK/fixture/tokenizer.json"
printf '%s\n' '# tface dry-run fixture' > "$WORK/fixture/README.md"
dd if=/dev/zero of="$WORK/fixture/weights.bin" bs=262144 count=1 2>/dev/null
printf 'tail-weight-bytes' >> "$WORK/fixture/weights.bin"
head -c 32 /dev/zero | tr '\0' 'G' > "$WORK/keys/master.key"
export FIXTURE="$WORK/fixture" NAME=dryrun KEY_FILE="$WORK/keys/master.key"
```

### 3.1 `tf-manifest`: verify, pack, parity-check

```sh
tface verify-gguf "$FIXTURE/model.gguf"
tface pack "$FIXTURE" --name "$NAME" --out "$WORK/dryrun.torrent"
tface parity-check --piece-length 262144 --tier small --dir "$FIXTURE"
```

Expect `OK version=3 tensors=1 kv_count=3 alignment=32 data_start=192 tensor_data_end=224 file_size=224`; a `pack` summary with `piece_length=262144`, `files=4`, `btih=...`, `btmh=...`, `out=.../dryrun.torrent`; and `OK piece_length=262144 blocks=16 cell_bytes=1024 k=1 m=1 dispersion=ok pieces=5 stripes=5`.

### 3.2 `tf-scanner`: classify DEAD and IMMORTAL

Prepare `$WORK/observations-dead.json` (two rounds, three reports per round across ASNs `64500`/`64501`/`64502`, `count: 0`, `webseed: "missing"`, `independent: false`) and `$WORK/observations-immortal.json` (one round over the same three ASNs, `count: 6`, `webseed: "alive"`, `independent: true`). Exact fixture objects are in `dead_observations` and `immortal_observations` in `crates/tface/tests/e2e_dry_run.rs`.

```sh
tface scan "$FIXTURE" --index "$WORK/scan-index.redb" --classify "$WORK/observations-dead.json"
tface scan "$FIXTURE" --index "$WORK/scan-index.redb" --classify "$WORK/observations-immortal.json"
```

Expect `classification.tier: "DEAD"` with `wake_allowed: true`, then `classification.tier: "IMMORTAL"` with `wake_allowed: false`; `$WORK/scan-index.redb` remains non-empty.

### 3.3 `tf-probe`: verify signed claim and attestation

Use the relay-fetched BIP-340 signed fixture JSON events from the automated test shape: `$WORK/claim.json` is a valid `kind:32031` claim and `$WORK/attestation.json` is a valid `kind:2032` transcript with 40 passing challenges. You can also pin the public schedule inputs with `tface probe schedule --beacon spec/vectors/wire/drand-quicknet-round-100000.json --manifest spec/vectors/wire/probe-schedule-round-100000.json`.

```sh
tface probe verify-claim "$WORK/claim.json"
tface probe verify-attestation "$WORK/attestation.json"
```

Expect `treasureface.probe.claim.v1` with `valid: true` and rail `xmr`; and `treasureface.probe.attestation.v1` with `valid: true`, `passed_challenges: 40`, `round_passed: true`, `challenges: 40`.

### 3.4 `tf-lazarus`: seal, restore, SLA-check

```sh
tface lazarus seal "$FIXTURE" --name "$NAME" \
  --replica-a "$WORK/replica-a" --replica-b "$WORK/replica-b" \
  --key-file "$KEY_FILE" --state "$WORK/lazarus-state.json" --erase-count 2
tface lazarus restore --state "$WORK/lazarus-state.json" --source-dir "$FIXTURE" \
  --replica-a "$WORK/replica-a" --replica-b "$WORK/replica-b" \
  --key-file "$KEY_FILE" --staging-parent "$WORK/staging-parent"
# Copy staged_dir from the restore JSON into STAGED_DIR.
tface pack "$STAGED_DIR" --name "$NAME"
tface lazarus sla-check --events "$WORK/sla-events.json"
```

Expect seal JSON `treasureface.lazarus.seal.v1` with `files: 4`, `pieces: 5`, `parity_pieces: 5`, `erased: 2`; the state JSON and stdout contain no key material; restore output `treasureface.lazarus.restore.v1` points at a `0o700` staging directory; `pack` on `$STAGED_DIR` with `--name "$NAME"` reports the same `btih` and `btmh`; and `sla-check` reports `included_used: 4` with four `Included` wakes, a 5th Declined wake as `Requorum` with `retainer_suspended: true`, the 7-day observation releasing to `Idle` with suspension false, and a final `Funded` wake. The exact events JSON is `build_sla_events()` in `crates/tface/tests/e2e_dry_run.rs`.

### 3.5 `tf-rescue`: blob hashes and loopback `BUD-07` fetches

Start a loopback HTTP/1.1 mock Blossom `BUD-07` server on `127.0.0.1:$PORT` that returns `402 Payment Required` with `X-Lightning: ...` or `X-Cashu: ...`, then `200 OK` with the exact piece bytes only after the matching retry proof header. The `MockBlossom` helper in `crates/tface/tests/e2e_dry_run.rs` implements both rails.

```sh
tface rescue blob-hashes "$STAGED_DIR" --name "$NAME"
tface rescue fetch-402 --manifest-dir "$STAGED_DIR" --name "$NAME" \
  --file-index 3 --piece-index 0 --authority blossom.test:8443 \
  --now 1700000000 --dry-run --loopback-http 127.0.0.1:$PORT \
  --lightning-preimage "$PREIMAGE_HEX" --out "$WORK/lightning.bin"
tface rescue fetch-402 --manifest-dir "$STAGED_DIR" --name "$NAME" \
  --file-index 2 --piece-index 0 --authority blossom.test:8443 \
  --now 1700000000 --dry-run --loopback-http 127.0.0.1:$PORT \
  --cashu-token "$CASHU_TOKEN" --out "$WORK/cashu.bin"
```

Expect `treasureface.rescue.blob-hashes.v1` with `real_blob_hashes: 5`, `parity_blob_hashes: 5`, and ten flat 64-hex `blob_hashes`. Both `fetch-402` runs return `treasureface.rescue.fetch-402.v1` with `verified: true`, byte-identical restored piece output, and no preimage or Cashu token in stdout. Both `--dry-run` and exact loopback `127.0.0.1`/`[::1]` are required; non-loopback or missing dry-run fails closed.

### 3.6 `tf-probe` settlement and `M20`: dry-run pay

Start a loopback `monero-wallet-rpc` mock on `127.0.0.1:$RPC_PORT`. `$WORK/temp-active-MAINTAINERS.json` uses the W8 `governance/schemas/maintainers.schema.json` active shape (`schema`, `status`, `publish_ready`, `maintainers[].pubkey_hex`, `d43_nip_pr_url`, `protocol_fee_bps: 0`, `hard_gate_rule_3`); `pay.rs` accepts both that object form and legacy string arrays. Exact claim/fact/policy fixtures are in `crates/tface/tests/e2e_dry_run.rs`.

```sh
tface pay --dry-run --claims "$WORK/claims.json" --facts "$WORK/facts.json" \
  --policy "$WORK/policy.json" --xmr-rate-usd 340 --rpc 127.0.0.1:$RPC_PORT \
  --maintainers "$WORK/temp-active-MAINTAINERS.json"
tface pay --dry-run --claims "$WORK/claims.json" --facts "$WORK/facts.json" \
  --policy "$WORK/policy.json" --xmr-rate-usd 340 --rpc 127.0.0.1:$RPC_PORT \
  --maintainers "$WORK/temp-active-MAINTAINERS-colliding.json"
tface pay --dry-run --claims "$WORK/floor-claims.json" --facts "$WORK/floor-facts.json" \
  --policy "$WORK/floor-policy.json" --xmr-rate-usd 340
```

Expect the disjoint 16-claim run to exit 0 with `requests` in a 15+1 batch split, every request `method: "transfer"` and `params.do_not_relay: true`, zero `relay_tx` calls, `total_micro_usd: 384000`, and `fee_drag_bps: 1000` from mock fees. The colliding maintainer pubkey run exits 2 with empty stdout and stderr containing `MaintainerCustodyForbidden`. The `D47` floor run reports `total_micro_usd: 21600` with one destination: the 9/10 claim pays, while the 89/100 claim forfeits below the 90% floor.

## 4. Source map

- `crates/tface/tests/e2e_dry_run.rs` — connected six-crate live-socket rehearsal (PR #50).
- `crates/tface/src/{lazarus,rescue,main}.rs` — `tface lazarus`/`rescue` CLI wiring (PR #49).
- `crates/tface/src/pay.rs` and `crates/tface/Cargo.toml` — dependency wiring plus W8 `governance/schemas/maintainers.schema.json` compatibility (PR #48).
- `docs/ROADMAP.md` — v1.8.0 record of the pre-G5 dry run with `D33` and `D43` G5 human blockers kept open.
