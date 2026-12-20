import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

type CensusRow = {
  source: string;
  title: string;
  repo_id: string;
  type: "model" | "dataset";
  revision: string;
  btih: string;
  btmh: string | null;
  size_bytes: number;
  seeders: number;
  leechers: number;
  webseed: boolean;
  license: string | null;
  pickle: boolean;
  tier_d46: string;
  p_norm: number;
  packing_version?: string | null;
};

type ShardManifestEntry = {
  shard: string;
  count: number;
  bytes: number;
};

const REPO_ROOT = resolve(import.meta.dir, "..", "..");
const DATA_DIR = join(REPO_ROOT, "site", "data");
const SHARDS_DIR = join(DATA_DIR, "shards");
const MAX_SHARD_BYTES = 40 * 1024;
const MAX_V1_ONLY_BYTES = 20 * 1024;
const EXPECTED_ARCHIVES = 2320;
const EXPECTED_MODELS = 2084;
const EXPECTED_DATASETS = 236;
const EXPECTED_BYTES = 195_980_612_072_950;
const EXPECTED_TIER_COUNTS = {
  DEAD_proxy: 20,
  VULNERABLE_proxy: 1854,
  ENDANGERED: 380,
  IMMORTAL_threshold: 66,
};
const EXPECTED_D46_TIERS = {
  "<16 GiB": 991,
  "16-64 GiB": 741,
  ">=64 GiB": 588,
};
const EXPECTED_SEEDER_BUCKETS = {
  "0": 1874,
  "1-2": 324,
  "3-5": 56,
  "6-10": 44,
  "11+": 22,
};

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function textOrEmpty(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function normalizeLicense(value: unknown): string {
  return typeof value === "string" && value.length > 0 ? value : "(missing)";
}

function parseCensusPath(argv: string[]): string {
  let flagPath: string | undefined;
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--census") {
      flagPath = argv[index + 1];
      if (!flagPath) {
        throw new Error("--census requires a path");
      }
      index += 1;
    } else if (argument.startsWith("--census=")) {
      flagPath = argument.slice("--census=".length);
      if (!flagPath) {
        throw new Error("--census= requires a path");
      }
    } else {
      throw new Error(`Unknown argument: ${argument}`);
    }
  }
  if (flagPath) {
    return resolve(flagPath);
  }
  const envPath = process.env.TF_CENSUS_JSONL;
  if (envPath) {
    return resolve(envPath);
  }
  throw new Error("Missing census input: pass --census <path> or set TF_CENSUS_JSONL");
}

function readCensus(path: string): CensusRow[] {
  const lines = readFileSync(path, "utf8")
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0);
  return lines.map((line, index) => {
    try {
      return JSON.parse(line) as CensusRow;
    } catch {
      throw new Error(`Invalid JSONL at line ${index + 1}`);
    }
  });
}

function dedupKey(row: CensusRow): string {
  const btmh = textOrEmpty(row.btmh);
  if (btmh) {
    return `btmh:${btmh}`;
  }
  const btih = textOrEmpty(row.btih);
  if (btih) {
    return `btih:${btih}`;
  }
  return `source-title:${row.source}:${row.title}`;
}

function dedupFirstSeen(rows: CensusRow[]): CensusRow[] {
  const seen = new Set<string>();
  const unique: CensusRow[] = [];
  for (const row of rows) {
    const key = dedupKey(row);
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    unique.push(row);
  }
  return unique;
}

function compactRecord(row: CensusRow) {
  const type = row.type === "model" ? "m" : row.type === "dataset" ? "d" : "";
  if (!type) {
    throw new Error(`Unsupported archive type: ${String(row.type)}`);
  }
  return {
    b: textOrEmpty(row.btmh),
    h: textOrEmpty(row.btih),
    t: row.title,
    k: type,
    s: row.size_bytes,
    p: row.seeders,
    w: row.webseed ? 1 : 0,
    l: normalizeLicense(row.license),
    x: row.pickle ? 1 : 0,
    d: row.tier_d46,
  };
}

function assertEqual(name: string, actual: number, expected: number): void {
  if (actual !== expected) {
    throw new Error(`${name}: expected ${expected}, got ${actual}`);
  }
}

function countWhere(rows: CensusRow[], predicate: (row: CensusRow) => boolean): number {
  let count = 0;
  for (const row of rows) {
    if (predicate(row)) {
      count += 1;
    }
  }
  return count;
}

function writeShards(btmhRows: CensusRow[], v1OnlyRows: CensusRow[]): ShardManifestEntry[] {
  mkdirSync(SHARDS_DIR, { recursive: true });
  const manifest: ShardManifestEntry[] = [];
  const shardIds = "0123456789abcdef".split("");
  for (const shard of shardIds) {
    const rows = btmhRows.filter((row) => (row.btmh as string)[4] === shard);
    const content = `${JSON.stringify(rows.map(compactRecord))}\n`;
    const bytes = Buffer.byteLength(content);
    if (bytes >= MAX_SHARD_BYTES) {
      throw new Error(`Shard ${shard}.json is ${bytes} bytes; must be < ${MAX_SHARD_BYTES}`);
    }
    writeFileSync(join(SHARDS_DIR, `${shard}.json`), content);
    manifest.push({ shard, count: rows.length, bytes });
  }
  const v1Content = `${JSON.stringify(v1OnlyRows.map(compactRecord))}\n`;
  const v1Bytes = Buffer.byteLength(v1Content);
  if (v1Bytes >= MAX_V1_ONLY_BYTES) {
    throw new Error(`v1-only.json is ${v1Bytes} bytes; must be < ${MAX_V1_ONLY_BYTES}`);
  }
  writeFileSync(join(SHARDS_DIR, "v1-only.json"), v1Content);
  manifest.push({ shard: "v1-only", count: v1OnlyRows.length, bytes: v1Bytes });
  return manifest;
}

function assertStrictlySorted(rows: CensusRow[], field: "btmh" | "btih"): void {
  for (let index = 1; index < rows.length; index += 1) {
    const previous = textOrEmpty(rows[index - 1][field]);
    const current = textOrEmpty(rows[index][field]);
    if (compareText(previous, current) >= 0) {
      throw new Error(`Records are not strictly sorted by ${field} at index ${index}`);
    }
  }
}

function buildSummary(union: CensusRow[], shardManifest: ShardManifestEntry[]) {
  const totalBytes = union.reduce((total, row) => total + row.size_bytes, 0);
  const models = countWhere(union, (row) => row.type === "model");
  const datasets = countWhere(union, (row) => row.type === "dataset");
  assertEqual("archives", union.length, EXPECTED_ARCHIVES);
  assertEqual("models", models, EXPECTED_MODELS);
  assertEqual("datasets", datasets, EXPECTED_DATASETS);
  assertEqual("total_bytes", totalBytes, EXPECTED_BYTES);

  const tierCounts = {
    DEAD_proxy: countWhere(union, (row) => row.seeders === 0 && !row.webseed),
    VULNERABLE_proxy: countWhere(union, (row) => row.seeders === 0 && row.webseed),
    ENDANGERED: countWhere(union, (row) => row.seeders >= 1 && row.seeders < 6),
    IMMORTAL_threshold: countWhere(union, (row) => row.seeders >= 6),
  };
  assertEqual("DEAD_proxy", tierCounts.DEAD_proxy, EXPECTED_TIER_COUNTS.DEAD_proxy);
  assertEqual("VULNERABLE_proxy", tierCounts.VULNERABLE_proxy, EXPECTED_TIER_COUNTS.VULNERABLE_proxy);
  assertEqual("ENDANGERED", tierCounts.ENDANGERED, EXPECTED_TIER_COUNTS.ENDANGERED);
  assertEqual("IMMORTAL_threshold", tierCounts.IMMORTAL_threshold, EXPECTED_TIER_COUNTS.IMMORTAL_threshold);

  const d46Tiers = {
    "<16 GiB": countWhere(union, (row) => row.tier_d46 === "<16 GiB"),
    "16-64 GiB": countWhere(union, (row) => row.tier_d46 === "16-64 GiB"),
    ">=64 GiB": countWhere(union, (row) => row.tier_d46 === ">=64 GiB"),
  };
  assertEqual("d46 <16 GiB", d46Tiers["<16 GiB"], EXPECTED_D46_TIERS["<16 GiB"]);
  assertEqual("d46 16-64 GiB", d46Tiers["16-64 GiB"], EXPECTED_D46_TIERS["16-64 GiB"]);
  assertEqual("d46 >=64 GiB", d46Tiers[">=64 GiB"], EXPECTED_D46_TIERS[">=64 GiB"]);
  assertEqual(
    "d46 total",
    d46Tiers["<16 GiB"] + d46Tiers["16-64 GiB"] + d46Tiers[">=64 GiB"],
    union.length,
  );

  const seederBuckets = {
    "0": countWhere(union, (row) => row.seeders === 0),
    "1-2": countWhere(union, (row) => row.seeders >= 1 && row.seeders <= 2),
    "3-5": countWhere(union, (row) => row.seeders >= 3 && row.seeders <= 5),
    "6-10": countWhere(union, (row) => row.seeders >= 6 && row.seeders <= 10),
    "11+": countWhere(union, (row) => row.seeders >= 11),
  };
  assertEqual("seeder 0", seederBuckets["0"], EXPECTED_SEEDER_BUCKETS["0"]);
  assertEqual("seeder 1-2", seederBuckets["1-2"], EXPECTED_SEEDER_BUCKETS["1-2"]);
  assertEqual("seeder 3-5", seederBuckets["3-5"], EXPECTED_SEEDER_BUCKETS["3-5"]);
  assertEqual("seeder 6-10", seederBuckets["6-10"], EXPECTED_SEEDER_BUCKETS["6-10"]);
  assertEqual("seeder 11+", seederBuckets["11+"], EXPECTED_SEEDER_BUCKETS["11+"]);
  assertEqual(
    "seeder bucket total",
    seederBuckets["0"] +
      seederBuckets["1-2"] +
      seederBuckets["3-5"] +
      seederBuckets["6-10"] +
      seederBuckets["11+"],
    union.length,
  );

  const licenseCounts = new Map<string, number>();
  for (const row of union) {
    const license = normalizeLicense(row.license);
    licenseCounts.set(license, (licenseCounts.get(license) ?? 0) + 1);
  }
  const topLicenses = Array.from(licenseCounts.entries())
    .sort((left, right) => right[1] - left[1] || compareText(left[0], right[0]))
    .slice(0, 15)
    .map(([license, count]) => ({ license, count }));

  const decimalTbExact = Number((totalBytes / 1_000_000_000_000).toFixed(11));
  const decimalTb = Number((totalBytes / 1_000_000_000_000).toFixed(3));
  assertEqual("decimal_tb rounded", decimalTb, 195.981);

  return {
    schema: "treasureface.site.census-summary.v1",
    measured_date: "2026-12-15",
    snapshot_window_utc: "2026-12-16T02:55:14Z..2026-12-16T02:55:22Z",
    pre_g5_notice: "0 open CLAIMs — pre-G5 census fixture",
    totals: {
      archives: union.length,
      models,
      datasets,
      bytes: totalBytes,
      decimal_tb: decimalTb,
      decimal_tb_exact: decimalTbExact,
      seeders: union.reduce((total, row) => total + row.seeders, 0),
      leechers: union.reduce((total, row) => total + row.leechers, 0),
      webseed_present: countWhere(union, (row) => row.webseed),
      pickle: countWhere(union, (row) => row.pickle),
    },
    tier_counts: tierCounts,
    tier_notes: {
      DEAD_proxy: "Census proxy only: 0 seeders and webseed false; not a live M3/ASN auto-wake determination.",
      VULNERABLE_proxy: "Census proxy only: 0 seeders and webseed present.",
      ENDANGERED: "1-5 seeders in the dated census; declining requires longitudinal observation.",
      IMMORTAL_threshold: "Operational threshold tier label only (>=6 reachable seeders at baseline); not literal future availability.",
    },
    d46_tiers: d46Tiers,
    seeder_buckets: seederBuckets,
    top_licenses: topLicenses,
    d17_reachability: {
      top_swarm_pct: 39.0,
      top_swarm_dialable: 39,
      top_swarm_tested: 100,
      long_tail_pct: 30.4,
      long_tail_dialable: 7,
      long_tail_tested: 23,
      threshold_pct: 30.0,
    },
    shard_manifest: shardManifest,
    provenance: [
      {
        source: "openface_catalog",
        endpoint: "/api/v1/snapshot/catalog.jsonl",
        fetch_start_utc: "2026-12-16T02:55:14Z",
        fetch_end_utc: "2026-12-16T02:55:17Z",
        bytes: 41_042_057,
        sha256: "889d968ab32721699d756028d19574d324c81039b64f73a2ce21b165ceb50065",
      },
      {
        source: "openface_stats",
        endpoint: "/api/v1/stats",
        fetch_start_utc: "2026-12-16T02:55:17Z",
        fetch_end_utc: "2026-12-16T02:55:17Z",
        bytes: 448,
        sha256: "ad628137d1fc2371b77244d7cd2bc50bc0dd6ce14bda8c76976876b37c393014",
      },
      {
        source: "nostrface_stats",
        endpoint: "/api/stats.json",
        fetch_start_utc: "2026-12-16T02:55:17Z",
        fetch_end_utc: "2026-12-16T02:55:20Z",
        bytes: 2_244_166,
        sha256: "e8b9c173149ec07275b0d6411e8a6a5643bda53904f012e303326719a0a5e825",
      },
      {
        source: "nostrface_catalog",
        endpoint: "/api/catalog.json",
        fetch_start_utc: "2026-12-16T02:55:20Z",
        fetch_end_utc: "2026-12-16T02:55:21Z",
        bytes: 25_439_695,
        sha256: "0dee5b9b12fcfe0ce34ea9ffecdef82eea57e2708efa70bb756bf6693b43a406",
      },
      {
        source: "nostrface_discover",
        endpoint: "/discover",
        fetch_start_utc: "2026-12-16T02:55:21Z",
        fetch_end_utc: "2026-12-16T02:55:22Z",
        bytes: 1_837_628,
        sha256: "6d0423528e0c1438c1df356858e6420ed96550d801e006fdc90e16c37c8c979c",
      },
    ],
  };
}

function lensItem(row: CensusRow) {
  return {
    btmh: textOrEmpty(row.btmh),
    btih: textOrEmpty(row.btih),
    title: row.title,
    type: row.type,
    size_bytes: row.size_bytes,
    seeders: row.seeders,
    license: normalizeLicense(row.license),
    pickle: row.pickle,
    tier_d46: row.tier_d46,
  };
}

function buildLenses(btmhRows: CensusRow[]) {
  const notice =
    "Illustrative third-party editorial fixtures only: these are not published Nostr events, contain no real npub or signature, and are never the TreasureFace board's btmh-only order.";
  const pilotRows = btmhRows
    .filter(
      (row) =>
        !row.pickle &&
        row.size_bytes >= 4_000_000_000 &&
        row.size_bytes <= 10_000_000_000 &&
        ["apache-2.0", "mit"].includes(normalizeLicense(row.license)),
    )
    .slice(0, 8);
  if (pilotRows.length < 8) {
    throw new Error("Not enough illustrative small permissive pilot candidates");
  }
  const datasetRows = btmhRows
    .filter((row) => row.type === "dataset" && row.seeders === 0)
    .slice(0, 6);
  if (datasetRows.length < 6) {
    throw new Error("Not enough illustrative zero-seeder dataset rows");
  }
  return {
    schema: "treasureface.site.lenses.v1",
    kind: 30004,
    illustrative: true,
    published: false,
    curator_attribution_notice: notice,
    lenses: [
      {
        id: "illustrative-small-permissive-pilot-candidates",
        name: "Illustrative third-party lens: small permissive 4–10 GB non-pickle G5 pilot candidates",
        kind: 30004,
        illustrative: true,
        published: false,
        curator_attribution:
          "Fictional third-party curator fixture; no real npub and no signature are present.",
        author_pubkey: null,
        signature: null,
        selection:
          "Apache-2.0 or MIT; 4–10 GB decimal; pickle flag false; deterministic 8-item sample in btmh order.",
        items: pilotRows.map(lensItem),
      },
      {
        id: "illustrative-zero-seeder-dataset-sample",
        name: "Illustrative third-party lens: zero-seeder dataset sample",
        kind: 30004,
        illustrative: true,
        published: false,
        curator_attribution:
          "Fictional third-party curator fixture; no real npub and no signature are present.",
        author_pubkey: null,
        signature: null,
        selection:
          "Dataset type; seeders == 0; deterministic 6-item sample in btmh order.",
        items: datasetRows.map(lensItem),
      },
    ],
  };
}

function readJsonRelative(relativePath: string) {
  return JSON.parse(readFileSync(join(REPO_ROOT, relativePath), "utf8"));
}

function buildLazarusG3() {
  const drand = readJsonRelative("spec/vectors/wire/drand-quicknet-round-100000.json");
  const schedule = readJsonRelative("spec/vectors/wire/probe-schedule-round-100000.json");
  return {
    schema: "treasureface.site.lazarus-g3.v1",
    fixture_note:
      "Passing and deliberate-deletion replay views are synthetic local loopback test fixtures from crates/tf-probe/tests/probe.rs; they are not live relay events or public operator claims.",
    drand_quicknet_round_100000: {
      source_vector: "spec/vectors/wire/drand-quicknet-round-100000.json",
      beacon_id: drand.beacon.beacon_id,
      chain_hash: drand.beacon.chain_hash,
      round: drand.beacon.round,
      round_time: drand.beacon.round_time,
      round_time_utc: drand.beacon.round_time_utc,
      signature_hex: drand.beacon.signature_hex,
      seed_sha256_hex: drand.seed_sha256_hex,
    },
    probe_schedule_round_100000: {
      source_vector: "spec/vectors/wire/probe-schedule-round-100000.json",
      vector: schedule,
    },
    passing_replay: {
      label: "Synthetic local G3 loopback passing replay",
      synthetic: true,
      execution:
        "Local loopback TCP ProbeServer with stateless RETRY + per-IP token bucket; not a live relay or public operator.",
      challenge_count: 40,
      passed_challenges: 40,
      failed_challenges: 0,
      round_passed: true,
      elapsed_ms: 10.25,
      elapsed_ms_measured: 10.24575,
      timeout_ms: 5000,
      data_kinds: [
        "multi-piece (ProofTarget::PieceLayerHash)",
        "single-piece (ProofTarget::PiecesRoot, len <= L, includes short single-leaf <= 16 KiB)",
        "M14-prime Cauchy parity shard data",
      ],
      attestation_kind: 2032,
      attestation_passed_challenges: 40,
      attestation_round_passed: true,
      attestation_replay_verified: true,
      claim_kind: 32031,
      claim_verified: true,
      payout_micro_usd: 31500,
      payout_usd: "0.0315",
      min_output_micro_usd: 20000,
    },
    deliberate_deletion_replay: {
      label: "Synthetic local G3 deliberate-deletion failure proof",
      synthetic: true,
      execution:
        "Local loopback TCP ProbeServer fixture with one unique challenged block corrupted on the seeder; exactly one of 40 challenges fails.",
      challenge_count: 40,
      passed_challenges: 39,
      failed_challenges: 1,
      round_passed: false,
      attestation_kind: 2032,
      attestation_passed_challenges: 39,
      attestation_round_passed: false,
      attestation_replay_verified: true,
      failed_round_passed_rounds: 0,
      failed_round_total_rounds: 1,
      payout_micro_usd: 0,
      payout_usd: "0.00",
      payment_transactions: 0,
    },
    g4_status: "G4 PASSED (local fixture drill)",
    g4_rescue_drill: {
      synthetic: true,
      test_command: "cargo test -p tf-lazarus --test g4_rescue --locked -- --nocapture",
      test_file: "crates/tf-lazarus/tests/g4_rescue.rs",
      summary:
        "Local deterministic fixture drill: 3-ASN DEAD gate with blocked review latches and narrow networks, encrypted D44 LocalStore cold-vault reconstruction from surviving systematic plus M14′ Cauchy parity pieces into 0o700 staging, byte-identical btih/btmh/pieces_root, M12 four-wake allowance + fifth-decline Requorum + 7-day hold + Funded excess wake, and offline BUD-07 402 dual-verified Lightning/Cashu retries.",
      archive_bytes: 286214,
      cold_vault_bytes: 524358,
      files: 3,
      file_paths: [
        "model/weights.bin",
        "tokenizer.json",
        "README.md",
      ],
      pieces: 4,
      parity_pieces: 4,
      erased: 2,
      surviving: 2,
      real_blob_hashes: 4,
      parity_blob_hashes: 4,
      btih: "613164a24fc5d10a8eb7814115b3d82a8b4c8e37",
      btmh: "1220bce932127c981e7d1b055e65c9d626bc168b34c85e6bed0e7b74d8feac6195b8",
      scanner_dead_gate: {
        asn_count: 3,
        tier: "DEAD",
        wake_allowed: true,
        review_latches_blocked: true,
        narrow_networks_blocked: true,
        blocked_without_staging: true,
        summary:
          "3-ASN 404/410 DEAD transition allows automatic wake; 401/403/451 review latches and under-3-ASN decisions return Wake::Blocked without invoking staging.",
      },
      d44_cold_reconstruction: {
        local_store_replicas: 2,
        distinct_providers: true,
        distinct_asns: true,
        paid_placement: true,
        m14_prime_cauchy_parity: true,
        cold_piece_proofs: true,
        byte_identical_btih: true,
        byte_identical_btmh: true,
        byte_identical_pieces_root: true,
        staging_mode: "0o700",
        summary:
          "Two encrypted D44 LocalStore replicas on distinct providers/ASNs hold ColdPiece proofs; restore reconstructs erased pieces from surviving systematic pieces plus M14′ Cauchy parity into 0o700 staging, and pack_directory matches btih, btmh, canonical info, and per-file pieces_root byte-for-byte.",
      },
      m12_wake_sla: {
        included_wakes: 4,
        fifth_wake_decline_requorum: true,
        requorum_suspends_retainer: true,
        no_clawback: true,
        continuous_hold_days: 7,
        seven_day_hold_restores_idle: true,
        excess_funded_wake_exercised: true,
        summary:
          "M12 WakeSla consumes four included wakes; the fifth wake under Excess::Decline returns Wake::Requorum with retainer_suspended() true and no clawback, a 7-day continuous hold restores Window::Idle, and an Excess::Funded excess wake is exercised.",
      },
      bud07_paid_retries: {
        offline_mock_http_402: true,
        lightning_bolt11_preimage_retry: true,
        cashu_nut24_token_retry: true,
        flat_sha256_verified: true,
        bep52_parity_root_verified: true,
        summary:
          "tf_rescue::download::fetch completes offline mock Blossom BUD-07 HTTP 402 challenges for both X-Lightning BOLT-11 preimage retry and X-Cashu NUT-24 token retry, with dual flat SHA-256 and BEP-52/parity root verification.",
      },
    },
    what_this_does_not_prove: [
      "The drand round 100000 beacon and pinned 40-challenge schedule are real public inputs; the G3 archive bytes, blocks, proofs, loopback TCP server, operator signing keys, and G4 rescue fixture are synthetic local test fixtures.",
      "No live relay publish and no live Monero spend occurred; no public CLAIM or wire event was broadcast and no live operator retention was proven.",
      "G4 PASSED is a local deterministic fixture drill only, not live G5 custody or a funded archive; G5 still requires the D33 human key ceremony, the upstream D43 NIP/registry PR, and a first live funded archive.",
      "The payment builder produced an offline payment instruction only; no Monero or Lightning transaction was settled or broadcast.",
      "Nothing here is legal or financial advice.",
    ],
  };
}

function main(): void {
  const censusPath = parseCensusPath(process.argv.slice(2));
  const rows = readCensus(censusPath);
  const union = dedupFirstSeen(rows);
  const btmhRows = union
    .filter((row) => textOrEmpty(row.btmh).length > 0)
    .sort((left, right) => compareText(textOrEmpty(left.btmh), textOrEmpty(right.btmh)));
  const v1OnlyRows = union
    .filter((row) => textOrEmpty(row.btmh).length === 0)
    .sort((left, right) => compareText(textOrEmpty(left.btih), textOrEmpty(right.btih)));
  assertStrictlySorted(btmhRows, "btmh");
  assertStrictlySorted(v1OnlyRows, "btih");
  if (btmhRows.length !== 2295 || v1OnlyRows.length !== 25) {
    throw new Error(`Unexpected shard record counts: btmh=${btmhRows.length}, v1-only=${v1OnlyRows.length}`);
  }
  mkdirSync(DATA_DIR, { recursive: true });
  const shardManifest = writeShards(btmhRows, v1OnlyRows);
  const summary = buildSummary(union, shardManifest);
  writeFileSync(join(DATA_DIR, "summary.json"), `${JSON.stringify(summary, null, 2)}\n`);
  writeFileSync(join(DATA_DIR, "lenses.json"), `${JSON.stringify(buildLenses(btmhRows), null, 2)}\n`);
  writeFileSync(join(DATA_DIR, "lazarus-g3.json"), `${JSON.stringify(buildLazarusG3(), null, 2)}\n`);
  console.log(
    JSON.stringify(
      {
        archives: union.length,
        btmh_records: btmhRows.length,
        v1_only_records: v1OnlyRows.length,
        shards: shardManifest,
      },
      null,
      2,
    ),
  );
}

main();
