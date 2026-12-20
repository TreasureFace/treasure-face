import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import {
  ARCHIVE_MONTH_CENTS_EXACT,
  BYTES_PER_DECIMAL_TB,
  FULL_CORPUS_ANNUAL_ALLIN_USD,
  FULL_CORPUS_ANNUAL_STORAGE_USD,
  FULL_CORPUS_MONTHLY_USD,
  MAX_PAYEES_PER_TX,
  MICRO_USD_PER_USD,
  MIN_OUTPUT_MICROUSD,
  MONTHS_PER_QUARTER,
  preflightPilot,
  quarterlyPayoutMicroUsd,
  resolveSubMinimum,
} from "../calculator.js";

const SITE_ROOT = resolve(import.meta.dir, "..");
const REPO_ROOT = resolve(SITE_ROOT, "..");
const MAX_SITE_FILE_BYTES = 100 * 1024;

type CompactRecord = {
  b: string;
  h: string;
  t: string;
  k: "m" | "d";
  s: number;
  p: number;
  w: 0 | 1;
  l: string;
  x: 0 | 1;
  d: string;
};

type Summary = {
  measured_date: string;
  totals: {
    archives: number;
    models: number;
    datasets: number;
    bytes: number;
    pickle: number;
  };
  tier_counts: {
    DEAD_proxy: number;
    VULNERABLE_proxy: number;
    ENDANGERED: number;
    IMMORTAL_threshold: number;
  };
};

type Manifest = {
  schema: string;
  root: string;
  algorithm: string;
  files: Array<{ path: string; bytes: number; sha256: string }>;
};

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function toPosix(pathValue: string): string {
  return pathValue.split(sep).join("/");
}

function walkFiles(directory: string): string[] {
  let files: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const fullPath = join(directory, entry.name);
    if (entry.isDirectory()) {
      files = files.concat(walkFiles(fullPath));
    } else if (entry.isFile()) {
      files.push(fullPath);
    }
  }
  return files;
}

function siteRelativeFiles(): string[] {
  return walkFiles(SITE_ROOT)
    .map((absolutePath) => toPosix(relative(SITE_ROOT, absolutePath)))
    .sort(compareText);
}

function readText(relativePath: string): string {
  return readFileSync(join(REPO_ROOT, relativePath), "utf8");
}

function readSiteText(relativePath: string): string {
  return readFileSync(join(SITE_ROOT, relativePath), "utf8");
}

function readSiteJson<T>(relativePath: string): T {
  return JSON.parse(readSiteText(relativePath)) as T;
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function shippedSiteFile(relativePath: string): boolean {
  if (relativePath === "scripts" || relativePath.startsWith("scripts/")) {
    return false;
  }
  if (relativePath === "tests" || relativePath.startsWith("tests/")) {
    return false;
  }
  if (relativePath === "package.json") {
    return false;
  }
  if (relativePath === "data/blossom-manifest.json") {
    return false;
  }
  if (relativePath === "nsyte.json") {
    return true;
  }
  if (!relativePath.includes("/")) {
    return /\.(?:html|css|js)$/.test(relativePath);
  }
  if (relativePath.startsWith("assets/")) {
    return true;
  }
  if (
    relativePath === "data/summary.json" ||
    relativePath === "data/lenses.json" ||
    relativePath === "data/lazarus-g3.json"
  ) {
    return true;
  }
  return relativePath.startsWith("data/shards/") && relativePath.endsWith(".json");
}

const BANNED_VERB_PATTERNS: Array<{ label: string; pattern: RegExp }> = [
  { label: "defeats", pattern: /\bdefeats\b/i },
  { label: "circumvents", pattern: /\bcircumvents\b/i },
  { label: "overrides", pattern: /\boverrides\b/i },
  { label: "bypasses", pattern: /\bbypasses\b/i },
  { label: "immune to", pattern: /\bimmune\s+to\b/i },
  { label: "guarantees survival", pattern: /\bguarantees\s+survival\b/i },
  { label: "guarantees permanence", pattern: /\bguarantees\s+permanence\b/i },
  { label: "impossible to delete", pattern: /\bimpossible\s+to\s+delete\b/i },
  { label: "censorship-proof", pattern: /\bcensorship-proof\b/i },
  { label: "uncensors", pattern: /\buncensors\b/i },
  { label: "recommends", pattern: /\brecommends\b/i },
  { label: "ranks", pattern: /\branks\b/i },
  { label: "prioritizes", pattern: /\bprioritizes\b/i },
  { label: "endorses", pattern: /\bendorses\b/i },
  { label: "custodies", pattern: /\bcustodies\b/i },
  { label: "escrows", pattern: /\bescrows\b/i },
  { label: "pools funds", pattern: /\bpools\s+funds\b/i },
];

const PRIVATE_PATTERNS: Array<{ label: string; pattern: RegExp }> = [
  { label: "local-user-home-path", pattern: /\/Users\/|\/home\/|[A-Z]:\\Users\\/ },
  { label: "private-key-material", pattern: /BEGIN [A-Z ]*PRIVATE KEY|\bnsec1[0-9a-z]{20,}\b/ },
];

describe("W7 constitutional and site integrity suite", () => {
  test("voice, Rule 5/D39 banned verbs, CypherFace, and private names are absent", () => {
    const docsAndReadme = [
      "docs/OPERATOR-FIELD-CARD.md",
      "docs/SPONSOR-KIT.md",
      "docs/LAZARUS-RUN.md",
      "docs/CENSUS-TEMPLATE.md",
      "docs/ROADMAP.md",
      "README.md",
    ];
    const siteTextFiles = siteRelativeFiles()
      .filter((relativePath) => !relativePath.startsWith("tests/"))
      .filter((relativePath) => /\.(?:html|css|js|json|ts)$/.test(relativePath));
    const corpus: Array<{ path: string; text: string }> = [
      ...docsAndReadme.map((relativePath) => ({
        path: relativePath,
        text: readText(relativePath),
      })),
      ...siteTextFiles.map((relativePath) => ({
        path: `site/${relativePath}`,
        text: readSiteText(relativePath),
      })),
    ];
    const violations: string[] = [];
    for (const file of corpus) {
      for (const banned of BANNED_VERB_PATTERNS) {
        if (banned.pattern.test(file.text)) {
          violations.push(`${file.path}: ${banned.label}`);
        }
      }
      if (/CypherFace/i.test(file.text)) {
        violations.push(`${file.path}: CypherFace`);
      }
      for (const privatePattern of PRIVATE_PATTERNS) {
        if (privatePattern.pattern.test(file.text)) {
          violations.push(`${file.path}: ${privatePattern.label}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  test("census shards preserve strict btmh/btih order, exact totals, tiers, and summary parity", () => {
    const btmhRows: CompactRecord[] = [];
    for (const shard of "0123456789abcdef") {
      const relativePath = `data/shards/${shard}.json`;
      expect(statSync(join(SITE_ROOT, relativePath)).size).toBeLessThan(40 * 1024);
      const rows = readSiteJson<CompactRecord[]>(relativePath);
      expect(Array.isArray(rows)).toBe(true);
      expect(rows.length).toBeGreaterThan(0);
      for (let index = 0; index < rows.length; index += 1) {
        const row = rows[index];
        expect(row.b.startsWith(`1220${shard}`)).toBe(true);
        expect(row.b.length).toBe(68);
        expect(/^[0-9a-f]+$/.test(row.b)).toBe(true);
        if (index > 0) {
          expect(rows[index - 1].b < row.b).toBe(true);
        }
      }
      btmhRows.push(...rows);
    }
    const v1RelativePath = "data/shards/v1-only.json";
    expect(statSync(join(SITE_ROOT, v1RelativePath)).size).toBeLessThan(20 * 1024);
    const v1Rows = readSiteJson<CompactRecord[]>(v1RelativePath);
    expect(Array.isArray(v1Rows)).toBe(true);
    expect(v1Rows.length).toBe(25);
    for (let index = 0; index < v1Rows.length; index += 1) {
      const row = v1Rows[index];
      expect(row.b).toBe("");
      expect(/^[0-9a-f]{40}$/.test(row.h)).toBe(true);
      if (index > 0) {
        expect(v1Rows[index - 1].h < row.h).toBe(true);
      }
    }
    const allRows = [...btmhRows, ...v1Rows];
    expect(allRows.length).toBe(2320);
    expect(allRows.filter((row) => row.k === "m").length).toBe(2084);
    expect(allRows.filter((row) => row.k === "d").length).toBe(236);
    const totalBytes = allRows.reduce((sum, row) => sum + BigInt(row.s), 0n);
    expect(totalBytes).toBe(195_980_612_072_950n);
    const vulnerable = allRows.filter((row) => row.p === 0 && row.w === 1).length;
    const dead = allRows.filter((row) => row.p === 0 && row.w === 0).length;
    const endangered = allRows.filter((row) => row.p >= 1 && row.p < 6).length;
    const immortal = allRows.filter((row) => row.p >= 6).length;
    const pickle = allRows.filter((row) => row.x === 1).length;
    expect(vulnerable).toBe(1854);
    expect(dead).toBe(20);
    expect(endangered).toBe(380);
    expect(immortal).toBe(66);
    expect(pickle).toBe(513);

    const summary = readSiteJson<Summary>("data/summary.json");
    expect(summary.measured_date).toBe("2026-12-15");
    expect(summary.totals.archives).toBe(allRows.length);
    expect(summary.totals.models).toBe(2084);
    expect(summary.totals.datasets).toBe(236);
    expect(BigInt(summary.totals.bytes)).toBe(totalBytes);
    expect(summary.totals.pickle).toBe(pickle);
    expect(summary.tier_counts.VULNERABLE_proxy).toBe(vulnerable);
    expect(summary.tier_counts.DEAD_proxy).toBe(dead);
    expect(summary.tier_counts.ENDANGERED).toBe(endangered);
    expect(summary.tier_counts.IMMORTAL_threshold).toBe(immortal);
  });

  test("BigInt calculator matches tf-probe payment parity and D47/preflight edges", () => {
    expect(MICRO_USD_PER_USD).toBe(1_000_000n);
    expect(MIN_OUTPUT_MICROUSD).toBe(20_000n);
    expect(BYTES_PER_DECIMAL_TB).toBe(1_000_000_000_000n);
    expect(MONTHS_PER_QUARTER).toBe(3n);
    expect(MAX_PAYEES_PER_TX).toBe(15);
    expect(ARCHIVE_MONTH_CENTS_EXACT).toBe("25.375");
    expect(FULL_CORPUS_MONTHLY_USD).toBe("304.50");
    expect(FULL_CORPUS_ANNUAL_STORAGE_USD).toBe("3,654");
    expect(FULL_CORPUS_ANNUAL_ALLIN_USD).toBe("4,842");

    const rate = 2_000_000n;
    const preflightTwo = preflightPilot(2_000_000_000n, rate);
    expect(preflightTwo.lowestQualifyingMicroUsd).toBe(10_800n);
    expect(preflightTwo.shortfallMicroUsd).toBe(9_200n);
    expect(preflightTwo.clearsFloor).toBe(false);
    expect(preflightTwo.warning).not.toBeNull();
    const preflightFour = preflightPilot(4_000_000_000n, rate);
    expect(preflightFour.lowestQualifyingMicroUsd).toBe(21_600n);
    expect(preflightFour.shortfallMicroUsd).toBe(0n);
    expect(preflightFour.clearsFloor).toBe(true);
    expect(preflightFour.warning).toBeNull();

    expect(quarterlyPayoutMicroUsd(rate, 4_000_000_000n, 89n, 100n)).toBe(0n);
    expect(quarterlyPayoutMicroUsd(rate, 4_000_000_000n, 90n, 100n)).toBe(21_600n);
    expect(quarterlyPayoutMicroUsd(rate, 4_000_000_000n, 0n, 0n)).toBe(0n);

    const below = quarterlyPayoutMicroUsd(rate, 3_333_166_667n, 10n, 10n);
    const at = quarterlyPayoutMicroUsd(rate, 3_333_333_334n, 10n, 10n);
    const above = quarterlyPayoutMicroUsd(rate, 3_333_500_000n, 10n, 10n);
    expect(below).toBe(19_999n);
    expect(at).toBe(20_000n);
    expect(above).toBe(20_001n);
  });

  test("sub-minimum policy never emits dust and never carries an IOU balance", () => {
    const below = 19_999n;
    const roundUp = resolveSubMinimum(below, "RoundUpWithinCap", 20_000n);
    expect(roundUp.emit).toBe(true);
    expect(roundUp.amountMicroUsd).toBe(20_000n);
    expect(roundUp.iouMicroUsd).toBe(0n);

    const capTight = resolveSubMinimum(below, "RoundUpWithinCap", 19_999n);
    expect(capTight.emit).toBe(false);
    expect(capTight.amountMicroUsd).toBe(0n);
    expect(capTight.skipped).toBe(true);
    expect(capTight.warning).toContain("exceeds spend cap");
    expect(capTight.iouMicroUsd).toBe(0n);

    const strict = resolveSubMinimum(below, "SkipStrictCap", 1_000_000n);
    expect(strict.emit).toBe(false);
    expect(strict.amountMicroUsd).toBe(0n);
    expect(strict.skipped).toBe(true);
    expect(strict.warning).toContain("strict-cap policy");
    expect(strict.iouMicroUsd).toBe(0n);

    const atMin = resolveSubMinimum(20_000n, "RoundUpWithinCap", 0n);
    expect(atMin.emit).toBe(true);
    expect(atMin.amountMicroUsd).toBe(20_000n);
    const aboveMin = resolveSubMinimum(20_001n, "SkipStrictCap", 0n);
    expect(aboveMin.emit).toBe(true);
    expect(aboveMin.amountMicroUsd).toBe(20_001n);

    for (const earned of [1n, 10_800n, 19_999n]) {
      for (const policy of ["RoundUpWithinCap", "SkipStrictCap"]) {
        const decision = resolveSubMinimum(earned, policy, 20_000n);
        expect(
          decision.amountMicroUsd === 0n ||
            decision.amountMicroUsd >= MIN_OUTPUT_MICROUSD,
        ).toBe(true);
        expect(decision.iouMicroUsd).toBe(0n);
      }
    }
  });

  test("site JavaScript has no HTML/eval sinks and no external HTTP(S) URLs", () => {
    const siteFiles = siteRelativeFiles();
    const jsFiles = siteFiles.filter((relativePath) => relativePath.endsWith(".js"));
    expect(jsFiles.length).toBeGreaterThan(0);
    const sinkPattern = /\binnerHTML\b|\bouterHTML\b|\beval\s*\(|\bnew\s+Function\s*\(/;
    const sinkViolations = jsFiles.filter((relativePath) =>
      sinkPattern.test(readSiteText(relativePath)),
    );
    expect(sinkViolations).toEqual([]);

    const urlFiles = siteFiles.filter(
      (relativePath) =>
        /^[^/]+\.(?:html|css|js)$/.test(relativePath) ||
        (relativePath.startsWith("data/") && relativePath.endsWith(".json")),
    );
    const urlViolations = urlFiles.filter((relativePath) =>
      /https?:\/\//i.test(readSiteText(relativePath)),
    );
    expect(urlViolations).toEqual([]);
  });

  test("plain-English walkthrough, Start Here nav, and index guide CTAs are present", () => {
    const guide = readSiteText("guide.html");
    expect(guide).toContain('data-page="guide"');
    expect(guide).toContain('id="thirty-seconds"');
    expect(guide).toContain('href="./guide.html" aria-current="page"');
    for (const entity of ["NostrFace", "OpenFace", "PirateFace", "TreasureFace", "Blossom"]) {
      expect(guide).toContain(entity);
    }
    for (const label of [
      "btmh",
      "13-slot quorum",
      "parity",
      "CLAIM",
      "drand",
      "quarterly arrears",
      "Blossom",
      "Lazarus",
      "DEAD",
      "VULNERABLE",
      "ENDANGERED",
      "IMMORTAL",
      "G5",
    ]) {
      expect(guide).toContain(`<dt>${label}</dt>`);
    }
    for (const target of [
      "./index.html",
      "./lenses.html",
      "./sponsor.html",
      "./lazarus.html",
      "./operators.html",
      "./charter.html",
    ]) {
      expect(guide).toContain(`href="${target}"`);
    }
    for (const page of ["index", "lenses", "sponsor", "lazarus", "charter", "operators"]) {
      const html = readSiteText(`${page}.html`);
      const nav = html.match(/<nav class="nav"[\s\S]*?<\/nav>/)?.[0] ?? "";
      const guidePosition = nav.indexOf('href="./guide.html"');
      const boardPosition = nav.indexOf('href="./index.html"');
      expect(guidePosition).toBeGreaterThanOrEqual(0);
      expect(guidePosition).toBeLessThan(boardPosition);
    }
    const index = readSiteText("index.html");
    expect(index).toContain('id="start-box-heading"');
    expect(index).toContain('href="./guide.html"');
    expect(index).toContain('href="./sponsor.html"');
    expect(index).toContain('href="./operators.html"');
    expect(index).toContain("10 puzzle pieces of the archive plus 3 math backup pieces");
    for (const page of ["lenses", "sponsor", "lazarus", "operators", "charter"]) {
      expect(readSiteText(`${page}.html`)).toContain('class="callout tldr"');
    }
  });

  test("HTML links resolve relatively inside site, every file is under 100 KiB, package has zero deps", () => {
    const siteFiles = siteRelativeFiles();
    const oversize = siteFiles.filter(
      (relativePath) => statSync(join(SITE_ROOT, relativePath)).size >= MAX_SITE_FILE_BYTES,
    );
    expect(oversize).toEqual([]);

    const htmlFiles = siteFiles.filter(
      (relativePath) => !relativePath.includes("/") && relativePath.endsWith(".html"),
    );
    const violations: string[] = [];
    for (const relativePath of htmlFiles) {
      const html = readSiteText(relativePath)
        .replace(/<!--[\s\S]*?-->/g, "")
        .replace(/<pre\b[^>]*>[\s\S]*?<\/pre>/gi, "");
      for (const tagMatch of html.matchAll(/<([a-zA-Z][\w:-]*)(\s[^<>]*?)?>/g)) {
        const attributes = tagMatch[2] || "";
        for (const attrMatch of attributes.matchAll(
          /\b(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi,
        )) {
          const value = attrMatch[1] ?? attrMatch[2] ?? "";
          if (value.startsWith("#")) {
            continue;
          }
          if (
            value.startsWith("/") ||
            value.startsWith("//") ||
            /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value)
          ) {
            violations.push(`${relativePath}: non-relative URL ${value}`);
            continue;
          }
          const rawTarget = value.split("#")[0].split("?")[0];
          const targetPath = resolve(dirname(join(SITE_ROOT, relativePath)), rawTarget);
          const targetRelative = toPosix(relative(SITE_ROOT, targetPath));
          if (
            targetRelative.startsWith("..") ||
            !existsSync(targetPath) ||
            !statSync(targetPath).isFile()
          ) {
            violations.push(`${relativePath}: missing or escaping target ${value}`);
          }
        }
      }
    }
    expect(violations).toEqual([]);

    const pkg = readSiteJson<Record<string, unknown>>("package.json");
    expect(pkg.name).toBe("treasureface-site");
    expect(pkg.private).toBe(true);
    expect(pkg.type).toBe("module");
    expect(pkg.dependencies).toBeUndefined();
    expect(pkg.devDependencies).toBeUndefined();
  });

  test("Hard Gate Rule 3 fixtures and offline Blossom manifest are intact with no self-hash", () => {
    const lenses = readSiteJson<{
      illustrative: boolean;
      published: boolean;
      kind: number;
      curator_attribution_notice: string;
      lenses: Array<{
        illustrative: boolean;
        published: boolean;
        author_pubkey: unknown;
        signature: unknown;
      }>;
    }>("data/lenses.json");
    expect(lenses.illustrative).toBe(true);
    expect(lenses.published).toBe(false);
    expect(lenses.kind).toBe(30004);
    expect(lenses.lenses.length).toBeGreaterThan(0);
    expect(lenses.curator_attribution_notice).toContain("no real npub");
    for (const lens of lenses.lenses) {
      expect(lens.illustrative).toBe(true);
      expect(lens.published).toBe(false);
      expect(lens.author_pubkey).toBeNull();
      expect(lens.signature).toBeNull();
    }

    const lazarus = readSiteJson<{
      g4_status: string;
      what_this_does_not_prove: unknown[];
      passing_replay: { synthetic: boolean };
      deliberate_deletion_replay: { synthetic: boolean };
      g4_rescue_drill: {
        synthetic: boolean;
        test_command: string;
        test_file: string;
        summary: string;
        archive_bytes: number;
        cold_vault_bytes: number;
        files: number;
        file_paths: string[];
        pieces: number;
        parity_pieces: number;
        erased: number;
        surviving: number;
        real_blob_hashes: number;
        parity_blob_hashes: number;
        btih: string;
        btmh: string;
        scanner_dead_gate: {
          asn_count: number;
          tier: string;
          wake_allowed: boolean;
          review_latches_blocked: boolean;
          narrow_networks_blocked: boolean;
          blocked_without_staging: boolean;
          summary: string;
        };
        d44_cold_reconstruction: {
          local_store_replicas: number;
          distinct_providers: boolean;
          distinct_asns: boolean;
          paid_placement: boolean;
          m14_prime_cauchy_parity: boolean;
          cold_piece_proofs: boolean;
          byte_identical_btih: boolean;
          byte_identical_btmh: boolean;
          byte_identical_pieces_root: boolean;
          staging_mode: string;
          summary: string;
        };
        m12_wake_sla: {
          included_wakes: number;
          fifth_wake_decline_requorum: boolean;
          requorum_suspends_retainer: boolean;
          no_clawback: boolean;
          continuous_hold_days: number;
          seven_day_hold_restores_idle: boolean;
          excess_funded_wake_exercised: boolean;
          summary: string;
        };
        bud07_paid_retries: {
          offline_mock_http_402: boolean;
          lightning_bolt11_preimage_retry: boolean;
          cashu_nut24_token_retry: boolean;
          flat_sha256_verified: boolean;
          bep52_parity_root_verified: boolean;
          summary: string;
        };
      };
    }>("data/lazarus-g3.json");
    expect(lazarus.g4_status).toBe("G4 PASSED (local fixture drill)");
    expect(Array.isArray(lazarus.what_this_does_not_prove)).toBe(true);
    expect(lazarus.what_this_does_not_prove.length).toBeGreaterThan(0);
    expect(
      lazarus.what_this_does_not_prove.every(
        (item) => typeof item === "string" && item.length > 0,
      ),
    ).toBe(true);
    expect(
      lazarus.what_this_does_not_prove.some(
        (item) =>
          typeof item === "string" &&
          item.includes("D33") &&
          item.includes("D43") &&
          item.includes("G5"),
      ),
    ).toBe(true);
    expect(
      lazarus.what_this_does_not_prove.some(
        (item) =>
          typeof item === "string" &&
          /no live relay/i.test(item) &&
          /Monero spend/i.test(item),
      ),
    ).toBe(true);
    expect(lazarus.passing_replay.synthetic).toBe(true);
    expect(lazarus.deliberate_deletion_replay.synthetic).toBe(true);

    const drill = lazarus.g4_rescue_drill;
    expect(drill.synthetic).toBe(true);
    expect(drill.test_command).toBe(
      "cargo test -p tf-lazarus --test g4_rescue --locked -- --nocapture",
    );
    expect(drill.test_file).toBe("crates/tf-lazarus/tests/g4_rescue.rs");
    expect(drill.summary.length).toBeGreaterThan(0);
    expect(drill.archive_bytes).toBe(286214);
    expect(drill.cold_vault_bytes).toBe(524358);
    expect(drill.files).toBe(3);
    expect(drill.file_paths).toEqual([
      "model/weights.bin",
      "tokenizer.json",
      "README.md",
    ]);
    expect(drill.pieces).toBe(4);
    expect(drill.parity_pieces).toBe(4);
    expect(drill.erased).toBe(2);
    expect(drill.surviving).toBe(2);
    expect(drill.real_blob_hashes).toBe(4);
    expect(drill.parity_blob_hashes).toBe(4);
    expect(drill.btih).toBe("613164a24fc5d10a8eb7814115b3d82a8b4c8e37");
    expect(drill.btmh).toBe(
      "1220bce932127c981e7d1b055e65c9d626bc168b34c85e6bed0e7b74d8feac6195b8",
    );

    const scanner = drill.scanner_dead_gate;
    expect(scanner.asn_count).toBe(3);
    expect(scanner.tier).toBe("DEAD");
    expect(scanner.wake_allowed).toBe(true);
    expect(scanner.review_latches_blocked).toBe(true);
    expect(scanner.narrow_networks_blocked).toBe(true);
    expect(scanner.blocked_without_staging).toBe(true);
    expect(scanner.summary.length).toBeGreaterThan(0);

    const d44 = drill.d44_cold_reconstruction;
    expect(d44.local_store_replicas).toBe(2);
    expect(d44.distinct_providers).toBe(true);
    expect(d44.distinct_asns).toBe(true);
    expect(d44.paid_placement).toBe(true);
    expect(d44.m14_prime_cauchy_parity).toBe(true);
    expect(d44.cold_piece_proofs).toBe(true);
    expect(d44.byte_identical_btih).toBe(true);
    expect(d44.byte_identical_btmh).toBe(true);
    expect(d44.byte_identical_pieces_root).toBe(true);
    expect(d44.staging_mode).toBe("0o700");
    expect(d44.summary.length).toBeGreaterThan(0);

    const m12 = drill.m12_wake_sla;
    expect(m12.included_wakes).toBe(4);
    expect(m12.fifth_wake_decline_requorum).toBe(true);
    expect(m12.requorum_suspends_retainer).toBe(true);
    expect(m12.no_clawback).toBe(true);
    expect(m12.continuous_hold_days).toBe(7);
    expect(m12.seven_day_hold_restores_idle).toBe(true);
    expect(m12.excess_funded_wake_exercised).toBe(true);
    expect(m12.summary.length).toBeGreaterThan(0);

    const bud07 = drill.bud07_paid_retries;
    expect(bud07.offline_mock_http_402).toBe(true);
    expect(bud07.lightning_bolt11_preimage_retry).toBe(true);
    expect(bud07.cashu_nut24_token_retry).toBe(true);
    expect(bud07.flat_sha256_verified).toBe(true);
    expect(bud07.bep52_parity_root_verified).toBe(true);
    expect(bud07.summary.length).toBeGreaterThan(0);

    const nsyte = readSiteJson<{
      schema: string;
      published: boolean;
      pubkey: unknown;
      root: string;
      entry: string;
      manifest: string;
      relays: unknown[];
      blossom_servers: unknown[];
      hard_gate_rule_3_notice: string;
    }>("nsyte.json");
    expect(nsyte.schema).toBe("treasureface.site.nsyte-config.v1");
    expect(nsyte.published).toBe(false);
    expect(nsyte.pubkey).toBeNull();
    expect(nsyte.root).toBe("site");
    expect(nsyte.entry).toBe("index.html");
    expect(nsyte.manifest).toBe("data/blossom-manifest.json");
    expect(nsyte.relays).toEqual([]);
    expect(nsyte.blossom_servers).toEqual([]);
    expect(typeof nsyte.hard_gate_rule_3_notice).toBe("string");
    expect(nsyte.hard_gate_rule_3_notice).toContain("D33");
    expect(nsyte.hard_gate_rule_3_notice).toContain("D43");

    const shippedFiles = siteRelativeFiles()
      .filter(shippedSiteFile)
      .sort(compareText);
    const expectedFiles = shippedFiles.map((relativePath) => {
      const bytes = readFileSync(join(SITE_ROOT, relativePath));
      return {
        path: relativePath,
        bytes: bytes.length,
        sha256: sha256Hex(bytes),
      };
    });
    const manifest = readSiteJson<Manifest>("data/blossom-manifest.json");
    expect(manifest.schema).toBe("treasureface.site.blossom-manifest.v1");
    expect(manifest.root).toBe("site");
    expect(manifest.algorithm).toBe("sha256");
    expect(manifest.files).toEqual(expectedFiles);
    expect(manifest.files.map((entry) => entry.path)).toEqual(shippedFiles);
    expect(manifest.files.some((entry) => entry.path === "data/blossom-manifest.json")).toBe(false);
    expect(
      manifest.files.some(
        (entry) =>
          entry.path.startsWith("scripts/") ||
          entry.path.startsWith("tests/") ||
          entry.path === "package.json",
      ),
    ).toBe(false);
    expect(manifest.files.some((entry) => entry.path === "nsyte.json")).toBe(true);
  });
});
