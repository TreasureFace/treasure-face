import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

type JsonObject = Record<string, unknown>;
type CheckResult = { name: string; ok: boolean; errors: string[] };
export type GovernanceReport = {
  ok: boolean;
  checks: CheckResult[];
  failures: string[];
};

const NIP01_REQUIRED = [
  "id",
  "pubkey",
  "created_at",
  "kind",
  "tags",
  "content",
  "sig",
] as const;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const BTMH = /^1220[0-9a-f]{64}$/;
const UINT_TEXT = /^(?:0|[1-9][0-9]*)$/;
const NPUB_TEXT = /^npub1[ac-hj-np-z02-9]{58}$/;
const DATE_TEXT = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const URL_TEXT = /^https:\/\/\S+$/;
const GITHUB_HANDLE = /^@?[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const RATE_ACCEPTED =
  /^(?!(?:0+(?:\.0+)?)$)(?:0|[1-9][0-9]*)(?:\.[0-9]{1,6})?$/;
const PAYOUT_RAIL = /^(?:monero:\S+|lno1\S+|lightning:lno1\S+)$/;
const DRAFT_STATUS = /\bDRAFT\b/i;
const NOT_REGISTERED = /\bnot\s+yet\s+registered\b/i;

const ADMISSIBLE_LENGTHS = [
  262144, 524288, 1048576, 2097152, 4194304, 8388608, 16777216, 33554432,
  67108864, 134217728, 268435456,
];
const ADMISSIBLE_LENGTH_SET = new Set(ADMISSIBLE_LENGTHS);
const CELL_BYTES_BY_L: Record<string, number> = Object.fromEntries(
  ADMISSIBLE_LENGTHS.map((length) => [String(length), 268435456 / length]),
);

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

const PARITY_REQUIRED = [
  "schema",
  "btmh",
  "parity_matrix",
  "parity_piece_layers",
  "parity_roots",
  "piece_layout",
];
const ATTESTATION_CONTENT_REQUIRED = [
  "archive_btmh",
  "challenge_count",
  "challenges",
  "drand_round",
  "operator_signature",
  "passed_challenges",
  "round",
  "round_passed",
  "schema",
  "seed_sha256_hex",
  "shard_index",
];
const MAINTAINER_REQUIRED = [
  "legal_or_public_name",
  "github_handle",
  "pubkey_hex",
  "npub",
  "contact",
  "effective_date",
];
const MANIFEST_REQUIRED = [
  "schema",
  "status",
  "publish_ready",
  "maintainers",
  "d43_nip_pr_url",
  "protocol_fee_bps",
  "hard_gate_rule_3",
];
const RELAY_REQUIRED = [
  "schema",
  "admin_override_keys",
  "supports_claim_mutation",
  "global_exclusion_list",
  "ranking_enabled",
  "sort_order",
  "protocol_fee_bps",
  "supported_kinds",
];
const SUPPORTED_KINDS = [1985, 2032, 30004, 32030, 32031];
const NAMESPACE = "treasureface.operator-policy";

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
  {
    label: "local-user-home-path",
    pattern: /\/Users\/|\/home\/|[A-Z]:\\Users\\/,
  },
  {
    label: "private-key-material",
    pattern: /BEGIN [A-Z ]*PRIVATE KEY|\bnsec1[0-9a-z]{20,}\b/,
  },
];
const LEGACY_PROJECT_PATTERN = new RegExp(["Cypher", "Face"].join(""), "i");
const W8_DOC_FILES = [
  "docs/NIP-TREASUREFACE-DRAFT.md",
  "docs/MAINTAINERS.md",
  "docs/OPERATOR-POLICY-1985.md",
  "docs/ROADMAP.md",
];
const SCHEMA_FILES = [
  "governance/schemas/parity-sidecar-32030.schema.json",
  "governance/schemas/claim-32031.schema.json",
  "governance/schemas/attestation-2032.schema.json",
  "governance/schemas/maintainers.schema.json",
  "governance/schemas/operator-policy-1985.schema.json",
];

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(
  value: JsonObject,
  required: readonly string[],
  optional: readonly string[] = [],
): string[] {
  const errors: string[] = [];
  const allowed = new Set([...required, ...optional]);
  for (const key of required) {
    if (!(key in value)) errors.push(`missing property "${key}"`);
  }
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) errors.push(`unexpected property "${key}"`);
  }
  return errors;
}

function readJson(path: string): { value?: unknown; errors: string[] } {
  try {
    return { value: JSON.parse(readFileSync(path, "utf8")), errors: [] };
  } catch (error) {
    return { errors: [`cannot read/parse ${path}: ${String(error)}`] };
  }
}

function readText(path: string): { value?: string; errors: string[] } {
  try {
    return { value: readFileSync(path, "utf8"), errors: [] };
  } catch (error) {
    return { errors: [`cannot read ${path}: ${String(error)}`] };
  }
}

function bech32Polymod(values: number[]): number {
  let checksum = 1;
  for (const value of values) {
    const high = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i += 1) {
      if ((high >>> i) & 1) checksum ^= BECH32_GENERATOR[i];
    }
  }
  return checksum >>> 0;
}

function bech32HrpExpand(hrp: string): number[] {
  const values: number[] = [];
  for (let i = 0; i < hrp.length; i += 1) values.push(hrp.charCodeAt(i) >> 5);
  values.push(0);
  for (let i = 0; i < hrp.length; i += 1) values.push(hrp.charCodeAt(i) & 31);
  return values;
}

function convertBits(
  data: number[],
  from: number,
  to: number,
  pad: boolean,
): number[] | null {
  let accumulator = 0;
  let bits = 0;
  const result: number[] = [];
  const maxValue = (1 << to) - 1;
  for (const value of data) {
    if (!Number.isInteger(value) || value < 0 || value >> from !== 0) return null;
    accumulator = (accumulator << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      result.push((accumulator >> bits) & maxValue);
    }
    accumulator &= (1 << bits) - 1;
  }
  if (pad) {
    if (bits > 0) result.push((accumulator << (to - bits)) & maxValue);
  } else if (bits >= from || ((accumulator << (to - bits)) & maxValue) !== 0) {
    return null;
  }
  return result;
}

/**
 * Decodes a BIP-173 Bech32 `npub` with 32-byte payload and zero padding bits.
 * Returns null for mixed case, wrong HRP, invalid Bech32m checksum, or bad padding.
 */
export function decodeBech32Npub(input: string): Uint8Array | null {
  if (typeof input !== "string" || input.length === 0 || input.length > 90) return null;
  const hasLower = /[a-z]/.test(input);
  const hasUpper = /[A-Z]/.test(input);
  if (hasLower && hasUpper) return null;
  const lower = input.toLowerCase();
  const separator = lower.lastIndexOf("1");
  if (separator <= 0 || separator + 1 >= lower.length) return null;
  const hrp = lower.slice(0, separator);
  if (hrp !== "npub") return null;
  const dataPart = lower.slice(separator + 1);
  if (dataPart.length !== 58) return null;
  const values: number[] = [];
  for (const character of dataPart) {
    const value = BECH32_CHARSET.indexOf(character);
    if (value === -1) return null;
    values.push(value);
  }
  if (bech32Polymod([...bech32HrpExpand(hrp), ...values]) !== 1) return null;
  const payload = values.slice(0, -6);
  const bytes = convertBits(payload, 5, 8, false);
  if (bytes === null || bytes.length !== 32) return null;
  return Uint8Array.from(bytes);
}

export function decodeNpub(input: string): Uint8Array | null {
  return decodeBech32Npub(input);
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function verifyNpubMatchesPubkey(npub: string, pubkeyHex: string): boolean {
  if (!NPUB_TEXT.test(npub) || !HEX64.test(pubkeyHex)) return false;
  const decoded = decodeBech32Npub(npub);
  return decoded !== null && bytesToHex(decoded) === pubkeyHex;
}

export function computeNip01EventId(event: {
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
}): string {
  const canonical = JSON.stringify([
    0,
    event.pubkey,
    event.created_at,
    event.kind,
    event.tags,
    event.content,
  ]);
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function validateNip01EventEnvelope(
  value: unknown,
  expectedKind: number,
  verifyCanonicalId = true,
): string[] {
  if (!isObject(value)) return ["event must be an object"];
  const errors = exactKeys(value, NIP01_REQUIRED);
  if (typeof value.id !== "string" || !HEX64.test(value.id)) {
    errors.push("id must be 64 lowercase hex characters");
  }
  if (typeof value.pubkey !== "string" || !HEX64.test(value.pubkey)) {
    errors.push("pubkey must be 64 lowercase hex characters");
  }
  if (!Number.isInteger(value.created_at) || (value.created_at as number) < 0) {
    errors.push("created_at must be a non-negative integer");
  }
  if (!Number.isInteger(value.kind) || value.kind !== expectedKind) {
    errors.push(`kind must equal ${expectedKind}`);
  }
  if (!Array.isArray(value.tags)) {
    errors.push("tags must be an array");
  } else {
    for (let index = 0; index < value.tags.length; index += 1) {
      const tag = value.tags[index];
      if (!Array.isArray(tag) || tag.length === 0 || !tag.every((item) => typeof item === "string")) {
        errors.push(`tags[${index}] must be an array of strings`);
      }
    }
  }
  if (typeof value.content !== "string") errors.push("content must be a string");
  if (typeof value.sig !== "string" || !HEX128.test(value.sig)) {
    errors.push("sig must be 128 lowercase hex characters");
  }
  if (
    verifyCanonicalId &&
    errors.length === 0 &&
    typeof value.id === "string" &&
    typeof value.pubkey === "string" &&
    typeof value.content === "string" &&
    Number.isInteger(value.created_at) &&
    Number.isInteger(value.kind) &&
    Array.isArray(value.tags)
  ) {
    const computed = computeNip01EventId({
      pubkey: value.pubkey,
      created_at: value.created_at as number,
      kind: value.kind as number,
      tags: value.tags as string[][],
      content: value.content,
    });
    if (computed !== value.id) errors.push("id does not match canonical NIP-01 serialization");
  }
  return errors;
}

function collectStrictTwoPartTags(
  tags: unknown,
  expectedNames: readonly string[],
): { values: Map<string, string>; errors: string[] } {
  const errors: string[] = [];
  const values = new Map<string, string>();
  if (!Array.isArray(tags)) {
    return { values, errors: ["tags must be an array"] };
  }
  if (tags.length !== expectedNames.length) {
    errors.push(`tags must contain exactly ${expectedNames.length} entries`);
  }
  for (let index = 0; index < tags.length; index += 1) {
    const tag = tags[index];
    if (
      !Array.isArray(tag) ||
      tag.length !== 2 ||
      typeof tag[0] !== "string" ||
      typeof tag[1] !== "string"
    ) {
      errors.push(`tags[${index}] must be a two-element string array`);
      continue;
    }
    const [name, value] = tag;
    if (!expectedNames.includes(name)) {
      errors.push(`tags[${index}] unknown tag "${name}"`);
    } else if (values.has(name)) {
      errors.push(`tags[${index}] duplicate tag "${name}"`);
    } else {
      values.set(name, value);
    }
  }
  for (const name of expectedNames) {
    if (!values.has(name)) errors.push(`missing required tag "${name}"`);
  }
  return { values, errors };
}

export function validateBlobHashes(value: unknown): string[] {
  if (!Array.isArray(value)) return ["blob_hashes must be an array"];
  if (value.length === 0) return ["blob_hashes must contain at least one digest"];
  const errors: string[] = [];
  for (let index = 0; index < value.length; index += 1) {
    if (typeof value[index] !== "string" || !HEX64.test(value[index] as string)) {
      errors.push(`blob_hashes[${index}] must be 64 lowercase hex characters`);
    }
  }
  return errors;
}

export const validateD50BlobHashes = validateBlobHashes;

export function validateParityContent(value: unknown): string[] {
  if (!isObject(value)) return ["parity content must be an object"];
  const errors = exactKeys(value, PARITY_REQUIRED, ["blob_hashes"]);
  if (value.schema !== "treasureface.parity-sidecar.v1") {
    errors.push("content.schema must equal treasureface.parity-sidecar.v1");
  }
  if (typeof value.btmh !== "string" || !BTMH.test(value.btmh)) {
    errors.push("content.btmh must be canonical BEP-52 btmh");
  }

  if (!isObject(value.parity_matrix)) {
    errors.push("content.parity_matrix must be an object");
  } else {
    const matrix = value.parity_matrix;
    errors.push(
      ...exactKeys(matrix, [
        "field",
        "form",
        "k",
        "m",
        "primitive_polynomial",
        "cell_bytes_by_L",
      ]).map((error) => `parity_matrix: ${error}`),
    );
    if (matrix.field !== "GF(2^8)") errors.push("parity_matrix.field must equal GF(2^8)");
    if (matrix.form !== "block-transposed Cauchy (M14′)") {
      errors.push("parity_matrix.form must equal block-transposed Cauchy (M14′)");
    }
    if (matrix.primitive_polynomial !== "0x11d") {
      errors.push("parity_matrix.primitive_polynomial must equal 0x11d");
    }
    if (!Number.isInteger(matrix.k) || (matrix.k as number) < 1 || (matrix.k as number) > 10) {
      errors.push("parity_matrix.k must be an integer in 1..10");
    }
    if (!Number.isInteger(matrix.m) || (matrix.m as number) < 1 || (matrix.m as number) > 3) {
      errors.push("parity_matrix.m must be an integer in 1..3");
    }
    if (!isObject(matrix.cell_bytes_by_L)) {
      errors.push("parity_matrix.cell_bytes_by_L must be an object");
    } else {
      const keys = Object.keys(matrix.cell_bytes_by_L);
      if (keys.length === 0) errors.push("parity_matrix.cell_bytes_by_L must be non-empty");
      for (const key of keys) {
        if (!(key in CELL_BYTES_BY_L)) {
          errors.push(`parity_matrix.cell_bytes_by_L has non-admissible L "${key}"`);
        } else if (matrix.cell_bytes_by_L[key] !== CELL_BYTES_BY_L[key]) {
          errors.push(`parity_matrix.cell_bytes_by_L["${key}"] must equal ${CELL_BYTES_BY_L[key]}`);
        }
      }
    }
  }

  if (!isObject(value.parity_piece_layers)) {
    errors.push("content.parity_piece_layers must be an object");
  } else {
    const layers = value.parity_piece_layers;
    errors.push(
      ...exactKeys(layers, ["entries", "piece_length"]).map(
        (error) => `parity_piece_layers: ${error}`,
      ),
    );
    if (!Number.isInteger(layers.entries) || (layers.entries as number) < 0) {
      errors.push("parity_piece_layers.entries must be a non-negative integer");
    }
    if (
      !Number.isInteger(layers.piece_length) ||
      !ADMISSIBLE_LENGTH_SET.has(layers.piece_length as number)
    ) {
      errors.push("parity_piece_layers.piece_length must be an admissible L");
    }
  }

  if (!Array.isArray(value.parity_roots)) {
    errors.push("content.parity_roots must be an array");
  } else {
    if (value.parity_roots.length < 1 || value.parity_roots.length > 3) {
      errors.push("content.parity_roots must contain 1..3 roots");
    }
    for (let index = 0; index < value.parity_roots.length; index += 1) {
      if (
        typeof value.parity_roots[index] !== "string" ||
        !HEX64.test(value.parity_roots[index] as string)
      ) {
        errors.push(`parity_roots[${index}] must be 64 lowercase hex characters`);
      }
    }
    if (
      isObject(value.parity_matrix) &&
      Number.isInteger(value.parity_matrix.m) &&
      value.parity_roots.length !== value.parity_matrix.m
    ) {
      errors.push("content.parity_roots length must equal parity_matrix.m");
    }
  }
  if (
    value.piece_layout !==
    "per-file piece-aligned sequence (D45); final partial piece of each file zero-padded to L before RS encode"
  ) {
    errors.push("content.piece_layout does not match the D45 layout string");
  }
  if ("blob_hashes" in value) {
    errors.push(...validateBlobHashes(value.blob_hashes));
  }
  return errors;
}

export function validateParitySidecarEvent(value: unknown): string[] {
  const errors = validateNip01EventEnvelope(value, 32030);
  if (errors.length > 0) return errors;
  const event = value as JsonObject;
  const { values, errors: tagErrors } = collectStrictTwoPartTags(event.tags, [
    "d",
    "archive",
    "witness",
    "t",
  ]);
  errors.push(...tagErrors);
  if (errors.length > 0) return errors;
  const dTag = values.get("d")!;
  const archive = values.get("archive")!;
  const witness = values.get("witness")!;
  if (!/^1220[0-9a-f]{64}:[0-9a-f]{64}$/.test(dTag)) {
    errors.push("d tag must equal <btmh>:<witness_pubkey>");
  }
  if (!BTMH.test(archive)) errors.push("archive tag must be canonical btmh");
  if (!HEX64.test(witness)) errors.push("witness tag must be 64 lowercase hex");
  if (values.get("t") !== "parity-sidecar") errors.push("t tag must equal parity-sidecar");
  if (dTag !== `${archive}:${witness}`) errors.push("d tag must equal <archive>:<witness>");
  if (witness !== event.pubkey) errors.push("witness tag must equal event pubkey");
  let parsedContent: unknown;
  try {
    parsedContent = JSON.parse(event.content as string);
  } catch {
    errors.push("content must be valid JSON text");
    return errors;
  }
  errors.push(...validateParityContent(parsedContent));
  if (isObject(parsedContent) && parsedContent.btmh !== archive) {
    errors.push("content.btmh must equal archive tag");
  }
  return errors;
}

export function validateClaimEvent(value: unknown): string[] {
  const errors = validateNip01EventEnvelope(value, 32031);
  if (errors.length > 0) return errors;
  const event = value as JsonObject;
  const { values, errors: tagErrors } = collectStrictTwoPartTags(event.tags, [
    "d",
    "archive",
    "superblock",
    "shard",
    "piece_range",
    "commitment_root",
    "payout",
    "rate_accepted",
    "funded_through_round",
    "t",
  ]);
  errors.push(...tagErrors);
  if (errors.length > 0) return errors;
  const dTag = values.get("d")!;
  const archive = values.get("archive")!;
  const superblock = values.get("superblock")!;
  const shard = values.get("shard")!;
  const pieceRange = values.get("piece_range")!;
  const commitment = values.get("commitment_root")!;
  const payout = values.get("payout")!;
  const rate = values.get("rate_accepted")!;
  const funded = values.get("funded_through_round")!;
  if (!/^1220[0-9a-f]{64}:(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)$/.test(dTag)) {
    errors.push("d tag must equal <btmh>:<superblock_index>:<shard_index>");
  }
  if (!BTMH.test(archive)) errors.push("archive tag must be canonical btmh");
  if (!UINT_TEXT.test(superblock)) errors.push("superblock tag must be canonical decimal integer");
  if (!UINT_TEXT.test(shard)) errors.push("shard tag must be canonical decimal integer");
  if (dTag !== `${archive}:${superblock}:${shard}`) {
    errors.push("d tag must agree with archive, superblock, and shard tags");
  }
  if (!/^(?:0|[1-9][0-9]*)-(?:0|[1-9][0-9]*)$/.test(pieceRange)) {
    errors.push("piece_range tag must equal <start>-<end>");
  } else {
    const [start, end] = pieceRange.split("-");
    if (BigInt(start) > BigInt(end)) errors.push("piece_range start must be <= end");
  }
  if (!HEX64.test(commitment)) errors.push("commitment_root tag must be 64 lowercase hex");
  if (!PAYOUT_RAIL.test(payout)) {
    errors.push("payout tag must use an M8 rail: monero:, lno1, or lightning:lno1");
  }
  if (!RATE_ACCEPTED.test(rate)) {
    errors.push("rate_accepted tag must be a positive decimal with up to 6 fractional digits");
  }
  if (!UINT_TEXT.test(funded)) errors.push("funded_through_round tag must be canonical decimal integer");
  if (values.get("t") !== "claim") errors.push("t tag must equal claim");
  if (event.content !== "") errors.push("CLAIM content must be the empty string");
  return errors;
}

export function validateAttestationContent(value: unknown): string[] {
  if (!isObject(value)) return ["attestation content must be an object"];
  const errors = exactKeys(value, ATTESTATION_CONTENT_REQUIRED);
  if (value.schema !== "treasureface.attestation-transcript.v1") {
    errors.push("content.schema must equal treasureface.attestation-transcript.v1");
  }
  if (typeof value.archive_btmh !== "string" || !BTMH.test(value.archive_btmh)) {
    errors.push("content.archive_btmh must be canonical btmh");
  }
  if (!Number.isInteger(value.challenge_count) || value.challenge_count !== 40) {
    errors.push("content.challenge_count must equal 40");
  }
  if (!Number.isInteger(value.drand_round) || (value.drand_round as number) < 0) {
    errors.push("content.drand_round must be a non-negative integer");
  }
  if (!Number.isInteger(value.round) || (value.round as number) < 0) {
    errors.push("content.round must be a non-negative integer");
  }
  if (!Number.isInteger(value.shard_index) || (value.shard_index as number) < 0) {
    errors.push("content.shard_index must be a non-negative integer");
  }
  if (
    typeof value.operator_signature !== "string" ||
    !HEX128.test(value.operator_signature)
  ) {
    errors.push("content.operator_signature must be 128 lowercase hex characters");
  }
  if (typeof value.seed_sha256_hex !== "string" || !HEX64.test(value.seed_sha256_hex)) {
    errors.push("content.seed_sha256_hex must be 64 lowercase hex characters");
  }
  let passedCount = 0;
  if (!Array.isArray(value.challenges)) {
    errors.push("content.challenges must be an array");
  } else {
    if (value.challenges.length !== 40) {
      errors.push("content.challenges must contain exactly 40 entries");
    }
    const seenIndices = new Set<number>();
    for (let index = 0; index < value.challenges.length; index += 1) {
      const challenge = value.challenges[index];
      if (!isObject(challenge)) {
        errors.push(`challenges[${index}] must be an object`);
        continue;
      }
      errors.push(
        ...exactKeys(challenge, [
          "block",
          "index",
          "kind",
          "passed",
          "piece",
          "response_time_ms",
        ]).map((error) => `challenges[${index}]: ${error}`),
      );
      if (!Number.isInteger(challenge.block) || (challenge.block as number) < 0) {
        errors.push(`challenges[${index}].block must be a non-negative integer`);
      }
      if (
        !Number.isInteger(challenge.index) ||
        (challenge.index as number) < 0 ||
        (challenge.index as number) > 39
      ) {
        errors.push(`challenges[${index}].index must be an integer in 0..39`);
      } else {
        const challengeIndex = challenge.index as number;
        if (seenIndices.has(challengeIndex)) {
          errors.push(`challenges[${index}].index duplicates ${challengeIndex}`);
        }
        seenIndices.add(challengeIndex);
      }
      if (challenge.kind !== "sweep" && challenge.kind !== "spot") {
        errors.push(`challenges[${index}].kind must be sweep or spot`);
      }
      if (typeof challenge.passed !== "boolean") {
        errors.push(`challenges[${index}].passed must be boolean`);
      } else if (challenge.passed) {
        passedCount += 1;
      }
      if (!Number.isInteger(challenge.piece) || (challenge.piece as number) < 0) {
        errors.push(`challenges[${index}].piece must be a non-negative integer`);
      }
      if (
        !Number.isInteger(challenge.response_time_ms) ||
        (challenge.response_time_ms as number) < 1 ||
        (challenge.response_time_ms as number) > 5000
      ) {
        errors.push(`challenges[${index}].response_time_ms must be an integer in 1..5000`);
      }
    }
    for (let expected = 0; expected < 40; expected += 1) {
      if (!seenIndices.has(expected)) errors.push(`challenges missing index ${expected}`);
    }
  }
  if (
    !Number.isInteger(value.passed_challenges) ||
    (value.passed_challenges as number) < 0 ||
    (value.passed_challenges as number) > 40
  ) {
    errors.push("content.passed_challenges must be an integer in 0..40");
  } else if (Array.isArray(value.challenges) && value.passed_challenges !== passedCount) {
    errors.push("content.passed_challenges must equal the number of passed challenges");
  }
  if (typeof value.round_passed !== "boolean") {
    errors.push("content.round_passed must be boolean");
  } else if (value.round_passed !== (passedCount === 40)) {
    errors.push("content.round_passed must equal (passed_challenges == 40)");
  }
  return errors;
}

export function validateAttestationEvent(value: unknown): string[] {
  const errors = validateNip01EventEnvelope(value, 2032);
  if (errors.length > 0) return errors;
  const event = value as JsonObject;
  const { values, errors: tagErrors } = collectStrictTwoPartTags(event.tags, [
    "d",
    "archive",
    "shard",
    "round",
    "drand_round",
    "t",
  ]);
  errors.push(...tagErrors);
  if (errors.length > 0) return errors;
  const dTag = values.get("d")!;
  const archive = values.get("archive")!;
  const shard = values.get("shard")!;
  const round = values.get("round")!;
  const drandRound = values.get("drand_round")!;
  if (!/^1220[0-9a-f]{64}:(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)$/.test(dTag)) {
    errors.push("d tag must equal <btmh>:<shard_index>:<round>");
  }
  if (!BTMH.test(archive)) errors.push("archive tag must be canonical btmh");
  if (!UINT_TEXT.test(shard)) errors.push("shard tag must be canonical decimal integer");
  if (!UINT_TEXT.test(round)) errors.push("round tag must be canonical decimal integer");
  if (!UINT_TEXT.test(drandRound)) {
    errors.push("drand_round tag must be canonical decimal integer");
  }
  if (values.get("t") !== "attestation") errors.push("t tag must equal attestation");
  if (dTag !== `${archive}:${shard}:${round}`) {
    errors.push("d tag must agree with archive, shard, and round tags");
  }
  let parsedContent: unknown;
  try {
    parsedContent = JSON.parse(event.content as string);
  } catch {
    errors.push("content must be valid JSON text");
    return errors;
  }
  errors.push(...validateAttestationContent(parsedContent));
  if (isObject(parsedContent)) {
    if (parsedContent.archive_btmh !== archive) {
      errors.push("content.archive_btmh must equal archive tag");
    }
    if (String(parsedContent.shard_index) !== shard) {
      errors.push("content.shard_index must equal shard tag");
    }
    if (String(parsedContent.round) !== round) {
      errors.push("content.round must equal round tag");
    }
    if (String(parsedContent.drand_round) !== drandRound) {
      errors.push("content.drand_round must equal drand_round tag");
    }
  }
  return errors;
}

export function validateOperatorPolicyEvent(value: unknown): string[] {
  const errors = validateNip01EventEnvelope(value, 1985);
  if (errors.length > 0) return errors;
  const event = value as JsonObject;
  if (event.content !== "") errors.push("kind:1985 content must be empty");
  if (!Array.isArray(event.tags)) return [...errors, "tags must be an array"];
  if (event.tags.length !== 3) errors.push("kind:1985 tags must contain exactly 3 entries");
  let hasNamespace = false;
  let hasDecision = false;
  let hasTarget = false;
  for (let index = 0; index < event.tags.length; index += 1) {
    const tag = event.tags[index];
    if (!Array.isArray(tag) || !tag.every((item) => typeof item === "string")) {
      errors.push(`tags[${index}] must be an array of strings`);
      continue;
    }
    if (tag.length === 2 && tag[0] === "L") {
      if (tag[1] !== NAMESPACE) errors.push("L tag namespace must equal treasureface.operator-policy");
      hasNamespace = true;
    } else if (tag.length === 3 && tag[0] === "l") {
      if (tag[1] !== "store" && tag[1] !== "skip" && tag[1] !== "review") {
        errors.push("l tag decision must be store, skip, or review");
      }
      if (tag[2] !== NAMESPACE) {
        errors.push("l tag namespace mark must equal treasureface.operator-policy");
      }
      hasDecision = true;
    } else if (tag.length === 2 && tag[0] === "btmh") {
      if (typeof tag[1] !== "string" || !BTMH.test(tag[1])) {
        errors.push("btmh tag must be canonical BEP-52 btmh");
      }
      hasTarget = true;
    } else {
      errors.push(`tags[${index}] is not an allowed operator-policy tag`);
    }
  }
  if (!hasNamespace) errors.push("missing required L namespace tag");
  if (!hasDecision) errors.push("missing required l decision tag");
  if (!hasTarget) errors.push("missing required btmh target tag");
  return errors;
}

export function validateOperatorPolicyTemplate(value: unknown): string[] {
  if (!isObject(value)) return ["operator policy template must be an object"];
  const errors = exactKeys(value, NIP01_REQUIRED);
  const placeholders = ["id", "pubkey", "created_at", "sig"];
  for (const field of placeholders) {
    const item = value[field];
    if (typeof item !== "string" || !item.startsWith("<") || !item.endsWith(">")) {
      errors.push(`template ${field} must be an explicit <placeholder>`);
    }
  }
  if (value.kind !== 1985) errors.push("template kind must equal 1985");
  if (value.content !== "") errors.push("template content must be empty");
  if (!Array.isArray(value.tags) || value.tags.length !== 3) {
    errors.push("template tags must contain exactly 3 entries");
  } else {
    const [namespace, decision, target] = value.tags;
    if (
      !Array.isArray(namespace) ||
      namespace.length !== 2 ||
      namespace[0] !== "L" ||
      namespace[1] !== NAMESPACE ||
      !namespace.every((item) => typeof item === "string")
    ) {
      errors.push("template L tag must be [L, treasureface.operator-policy]");
    }
    if (
      !Array.isArray(decision) ||
      decision.length !== 3 ||
      decision[0] !== "l" ||
      decision[1] !== "<store|skip|review>" ||
      decision[2] !== NAMESPACE ||
      !decision.every((item) => typeof item === "string")
    ) {
      errors.push("template l tag must use explicit <store|skip|review> placeholder and namespace");
    }
    if (
      !Array.isArray(target) ||
      target.length !== 2 ||
      target[0] !== "btmh" ||
      target[1] !== "<1220-plus-64-lowercase-hex-archive-btmh>" ||
      !target.every((item) => typeof item === "string")
    ) {
      errors.push("template btmh tag must use an explicit btmh placeholder");
    }
  }
  return errors;
}

export function validateMaintainersManifest(value: unknown): string[] {
  if (!isObject(value)) return ["MAINTAINERS manifest must be an object"];
  const errors = exactKeys(value, MANIFEST_REQUIRED);
  if (value.schema !== "treasureface.maintainers.v1") {
    errors.push("schema must equal treasureface.maintainers.v1");
  }
  if (value.status !== "pending-key-ceremony" && value.status !== "active") {
    errors.push("status must be pending-key-ceremony or active");
  }
  if (typeof value.publish_ready !== "boolean") errors.push("publish_ready must be boolean");
  if (!Array.isArray(value.maintainers)) {
    errors.push("maintainers must be an array");
  } else {
    for (let index = 0; index < value.maintainers.length; index += 1) {
      const entry = value.maintainers[index];
      if (!isObject(entry)) {
        errors.push(`maintainers[${index}] must be an object`);
        continue;
      }
      errors.push(
        ...exactKeys(entry, MAINTAINER_REQUIRED).map(
          (error) => `maintainers[${index}]: ${error}`,
        ),
      );
      if (
        typeof entry.legal_or_public_name !== "string" ||
        entry.legal_or_public_name.length === 0 ||
        !/\S/.test(entry.legal_or_public_name)
      ) {
        errors.push(`maintainers[${index}].legal_or_public_name must be non-empty`);
      }
      if (
        typeof entry.github_handle !== "string" ||
        !GITHUB_HANDLE.test(entry.github_handle)
      ) {
        errors.push(`maintainers[${index}].github_handle is malformed`);
      }
      if (typeof entry.pubkey_hex !== "string" || !HEX64.test(entry.pubkey_hex)) {
        errors.push(`maintainers[${index}].pubkey_hex must be 64 lowercase hex characters`);
      }
      if (typeof entry.npub !== "string" || !NPUB_TEXT.test(entry.npub)) {
        errors.push(`maintainers[${index}].npub must match the lowercase npub pattern`);
      } else if (typeof entry.pubkey_hex === "string" && HEX64.test(entry.pubkey_hex)) {
        if (!verifyNpubMatchesPubkey(entry.npub, entry.pubkey_hex)) {
          errors.push(`maintainers[${index}].npub must decode to pubkey_hex`);
        }
      }
      if (
        typeof entry.contact !== "string" ||
        entry.contact.length === 0 ||
        !/^\S+$/.test(entry.contact)
      ) {
        errors.push(`maintainers[${index}].contact must be non-empty and whitespace-free`);
      }
      if (typeof entry.effective_date !== "string" || !DATE_TEXT.test(entry.effective_date)) {
        errors.push(`maintainers[${index}].effective_date must be YYYY-MM-DD`);
      }
    }
  }
  if (
    value.d43_nip_pr_url !== null &&
    (typeof value.d43_nip_pr_url !== "string" || !URL_TEXT.test(value.d43_nip_pr_url))
  ) {
    errors.push("d43_nip_pr_url must be null or an https URL");
  }
  if (!Number.isInteger(value.protocol_fee_bps) || value.protocol_fee_bps !== 0) {
    errors.push("protocol_fee_bps must be integer 0");
  }
  if (!isObject(value.hard_gate_rule_3)) {
    errors.push("hard_gate_rule_3 must be an object");
  } else {
    const gate = value.hard_gate_rule_3;
    errors.push(
      ...exactKeys(gate, ["requires_named_maintainer", "requires_d43_nip_pr"]).map(
        (error) => `hard_gate_rule_3: ${error}`,
      ),
    );
    if (gate.requires_named_maintainer !== true) {
      errors.push("hard_gate_rule_3.requires_named_maintainer must be true");
    }
    if (gate.requires_d43_nip_pr !== true) {
      errors.push("hard_gate_rule_3.requires_d43_nip_pr must be true");
    }
  }
  if (value.publish_ready === true) {
    if (value.status !== "active") errors.push("publish_ready true requires status active");
    if (!Array.isArray(value.maintainers) || value.maintainers.length === 0) {
      errors.push("publish_ready true requires at least one maintainer");
    }
    if (typeof value.d43_nip_pr_url !== "string" || !URL_TEXT.test(value.d43_nip_pr_url)) {
      errors.push("publish_ready true requires a non-null https d43_nip_pr_url");
    }
  }
  return errors;
}

export function validateHardGateRule3(
  value: unknown,
  nipDraftText: string,
): string[] {
  if (!isObject(value)) return ["MAINTAINERS manifest must be an object"];
  const errors: string[] = [];
  if (value.publish_ready === true) {
    if (!Array.isArray(value.maintainers) || value.maintainers.length === 0) {
      errors.push("Hard Gate Rule 3: publish_ready true is forbidden with empty maintainers");
    }
    if (value.status !== "active") {
      errors.push("Hard Gate Rule 3: publish_ready true requires status active");
    }
    if (
      typeof value.d43_nip_pr_url !== "string" ||
      value.d43_nip_pr_url.length === 0 ||
      !URL_TEXT.test(value.d43_nip_pr_url)
    ) {
      errors.push("Hard Gate Rule 3: publish_ready true requires a non-null d43_nip_pr_url");
    }
  }
  if (value.d43_nip_pr_url === null) {
    if (!DRAFT_STATUS.test(nipDraftText) || !NOT_REGISTERED.test(nipDraftText)) {
      errors.push(
        "Hard Gate Rule 3: NIP draft must say DRAFT — not yet registered while d43_nip_pr_url is null",
      );
    }
  }
  return errors;
}

export function validateRelayManifest(value: unknown): string[] {
  if (!isObject(value)) return ["relay manifest must be an object"];
  const errors = exactKeys(value, RELAY_REQUIRED);
  if (value.schema !== "treasureface.relay-manifest.v1") {
    errors.push("schema must equal treasureface.relay-manifest.v1");
  }
  if (!Array.isArray(value.admin_override_keys) || value.admin_override_keys.length !== 0) {
    errors.push("admin_override_keys must be an empty array");
  }
  if (value.supports_claim_mutation !== false) errors.push("supports_claim_mutation must be false");
  if (value.global_exclusion_list !== false) errors.push("global_exclusion_list must be false");
  if (value.ranking_enabled !== false) errors.push("ranking_enabled must be false");
  if (value.sort_order !== "btmh-asc") errors.push("sort_order must equal btmh-asc");
  if (!Number.isInteger(value.protocol_fee_bps) || value.protocol_fee_bps !== 0) {
    errors.push("protocol_fee_bps must be integer 0");
  }
  if (
    !Array.isArray(value.supported_kinds) ||
    JSON.stringify(value.supported_kinds) !== JSON.stringify(SUPPORTED_KINDS)
  ) {
    errors.push(`supported_kinds must equal ${JSON.stringify(SUPPORTED_KINDS)}`);
  }
  return errors;
}

export function checkM20Clause1(
  maintainersManifest: unknown,
  paidClaimPubkeys: string[],
): string[] {
  if (!isObject(maintainersManifest) || !Array.isArray(maintainersManifest.maintainers)) {
    return ["M20 Clause 1: maintainers manifest is missing a maintainers array"];
  }
  const maintainerKeys = maintainersManifest.maintainers
    .filter(
      (entry): entry is JsonObject =>
        isObject(entry) && typeof entry.pubkey_hex === "string",
    )
    .map((entry) => entry.pubkey_hex as string);
  const paidKeys = new Set(paidClaimPubkeys);
  const collisions = [...new Set(maintainerKeys.filter((key) => paidKeys.has(key)))];
  if (collisions.length > 0) {
    return [
      `M20 Clause 1 violation: maintainer pubkeys intersect paid CLAIM pubkeys: ${collisions.join(",")}`,
    ];
  }
  return [];
}

function stripRustCommentsAndStrings(source: string): string {
  let output = "";
  let index = 0;
  let blockDepth = 0;
  let inLineComment = false;
  let inString = false;
  while (index < source.length) {
    const character = source[index];
    const next = source[index + 1];
    if (blockDepth > 0) {
      if (character === "/" && next === "*") {
        blockDepth += 1;
        index += 2;
      } else if (character === "*" && next === "/") {
        blockDepth -= 1;
        index += 2;
      } else {
        index += 1;
      }
      continue;
    }
    if (inLineComment) {
      if (character === "\n") {
        inLineComment = false;
        output += "\n";
      }
      index += 1;
      continue;
    }
    if (inString) {
      if (character === "\\") {
        index += 2;
        continue;
      }
      if (character === '"') inString = false;
      index += 1;
      continue;
    }
    if (character === "/" && next === "/") {
      inLineComment = true;
      index += 2;
      continue;
    }
    if (character === "/" && next === "*") {
      blockDepth = 1;
      index += 2;
      continue;
    }
    if (character === '"') {
      inString = true;
      output += " ";
      index += 1;
      continue;
    }
    output += character;
    index += 1;
  }
  return output;
}

export function checkM20Clause2(paymentSource: string, moneroSource: string): string[] {
  const errors: string[] = [];
  const paymentCode = stripRustCommentsAndStrings(paymentSource);
  if (!/pub\s+const\s+PROTOCOL_FEE_BPS\s*:\s*u16\s*=\s*0\s*;/.test(paymentCode)) {
    errors.push(
      "M20 Clause 2 violation: payment.rs must declare pub const PROTOCOL_FEE_BPS: u16 = 0;",
    );
  }
  const moneroCode = stripRustCommentsAndStrings(moneroSource);
  if (/\brelay_tx\b/.test(moneroCode)) {
    errors.push("M20 Clause 2 violation: monero.rs must contain zero relay_tx calls");
  }
  return errors;
}

export function checkM20Clause3(relayManifest: unknown): string[] {
  return validateRelayManifest(relayManifest);
}

export function scanRule5Text(text: string, file = "<text>"): string[] {
  const errors: string[] = [];
  for (const banned of BANNED_VERB_PATTERNS) {
    if (banned.pattern.test(text)) {
      errors.push(`${file}: banned verb "${banned.label}"`);
    }
  }
  if (LEGACY_PROJECT_PATTERN.test(text)) {
    errors.push(`${file}: legacy project name`);
  }
  for (const privatePattern of PRIVATE_PATTERNS) {
    if (privatePattern.pattern.test(text)) {
      errors.push(`${file}: ${privatePattern.label}`);
    }
  }
  return errors;
}

export function scanRule5Docs(rootDir: string): string[] {
  const errors: string[] = [];
  for (const relativePath of W8_DOC_FILES) {
    const text = readText(join(rootDir, relativePath));
    if (text.errors.length > 0) {
      errors.push(...text.errors);
    } else if (text.value !== undefined) {
      errors.push(...scanRule5Text(text.value, relativePath));
    }
  }
  return errors;
}

function validateEventSchema(
  path: string,
  schema: unknown,
  expectedKind: number,
): string[] {
  if (!isObject(schema)) return [`${path}: schema must be an object`];
  const errors: string[] = [];
  if (schema.$schema !== "https://json-schema.org/draft/2020-12/schema") {
    errors.push(`${path}: $schema must be Draft 2020-12`);
  }
  if (schema.type !== "object" || schema.additionalProperties !== false) {
    errors.push(`${path}: root must be strict object schema`);
  }
  if (!Array.isArray(schema.required) || !NIP01_REQUIRED.every((key) => (schema.required as unknown[]).includes(key))) {
    errors.push(`${path}: root must require the canonical NIP-01 envelope fields`);
  }
  if (!isObject(schema.properties) || !isObject(schema.properties.kind) || schema.properties.kind.const !== expectedKind) {
    errors.push(`${path}: properties.kind.const must equal ${expectedKind}`);
  }
  return errors;
}

export function validateSchemaDocuments(rootDir: string): string[] {
  const errors: string[] = [];
  for (const relativePath of SCHEMA_FILES) {
    if (!existsSync(join(rootDir, relativePath))) {
      errors.push(`missing schema file ${relativePath}`);
      continue;
    }
    const parsed = readJson(join(rootDir, relativePath));
    if (parsed.errors.length > 0) {
      errors.push(...parsed.errors);
      continue;
    }
    const schema = parsed.value;
    if (!isObject(schema)) {
      errors.push(`${relativePath}: schema must be an object`);
      continue;
    }
    if (schema.$schema !== "https://json-schema.org/draft/2020-12/schema") {
      errors.push(`${relativePath}: $schema must be Draft 2020-12`);
    }
    if (schema.type !== "object" || schema.additionalProperties !== false) {
      errors.push(`${relativePath}: root must be a strict object schema`);
    }
    if (relativePath.endsWith("parity-sidecar-32030.schema.json")) {
      errors.push(...validateEventSchema(relativePath, schema, 32030));
      const defs = schema.$defs;
      if (
        !isObject(defs) ||
        !isObject(defs.content) ||
        !isObject(defs.content.properties) ||
        !("blob_hashes" in defs.content.properties) ||
        (Array.isArray(defs.content.required) && defs.content.required.includes("blob_hashes"))
      ) {
        errors.push(`${relativePath}: $defs.content must define optional D50 blob_hashes`);
      }
    } else if (relativePath.endsWith("claim-32031.schema.json")) {
      errors.push(...validateEventSchema(relativePath, schema, 32031));
      if (!isObject(schema.properties) || !isObject(schema.properties.content) || schema.properties.content.const !== "") {
        errors.push(`${relativePath}: content must be const empty string`);
      }
    } else if (relativePath.endsWith("attestation-2032.schema.json")) {
      errors.push(...validateEventSchema(relativePath, schema, 2032));
      const defs = schema.$defs;
      if (!isObject(defs) || !isObject(defs.challenge) || !isObject(defs.content)) {
        errors.push(`${relativePath}: $defs.challenge and $defs.content are required`);
      }
    } else if (relativePath.endsWith("maintainers.schema.json")) {
      const properties = schema.properties;
      if (!isObject(properties) || !isObject(properties.schema) || properties.schema.const !== "treasureface.maintainers.v1") {
        errors.push(`${relativePath}: schema.const must equal treasureface.maintainers.v1`);
      }
      if (!isObject(properties) || !isObject(properties.protocol_fee_bps) || properties.protocol_fee_bps.const !== 0) {
        errors.push(`${relativePath}: protocol_fee_bps.const must equal 0`);
      }
      const allOf = schema.allOf;
      const rule = Array.isArray(allOf)
        ? allOf.find(
            (entry) =>
              isObject(entry) &&
              isObject(entry.if) &&
              isObject(entry.if.properties) &&
              isObject(entry.if.properties.publish_ready) &&
              entry.if.properties.publish_ready.const === true,
          )
        : undefined;
      if (!isObject(rule) || !isObject(rule.then) || !isObject(rule.then.properties)) {
        errors.push(`${relativePath}: if/then publish_ready fail-closed rule is required`);
      } else {
        const thenProperties = rule.then.properties;
        if (
          !isObject(thenProperties.status) ||
          thenProperties.status.const !== "active" ||
          !isObject(thenProperties.maintainers) ||
          thenProperties.maintainers.minItems !== 1
        ) {
          errors.push(`${relativePath}: then rule must require active status and maintainers minItems 1`);
        }
      }
    } else if (relativePath.endsWith("operator-policy-1985.schema.json")) {
      errors.push(...validateEventSchema(relativePath, schema, 1985));
      const properties = schema.properties;
      if (
        !isObject(properties) ||
        !isObject(properties.content) ||
        properties.content.const !== "" ||
        !isObject(properties.tags) ||
        properties.tags.minItems !== 3 ||
        properties.tags.maxItems !== 3
      ) {
        errors.push(`${relativePath}: operator policy schema must enforce empty content and three tags`);
      }
    }
  }
  return errors;
}

function runCheck(name: string, callback: () => string[]): CheckResult {
  let errors: string[];
  try {
    errors = callback();
  } catch (error) {
    errors = [`unexpected error: ${String(error)}`];
  }
  return { name, ok: errors.length === 0, errors };
}

export function verifyRepository(
  rootDir = resolve(import.meta.dir, "../.."),
  paidClaimPubkeys: string[] = [],
): GovernanceReport {
  const checks: CheckResult[] = [];

  checks.push(runCheck("Draft 2020-12 schemas", () => validateSchemaDocuments(rootDir)));

  checks.push(
    runCheck("pinned wire vectors", () => {
      const errors: string[] = [];
      const cases: Array<[string, (value: unknown) => string[]]> = [
        ["spec/vectors/wire/parity-sidecar-kind-32030.json", validateParitySidecarEvent],
        ["spec/vectors/wire/claim-kind-32031.json", validateClaimEvent],
        ["spec/vectors/wire/attestation-kind-2032.json", validateAttestationEvent],
      ];
      for (const [relativePath, validator] of cases) {
        const parsed = readJson(join(rootDir, relativePath));
        if (parsed.errors.length > 0) {
          errors.push(...parsed.errors);
          continue;
        }
        if (!isObject(parsed.value) || !("event" in parsed.value)) {
          errors.push(`${relativePath}: missing event property`);
          continue;
        }
        const eventErrors = validator(parsed.value.event);
        errors.push(...eventErrors.map((error) => `${relativePath}: ${error}`));
      }
      return errors;
    }),
  );

  let maintainersManifest: unknown;
  checks.push(
    runCheck("MAINTAINERS manifest", () => {
      const parsed = readJson(join(rootDir, "governance/MAINTAINERS.json"));
      maintainersManifest = parsed.value;
      if (parsed.errors.length > 0) return parsed.errors;
      return validateMaintainersManifest(parsed.value);
    }),
  );

  checks.push(
    runCheck("relay manifest", () => {
      const parsed = readJson(join(rootDir, "governance/relay-manifest.json"));
      if (parsed.errors.length > 0) return parsed.errors;
      return validateRelayManifest(parsed.value);
    }),
  );

  checks.push(
    runCheck("operator policy template", () => {
      const parsed = readJson(
        join(rootDir, "governance/templates/operator-policy-1985.template.json"),
      );
      if (parsed.errors.length > 0) return parsed.errors;
      return validateOperatorPolicyTemplate(parsed.value);
    }),
  );

  checks.push(
    runCheck("M20 Clause 1 disjointness", () =>
      checkM20Clause1(maintainersManifest, paidClaimPubkeys),
    ),
  );

  checks.push(
    runCheck("M20 Clause 2 zero fee / no relay_tx", () => {
      const errors: string[] = [];
      const payment = readText(join(rootDir, "crates/tf-probe/src/payment.rs"));
      const monero = readText(join(rootDir, "crates/tf-probe/src/monero.rs"));
      errors.push(...payment.errors, ...monero.errors);
      if (payment.value !== undefined && monero.value !== undefined) {
        errors.push(...checkM20Clause2(payment.value, monero.value));
      }
      return errors;
    }),
  );

  checks.push(
    runCheck("M20 Clause 3 relay capabilities", () => {
      const parsed = readJson(join(rootDir, "governance/relay-manifest.json"));
      if (parsed.errors.length > 0) return parsed.errors;
      return checkM20Clause3(parsed.value);
    }),
  );

  checks.push(
    runCheck("Hard Gate Rule 3", () => {
      const draft = readText(join(rootDir, "docs/NIP-TREASUREFACE-DRAFT.md"));
      if (draft.errors.length > 0) return draft.errors;
      return validateHardGateRule3(maintainersManifest, draft.value ?? "");
    }),
  );

  checks.push(runCheck("Rule 5 / D39 documentation scan", () => scanRule5Docs(rootDir)));

  const failures = checks.flatMap((check) =>
    check.errors.map((error) => `${check.name}: ${error}`),
  );
  return { ok: failures.length === 0, checks, failures };
}

if (import.meta.main) {
  const report = verifyRepository();
  if (report.ok) {
    console.log(`GOVERNANCE CHECK PASS (${report.checks.length}/${report.checks.length} checks)`);
    for (const check of report.checks) console.log(`  OK ${check.name}`);
    process.exit(0);
  }
  console.error(`GOVERNANCE CHECK FAIL (${report.failures.length} failures)`);
  for (const failure of report.failures) console.error(`  FAIL ${failure}`);
  process.exit(1);
}
