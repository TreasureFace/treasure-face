import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  bytesToHex,
  checkM20Clause1,
  checkM20Clause2,
  checkM20Clause3,
  computeNip01EventId,
  decodeBech32Npub,
  decodeNpub,
  scanRule5Docs,
  scanRule5Text,
  validateAttestationEvent,
  validateBlobHashes,
  validateClaimEvent,
  validateD50BlobHashes,
  validateHardGateRule3,
  validateMaintainersManifest,
  validateOperatorPolicyEvent,
  validateOperatorPolicyTemplate,
  validateParityContent,
  validateParitySidecarEvent,
  validateRelayManifest,
  validateSchemaDocuments,
  verifyNpubMatchesPubkey,
  verifyRepository,
} from "../scripts/check-governance.ts";

const REPO_ROOT = resolve(import.meta.dir, "../..");
const NAMESPACE = "treasureface.operator-policy";
const NIP01_KEYS = ["id", "pubkey", "created_at", "kind", "tags", "content", "sig"];

function loadJson(relativePath: string): any {
  return JSON.parse(readFileSync(resolve(REPO_ROOT, relativePath), "utf8"));
}

function readText(relativePath: string): string {
  return readFileSync(resolve(REPO_ROOT, relativePath), "utf8");
}

// BIP-173 encoder used only to build deterministic test strings at runtime.
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values: number[]): number {
  let checksum = 1;
  for (const value of values) {
    const high = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i += 1) {
      if ((high >>> i) & 1) checksum ^= GENERATOR[i];
    }
  }
  return checksum >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const values: number[] = [];
  for (const character of hrp) values.push(character.charCodeAt(0) >> 5);
  values.push(0);
  for (const character of hrp) values.push(character.charCodeAt(0) & 31);
  return values;
}

function convertBits(
  data: number[],
  from: number,
  to: number,
  pad: boolean,
): number[] {
  let accumulator = 0;
  let bits = 0;
  const result: number[] = [];
  const maxValue = (1 << to) - 1;
  for (const value of data) {
    accumulator = (accumulator << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      result.push((accumulator >> bits) & maxValue);
    }
    accumulator &= (1 << bits) - 1;
  }
  if (pad && bits > 0) result.push((accumulator << (to - bits)) & maxValue);
  return result;
}

function encodeGroups(hrp: string, payloadGroups: number[]): string {
  const values = [...hrpExpand(hrp), ...payloadGroups, 0, 0, 0, 0, 0, 0];
  const checksum = polymod(values) ^ 1;
  const checksumGroups: number[] = [];
  for (let index = 0; index < 6; index += 1) {
    checksumGroups.push((checksum >>> (5 * (5 - index))) & 31);
  }
  const data = [...payloadGroups, ...checksumGroups]
    .map((value) => CHARSET[value])
    .join("");
  return `${hrp}1${data}`;
}

function encodeBech32(hrp: string, bytes: number[]): string {
  return encodeGroups(hrp, convertBits(bytes, 8, 5, true));
}

const PUB_BYTES = Array.from({ length: 32 }, (_, index) => index + 1);
const PUB_HEX = bytesToHex(Uint8Array.from(PUB_BYTES));
const PUB_NPUB = encodeBech32("npub", PUB_BYTES);
const OTHER_NPUB = encodeBech32(
  "npub",
  Array.from({ length: 32 }, (_, index) => 255 - index),
);
const BTMH_VALUE = `1220${"a".repeat(64)}`;

function makeEvent(
  kind: number,
  tags: string[][],
  content = "",
  pubkey = PUB_HEX,
  createdAt = 1790000000,
): any {
  const event: any = {
    id: "0".repeat(64),
    pubkey,
    created_at: createdAt,
    kind,
    tags,
    content,
    sig: "e".repeat(128),
  };
  event.id = computeNip01EventId(event);
  return event;
}

function recompute<T extends any>(event: T): T {
  event.id = computeNip01EventId(event);
  return event;
}

function makeMaintainer(overrides: Record<string, unknown> = {}): any {
  return {
    legal_or_public_name: "Example Public Name",
    github_handle: "maintainer-1",
    pubkey_hex: PUB_HEX,
    npub: PUB_NPUB,
    contact: "ops@example.org",
    effective_date: "2026-12-18",
    ...overrides,
  };
}

function currentManifest(): any {
  return loadJson("governance/MAINTAINERS.json");
}

function activeManifest(overrides: Record<string, unknown> = {}): any {
  return {
    ...currentManifest(),
    status: "active",
    publish_ready: true,
    maintainers: [makeMaintainer()],
    d43_nip_pr_url: "https://github.com/nostr-protocol/nips/pull/1234",
    ...overrides,
  };
}

describe("BIP-173 Bech32 npub decoding and binding", () => {
  test("decodes valid npub and matches exact pubkey_hex", () => {
    const decoded = decodeBech32Npub(PUB_NPUB);
    expect(decoded).not.toBeNull();
    expect(bytesToHex(decoded!)).toBe(PUB_HEX);
    expect(decodeNpub(PUB_NPUB)).toEqual(decoded!);
    expect(verifyNpubMatchesPubkey(PUB_NPUB, PUB_HEX)).toBe(true);
  });

  test("rejects tampered checksum, mixed case, nsec, other HRP, and padding bits", () => {
    const last = PUB_NPUB.at(-1)!;
    const replacement = CHARSET[(CHARSET.indexOf(last) + 1) % CHARSET.length];
    const tamperedChecksum = `${PUB_NPUB.slice(0, -1)}${replacement}`;
    expect(decodeBech32Npub(tamperedChecksum)).toBeNull();

    const mixedCase = `${PUB_NPUB.slice(0, 8)}${PUB_NPUB[8].toUpperCase()}${PUB_NPUB.slice(9)}`;
    expect(decodeBech32Npub(mixedCase)).toBeNull();

    const validNsec = encodeBech32("nsec", PUB_BYTES);
    expect(decodeBech32Npub(validNsec)).toBeNull();

    const otherHrp = encodeBech32("note", PUB_BYTES);
    expect(decodeBech32Npub(otherHrp)).toBeNull();

    const groups = convertBits(PUB_BYTES, 8, 5, true);
    expect(groups.length).toBe(52);
    groups[groups.length - 1] |= 1;
    expect(decodeBech32Npub(encodeGroups("npub", groups))).toBeNull();
  });

  test("rejects npub/pubkey mismatch and non-canonical strings", () => {
    expect(verifyNpubMatchesPubkey(PUB_NPUB, "f".repeat(64))).toBe(false);
    expect(verifyNpubMatchesPubkey(OTHER_NPUB, PUB_HEX)).toBe(false);
    expect(verifyNpubMatchesPubkey(PUB_NPUB.toUpperCase(), PUB_HEX)).toBe(false);
    expect(verifyNpubMatchesPubkey(PUB_NPUB, PUB_HEX.toUpperCase())).toBe(false);
  });
});

describe("MAINTAINERS manifest and Hard Gate Rule 3", () => {
  test("accepts the live post-ceremony active publish-ready manifest and validates the named maintainer", () => {
    const manifest = currentManifest();
    expect(manifest).toEqual({
      schema: "treasureface.maintainers.v1",
      status: "active",
      publish_ready: true,
      maintainers: [
        {
          legal_or_public_name: "Evan Eugene Pincham",
          github_handle: "VirtualMachinist",
          pubkey_hex: "a3d3e8af512d13a0d5cc86aa151e0cdd804ffa6153629cebeea6ef5b5a7dde9e",
          npub: "npub150f73t6395f6p4wvs64p28svmkqyl7np2d3fe6lw5mh4kknam60qve3kv2",
          contact: "thevirtualmachinist@protonmail.com",
          effective_date: "2026-12-20",
        },
      ],
      d43_nip_pr_url: "https://github.com/nostr-protocol/nips/pull/2587",
      protocol_fee_bps: 0,
      hard_gate_rule_3: {
        requires_named_maintainer: true,
        requires_d43_nip_pr: true,
      },
    });
    expect(manifest.status).toBe("active");
    expect(manifest.publish_ready).toBe(true);
    expect(manifest.d43_nip_pr_url).toBe("https://github.com/nostr-protocol/nips/pull/2587");
    expect(manifest.maintainers.length).toBeGreaterThanOrEqual(1);
    for (const entry of manifest.maintainers) {
      expect(verifyNpubMatchesPubkey(entry.npub, entry.pubkey_hex)).toBe(true);
      expect(bytesToHex(decodeBech32Npub(entry.npub)!)).toBe(entry.pubkey_hex);
    }
    expect(validateMaintainersManifest(manifest)).toEqual([]);
    expect(
      validateHardGateRule3(manifest, readText("docs/NIP-TREASUREFACE-DRAFT.md")),
    ).toEqual([]);
  });

  test("accepts an explicit fail-closed pending-key-ceremony fixture manifest", () => {
    const pending = {
      schema: "treasureface.maintainers.v1",
      status: "pending-key-ceremony",
      publish_ready: false,
      maintainers: [],
      d43_nip_pr_url: null,
      protocol_fee_bps: 0,
      hard_gate_rule_3: {
        requires_named_maintainer: true,
        requires_d43_nip_pr: true,
      },
    };
    expect(validateMaintainersManifest(pending)).toEqual([]);
    expect(
      validateHardGateRule3(pending, readText("docs/NIP-TREASUREFACE-DRAFT.md")),
    ).toEqual([]);
    expect(validateMaintainersManifest({ ...pending, publish_ready: true }).length).toBeGreaterThan(
      0,
    );
  });

  test("accepts a valid active ready manifest and rejects malformed entries", () => {
    const ready = activeManifest();
    expect(validateMaintainersManifest(ready)).toEqual([]);

    const rejects = (name: string, mutate: (manifest: any) => void) => {
      const manifest = structuredClone(ready);
      mutate(manifest);
      const errors = validateMaintainersManifest(manifest);
      if (errors.length === 0) throw new Error(`expected rejection: ${name}`);
    };

    rejects("uppercase pubkey", (manifest) => {
      manifest.maintainers[0].pubkey_hex = "A".repeat(64);
    });
    rejects("short pubkey", (manifest) => {
      manifest.maintainers[0].pubkey_hex = "a".repeat(63);
    });
    rejects("bad npub pattern", (manifest) => {
      manifest.maintainers[0].npub = "npub1" + "b".repeat(58);
    });
    rejects("npub/pubkey mismatch", (manifest) => {
      manifest.maintainers[0].npub = OTHER_NPUB;
    });
    rejects("missing maintainer field", (manifest) => {
      delete manifest.maintainers[0].contact;
    });
    rejects("extra maintainer field", (manifest) => {
      manifest.maintainers[0].extra = true;
    });
    rejects("empty legal name", (manifest) => {
      manifest.maintainers[0].legal_or_public_name = "";
    });
    rejects("bad github handle", (manifest) => {
      manifest.maintainers[0].github_handle = "bad handle";
    });
    rejects("bad effective date", (manifest) => {
      manifest.maintainers[0].effective_date = "2026/12/18";
    });
    rejects("non-zero protocol_fee_bps", (manifest) => {
      manifest.protocol_fee_bps = 1;
    });
    rejects("false hard gate flag", (manifest) => {
      manifest.hard_gate_rule_3.requires_d43_nip_pr = false;
    });
    rejects("extra root field", (manifest) => {
      manifest.admin_override = true;
    });
    rejects("publish_ready true with empty maintainers", (manifest) => {
      manifest.maintainers = [];
    });
    rejects("publish_ready true with pending status", (manifest) => {
      manifest.status = "pending-key-ceremony";
    });
    rejects("publish_ready true with null URL", (manifest) => {
      manifest.d43_nip_pr_url = null;
    });
    rejects("publish_ready true with non-https URL", (manifest) => {
      manifest.d43_nip_pr_url = "http://example.org/pr/1";
    });
  });

  test("Hard Gate Rule 3 is fail-closed and checks the NIP DRAFT state", () => {
    const draft = readText("docs/NIP-TREASUREFACE-DRAFT.md");
    expect(validateHardGateRule3(currentManifest(), draft)).toEqual([]);
    expect(validateHardGateRule3(activeManifest(), draft)).toEqual([]);

    expect(
      validateHardGateRule3(activeManifest({ maintainers: [] }), draft).length,
    ).toBeGreaterThan(0);
    expect(
      validateHardGateRule3(
        activeManifest({ status: "pending-key-ceremony" }),
        draft,
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateHardGateRule3(activeManifest({ d43_nip_pr_url: null }), draft).length,
    ).toBeGreaterThan(0);
    expect(
      validateHardGateRule3(
        activeManifest({ d43_nip_pr_url: null }),
        "Kinds are registered and live.",
      ).length,
    ).toBeGreaterThan(0);
  });
});

describe("relay manifest and M20 clauses", () => {
  test("live relay manifest satisfies all Clause 3 declarations", () => {
    const relay = loadJson("governance/relay-manifest.json");
    expect(validateRelayManifest(relay)).toEqual([]);
    expect(checkM20Clause3(relay)).toEqual([]);
  });

  test("Clause 3 rejects each forbidden relay capability", () => {
    const base = loadJson("governance/relay-manifest.json");
    const rejects = (name: string, mutate: (relay: any) => void) => {
      const relay = structuredClone(base);
      mutate(relay);
      const errors = checkM20Clause3(relay);
      if (errors.length === 0) throw new Error(`expected rejection: ${name}`);
    };
    rejects("non-empty admin_override_keys", (relay) => {
      relay.admin_override_keys = [PUB_HEX];
    });
    rejects("claim mutation enabled", (relay) => {
      relay.supports_claim_mutation = true;
    });
    rejects("global exclusion list enabled", (relay) => {
      relay.global_exclusion_list = true;
    });
    rejects("ranking enabled", (relay) => {
      relay.ranking_enabled = true;
    });
    rejects("wrong sort order", (relay) => {
      relay.sort_order = "popularity";
    });
    rejects("non-zero protocol_fee_bps", (relay) => {
      relay.protocol_fee_bps = 1;
    });
    rejects("extra supported kind", (relay) => {
      relay.supported_kinds = [...relay.supported_kinds, 1];
    });
  });

  test("Clause 1 rejects maintainer pubkeys that collide with paid CLAIM pubkeys", () => {
    const manifest = activeManifest();
    expect(checkM20Clause1(manifest, [])).toEqual([]);
    expect(checkM20Clause1(manifest, ["f".repeat(64)])).toEqual([]);
    expect(checkM20Clause1(manifest, [PUB_HEX]).length).toBeGreaterThan(0);
    expect(checkM20Clause1({}, [PUB_HEX]).length).toBeGreaterThan(0);
  });

  test("Clause 2 checks PROTOCOL_FEE_BPS == 0 and zero relay_tx calls", () => {
    const payment = readText("crates/tf-probe/src/payment.rs");
    const monero = readText("crates/tf-probe/src/monero.rs");
    expect(checkM20Clause2(payment, monero)).toEqual([]);
    expect(
      checkM20Clause2(
        payment.replace(
          "pub const PROTOCOL_FEE_BPS: u16 = 0;",
          "pub const PROTOCOL_FEE_BPS: u16 = 1;",
        ),
        monero,
      ).length,
    ).toBeGreaterThan(0);
    expect(
      checkM20Clause2(payment, `${monero}\nfn injected() { relay_tx(1); }`).length,
    ).toBeGreaterThan(0);
    expect(checkM20Clause2(payment, `${monero}\n// relay_tx(1);`)).toEqual([]);
    expect(checkM20Clause2(payment, `${monero}\n/* relay_tx(1); */`)).toEqual([]);
  });
});

describe("pinned wire vectors and Draft 2020-12 schemas", () => {
  const parityVector = loadJson("spec/vectors/wire/parity-sidecar-kind-32030.json");
  const claimVector = loadJson("spec/vectors/wire/claim-kind-32031.json");
  const attestationVector = loadJson(
    "spec/vectors/wire/attestation-kind-2032.json",
  );

  test("all five schemas are Draft 2020-12 and live vectors validate", () => {
    expect(validateSchemaDocuments(REPO_ROOT)).toEqual([]);
    expect(validateParitySidecarEvent(parityVector.event)).toEqual([]);
    expect(validateClaimEvent(claimVector.event)).toEqual([]);
    expect(validateAttestationEvent(attestationVector.event)).toEqual([]);
  });

  test("D50 blob_hashes are optional, duplicate-friendly, and malformed values reject", () => {
    expect(validateBlobHashes(["a".repeat(64), "a".repeat(64)])).toEqual([]);
    expect(validateD50BlobHashes(["b".repeat(64)])).toEqual([]);
    expect(validateBlobHashes([]).length).toBeGreaterThan(0);
    expect(validateBlobHashes(["not-hex"]).length).toBeGreaterThan(0);
    expect(validateBlobHashes(["A".repeat(64)]).length).toBeGreaterThan(0);

    const event = structuredClone(parityVector.event);
    const content = JSON.parse(event.content);
    content.blob_hashes = ["a".repeat(64), "a".repeat(64)];
    event.content = JSON.stringify(content);
    recompute(event);
    expect(validateParitySidecarEvent(event)).toEqual([]);

    const malformed = structuredClone(event);
    const malformedContent = JSON.parse(malformed.content);
    malformedContent.blob_hashes = ["bad"];
    malformed.content = JSON.stringify(malformedContent);
    recompute(malformed);
    expect(validateParitySidecarEvent(malformed).length).toBeGreaterThan(0);
  });

  test("tampered 32030 payloads reject", () => {
    const mutateContent = (mutate: (content: any) => void) => {
      const event = structuredClone(parityVector.event);
      const content = JSON.parse(event.content);
      mutate(content);
      event.content = JSON.stringify(content);
      recompute(event);
      return event;
    };
    expect(
      validateParitySidecarEvent(
        mutateContent((content) => {
          content.btmh = `1220${"f".repeat(64)}`;
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateParitySidecarEvent(
        mutateContent((content) => {
          content.parity_matrix.field = "GF(2^16)";
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateParitySidecarEvent(
        mutateContent((content) => {
          content.parity_matrix.cell_bytes_by_L["262144"] = 999;
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateParitySidecarEvent(
        mutateContent((content) => {
          content.parity_piece_layers.piece_length = 12345;
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateParitySidecarEvent(
        mutateContent((content) => {
          content.parity_roots = content.parity_roots.slice(0, 2);
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateParitySidecarEvent(
        mutateContent((content) => {
          content.piece_layout = "wrong layout";
        }),
      ).length,
    ).toBeGreaterThan(0);

    const tagTamper = structuredClone(parityVector.event);
    tagTamper.tags[2][1] = "f".repeat(64);
    recompute(tagTamper);
    expect(validateParitySidecarEvent(tagTamper).length).toBeGreaterThan(0);

    const idTamper = structuredClone(parityVector.event);
    idTamper.created_at += 1;
    expect(validateParitySidecarEvent(idTamper).length).toBeGreaterThan(0);
  });

  test("tampered 32031 payloads reject", () => {
    const mutateTag = (name: string, value: string) => {
      const event = structuredClone(claimVector.event);
      const tag = event.tags.find((entry: string[]) => entry[0] === name);
      tag[1] = value;
      recompute(event);
      return event;
    };
    expect(validateClaimEvent(mutateTag("t", "wrong")).length).toBeGreaterThan(0);
    expect(validateClaimEvent(mutateTag("payout", "mint:abc")).length).toBeGreaterThan(0);
    expect(validateClaimEvent(mutateTag("payout", "monero:")).length).toBeGreaterThan(0);
    expect(validateClaimEvent(mutateTag("rate_accepted", "0")).length).toBeGreaterThan(0);
    expect(validateClaimEvent(mutateTag("rate_accepted", "1.1234567")).length).toBeGreaterThan(0);
    expect(validateClaimEvent(mutateTag("piece_range", "9-0")).length).toBeGreaterThan(0);
    expect(validateClaimEvent(mutateTag("commitment_root", "A".repeat(64))).length).toBeGreaterThan(0);
    expect(validateClaimEvent(mutateTag("d", `${BTMH_VALUE}:0:1`)).length).toBeGreaterThan(0);

    const nonEmptyContent = structuredClone(claimVector.event);
    nonEmptyContent.content = "not-empty";
    recompute(nonEmptyContent);
    expect(validateClaimEvent(nonEmptyContent).length).toBeGreaterThan(0);

    const wrongKind = structuredClone(claimVector.event);
    wrongKind.kind = 32030;
    recompute(wrongKind);
    expect(validateClaimEvent(wrongKind).length).toBeGreaterThan(0);
  });

  test("tampered 2032 payloads reject", () => {
    const mutateContent = (mutate: (content: any) => void) => {
      const event = structuredClone(attestationVector.event);
      const content = JSON.parse(event.content);
      mutate(content);
      event.content = JSON.stringify(content);
      recompute(event);
      return event;
    };
    expect(
      validateAttestationEvent(
        mutateContent((content) => {
          content.challenge_count = 39;
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateAttestationEvent(
        mutateContent((content) => {
          content.challenges.pop();
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateAttestationEvent(
        mutateContent((content) => {
          content.challenges[1].index = 0;
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateAttestationEvent(
        mutateContent((content) => {
          content.challenges[0].kind = "other";
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateAttestationEvent(
        mutateContent((content) => {
          content.challenges[0].response_time_ms = 5001;
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateAttestationEvent(
        mutateContent((content) => {
          content.passed_challenges = 39;
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateAttestationEvent(
        mutateContent((content) => {
          content.challenges[0].passed = false;
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateAttestationEvent(
        mutateContent((content) => {
          content.round_passed = false;
        }),
      ).length,
    ).toBeGreaterThan(0);
    expect(
      validateAttestationEvent(
        mutateContent((content) => {
          content.extra = true;
        }),
      ).length,
    ).toBeGreaterThan(0);

    const tagTamper = structuredClone(attestationVector.event);
    tagTamper.tags[3][1] = "100001";
    recompute(tagTamper);
    expect(validateAttestationEvent(tagTamper).length).toBeGreaterThan(0);
  });
});

describe("operator policy kind:1985 guide, schema, and template", () => {
  test("template is placeholder-only and parses cleanly", () => {
    const template = loadJson("governance/templates/operator-policy-1985.template.json");
    expect(validateOperatorPolicyTemplate(template)).toEqual([]);
    const bad = structuredClone(template);
    bad.content = "non-empty";
    expect(validateOperatorPolicyTemplate(bad).length).toBeGreaterThan(0);
    const badPlaceholder = structuredClone(template);
    badPlaceholder.sig = "real-looking-signature";
    expect(validateOperatorPolicyTemplate(badPlaceholder).length).toBeGreaterThan(0);
  });

  test("accepts store, skip, and review operator-local events", () => {
    for (const decision of ["store", "skip", "review"]) {
      const event = makeEvent(1985, [
        ["L", NAMESPACE],
        ["l", decision, NAMESPACE],
        ["btmh", BTMH_VALUE],
      ]);
      expect(validateOperatorPolicyEvent(event)).toEqual([]);
    }
    const reordered = makeEvent(1985, [
      ["btmh", BTMH_VALUE],
      ["L", NAMESPACE],
      ["l", "skip", NAMESPACE],
    ]);
    expect(validateOperatorPolicyEvent(reordered)).toEqual([]);
  });

  test("rejects wrong kind, scope, labels, targets, extra fields, and non-empty content", () => {
    const base = () =>
      makeEvent(1985, [
        ["L", NAMESPACE],
        ["l", "store", NAMESPACE],
        ["btmh", BTMH_VALUE],
      ]);

    const wrongKind = base();
    wrongKind.kind = 32031;
    recompute(wrongKind);
    expect(validateOperatorPolicyEvent(wrongKind).length).toBeGreaterThan(0);

    const badNamespace = base();
    badNamespace.tags[0][1] = "global.policy";
    recompute(badNamespace);
    expect(validateOperatorPolicyEvent(badNamespace).length).toBeGreaterThan(0);

    const badDecision = base();
    badDecision.tags[1][1] = "global-ban";
    recompute(badDecision);
    expect(validateOperatorPolicyEvent(badDecision).length).toBeGreaterThan(0);

    const badDecisionNamespace = base();
    badDecisionNamespace.tags[1][2] = "global";
    recompute(badDecisionNamespace);
    expect(validateOperatorPolicyEvent(badDecisionNamespace).length).toBeGreaterThan(0);

    const badBtmh = base();
    badBtmh.tags[2][1] = "1221" + "a".repeat(64);
    recompute(badBtmh);
    expect(validateOperatorPolicyEvent(badBtmh).length).toBeGreaterThan(0);

    const extraGlobalTag = makeEvent(1985, [
      ["L", NAMESPACE],
      ["l", "skip", NAMESPACE],
      ["btmh", BTMH_VALUE],
      ["global-ban", "true"],
    ]);
    expect(validateOperatorPolicyEvent(extraGlobalTag).length).toBeGreaterThan(0);

    const extraAdminTag = makeEvent(1985, [
      ["L", NAMESPACE],
      ["l", "skip", NAMESPACE],
      ["btmh", BTMH_VALUE],
      ["admin_override", "true"],
    ]);
    expect(validateOperatorPolicyEvent(extraAdminTag).length).toBeGreaterThan(0);

    const extraRootField = base();
    extraRootField.admin_override = true;
    recompute(extraRootField);
    expect(validateOperatorPolicyEvent(extraRootField).length).toBeGreaterThan(0);

    const nonEmptyContent = makeEvent(
      1985,
      [
        ["L", NAMESPACE],
        ["l", "store", NAMESPACE],
        ["btmh", BTMH_VALUE],
      ],
      JSON.stringify({ global_ban: true }),
    );
    expect(validateOperatorPolicyEvent(nonEmptyContent).length).toBeGreaterThan(0);

    const duplicateTag = makeEvent(1985, [
      ["L", NAMESPACE],
      ["L", NAMESPACE],
      ["btmh", BTMH_VALUE],
    ]);
    expect(validateOperatorPolicyEvent(duplicateTag).length).toBeGreaterThan(0);
  });
});

describe("Rule 5/D39 documentation scan and live repository verification", () => {
  test("scanner catches banned verbs, legacy project name, private paths, and secret keys", () => {
    expect(scanRule5Text("Clean plain technical sentence.")).toEqual([]);
    expect(scanRule5Text(`This ${["de", "feats"].join("")} removal.`).length).toBeGreaterThan(0);
    expect(
      scanRule5Text(`This ${["guarantees", "permanence"].join(" ")}.`).length,
    ).toBeGreaterThan(0);
    expect(scanRule5Text(`It ${["over", "rides"].join("")} policy.`).length).toBeGreaterThan(0);
    expect(scanRule5Text(`${["Cypher", "Face"].join("")} legacy`).length).toBeGreaterThan(0);
    expect(
      scanRule5Text(`${["", "Users", "example"].join("/")}/notes`).length,
    ).toBeGreaterThan(0);
    expect(scanRule5Text(encodeBech32("nsec", PUB_BYTES)).length).toBeGreaterThan(0);
  });

  test("W8 docs and ROADMAP pass Rule 5 scan; full live repository passes", () => {
    expect(scanRule5Docs(REPO_ROOT)).toEqual([]);
    const report = verifyRepository(REPO_ROOT);
    expect(report.failures).toEqual([]);
    expect(report.ok).toBe(true);
    expect(report.checks.length).toBe(10);
    expect(report.checks.every((check) => check.ok)).toBe(true);
  });

  test("schema documents include all five Draft 2020-12 files", () => {
    const schemas = [
      "governance/schemas/parity-sidecar-32030.schema.json",
      "governance/schemas/claim-32031.schema.json",
      "governance/schemas/attestation-2032.schema.json",
      "governance/schemas/maintainers.schema.json",
      "governance/schemas/operator-policy-1985.schema.json",
    ];
    for (const relativePath of schemas) {
      const schema = loadJson(relativePath);
      expect(schema.$schema).toBe("https://json-schema.org/draft/2020-12/schema");
      expect(Array.isArray(schema.required)).toBe(true);
      expect(schema.type).toBe("object");
      expect(schema.additionalProperties).toBe(false);
    }
    expect(validateSchemaDocuments(REPO_ROOT)).toEqual([]);
  });
});
