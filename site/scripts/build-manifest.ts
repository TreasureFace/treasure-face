import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";

const SITE_ROOT = resolve(import.meta.dir, "..");
const MANIFEST_REL = "data/blossom-manifest.json";
const MANIFEST_PATH = join(SITE_ROOT, MANIFEST_REL);
const SCHEMA = "treasureface.site.blossom-manifest.v1";

type ManifestEntry = {
  path: string;
  bytes: number;
  sha256: string;
};

type Manifest = {
  schema: string;
  root: string;
  algorithm: string;
  files: ManifestEntry[];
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

function isShippedFile(relativePath: string): boolean {
  if (relativePath === "scripts" || relativePath.startsWith("scripts/")) {
    return false;
  }
  if (relativePath === "tests" || relativePath.startsWith("tests/")) {
    return false;
  }
  if (relativePath === "package.json") {
    return false;
  }
  if (relativePath === MANIFEST_REL) {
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

function buildManifest(): Manifest {
  const shipped = walkFiles(SITE_ROOT)
    .map((absolutePath) => toPosix(relative(SITE_ROOT, absolutePath)))
    .filter(isShippedFile)
    .sort(compareText);
  const files: ManifestEntry[] = shipped.map((relativePath) => {
    const bytes = readFileSync(join(SITE_ROOT, relativePath));
    return {
      path: relativePath,
      bytes: bytes.length,
      sha256: createHash("sha256").update(bytes).digest("hex"),
    };
  });
  return {
    schema: SCHEMA,
    root: "site",
    algorithm: "sha256",
    files,
  };
}

function main(): void {
  const check = process.argv.includes("--check");
  const rendered = `${JSON.stringify(buildManifest(), null, 2)}\n`;
  if (check) {
    if (!existsSync(MANIFEST_PATH)) {
      console.error(`Manifest missing: ${MANIFEST_REL}`);
      process.exit(1);
    }
    const committed = readFileSync(MANIFEST_PATH, "utf8");
    if (committed !== rendered) {
      console.error("Blossom manifest drift detected; run bun site/scripts/build-manifest.ts");
      process.exit(1);
    }
    console.log("Blossom manifest matches shipped site files.");
    return;
  }
  writeFileSync(MANIFEST_PATH, rendered);
  console.log(`Wrote ${MANIFEST_REL}`);
}

main();
