import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// The subpaths a page imports without proving anything load no prover: neither bb.js nor noir (with their WASM and the
// circuits), which only a private action or a proof needs, and which the barrel (`@stealth/sdk`) always pulls in. Each
// subpath's static module graph is walked as a bundler walks it (a dynamic import() is a separate chunk, a type-only
// import nothing), and its exports are checked.

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { exports: Record<string, string>; sideEffects?: unknown };

/** The heavy packages: Barretenberg and noir. */
const HEAVY = /^@aztec-foundation\/bb\.js|^@noir-lang\//;

/** Every package the static graph from `file` reaches, by specifier. */
function packagesReached(file: string, seen = new Set<string>(), out = new Set<string>()): Set<string> {
  if (seen.has(file)) return out;
  seen.add(file);
  if (file.endsWith(".json")) return out;
  const text = readFileSync(file, "utf8");
  const statement = /(?:^|\n)\s*(import|export)\s+(type\s+)?([^;]*?)\s*from\s*"([^"]+)"|(?:^|\n)\s*import\s+"([^"]+)"/g;
  for (const m of text.matchAll(statement)) {
    const spec = m[4] ?? m[5]!;
    if (m[2]) continue;
    // `import { type A, type B } from`: erased, as TypeScript and the bundlers do.
    const names = /^\{([\s\S]*)\}$/.exec((m[3] ?? "").trim())?.[1];
    if (names !== undefined && names.split(",").map((n) => n.trim()).filter(Boolean).every((n) => n.startsWith("type "))) continue;
    if (spec.startsWith(".")) packagesReached(resolve(dirname(file), spec.replace(/\.js$/, ".ts")), seen, out);
    else out.add(spec);
  }
  return out;
}

const heavyIn = (subpath: string) => [...packagesReached(join(root, pkg.exports[subpath]!))].filter((p) => HEAVY.test(p));

/** Each light subpath, and the names a page takes from it. */
const LIGHT: Record<string, string[]> = {
  "./link": ["linkUrl", "parseLinkFragment"],
  "./swap": ["swapRefusalText"],
  "./fees": ["grossForNet"],
  "./analytics": ["fetchPoolStats", "parseServedStats"],
  "./stream": ["IndexerStream"],
  "./private-address-link": ["parsePrivateAddress", "privateAddressFingerprint", "privateAddressUrl"],
  "./payment-receipt": ["encodePaymentReceipt", "decodePaymentReceipt"],
  "./abi": ["erc20Abi"],
  "./slippage": ["minOutFor", "HIGH_SLIPPAGE_BPS"],
  "./deposit": ["depositFromJson", "depositStatus"],
  "./hyperliquid": ["perpMarkets", "HlExchange"],
  "./perps": ["boxEnding", "relayFundingQuote"],
  "./reads": ["readRegisteredOpk", "hasRegisteredKey", "readExitTerms"],
};

describe("the SDK's light subpaths", () => {
  it("the walk finds the prover where it is: in the barrel", () => {
    expect(heavyIn(".")).toEqual(expect.arrayContaining(["@aztec-foundation/bb.js"]));
  });

  for (const [subpath, names] of Object.entries(LIGHT)) {
    it(`${subpath} loads neither bb.js nor noir, and exports ${names.join(", ")}`, async () => {
      expect(pkg.exports[subpath], `${subpath} is not exported`).toBeDefined();
      expect(heavyIn(subpath)).toEqual([]);
      const mod = (await import(join(root, pkg.exports[subpath]!))) as Record<string, unknown>;
      for (const name of names) expect(mod[name], `${subpath} exports ${name}`).toBeDefined();
    });
  }

  it("the barrel still exports every name they do, as the same values", async () => {
    const barrel = (await import(join(root, pkg.exports["."]!))) as Record<string, unknown>;
    for (const [subpath, names] of Object.entries(LIGHT)) {
      const mod = (await import(join(root, pkg.exports[subpath]!))) as Record<string, unknown>;
      for (const name of names) expect(barrel[name], `${name} from ${subpath}`).toBe(mod[name]);
    }
  });
});

describe("the package's side effects", () => {
  it("are the worker entry's only: importing it serves requests", () => {
    expect(pkg.sideEffects).toEqual(["./src/worker-entry.ts"]);
  });
});
