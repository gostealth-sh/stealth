import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { releaseExports, releaseSideEffects } from "../release-exports.mjs";

// The npm release (stage.mjs) points at the compiled dist/: it must carry every subpath the workspace exports, the light
// ones included, each with its types, and the worker entry as its one module with side effects.

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { exports: Record<string, string>; sideEffects: string[] };

describe("the release's exports", () => {
  const exports = releaseExports(pkg.exports);

  it("are the workspace's, every one", () => {
    expect(Object.keys(exports).sort()).toEqual(Object.keys(pkg.exports).sort());
  });

  it("point at the compiled module and its types, from a source that exists", () => {
    for (const [subpath, source] of Object.entries(pkg.exports)) {
      expect(existsSync(join(root, source)), source).toBe(true);
      const built = source.replace(/^\.\/src\//, "./dist/").replace(/\.ts$/, ".js");
      expect(exports[subpath], subpath).toEqual({ types: built.replace(/\.js$/, ".d.ts"), import: built, default: built });
    }
    expect(exports["."]).toEqual({ types: "./dist/index.d.ts", import: "./dist/index.js", default: "./dist/index.js" });
    expect(exports["./private-address-link"]!.import).toBe("./dist/private-address-link.js");
    expect(exports["./hyperliquid"]!.import).toBe("./dist/hyperliquid/index.js");
  });

  it("have the worker entry as their one module with side effects", () => {
    expect(releaseSideEffects(pkg.sideEffects)).toEqual(["./dist/worker-entry.js"]);
  });
});
