// The npm release's exports, from the workspace's: each subpath points at its compiled module in dist/ and its type
// declarations, where the workspace points at the TypeScript source (stage.mjs writes them).

/** `./src/x.ts` as it is compiled: `./dist/x.js`. */
const built = (source) => {
  if (!/^\.\/src\/.+\.ts$/.test(source)) throw new Error(`Not a source module: ${source}`);
  return source.replace(/^\.\/src\//, "./dist/").replace(/\.ts$/, ".js");
};

/** Every subpath of `exports` (subpath → ./src/…ts), pointed at dist/ with its types. */
export function releaseExports(exports) {
  return Object.fromEntries(
    Object.entries(exports).map(([subpath, source]) => {
      const js = built(source);
      return [subpath, { types: js.replace(/\.js$/, ".d.ts"), import: js, default: js }];
    }),
  );
}

/** The modules with side effects (./src/…ts), as compiled. */
export function releaseSideEffects(sideEffects) {
  return sideEffects.map(built);
}
