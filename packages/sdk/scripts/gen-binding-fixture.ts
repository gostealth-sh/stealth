/**
 * Proofs the vault must refuse, for contracts/test/VaultDigestBinding.t.sol. Run by circuits/scripts/gen-binding-fixture.sh.
 *
 * The transact circuit checks the wallet's signature over the digest it is given as its last two public inputs; it does
 * not compute that digest. The vault does, from the transaction it is handed and its own EIP-712 domain. Each proof here
 * is a valid proof of the fixture's token exit (gen-fixture.ts) whose digest inputs are the digest of something else the
 * wallet signed: the same transaction with one public value changed, or the same transaction under another vault's or
 * another chain's domain. bb verifies every one against its own public inputs before it is kept. A vault that took the
 * digest from a caller, or from the proof, would accept them; this vault must refuse each one, on both entry points.
 *
 * Paths: `direct`, the transact fixture's spend through `transact`; `erc4337`, the same token exit through ERC-4337
 * (ERC4337_PATH: the vault as caller, a gas fee out of the fee note). The direct path's honest proof is the transact
 * fixture; the ERC-4337 path's is made here.
 *
 * Usage: gen-binding-fixture.ts witness <direct|erc4337> <honest|kind>   writes circuits/crates/transact/Prover.toml
 *        gen-binding-fixture.ts assemble                                  writes contracts/test/fixtures/binding.json
 *                                                                         from circuits/target/binding
 */
import { readFileSync, writeFileSync } from "node:fs";
import { toHex, type Address } from "viem";
import { DIRECT_PATH, ERC4337_PATH, FIXTURE_DOMAIN, FIXTURE_MIN_CALL_GAS, fixture, signSpend, type FixtureDomain } from "./gen-fixture.js";

/** Each thing the wallet's signature could have been over instead of the submitted transaction. */
export const KINDS = ["root", "nullifier", "commitment", "exitShares", "exitAsset", "feeShares", "extDataHash", "chainId", "vault"] as const;
type Kind = (typeof KINDS)[number];

const PATHS = { direct: DIRECT_PATH, erc4337: ERC4337_PATH } as const;
type PathName = keyof typeof PATHS;

const OTHER_VAULT: Address = "0x000000000000000000000000000000000000bEEF";

/**
 * What the wallet signed instead: the submitted values (root, nf0..nf2, cm0..cm3, exit_shares, exit_asset, fee_shares,
 * ext_data_hash) with one of them changed, or the same values under another domain.
 */
function signedInstead(kind: Kind, values: bigint[]): { values: bigint[]; domain: FixtureDomain } {
  const v = [...values];
  const domain = { ...FIXTURE_DOMAIN };
  switch (kind) {
    case "root":
      v[0] = v[0]! + 1n;
      break;
    case "nullifier":
      v[2] = v[2]! + 1n; // nullifiers[1]
      break;
    case "commitment":
      v[7] = v[7]! + 1n; // out_commitments[3]
      break;
    case "exitShares":
      v[8] = v[8]! + 1n;
      break;
    case "exitAsset":
      v[9] = 0n; // the token exit, signed as a native exit
      break;
    case "feeShares":
      v[10] = v[10]! + 1n;
      break;
    case "extDataHash":
      v[11] = v[11]! + 1n;
      break;
    case "chainId":
      domain.chainId += 1;
      break;
    case "vault":
      domain.verifyingContract = OTHER_VAULT;
      break;
  }
  return { values: v, domain };
}

const hex32 = (v: bigint) => toHex(v, { size: 32 });

async function witness(path: PathName, kind: Kind | "honest") {
  const { witness: w, values } = await fixture(PATHS[path]);
  let out = w;
  if (kind !== "honest") {
    const instead = signedInstead(kind, values);
    const { digest, signature } = await signSpend(instead.values, instead.domain);
    out = { ...w, digest_hi: hex32(digest >> 128n), digest_lo: hex32(digest & ((1n << 128n) - 1n)), signature };
  }
  const toml = Object.entries(out).map(([k, x]) => `${k} = ${JSON.stringify(x)}`).join("\n");
  writeFileSync(new URL("../../../circuits/crates/transact/Prover.toml", import.meta.url), toml + "\n");
  console.log(`binding ${path}/${kind}: witness written`);
}

function read(name: string) {
  const dir = new URL("../../../circuits/target/binding/", import.meta.url);
  const proof = readFileSync(new URL(`${name}.proof`, dir));
  const raw = readFileSync(new URL(`${name}.public_inputs`, dir));
  const publicInputs: string[] = [];
  for (let i = 0; i < raw.length; i += 32) publicInputs.push(toHex(raw.subarray(i, i + 32)));
  // The digest the proof's signature is over: its last two public inputs.
  const digest = toHex((BigInt(publicInputs[12]!) << 128n) | BigInt(publicInputs[13]!), { size: 32 });
  return { proof: toHex(proof), publicInputs, digest };
}

async function assemble() {
  const { ext } = await fixture(ERC4337_PATH);
  const attacks = (path: PathName) => Object.fromEntries(KINDS.map((k) => [k, read(`${path}-${k}`)]));
  const out = {
    kinds: KINDS,
    direct: attacks("direct"),
    erc4337: {
      gasFee: ERC4337_PATH.fee.toString(),
      maxFeePerGas: ERC4337_PATH.maxFeePerGas.toString(),
      minCallGas: FIXTURE_MIN_CALL_GAS.toString(),
      data: ext.data,
      honest: read("erc4337-honest"),
      ...attacks("erc4337"),
    },
  };
  writeFileSync(new URL("../../../contracts/test/fixtures/binding.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
  console.log("binding fixtures written");
}

const [mode, path, kind] = process.argv.slice(2);
if (mode === "witness" && (path === "direct" || path === "erc4337") && (kind === "honest" || KINDS.includes(kind as Kind))) {
  await witness(path, kind as Kind | "honest");
} else if (mode === "assemble") {
  await assemble();
} else {
  throw new Error("usage: gen-binding-fixture.ts witness <direct|erc4337> <honest|kind> | assemble");
}
