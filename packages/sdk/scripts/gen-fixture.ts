/**
 * Writes the witness for the proof fixture (circuits/crates/transact/Prover.toml) and the facts the contract tests
 * need (contracts/test/fixtures/transact.json). Deterministic: fixed secrets, a fixed test wallet (RFC 6979
 * signatures), a fixed vault address (the EIP-712 domain the wallet signs names it) and a fixed token address.
 * The facts carry the digest the wallet signed, which the vault must compute itself from the transaction.
 *
 * Self-contained on purpose (viem and bb.js only, no SDK modules), so that the circuit fixture does not depend on the
 * SDK's own transaction builder. Hash definitions: circuits/crates/note and docs/bnb/multi-asset.md.
 *
 * Scenario, a token unshield through a direct `transact` (no gas fee):
 * - the tree as the vault builds it: a native (BNB) shield of 1e15 wei (leaf 0, empty leaf 1), then a token shield of 1e21
 *   (leaf 2, empty leaf 3);
 * - main pair in the token: the token note and a dummy in, 6e20 kept in a new note, a zero-value note, 4e20 leaving
 *   to BOB (exit_asset = the token);
 * - fee pair: the native note spent and re-created whole (fee_shares = 0, since a direct transact carries no gas fee);
 * - the pad: a native note of zero shares.
 * Each output carries a ciphertext of NOTE_CIPHERTEXT_LENGTH (306) bytes, the only non-empty length the vault takes:
 * fixed bytes, so the fixture stays deterministic, and none all zero, so a test can swap one for zeros.
 * Run by circuits/scripts/gen-fixture.sh.
 */
import { writeFileSync } from "node:fs";
import { BarretenbergSync } from "@aztec-foundation/bb.js";
import { privateKeyToAccount } from "viem/accounts";
import { encodeAbiParameters, hashTypedData, hexToBytes, keccak256, toHex, zeroAddress, type Address, type Hex } from "viem";

/** Anvil's third account: a public test key, never used for anything real. */
export const FIXTURE_WALLET_KEY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
/** Where the test deploys the vault proxy: the EIP-712 domain the wallet signs names it. */
export const FIXTURE_VAULT: Address = "0x000000000000000000000000000000000000f1c7";
/** Where the test deploys the listed ERC-20. */
export const FIXTURE_ASSET: Address = "0x0000000000000000000000000000000000007e57";
export const FIXTURE_CHAIN_ID = 31337;
const BOB: Address = "0x0000000000000000000000000000000000000B0b";

const FIELD = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
const DOMAIN_NOTE = 1n;
const DOMAIN_NULLIFIER = 2n;
const DOMAIN_ASSET_NOTE = 3n;
const DEPTH = 24;

/** PrivateVault.NOTE_CIPHERTEXT_LENGTH, and the SDK's (src/encryption.ts). */
export const FIXTURE_CIPHERTEXT_LENGTH = 306;
const ciphertext = (byte: number): Hex => toHex(new Uint8Array(FIXTURE_CIPHERTEXT_LENGTH).fill(byte));

const NATIVE_NOTE = 10n ** 15n;
const TOKEN_NOTE = 10n ** 21n;
const EXIT = 4n * 10n ** 20n;

let bb: BarretenbergSync;

const hex32 = (v: bigint) => toHex(v, { size: 32 });

function h(inputs: bigint[]): bigint {
  return BigInt(toHex(bb.poseidon2Hash({ inputs: inputs.map((v) => hexToBytes(hex32(v))) }).hash));
}

const stub = (opk: bigint, rho: bigint, r: bigint) => h([opk, rho, r]);
const commitment = (s: bigint, shares: bigint, asset: bigint) =>
  asset === 0n ? h([DOMAIN_NOTE, s, shares]) : h([DOMAIN_ASSET_NOTE, s, shares, asset]);
const nullifier = (nk: bigint, cm: bigint, index: number) => h([DOMAIN_NULLIFIER, nk, cm, BigInt(index)]);

/** Root and sibling paths of a sparse tree holding `leaves` from index 0 (empty leaf = 0). */
function tree(leaves: bigint[]) {
  // zeros[d]: the root of an empty subtree of height d, for d = 0..DEPTH.
  let zero = 0n;
  const zeros = [zero];
  for (let d = 1; d <= DEPTH; d++) {
    zero = h([zero, zero]);
    zeros.push(zero);
  }
  // levels[d]: the nodes at height d, for d = 0..DEPTH; a missing right sibling is the empty subtree.
  const levels: bigint[][] = [leaves];
  let below = leaves;
  for (let d = 0; d < DEPTH; d++) {
    const above: bigint[] = [];
    for (let i = 0; i < below.length; i += 2) above.push(h([below[i]!, below[i + 1] ?? zeros[d]!]));
    levels.push(above);
    below = above;
  }
  const root = below[0];
  if (root === undefined) throw new Error("tree: no leaves");
  const path = (index: number) => Array.from({ length: DEPTH }, (_, d) => levels[d]![(index >> d) ^ 1] ?? zeros[d]!);
  return { root, path, emptyPath: zeros.slice(0, DEPTH) };
}

/** PrivateVault.ExtData, with its four ciphertexts. Hashed with abi.encode, reduced mod the field. */
const EXT_DATA_ABI = {
  type: "tuple",
  components: [
    { name: "recipient", type: "address" },
    { name: "caller", type: "address" },
    { name: "gasFee", type: "uint256" },
    { name: "maxFeePerGas", type: "uint256" },
    { name: "data", type: "bytes" },
    { name: "ciphertext0", type: "bytes" },
    { name: "ciphertext1", type: "bytes" },
    { name: "ciphertext2", type: "bytes" },
    { name: "ciphertext3", type: "bytes" },
  ],
} as const;

/** keccak256(abi.encode(...values)), every value as uint256: the `transaction` the wallet signs. */
export function signed(values: bigint[]): bigint {
  return BigInt(keccak256(encodeAbiParameters(values.map(() => ({ type: "uint256" })), values)));
}

/** The vault's EIP-712 domain, as the wallet sees it. */
export interface FixtureDomain {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: Address;
}

/** The domain of the fixture vault: PrivateVault "Private", version "1", at FIXTURE_VAULT on FIXTURE_CHAIN_ID. */
export const FIXTURE_DOMAIN: FixtureDomain = { name: "Private", version: "1", chainId: FIXTURE_CHAIN_ID, verifyingContract: FIXTURE_VAULT };

/**
 * The fixed test wallet's EIP-712 signature of Spend(bytes32 transaction), transaction = `signed(values)`, under
 * `domain`, and the digest it is over.
 */
export async function signSpend(values: bigint[], domain: FixtureDomain): Promise<{ digest: bigint; signature: number[] }> {
  const typedData = {
    domain,
    types: { Spend: [{ name: "transaction", type: "bytes32" }] },
    primaryType: "Spend",
    message: { transaction: hex32(signed(values)) },
  } as const;
  // The digest the wallet signs, as PrivateVault._publicInputs computes it: its last two public inputs.
  const digest = BigInt(hashTypedData(typedData));
  const signature = await privateKeyToAccount(FIXTURE_WALLET_KEY).signTypedData(typedData);
  return { digest, signature: Array.from(hexToBytes(signature).slice(0, 64)) };
}

/** How the spend is submitted: its fee pair's `fee_shares` and the ext fields that differ between the two paths. */
export interface FixturePath {
  fee: bigint;
  caller: Address;
  maxFeePerGas: bigint;
  data: Hex;
}

/** A direct `transact`: no gas fee, no gas price, the fee note re-created whole. The transact fixture. */
export const DIRECT_PATH: FixturePath = { fee: 0n, caller: zeroAddress, maxFeePerGas: 0n, data: "0x" };

/** The minimum call gas the ERC-4337 path binds in `ext.data`. */
export const FIXTURE_MIN_CALL_GAS = 200_000n;

/**
 * The same token exit through ERC-4337: the vault is the caller, the fee note pays a gas fee of 5e14 wei (feeAmount ==
 * gasFee, as a token exit's must), at a price of at most 0.1 gwei.
 */
export const ERC4337_PATH: FixturePath = {
  fee: 5n * 10n ** 14n,
  caller: FIXTURE_VAULT,
  maxFeePerGas: 10n ** 8n,
  data: encodeAbiParameters([{ type: "uint256" }], [FIXTURE_MIN_CALL_GAS]),
};

export async function fixture(path: FixturePath = DIRECT_PATH) {
  const FEE = path.fee;
  bb = await BarretenbergSync.initSingleton();
  const wallet = privateKeyToAccount(FIXTURE_WALLET_KEY);
  const pub = hexToBytes(wallet.publicKey);
  const pkX = pub.slice(1, 33);
  const pkY = pub.slice(33, 65);
  const limb = (b: Uint8Array) => BigInt(toHex(b));
  const walletKey = [limb(pkX.slice(0, 16)), limb(pkX.slice(16)), limb(pkY.slice(0, 16)), limb(pkY.slice(16))];
  const ownerKey = (nk: bigint) => h([nk, ...walletKey]);
  const asset = BigInt(FIXTURE_ASSET);

  // Inputs: [token note, dummy (hashed in the main pair's asset), native note].
  const ins = [
    { nk: 0x1234n, rho: 11n, r: 22n, shares: TOKEN_NOTE, index: 2, asset },
    { nk: 0x9999n, rho: 33n, r: 44n, shares: 0n, index: 0, asset },
    { nk: 0x5678n, rho: 13n, r: 24n, shares: NATIVE_NOTE, index: 0, asset: 0n },
  ].map((n) => {
    const s = stub(ownerKey(n.nk), n.rho, n.r);
    return { ...n, stub: s, cm: commitment(s, n.shares, n.asset) };
  });
  const t = tree([ins[2]!.cm, 0n, ins[0]!.cm, 0n]);
  const paths = ins.map((n) => (n.shares === 0n ? t.emptyPath : t.path(n.index)));
  const nullifiers = ins.map((n) => nullifier(n.nk, n.cm, n.index));

  // Outputs: [token change, zero-value token note, native change, pad].
  const outs = [
    { stub: stub(0xabcdn, 55n, 66n), shares: TOKEN_NOTE - EXIT, asset },
    { stub: stub(0xabcdn, 77n, 88n), shares: 0n, asset },
    { stub: stub(0xabcdn, 99n, 111n), shares: NATIVE_NOTE - FEE, asset: 0n },
    { stub: stub(0xabcdn, 121n, 131n), shares: 0n, asset: 0n },
  ];
  const commitments = outs.map((o) => commitment(o.stub, o.shares, o.asset));

  const ext = {
    recipient: BOB,
    caller: path.caller,
    gasFee: FEE,
    // A direct transact carries no gas price either.
    maxFeePerGas: path.maxFeePerGas,
    data: path.data,
    ciphertext0: ciphertext(0x01),
    ciphertext1: ciphertext(0x02),
    ciphertext2: ciphertext(0x03),
    ciphertext3: ciphertext(0x04),
  };
  const extDataHash = BigInt(keccak256(encodeAbiParameters([EXT_DATA_ABI], [ext]))) % FIELD;
  const exitAsset = EXIT === 0n ? 0n : asset;

  // transaction = keccak256(abi.encode(the first 12 public inputs, each as uint256)); the wallet signs EIP-712
  // Spend(bytes32 transaction) under the vault's domain.
  const values = [t.root, ...nullifiers, ...commitments, EXIT, exitAsset, FEE, extDataHash];
  const { digest, signature } = await signSpend(values, FIXTURE_DOMAIN);

  const witness = {
    root: hex32(t.root),
    nullifiers: nullifiers.map(hex32),
    out_commitments: commitments.map(hex32),
    exit_shares: hex32(EXIT),
    exit_asset: hex32(exitAsset),
    fee_shares: hex32(FEE),
    ext_data_hash: hex32(extDataHash),
    digest_hi: hex32(digest >> 128n),
    digest_lo: hex32(digest & ((1n << 128n) - 1n)),
    asset: hex32(asset),
    in_nk: ins.map((n) => hex32(n.nk)),
    in_rho: ins.map((n) => hex32(n.rho)),
    in_r: ins.map((n) => hex32(n.r)),
    in_shares: ins.map((n) => hex32(n.shares)),
    in_index: ins.map((n) => n.index.toString()),
    in_path: paths.map((p) => p.map(hex32)),
    out_stub: outs.map((o) => hex32(o.stub)),
    out_shares: outs.map((o) => hex32(o.shares)),
    pk_x: Array.from(pkX),
    pk_y: Array.from(pkY),
    signature,
  };
  const facts = {
    vault: FIXTURE_VAULT,
    asset: FIXTURE_ASSET,
    chainId: FIXTURE_CHAIN_ID,
    wallet: wallet.address,
    recipient: BOB,
    hypeStub: hex32(ins[2]!.stub),
    hypeAmount: NATIVE_NOTE.toString(),
    tokenStub: hex32(ins[0]!.stub),
    tokenAmount: TOKEN_NOTE.toString(),
    exitAmount: EXIT.toString(),
    feeAmount: FEE.toString(),
    digest: hex32(digest),
    ciphertexts: [ext.ciphertext0, ext.ciphertext1, ext.ciphertext2, ext.ciphertext3],
  };
  return { witness, facts, values, ext };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { witness, facts } = await fixture();
  const toml = Object.entries(witness).map(([k, v]) => `${k} = ${JSON.stringify(v)}`).join("\n");
  writeFileSync(new URL("../../../circuits/crates/transact/Prover.toml", import.meta.url), toml + "\n");
  writeFileSync(new URL("../../../contracts/test/fixtures/transact.json", import.meta.url), JSON.stringify(facts, null, 2) + "\n");
  console.log("fixture witness and facts written");
}
