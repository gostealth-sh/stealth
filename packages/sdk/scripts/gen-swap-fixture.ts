/**
 * Writes the witness of a real swap proof and the facts the fork test needs (contracts/test/fixtures/swap-<scenario>.json).
 * Run by circuits/scripts/gen-swap-fixture.sh.
 *
 * The circuit does not change for swaps: only the ExtData differs, the vault as recipient and the order in `data`, so
 * `ext_data_hash` must be built from that ExtData. Everything else is an ordinary spend.
 *
 * For a fresh vault at a fixed address, whose tree is only what the test shields. The domain's chain ID (99901) and the
 * token are those the recorded proofs were made with on 2026-11-07, for a fork test since removed with the Elysium venues;
 * the proofs bind them, so they stay until the fixtures are made again for the next venue. packages/sdk/test/swap.test.ts
 * still checks the SDK's ext data encoding against them.
 *
 * Deterministic and self-contained on purpose (viem and bb.js only, no SDK modules), as gen-fixture.ts, so that the fixture
 * also checks the SDK's own encoding (packages/sdk/test/swap.test.ts) instead of sharing it.
 *
 * Scenarios, on the ERC-4337 path:
 * - buy: a native shield (leaf 0); the main pair spends it, 1 unit of the native asset into the swap plus the gas out of
 *   the same pair; the fee pair is empty, as a native operation's without a spare note. Buys TOKEN.
 * - sell: a TOKEN shield (leaf 0), then a native shield (leaf 2); the main pair spends the token, the fee pair pays the
 *   gas from the native note. Sells TOKEN.
 */
import { writeFileSync } from "node:fs";
import { BarretenbergSync } from "@aztec-foundation/bb.js";
import { privateKeyToAccount } from "viem/accounts";
import { encodeAbiParameters, hashTypedData, hexToBytes, keccak256, toHex, type Address, type Hex } from "viem";

/** Anvil's third account: a public test key, never used for anything real. */
const WALLET_KEY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
/** Where the test deploys the vault proxy: the EIP-712 domain the wallet signs names it. */
const VAULT: Address = "0x000000000000000000000000000000000000f1c8";
const DOMAIN = { name: "stealth", version: "1", chainId: 99901, verifyingContract: VAULT };
/** The token the recorded proofs trade: any listed token would do. */
const TOKEN: Address = "0x0f79931689Af199e7CF868ed1107bBA2C83c68f7";

const FIELD = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
const DOMAIN_NOTE = 1n;
const DOMAIN_NULLIFIER = 2n;
const DOMAIN_ASSET_NOTE = 3n;
const DEPTH = 24;

const ETHER = 10n ** 18n;
const MIN_CALL_GAS = 2_500_000n;
/** 2100-01-01: fixed, so that the proof stays valid at any block. */
const DEADLINE = 4_102_444_800;
const GAS_FEE = ETHER / 50n;
/** The price the proof binds: the fork test's operations pay 1 gwei, which GAS_FEE covers at their gas limits. */
const MAX_FEE_PER_GAS = 10n ** 9n;
/** Real ciphertexts are this long; the fork test measures gas with them. */
const CIPHERTEXT_BYTES = 306;

let bb: BarretenbergSync;

const hex32 = (v: bigint) => toHex(v, { size: 32 });
const blob = (byte: number): Hex => toHex(new Uint8Array(CIPHERTEXT_BYTES).fill(byte));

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

const SWAP_ORDER_ABI = {
  type: "tuple",
  components: [
    { name: "assetOut", type: "address" },
    { name: "minOut", type: "uint256" },
    { name: "deadline", type: "uint48" },
    { name: "stub", type: "uint256" },
    { name: "ciphertext", type: "bytes" },
  ],
} as const;

async function main(scenario: string) {
  if (scenario !== "buy" && scenario !== "sell") throw new Error(`unknown scenario ${scenario}`);
  bb = await BarretenbergSync.initSingleton();
  const wallet = privateKeyToAccount(WALLET_KEY);
  const pub = hexToBytes(wallet.publicKey);
  const pkX = pub.slice(1, 33);
  const pkY = pub.slice(33, 65);
  const limb = (b: Uint8Array) => BigInt(toHex(b));
  const walletKey = [limb(pkX.slice(0, 16)), limb(pkX.slice(16)), limb(pkY.slice(0, 16)), limb(pkY.slice(16))];
  const ownerKey = (nk: bigint) => h([nk, ...walletKey]);

  const buy = scenario === "buy";
  const asset = buy ? 0n : BigInt(TOKEN);
  const NOTE = buy ? 10n * ETHER : 1_000n * ETHER;
  const AMOUNT_IN = buy ? ETHER : 100n * ETHER;
  const FEE_NOTE = buy ? 0n : ETHER;
  // A buy pays its gas out of the main pair, a sale out of the fee pair.
  const EXIT = buy ? AMOUNT_IN + GAS_FEE : AMOUNT_IN;
  const FEE = buy ? 0n : GAS_FEE;

  const mainNote = { nk: 0x1234n, rho: 11n, r: 22n, shares: NOTE, asset };
  const mainStub = stub(ownerKey(mainNote.nk), mainNote.rho, mainNote.r);
  const mainCm = commitment(mainStub, NOTE, asset);
  const mainIndex = 0;

  const feeNote = { nk: 0x5678n, rho: 13n, r: 24n, shares: FEE_NOTE, asset: 0n };
  const feeStub = stub(ownerKey(feeNote.nk), feeNote.rho, feeNote.r);
  const feeCm = commitment(feeStub, FEE_NOTE, 0n);
  const feeIndex = buy ? 0 : 2;

  const t = tree(buy ? [mainCm, 0n] : [mainCm, 0n, feeCm, 0n]);
  const root = t.root;
  const dummy = { nk: 0x9999n, rho: 33n, r: 44n, shares: 0n, index: 0, asset };
  const dummyCm = commitment(stub(ownerKey(dummy.nk), dummy.rho, dummy.r), 0n, asset);
  const ins = [
    { ...mainNote, index: mainIndex, cm: mainCm },
    { ...dummy, cm: dummyCm },
    { ...feeNote, index: feeIndex, cm: feeCm },
  ];
  const paths = ins.map((n) => (n.shares === 0n ? t.emptyPath : t.path(n.index)));
  const nullifiers = ins.map((n) => nullifier(n.nk, n.cm, n.index));

  const outs = [
    { stub: stub(0xabcdn, 55n, 66n), shares: NOTE - EXIT, asset },
    { stub: stub(0xabcdn, 77n, 88n), shares: 0n, asset },
    { stub: stub(0xabcdn, 99n, 111n), shares: FEE_NOTE - FEE, asset: 0n },
    { stub: stub(0xabcdn, 121n, 131n), shares: 0n, asset: 0n },
  ];
  const commitments = outs.map((o) => commitment(o.stub, o.shares, o.asset));

  const returningStub = stub(ownerKey(0x4242n), 201n, 202n);
  const deadline = DEADLINE;
  const assetOut = buy ? TOKEN : ("0x0000000000000000000000000000000000000000" as Address);
  const order = { assetOut, minOut: 1n, deadline, stub: returningStub, ciphertext: blob(0xc4) };
  const data = encodeAbiParameters([{ type: "uint256" }, SWAP_ORDER_ABI], [MIN_CALL_GAS, order]);
  const ext = {
    recipient: VAULT,
    caller: VAULT,
    gasFee: GAS_FEE,
    maxFeePerGas: MAX_FEE_PER_GAS,
    data,
    ciphertext0: blob(0xc0),
    ciphertext1: blob(0xc1),
    ciphertext2: blob(0xc2),
    ciphertext3: blob(0xc3),
  };
  const extDataHash = BigInt(keccak256(encodeAbiParameters([EXT_DATA_ABI], [ext]))) % FIELD;

  // transaction = keccak256(abi.encode(the first 12 public inputs, each as uint256)); the wallet signs EIP-712
  // Spend(bytes32 transaction) under the vault's domain.
  const transaction = BigInt(
    keccak256(
      encodeAbiParameters(
        Array.from({ length: 12 }, () => ({ type: "uint256" })),
        [root, ...nullifiers, ...commitments, EXIT, asset, FEE, extDataHash],
      ),
    ),
  );
  const domain = DOMAIN;
  const typedData = {
    domain,
    types: { Spend: [{ name: "transaction", type: "bytes32" }] },
    primaryType: "Spend",
    message: { transaction: hex32(transaction) },
  } as const;
  // The digest the wallet signs, as PrivateVault._publicInputs computes it: its last two public inputs.
  const digest = BigInt(hashTypedData(typedData));
  const signature = await wallet.signTypedData(typedData);

  const witness = {
    root: hex32(root),
    nullifiers: nullifiers.map(hex32),
    out_commitments: commitments.map(hex32),
    exit_shares: hex32(EXIT),
    exit_asset: hex32(asset),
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
    signature: Array.from(hexToBytes(signature).slice(0, 64)),
  };
  // Numbers as strings for the ones above 2^53; the test reads them with parseUint.
  const facts = {
    vault: VAULT,
    token: TOKEN,
    mainStub: hex32(mainStub),
    mainNote: NOTE.toString(),
    feeStub: hex32(feeStub),
    feeNote: FEE_NOTE.toString(),
    amountIn: AMOUNT_IN.toString(),
    gasFee: GAS_FEE.toString(),
    maxFeePerGas: MAX_FEE_PER_GAS.toString(),
    returningStub: hex32(returningStub),
    assetOut,
    minOut: order.minOut.toString(),
    deadline: deadline.toString(),
    minCallGas: MIN_CALL_GAS.toString(),
    digest: hex32(digest),
    data,
    ciphertext0: ext.ciphertext0,
    ciphertext1: ext.ciphertext1,
    ciphertext2: ext.ciphertext2,
    ciphertext3: ext.ciphertext3,
  };
  const toml = Object.entries(witness).map(([k, v]) => `${k} = ${JSON.stringify(v)}`).join("\n");
  writeFileSync(new URL("../../../circuits/crates/transact/Prover.toml", import.meta.url), toml + "\n");
  writeFileSync(
    new URL(`../../../contracts/test/fixtures/swap-${scenario}.json`, import.meta.url),
    JSON.stringify(facts, null, 2) + "\n",
  );
  console.log(`swap-${scenario}: witness and facts written (root ${hex32(root)})`);
}

await main(process.argv[2] ?? "");
