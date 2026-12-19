import { bytesToHex, encodeAbiParameters, hashDomain, hashTypedData, keccak256, recoverPublicKey, toHex, zeroAddress, type Address, type Hex } from "viem";
import { FIELD, randomField, toHex32 } from "./field.js";
import { assetAddress, NATIVE_ASSET } from "./asset.js";
import { noteCommitment, noteNullifier, noteStub, ownerKey } from "./hash.js";
import { canonicalSignature, withV27 } from "./signature.js";
import { walletKeyFromPublicKey, type WalletKey } from "./wallet-key.js";
import { dummyCiphertext, isNoteCiphertextLength, NOTE_CIPHERTEXT_LENGTH } from "./encryption.js";
import { dummySecrets } from "./provenance.js";
import type { TreeView } from "./merkle.js";
import { commitmentOf, nullifierOf, stubOf, type Note, type OwnedNote } from "./note.js";

/** Mirrors PrivateVault.ExtData. Field order matters: it is hashed with abi.encode. */
export interface ExtData {
  recipient: Address;
  caller: Address;
  gasFee: bigint;
  /**
   * The most the operation's maxFeePerGas may be: the vault refuses a higher one (`GasPriceTooHigh`), so that no
   * submitter can raise the price until the EntryPoint pays it the whole gas fee. ERC-4337 only; zero for `transact`.
   */
  maxFeePerGas: bigint;
  data: Hex;
  ciphertext0: Hex;
  ciphertext1: Hex;
  ciphertext2: Hex;
  ciphertext3: Hex;
}

/**
 * Mirrors PrivateVault.Transaction: three notes spent, four created. Index 0 and 1 are the main pair, of one
 * private asset; nullifier 2 and commitment 2 the BNB fee pair; commitment 3 the zero-value pad.
 */
export interface Transaction {
  root: bigint;
  nullifiers: readonly [bigint, bigint, bigint];
  commitments: readonly [bigint, bigint, bigint, bigint];
  /** The asset leaving the main pair: the zero address for BNB, or when nothing leaves it. */
  exitAsset: Address;
  /** What leaves the main pair, in `exitAsset` units. */
  exitAmount: bigint;
  /** BNB leaving the fee pair. */
  feeAmount: bigint;
  ext: ExtData;
}

export const EXT_DATA_ABI = {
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

export const TRANSACTION_ABI = {
  type: "tuple",
  components: [
    { name: "root", type: "uint256" },
    { name: "nullifiers", type: "uint256[3]" },
    { name: "commitments", type: "uint256[4]" },
    { name: "exitAsset", type: "address" },
    { name: "exitAmount", type: "uint256" },
    { name: "feeAmount", type: "uint256" },
    { name: "ext", ...EXT_DATA_ABI },
  ],
} as const;

export function extDataHash(ext: ExtData): bigint {
  return BigInt(keccak256(encodeAbiParameters([EXT_DATA_ABI], [ext]))) % FIELD;
}

/** The vault's EIP-712 domain (PrivateVault is EIP712(name, "1")). */
export interface SpendDomain {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: Address;
}

const EIP712_DOMAIN_TYPES = [
  { name: "name", type: "string" },
  { name: "version", type: "string" },
  { name: "chainId", type: "uint256" },
  { name: "verifyingContract", type: "address" },
] as const;

/** The first 12 public inputs: every one but the digest, in the circuit's order. Every one is below the field. */
function signedInputs(tx: Transaction): bigint[] {
  return [
    tx.root,
    ...tx.nullifiers,
    ...tx.commitments,
    tx.exitAmount,
    BigInt(tx.exitAsset),
    tx.feeAmount,
    extDataHash(tx.ext),
  ];
}

const SIGNED_INPUTS_ABI = Array.from({ length: 12 }, () => ({ type: "uint256" }) as const);
const HALF = (1n << 128n) - 1n;

/** The EIP-712 domain separator, as the vault's `_domainSeparatorV4`. */
export function domainSeparator(domain: SpendDomain): bigint {
  return BigInt(hashDomain({ domain: { ...domain, chainId: BigInt(domain.chainId) }, types: { EIP712Domain: EIP712_DOMAIN_TYPES } }));
}

/**
 * The circuit's 14 public inputs, in order, exactly as PrivateVault._publicInputs builds them: the 12 values of the
 * transaction, then the EIP-712 digest the wallet signs (`spendDigest`) as its high and low 128 bits.
 * To verify a transact proof off-chain, verify it against these, computed from the transaction and the vault's domain;
 * never against a digest that came with the proof: the circuit accepts a signature over any digest, and one can be
 * derived from the wallet's public key alone (see `TransactProver.verify`).
 */
export function publicInputsOf(tx: Transaction, domain: SpendDomain): bigint[] {
  const digest = spendDigest(domain, tx);
  return [...signedInputs(tx), digest >> 128n, digest & HALF];
}

/**
 * transaction = keccak256(abi.encode(root, nf0, nf1, nf2, cm0, cm1, cm2, cm3, exitAmount, exitAsset, feeAmount,
 * extDataHash)), every value as uint256: what the wallet signs for a spend, as PrivateVault._publicInputs computes it.
 */
export function spendHash(tx: Transaction): bigint {
  return BigInt(keccak256(encodeAbiParameters(SIGNED_INPUTS_ABI, signedInputs(tx) as never)));
}

/** EIP-712 typed data for the wallet: `Spend(bytes32 transaction)` under the vault's domain. */
export function spendTypedData(domain: SpendDomain, tx: Transaction) {
  return {
    domain,
    types: { Spend: [{ name: "transaction", type: "bytes32" }] },
    primaryType: "Spend" as const,
    message: { transaction: toHex(spendHash(tx), { size: 32 }) },
  };
}

/**
 * The EIP-712 digest of `spendTypedData`: what the wallet's signature is over, and what the vault computes and passes
 * to the verifier as the last two public inputs.
 */
export function spendDigest(domain: SpendDomain, tx: Transaction): bigint {
  return BigInt(hashTypedData(spendTypedData(domain, tx)));
}

/**
 * Adds the wallet's signature to a witness from `buildTransact`, as the circuit takes it: r || s, with s in the lower
 * half of the curve's order. A wallet may return the same signature with v as 27/28 or 0/1, with the high s that names
 * the same point, or in the 64-byte compact form (EIP-2098): each is brought to that one form (see `canonicalSignature`),
 * which the circuit's secp256k1 check accepts. Refuses what is not a well-formed signature.
 */
export function withSignature(witness: Record<string, unknown>, signature: Hex): Record<string, unknown> {
  return { ...witness, signature: Array.from(canonicalSignature(signature).slice(0, 64)) };
}

/** What a spend signed by another key than the one that turned on privacy is refused with, before any proof. */
export const OTHER_SIGNER =
  "This spend was signed by another account than the one that turned on privacy. Switch your wallet back to that account, then try again.";

/**
 * Checks, before proving, that `signature` is the wallet key `walletKey`'s signature of `typedData` (a `Spend` from
 * `buildTransact`): the key recovered from the EIP-712 digest must be that key. A wallet switched to another account
 * signs with another key, which the circuit would refuse only after the proof was attempted, with an opaque error.
 */
export async function requireSpendSigner(typedData: ReturnType<typeof spendTypedData>, signature: Hex, walletKey: WalletKey): Promise<void> {
  let signer: WalletKey;
  try {
    const publicKey = await recoverPublicKey({ hash: hashTypedData(typedData), signature: bytesToHex(withV27(canonicalSignature(signature))) });
    signer = walletKeyFromPublicKey(publicKey);
  } catch {
    throw new Error("Your wallet returned something that is not a signature of this spend. Nothing was sent.");
  }
  const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);
  if (!same(signer.x, walletKey.x) || !same(signer.y, walletKey.y)) throw new Error(OTHER_SIGNER);
}

export interface OutputNote {
  note: Note;
  /** Encrypted note data for the recipient (see encryptNote). */
  ciphertext?: Hex;
}

/** The BNB fee pair: a BNB note spent to pay `amount` (the gas fee of a token operation) and its change. */
export interface FeePair {
  input: OwnedNote;
  /** The fee note less `amount`, back to its owner. Missing: a zero-value note (the fee note paid exactly). */
  change?: OutputNote;
  /** BNB leaving the fee pair (Transaction.feeAmount). */
  amount: bigint;
}

export interface TransactParams {
  tree: TreeView;
  /** The main pair's asset: 0n (BNB, the default) or a token's address as a bigint. */
  asset?: bigint;
  /** Up to two notes of `asset` to spend. Missing ones become zero-value dummies. */
  inputs: OwnedNote[];
  /** Up to two notes of `asset` to create. Missing ones become zero-value notes. */
  outputs: OutputNote[];
  /**
   * What leaves the main pair, in `asset` units: for BNB, ext.gasFee then the exit to ext.recipient; for a token, the
   * exit to ext.recipient (its gas is paid by the fee pair).
   */
  exitAmount: bigint;
  /** The BNB fee pair. Missing: a dummy in and a zero-value note out, as every BNB operation has. */
  fee?: FeePair;
  /** The zero-value BNB pad (out[3]). Missing: one with a random stub. Its shares must be 0. */
  pad?: OutputNote;
  ext: Omit<ExtData, "ciphertext0" | "ciphertext1" | "ciphertext2" | "ciphertext3">;
  /** The wallet that owns the inputs and will sign the spend. */
  walletKey: WalletKey;
  /** The vault's EIP-712 domain. */
  domain: SpendDomain;
}

export interface BuiltTransaction {
  tx: Transaction;
  /** Inputs for the Noir `transact` circuit, all but the signature: add it with `withSignature`. */
  witness: Record<string, unknown>;
  /** What the wallet must sign (eth_signTypedData_v4). */
  typedData: ReturnType<typeof spendTypedData>;
}

const SHARES_LIMIT = 1n << 120n;

/**
 * Builds a transaction and its witness, checking what the circuit and the vault would refuse: conservation of value
 * per pair, the notes' assets, amounts below 2^120, and the vault's rules on what leaves (the gas fee comes out of the
 * BNB leaving; a token exit pays exactly its gas from the fee pair).
 */
export function buildTransact(p: TransactParams): BuiltTransaction {
  const asset = p.asset ?? NATIVE_ASSET;
  if (p.inputs.length > 2 || p.outputs.length > 2) throw new Error("at most 2 inputs and 2 outputs in the main pair");
  for (const n of [...p.inputs, ...p.outputs.map((o) => o.note)]) {
    if (n.asset !== asset) throw new Error("every note of the main pair must be of the transaction's asset");
  }
  if (p.fee && (p.fee.input.asset !== NATIVE_ASSET || (p.fee.change && p.fee.change.note.asset !== NATIVE_ASSET))) {
    throw new Error("the fee pair is BNB");
  }
  if (p.pad && (p.pad.note.shares !== 0n || p.pad.note.asset !== NATIVE_ASSET)) throw new Error("the pad is a BNB note of zero shares");

  const feeAmount = p.fee?.amount ?? 0n;
  const feeChange = p.fee?.change?.note.shares ?? 0n;
  const sumIn = p.inputs.reduce((a, n) => a + n.shares, 0n);
  const sumOut = p.outputs.reduce((a, o) => a + o.note.shares, 0n) + p.exitAmount;
  if (sumIn !== sumOut) throw new Error(`value not conserved: in ${sumIn}, out ${sumOut}`);
  if (p.fee && p.fee.input.shares !== feeChange + feeAmount) {
    throw new Error(`fee pair not conserved: in ${p.fee.input.shares}, out ${feeChange + feeAmount}`);
  }
  for (const v of [p.exitAmount, feeAmount, feeChange, ...p.inputs.map((n) => n.shares), ...p.outputs.map((o) => o.note.shares)]) {
    if (v < 0n || v >= SHARES_LIMIT) throw new Error("amount out of range");
  }

  // The vault's rules on what leaves (PrivateVault._check).
  const exitAsset = p.exitAmount === 0n ? NATIVE_ASSET : asset;
  const nativeOut = feeAmount + (exitAsset === NATIVE_ASSET ? p.exitAmount : 0n);
  if (p.ext.gasFee > nativeOut) throw new Error("gas fee exceeds the BNB leaving");
  if (exitAsset !== NATIVE_ASSET && feeAmount !== p.ext.gasFee) throw new Error("a token exit pays exactly its gas fee from the fee pair");
  if ((exitAsset !== NATIVE_ASSET || nativeOut !== p.ext.gasFee) && p.ext.recipient === zeroAddress) throw new Error("an exit needs a recipient");

  const root = p.tree.root();
  const zeroPath = p.tree.zeros.slice(0, p.tree.depth);

  // Dummies take secrets derived from the first real input (its nk and nullifier) and their slot, so the wallet can
  // find them again for a provenance proof (provenance.ts). With no real input they stay random.
  const slots = [p.inputs[0], p.inputs[1], p.fee?.input];
  const seedNote = slots.find((n) => n !== undefined && n.shares !== 0n);
  const seed = seedNote ? { nk: seedNote.nk, nullifier: nullifierOf(seedNote) } : undefined;

  const spent = (n: OwnedNote | undefined, noteAsset: bigint, slot: number) => {
    if (n && n.shares === 0n) {
      // A caller-supplied zero-value input: a dummy with chosen secrets (useful for reproducible tests).
      const cm = noteCommitment(noteStub(ownerKey(n.nk, p.walletKey), n.rho, n.r), 0n, noteAsset);
      return { nk: n.nk, rho: n.rho, r: n.r, shares: 0n, index: n.index, path: zeroPath, nf: noteNullifier(n.nk, cm, n.index) };
    }
    if (n) {
      if (p.tree.leaf(n.index) !== commitmentOf(n)) throw new Error(`note ${n.index} is not in the tree`);
      return { nk: n.nk, rho: n.rho, r: n.r, shares: n.shares, index: n.index, path: p.tree.path(n.index), nf: nullifierOf(n) };
    }
    // Dummy: zero value, hashed in its slot's asset; the circuit skips the membership check but still needs a unique
    // nullifier. The seed's nullifier is spent once, so the derived secrets never repeat.
    const { nk, rho, r } = seed ? dummySecrets(seed.nk, seed.nullifier, slot) : { nk: randomField(), rho: randomField(), r: randomField() };
    const cm = noteCommitment(noteStub(ownerKey(nk, p.walletKey), rho, r), 0n, noteAsset);
    return { nk, rho, r, shares: 0n, index: 0, path: zeroPath, nf: noteNullifier(nk, cm, 0) };
  };
  const ins = [spent(p.inputs[0], asset, 0), spent(p.inputs[1], asset, 1), spent(p.fee?.input, NATIVE_ASSET, 2)];
  if (new Set(ins.map((x) => x.nf)).size !== 3) throw new Error("the same note twice in one transaction");

  const created = (o: OutputNote | undefined, noteAsset: bigint) => {
    if (o) return { stub: stubOf(o.note), shares: o.note.shares, cm: commitmentOf(o.note), ciphertext: o.ciphertext ?? "0x" };
    // An empty output still carries a ciphertext of the usual length, so outputs cannot be told apart.
    const stub = randomField();
    return { stub, shares: 0n, cm: noteCommitment(stub, 0n, noteAsset), ciphertext: bytesToHex(dummyCiphertext()) };
  };
  const outs = [created(p.outputs[0], asset), created(p.outputs[1], asset), created(p.fee?.change, NATIVE_ASSET), created(p.pad, NATIVE_ASSET)];
  // The vault refuses any other length (`BadCiphertextLength`): refused here, before anything is signed.
  for (const o of outs) {
    if (!isNoteCiphertextLength(o.ciphertext)) throw new Error(`A note's ciphertext must be empty or ${NOTE_CIPHERTEXT_LENGTH} bytes.`);
  }

  const ext: ExtData = {
    ...p.ext,
    ciphertext0: outs[0]!.ciphertext as Hex,
    ciphertext1: outs[1]!.ciphertext as Hex,
    ciphertext2: outs[2]!.ciphertext as Hex,
    ciphertext3: outs[3]!.ciphertext as Hex,
  };
  const tx: Transaction = {
    root,
    nullifiers: [ins[0]!.nf, ins[1]!.nf, ins[2]!.nf],
    commitments: [outs[0]!.cm, outs[1]!.cm, outs[2]!.cm, outs[3]!.cm],
    exitAsset: assetAddress(exitAsset),
    exitAmount: p.exitAmount,
    feeAmount,
    ext,
  };

  const hex = (v: bigint) => toHex32(v);
  const digest = spendDigest(p.domain, tx);
  const witness = {
    root: hex(root),
    nullifiers: tx.nullifiers.map(hex),
    out_commitments: tx.commitments.map(hex),
    exit_shares: hex(p.exitAmount),
    exit_asset: hex(exitAsset),
    fee_shares: hex(feeAmount),
    ext_data_hash: hex(extDataHash(ext)),
    digest_hi: hex(digest >> 128n),
    digest_lo: hex(digest & HALF),
    asset: hex(asset),
    in_nk: ins.map((x) => hex(x.nk)),
    in_rho: ins.map((x) => hex(x.rho)),
    in_r: ins.map((x) => hex(x.r)),
    in_shares: ins.map((x) => hex(x.shares)),
    in_index: ins.map((x) => x.index.toString()),
    in_path: ins.map((x) => x.path.map(hex)),
    out_stub: outs.map((x) => hex(x.stub)),
    out_shares: outs.map((x) => hex(x.shares)),
    pk_x: Array.from(p.walletKey.x),
    pk_y: Array.from(p.walletKey.y),
  };
  return { tx, witness, typedData: spendTypedData(p.domain, tx) };
}

/**
 * The transaction a gas estimate carries instead of `tx`, sent to the bundler before the wallet is asked to sign: the
 * same shape and sizes (so the same preVerificationGas, which depends on the operation's size) and the same root, amounts
 * and gas terms, which the vault's checks read, but random nullifiers, commitments and note ciphertexts, and a random
 * recipient when the real one is a public address. A spend the user then abandons, or one the bundler only estimates,
 * shows it no note of the user's and no recipient. A zero recipient (no exit) and the vault itself (a swap) are kept, as
 * the vault's checks tell them apart; a ciphertext keeps its length, an empty one stays empty.
 */
export function estimateTransaction(tx: Transaction, vault: Address): Transaction {
  const random = (c: Hex): Hex => (c === "0x" ? c : bytesToHex(crypto.getRandomValues(new Uint8Array((c.length - 2) / 2))));
  const recipient =
    tx.ext.recipient === zeroAddress || tx.ext.recipient.toLowerCase() === vault.toLowerCase()
      ? tx.ext.recipient
      : (bytesToHex(crypto.getRandomValues(new Uint8Array(20))) as Address);
  return {
    ...tx,
    nullifiers: [randomField(), randomField(), randomField()],
    commitments: [randomField(), randomField(), randomField(), randomField()],
    ext: {
      ...tx.ext,
      recipient,
      ciphertext0: random(tx.ext.ciphertext0),
      ciphertext1: random(tx.ext.ciphertext1),
      ciphertext2: random(tx.ext.ciphertext2),
      ciphertext3: random(tx.ext.ciphertext3),
    },
  };
}

/**
 * ext for a transaction submitted directly (`transact`, not through ERC-4337): whoever submits it pays its gas from
 * their own wallet, so it carries no gas fee and no gas price (the vault refuses either with GasFeeNotAllowed), and the
 * fee pair stays empty.
 */
export function directExt(recipient: Address = zeroAddress): TransactParams["ext"] {
  return { recipient, caller: zeroAddress, gasFee: 0n, maxFeePerGas: 0n, data: "0x" };
}
