import { readFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import { bytesToHex, createWalletClient, hexToBytes, http, numberToHex, parseEther, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { initHash, ownerKey } from "../src/hash.js";
import { keyDerivationMessage, keysFromSignature } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { commitmentOf, newNote, type OwnedNote } from "../src/note.js";
import { buildTransact, directExt, OTHER_SIGNER, withSignature } from "../src/transaction.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { account, BOB, fakeClient, notesFor, scanOf } from "./client-fakes.js";

// The forms a wallet may return a spend signature in (security review of 2026-12-03, R4). `withSignature` used to put
// the wallet's bytes into the witness as they came, while activation (keysFromSignature) accepts a high-s signature and
// an EIP-2098 compact one: a spend signed in either form could not be proved. It now brings every form to r || low s.
// And the client checks, before proving, that the spend signature comes from the wallet key that turned on privacy: a
// wallet switched to another account is refused in plain words, not by a failed proof.
//
// Real: the transact circuit (src/circuits/transact.json) run by noir_js, the witness from buildTransact, signatures
// from viem's local account. Stubbed: proof generation itself (bb.js and its CRS download). TransactProver.prove runs
// `noir.execute(witness)` first, and that is the step that refuses a signature, so the client-level tests use a prover
// that runs only that step.

const circuit = JSON.parse(readFileSync(new URL("../src/circuits/transact.json", import.meta.url), "utf8")) as CompiledCircuit;
const walletKey = walletKeyFromPublicKey(account.publicKey);
const domain = { name: "stealth", version: "1", chainId: 31337, verifyingContract: "0x000000000000000000000000000000000000f1c7" } as const;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

/** The same signature with s' = N - s and the other parity: valid for the same key and digest. */
function highS(sig: Hex): Hex {
  const b = hexToBytes(sig);
  const s = BigInt(bytesToHex(b.slice(32, 64)));
  const out = new Uint8Array(65);
  out.set(b.slice(0, 32), 0);
  out.set(hexToBytes(numberToHex(N - s, { size: 32 })), 32);
  out[64] = b[64] === 27 ? 28 : 27;
  return bytesToHex(out);
}

/** The same signature in EIP-2098 compact form: r ‖ (yParity << 255 | s). */
function compact(sig: Hex): Hex {
  const b = hexToBytes(sig);
  const s = BigInt(bytesToHex(b.slice(32, 64)));
  const yParity = BigInt(b[64]! - 27);
  return `${bytesToHex(b.slice(0, 32))}${numberToHex((yParity << 255n) | s, { size: 32 }).slice(2)}` as Hex;
}

beforeAll(async () => {
  await initHash();
});

function transfer() {
  const nk = 777n;
  const mine: OwnedNote = { ...newNote(ownerKey(nk, walletKey), 5_000n), index: 0, nk };
  const tree = new MerkleTree();
  tree.insert(123n);
  mine.index = tree.insert(commitmentOf(mine));
  tree.insert(0n);
  return buildTransact({
    tree,
    inputs: [mine],
    outputs: [{ note: newNote(999n, 3_000n) }, { note: newNote(ownerKey(nk, walletKey), 2_000n) }],
    exitAmount: 0n,
    ext: directExt(),
    walletKey,
    domain,
  });
}

async function executes(witness: Record<string, unknown>): Promise<boolean> {
  try {
    await new Noir(circuit).execute(witness as never);
    return true;
  } catch {
    return false;
  }
}

describe("spend signature forms, in the transact circuit", () => {
  it("control: activation accepts the high-s and compact forms of its signature", async () => {
    const message = keyDerivationMessage({ domain: "localhost", address: account.address, chainId: 31337, vault: domain.verifyingContract });
    const sig = await account.signMessage({ message });
    const opk = (await keysFromSignature(message, sig)).opk;
    expect((await keysFromSignature(message, highS(sig))).opk).toBe(opk);
    expect((await keysFromSignature(message, compact(sig))).opk).toBe(opk);
  });

  it("control: the canonical spend signature executes", async () => {
    const { witness, typedData } = transfer();
    expect(await executes(withSignature(witness, await account.signTypedData(typedData)))).toBe(true);
  }, 60_000);

  it("a valid high-s spend signature from the same wallet over the same digest executes", async () => {
    const { witness, typedData } = transfer();
    const sig = await account.signTypedData(typedData);
    expect(withSignature(witness, highS(sig))).toEqual(withSignature(witness, sig));
    expect(await executes(withSignature(witness, highS(sig)))).toBe(true);
  }, 60_000);

  it("a valid EIP-2098 compact spend signature (odd y) over the same digest executes", async () => {
    for (let i = 0; i < 64; i++) {
      const { witness, typedData } = transfer();
      const full = await account.signTypedData(typedData);
      if (hexToBytes(full)[64] !== 28) continue;
      expect(await executes(withSignature(witness, compact(full)))).toBe(true);
      return;
    }
    throw new Error("no odd-y signature found");
  }, 60_000);
});

/** The client of client-fakes.ts with two notes, its wallet's signature passed through `form`, and a prover that runs the circuit. */
function spendingClient(form: (sig: Hex) => Hex, signer = account) {
  const { client, keys, sent } = fakeClient();
  const tree = new MerkleTree();
  let executed = 0;
  const wallet = createWalletClient({ account: signer, transport: http("http://127.0.0.1:1") });
  Object.assign(client, {
    scan: scanOf(notesFor(keys, tree, [parseEther("10"), parseEther("10")]), tree),
    wallet: { ...wallet, signTypedData: async (a: never) => form(await wallet.signTypedData(a)) },
    prover: {
      prove: async (witness: Record<string, unknown>) => {
        executed++;
        await new Noir(circuit).execute(witness as never);
        return { proof: "0x1234" };
      },
    },
  });
  return { client, sent, executed: () => executed };
}

describe("a spend through PrivacyClient, the circuit executed", () => {
  it("spends with a wallet that returns the EIP-2098 compact form of a valid signature", async () => {
    const { client, sent } = spendingClient(compact);
    await client.unshield(parseEther("1"), BOB);
    expect(sent).toHaveLength(1);
  }, 60_000);

  it("control: a wallet returning the canonical signature spends", async () => {
    const { client, sent } = spendingClient((s) => s);
    await client.unshield(parseEther("1"), BOB);
    expect(sent).toHaveLength(1);
  }, 60_000);

  it("spends with a wallet that returns the high-s form of a valid signature", async () => {
    const { client, sent } = spendingClient(highS);
    await client.unshield(parseEther("1"), BOB);
    expect(sent).toHaveLength(1);
  }, 60_000);

  it("refuses, before proving and with a clear message, a spend signed by another account than the activated one", async () => {
    const other = privateKeyToAccount(`0x${"42".repeat(32)}`);
    const { client, executed } = spendingClient((s) => s, other);
    const error = await client.unshield(parseEther("1"), BOB).then(
      () => undefined,
      (e: Error) => e,
    );
    expect(error).toBeDefined();
    expect(executed()).toBe(0);
    expect(error!.message).toBe(OTHER_SIGNER);
  }, 60_000);
});

