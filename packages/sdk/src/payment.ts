import { parseEventLogs, type Address, type PublicClient } from "viem";
import { privateVaultAbi } from "./abi.js";
import { FIELD } from "./field.js";
import { initHash, noteCommitment, noteStub } from "./hash.js";
import type { PaymentReceipt, PaymentVerification } from "./payment-receipt.js";

export * from "./payment-receipt.js";

/**
 * Checks a receipt against the chain: the transaction created a note at `index` in `vault`, and that note's
 * commitment opens to `to`'s registered owner key with these secrets, this amount and this asset. Keys are read at the
 * transaction's block (an RPC without that state falls back to the current one). A receipt whose values do not fit
 * a note (a secret or amount outside the field, an asset wider than an address) is answered as not valid.
 */
export async function verifyPayment(client: PublicClient, vault: Address, receipt: PaymentReceipt): Promise<PaymentVerification> {
  // A verifier may never have activated privacy, so Poseidon2 may not be loaded yet.
  await initHash();
  const tx = await client.getTransactionReceipt({ hash: receipt.txHash }).catch(() => undefined);
  if (!tx) return { valid: false, reason: "The transaction was not found on this chain." };
  const added = parseEventLogs({ abi: privateVaultAbi, eventName: "NoteAdded", logs: tx.logs }).find(
    (l) => l.address.toLowerCase() === vault.toLowerCase() && l.args.index === BigInt(receipt.index),
  );
  if (!added) return { valid: false, reason: "The transaction did not create this note." };

  const atBlock = async <T>(read: (blockNumber?: bigint) => Promise<T>) => read(tx.blockNumber).catch(() => read());
  const [opk] = await atBlock((blockNumber) =>
    client.readContract({ address: vault, abi: privateVaultAbi, functionName: "keysOf", args: [receipt.to], blockNumber }),
  );
  if (opk === 0n) return { valid: false, reason: "The recipient has no privacy key." };
  const asset = receipt.asset ?? 0n;
  // A decoded receipt holds up to 64 hex digits per value: one outside the field would make the hash throw.
  const outsideField = [receipt.rho, receipt.r, receipt.shares].some((v) => v < 0n || v >= FIELD);
  if (outsideField || asset < 0n || asset >= 1n << 160n) return { valid: false, reason: "This payment receipt is damaged." };
  if (noteCommitment(noteStub(opk, receipt.rho, receipt.r), receipt.shares, asset) !== added.args.commitment) {
    return { valid: false, reason: "The note does not belong to this recipient, or the amount or the asset differs." };
  }
  const block = await client.getBlock({ blockNumber: tx.blockNumber });
  return { valid: true, amount: receipt.shares, asset, block: tx.blockNumber, at: Number(block.timestamp) * 1000 };
}
