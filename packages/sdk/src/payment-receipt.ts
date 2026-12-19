import { getAddress, type Address, type Hex } from "viem";

// The receipt's half of payment.ts, which needs no Poseidon2: a page can show and read a receipt without loading the
// prover (the `@stealth/sdk/payment-receipt` subpath). Checking one against the chain (`verifyPayment`) needs it.

/**
 * Proof that a private send paid `to`: the opening of the note it created. Only the sender has it (from the memo
 * in their change note), and they choose whom to show it to. It proves the note at `index`, created by `txHash`,
 * belongs to `to` and holds `shares` of its asset (wei of BNB, or a token's base units). It does not let anyone spend
 * the note or see when it is spent: that needs the recipient's nullifier key.
 */
export interface PaymentReceipt {
  txHash: Hex;
  index: number;
  to: Address;
  rho: bigint;
  r: bigint;
  shares: bigint;
  /** The note's asset: the token's address as a bigint. Missing (or 0n): BNB. */
  asset?: bigint;
}

export interface PaymentVerification {
  valid: boolean;
  /** Why it is not valid. */
  reason?: string;
  /** What the note holds, in its asset's base units. */
  amount?: bigint;
  /** The note's asset: 0n for BNB, otherwise the token's address as a bigint. */
  asset?: bigint;
  block?: bigint;
  /** Block time, in ms. */
  at?: number;
}

const PREFIX = "stealth-receipt-v1";

/**
 * A receipt as one string, to share as text or in a link. It names the chain and vault it belongs to. A receipt for a
 * token note carries the token as a tenth part; a BNB receipt has nine parts.
 */
export function encodePaymentReceipt(receipt: PaymentReceipt, chainId: number, vault: Address): string {
  const hex = (v: bigint) => v.toString(16);
  const parts = [PREFIX, chainId, vault, receipt.txHash, receipt.index, receipt.to, hex(receipt.rho), hex(receipt.r), hex(receipt.shares)];
  if (receipt.asset) parts.push(hex(receipt.asset));
  return parts.join(".");
}

/** Takes the receipt itself or a whole /verify link (the receipt is its fragment). */
export function decodePaymentReceipt(text: string): { receipt: PaymentReceipt; chainId: number; vault: Address } {
  let body = text.trim();
  const hash = body.indexOf("#");
  if (hash >= 0) body = body.slice(hash + 1);
  try {
    body = decodeURIComponent(body);
  } catch {
    // not URI-encoded
  }
  const parts = body.trim().split(".");
  if ((parts.length !== 9 && parts.length !== 10) || parts[0] !== PREFIX) throw new Error("This is not a stealth payment receipt.");
  const [, chainId, vault, txHash, index, to, rho, r, shares, asset] = parts as [string, string, string, string, string, string, string, string, string, string?];
  const big = (h: string) => {
    if (!/^[0-9a-f]{1,64}$/.test(h)) throw new Error("This payment receipt is damaged.");
    return BigInt(`0x${h}`);
  };
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHash) || !/^\d+$/.test(index) || !/^\d+$/.test(chainId)) throw new Error("This payment receipt is damaged.");
  return {
    chainId: Number(chainId),
    vault: getAddress(vault),
    receipt: {
      txHash: txHash as Hex,
      index: Number(index),
      to: getAddress(to),
      rho: big(rho),
      r: big(r),
      shares: big(shares),
      ...(asset !== undefined && { asset: big(asset) }),
    },
  };
}

