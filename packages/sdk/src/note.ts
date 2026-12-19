import { randomField } from "./field.js";
import { NATIVE_ASSET } from "./asset.js";
import { noteCommitment, noteNullifier, noteStub } from "./hash.js";

export interface Note {
  opk: bigint;
  rho: bigint;
  r: bigint;
  /**
   * The amount in the asset's base units: wei for BNB, the token's smallest unit otherwise. The circuit calls this
   * field `shares`.
   */
  shares: bigint;
  /** 0n for BNB, otherwise the token's address as a bigint (see asset.ts). */
  asset: bigint;
}

/** A note of ours, found in the tree: everything the circuit needs to spend it. */
export interface OwnedNote extends Note {
  index: number;
  /** Which tree the note is in: the contract starts a new tree when one fills up. */
  tree?: number;
  nk: bigint;
  /** Where the note was created. */
  createdBlock?: bigint;
  createdLogIndex?: number;
}

export function newNote(opk: bigint, shares: bigint, asset: bigint = NATIVE_ASSET): Note {
  return { opk, rho: randomField(), r: randomField(), shares, asset };
}

export function stubOf(note: Pick<Note, "opk" | "rho" | "r">): bigint {
  return noteStub(note.opk, note.rho, note.r);
}

export function commitmentOf(note: Note): bigint {
  return noteCommitment(stubOf(note), note.shares, note.asset);
}

export function nullifierOf(note: OwnedNote): bigint {
  return noteNullifier(note.nk, commitmentOf(note), note.index);
}
