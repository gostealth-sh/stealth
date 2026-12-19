import { Barretenberg, UltraHonkBackend, type BackendType } from "@aztec-foundation/bb.js";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import { bytesToHex, type Hex } from "viem";

/** CRS points to load for the transact circuit: 52,006 gates, a dyadic size of 2^16 (bb 6.1.0, `bb gates -t evm`). */
export const TRANSACT_SRS_SIZE = 2 ** 16;
/**
 * CRS points to load for the provenance circuit: 118,661 gates, a dyadic size of 2^17. bb.js 6.1.0 loads the BN254 CRS
 * in whole chunks of 2^17 points, so both circuits read the same 2^17-point prefix the app serves (apps/web/public/crs).
 */
export const PROVENANCE_SRS_SIZE = 2 ** 17;

const CRS_HOSTS = ["https://crs.aztec-cdn.foundation/", "https://crs.aztec-labs.com/"];
/**
 * The bb.js release the served CRS files match, sent as `?v=` with each request. bb.js asks for the files with
 * `force-cache`, so a browser keeps whatever it got first, a 404 included; a new version is a new URL.
 */
export const CRS_VERSION = "6.1.0";
let crsBase: string | undefined;

/**
 * Makes bb.js load the CRS from `baseUrl` instead of Aztec's CDN, which would otherwise see the user's IP each time
 * they prepare a private transaction. bb.js 6.1.0 asks for g1_compressed.dat, g2.dat and grumpkin_g1_v2.dat; the
 * test in crs.test.ts proves with exactly the files the app serves. bb.js hardcodes its hosts, so this wraps `fetch`
 * and rewrites only those URLs. Range requests are answered by slicing the file. A file `baseUrl` does not serve is
 * an error, never a page passed on to the prover as points.
 */
export function serveCrsFrom(baseUrl: string): void {
  const installed = crsBase !== undefined;
  crsBase = baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`;
  if (installed) return;
  const original = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const host = CRS_HOSTS.find((h) => url.startsWith(h));
    if (!host || !crsBase) return original(input, init);
    const file = url.slice(host.length);
    const res = await original(`${crsBase}${file}?v=${CRS_VERSION}`, { cache: init?.cache });
    if (!res.ok) throw new Error(`CRS file ${file} is not served at ${crsBase} (HTTP ${res.status})`);
    const range = /bytes=0-(\d+)/.exec(new Headers(init?.headers).get("range") ?? "");
    if (!range) return res;
    const bytes = new Uint8Array(await res.arrayBuffer());
    return new Response(bytes.slice(0, Number(range[1]) + 1), { status: 200 });
  };
}

/** Why a prover is not created without `crsBaseUrl`. */
export const NO_CRS_BASE_URL =
  "No CRS address is set (crsBaseUrl): the prover would load its data from Aztec's CDN, which would see this device's IP. Serve the CRS files and set crsBaseUrl.";

export interface Proof {
  /** Bytes for PrivateVault.transact / the UserOperation signature. */
  proof: Hex;
  /**
   * The public inputs in circuit order. For transact, 14: root, nf0..nf2, cm0..cm3, exitAmount, exitAsset, feeAmount,
   * extDataHash, digestHi, digestLo (the EIP-712 digest the wallet signed, see `publicInputsOf`).
   */
  publicInputs: bigint[];
}

/** What a client proves with: a `TransactProver` here, or one in a Web Worker (see worker.ts). */
export interface Prover {
  prove(witness: Record<string, unknown>): Promise<Proof>;
  destroy(): Promise<void>;
}

/**
 * Generates UltraHonk proofs for the `transact` circuit with the EVM target (keccak transcript, ZK),
 * the variant the on-chain HonkVerifier checks.
 */
export class TransactProver implements Prover {
  private constructor(
    private readonly zero: Noir,
    private readonly backend: UltraHonkBackend,
    private readonly api: Barretenberg,
  ) {}

  /**
   * @param opts.crsBaseUrl Where the CRS is served (see `serveCrsFrom`). Required, unless `aztecCdn` is set.
   * @param opts.aztecCdn Load the CRS from Aztec's CDN, which then sees this device's IP each time a prover starts with
   *   no cached CRS: for tests and tools that are not a user's wallet. Without it or `crsBaseUrl`, nothing is created.
   * @param opts.srsSize CRS points to load: TRANSACT_SRS_SIZE unset; the provenance circuit needs PROVENANCE_SRS_SIZE.
   *   bb.js loads 2^19 by default.
   * @param opts.backend bb.js's backend; unset, the native one where available, else WASM (always WASM in browsers).
   */
  static async create(
    circuit: CompiledCircuit,
    opts: { crsBaseUrl?: string; aztecCdn?: boolean; srsSize?: number; backend?: BackendType } = {},
  ): Promise<TransactProver> {
    if (opts.crsBaseUrl) serveCrsFrom(opts.crsBaseUrl);
    else if (!opts.aztecCdn) throw new Error(NO_CRS_BASE_URL);
    const api = await Barretenberg.new({ srsSize: opts.srsSize ?? TRANSACT_SRS_SIZE, backend: opts.backend });
    return new TransactProver(new Noir(circuit), new UltraHonkBackend(circuit.bytecode, api), api);
  }

  async prove(witness: Record<string, unknown>): Promise<Proof> {
    const { witness: solved } = await this.zero.execute(witness as never);
    const data = await this.backend.generateProof(solved, { verifierTarget: "evm" });
    return { proof: bytesToHex(data.proof), publicInputs: data.publicInputs.map((x) => BigInt(x)) };
  }

  /**
   * Whether `p.proof` is valid for `p.publicInputs`, as given. For a transact proof that shows only that the notes'
   * owner key verifies a signature over the digest in the last two inputs, and the circuit accepts any digest: pass
   * inputs computed with `publicInputsOf(tx, domain)` from the transaction and the vault's domain, never the ones a
   * proof came with. Otherwise a leaked nullifier key alone would pass, with a signature derived from the wallet's
   * public key over a digest nobody chose, and no signature by the wallet at all.
   */
  async verify(p: Proof): Promise<boolean> {
    return this.backend.verifyProof(
      { proof: hexToBytesStrict(p.proof), publicInputs: p.publicInputs.map((x) => `0x${x.toString(16).padStart(64, "0")}`) },
      { verifierTarget: "evm" },
    );
  }

  async destroy(): Promise<void> {
    await this.api.destroy();
  }
}

function hexToBytesStrict(hex: Hex): Uint8Array {
  const clean = hex.slice(2);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(2 * i, 2 * i + 2), 16);
  return out;
}
