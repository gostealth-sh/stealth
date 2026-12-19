# @stealth/sdk

TypeScript SDK for [stealth](https://gostealth.sh): private BNB and tokens on BNB Chain. It holds everything the stealth
app does: key derivation, note scanning, local zero-knowledge proofs, shielding, private sends, unshields of BNB and
listed tokens, payment links, private addresses, payment receipts, proofs of origin and the pool's figures.

It runs in browsers and in Node.js 22 or later. Proofs are made locally with Barretenberg
(`@aztec-foundation/bb.js`) and Noir (`@noir-lang/noir_js`): keys and notes never leave the machine.

Full guide: [docs.gostealth.sh/docs/developers/integrations](https://docs.gostealth.sh/docs/developers/integrations).
Contract addresses: [Deployments](https://docs.gostealth.sh/docs/developers/deployments).

## Install

```bash
npm install @stealth/sdk viem
```

## Set up a client

```ts
import { createPublicClient, createWalletClient, http, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { bsc, bundlerSubmitter, ENTRY_POINT_V08, PrivacyClient, transactCircuit } from "@stealth/sdk";

const chain = bsc(); // chain 56
const VAULT_DEPLOY_BLOCK = BigInt(process.env.VAULT_DEPLOY_BLOCK!); // the vault's deploy block, see Deployments
const publicClient = createPublicClient({ chain, transport: http() }) as PublicClient;
const wallet = createWalletClient({
  account: privateKeyToAccount(process.env.PRIVATE_KEY as `0x${string}`),
  chain,
  transport: http(),
});

const client = new PrivacyClient(
  publicClient,
  {
    vault: "0x…", // PrivateVault (proxy), see Deployments
    entryPoint: ENTRY_POINT_V08,
    deployBlock: VAULT_DEPLOY_BLOCK, // the first block to scan for notes
    appDomain: "gostealth.sh", // named in the key-derivation message: the same keys as the app
  },
  transactCircuit,
  bundlerSubmitter("https://bundler.gostealth.sh", { entryPoint: ENTRY_POINT_V08 }),
);
client.indexerUrl = "https://indexer.gostealth.sh";
client.crsBaseUrl = "https://gostealth.sh/crs"; // where the prover loads its parameters: required to prove
```

With `appDomain: "gostealth.sh"` the same wallet gets the same keys, balance and history as in the app.

## Balance, shield and send

```ts
import { formatEther, parseEther } from "viem";

await client.activate(wallet); // one signature, or two the first time
const b = await client.refresh(wallet.account.address);
console.log(formatEther(b.privateBalance), formatEther(b.publicBalance));

await client.shield(wallet, parseEther("1")); // a public transaction from the wallet; no fee
if (!(await client.isRegistered(wallet.account.address))) await client.register(wallet);

await client.refresh(wallet.account.address); // every private action needs a fresh view of the notes
const sent = await client.send("0x…", parseEther("0.25")); // to an address that registered its keys
```

Private actions go through the bundler as ERC-4337 operations: the wallet signs the spend, the SDK proves it, and the
gas is paid from the notes.

To keep the balances current, follow the indexer instead of calling `refresh` on a timer: each block its stream pushes
is applied with no request, and the root and the public balance are checked on-chain every 30 seconds, whatever the
blocks held.

```ts
const stop = client.follow({ owner: wallet.account.address, onUpdate: (b) => show(b) });
// … later
stop();
```

## Unshield

```ts
const { fee, net } = client.exitFeeOf(parseEther("2")); // 1% exit fee, and what the recipient receives

await client.refresh(wallet.account.address);
const exit = await client.unshield(parseEther("2"), "0x…"); // or "all"
if (exit.held) await client.releaseExit(wallet, exit.exitId); // large exits are payable 24 hours later
```

## Tokens

```ts
import { parseUnits } from "viem";

const [token] = await client.listedTokens();
await client.shield(wallet, parseUnits("1000", token.decimals), undefined, token.address);
await client.send("0x…", parseUnits("250", token.decimals), token.address);
await client.unshield(parseUnits("100", token.decimals), "0x…", token.address);
```

## Payment links, private addresses and receipts

```ts
import { linkUrl, parsePrivateAddress, privateAddressUrl } from "@stealth/sdk";

// A payment link: whoever opens it can claim the amount.
const { secret } = await client.createLink(parseEther("0.5"));
linkUrl("https://gostealth.sh", secret);

// A private address: anyone can pay it, and it does not say whom it pays.
privateAddressUrl("https://gostealth.sh", client.privateAddress());
const to = parsePrivateAddress(new URL("https://gostealth.sh/pay#…").hash)!;
await client.payPrivateAddress(to, parseEther("0.1"));
```

A private payment can come with a receipt the sender shares (`encodePaymentReceipt`); `verifyPayment` checks it against
the chain without revealing anything else.

## Proof of origin

An unshield can be proven to come only from deposits whose origin is not on a list of addresses chosen by whoever asks,
without revealing which deposits:

```ts
import { encodeProvenanceProof, verifyProvenanceProof } from "@stealth/sdk";

const proof = await client.proveProvenance(exit.exitId, blocklist);
const file = encodeProvenanceProof(proof);

// whoever receives the file:
await verifyProvenanceProof({
  client: publicClient,
  vault,
  deployBlock: VAULT_DEPLOY_BLOCK,
  chainId: 56,
  proof,
  list: blocklist,
  crsBaseUrl: "https://gostealth.sh/crs",
});
```

## In a browser: a store and a Web Worker

A client keeps its view of the vault between refreshes: the trees as frontiers with the paths of the wallet's own notes,
the spent nullifiers, and its notes and history. A refresh applies only what is new, and a pushed block only that block.
By default the view is kept in memory, for the life of the process, which is what Node and the MCP server need. In a
browser, give it an `IndexedDbStore`: the vault's events in binary (records.ts: each sealed epoch as the indexer served
it, written once, and the blocks after them at most once a minute), and, encrypted with a key derived from its viewing
keys, which of their leaves are the wallet's notes, the events read since and the trees (frontiers, roots and the paths
of the wallet's leaves). After a reload `restore()` shows what the session last read at once, with no request and no
hashing, and the next refresh neither downloads the epochs nor hashes the leaves again. A cache of version 1 (every
event in JSON) is read once and replaced.

From an indexer that serves them, events come as binary records: the sealed epochs (`/v2/epochs`, then each file,
checked against its SHA-256) and `/v2/tail`. A session's first read starts the tail at the first block of the
4,096-note stretch holding the last note the wallet holds, so every wallet last synced anywhere in that stretch asks the
same; later reads start after the last confirmed block, as every wallet following the indexer does. An older indexer is
read through `/events`. What the events give is checked on-chain as before (the root, every spend's own check).

The view and proofs can run in a Web Worker, so that the page stays responsive. The worker loads
`@stealth/sdk/worker-entry`; the page hands the client a `PrivacyWorker` speaking to it, with the RPC URL the worker reads
the vault through. The view lives in the worker, which opens the same IndexedDB database to keep it; the page receives
results (notes, balances, history, each tree's root and the paths of the wallet's notes), never the events or the
trees. Keys, signatures and the bundler stay on the page.

```ts
import { IndexedDbStore, PrivacyWorker } from "@stealth/sdk";

client.store = new IndexedDbStore();
client.worker = new PrivacyWorker(
  new Worker(new URL("@stealth/sdk/worker-entry", import.meta.url), { type: "module" }),
  "https://bsc-rpc.example", // the same RPC as the page's public client
);

const shown = await client.restore(); // the last session's balance, or undefined
const fresh = await client.refresh(wallet.account.address); // reads only the blocks since
```

The worker needs `crsBaseUrl` like any prover: set it on the client as above. Without a worker, everything runs on the
page's thread as before.

## Keeping the keys between sessions

`exportKeys()` gives the privacy keys as JSON (`ExportedKeys`: the root secret, the viewing key, the wallet's public
key and the owner key as a check), and `restoreKeys(wallet, exported)` activates with them, with no signature. A restore
refuses malformed keys, keys of another account, and keys that are not the ones the account registered in the vault.
These keys show the wallet's notes and history; they cannot spend, since every spend still needs the wallet's `Spend`
signature. Keep them encrypted, as the app does (`apps/web/lib/remembered-keys.ts`), never the activation signature.

```ts
const kept = client.exportKeys(); // after activate
// Later, in a new client for the same deployment and account:
await client.restoreKeys(wallet, kept); // throws if refused: then activate(wallet)
```

## License

MIT
