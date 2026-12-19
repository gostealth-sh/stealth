# stealth

Private BNB and tokens, built on BNB Smart Chain (BSC). Shield BNB, USDT and STEALTH into a zero-knowledge vault,
then send, trade and unshield them without linking sender and receiver. Proofs are made on the user's device:
keys and notes never leave it.

This repository holds stealth's smart contracts, its Noir circuits and its TypeScript SDK. App: [gostealth.sh](https://gostealth.sh).
Docs: [docs.gostealth.sh](https://docs.gostealth.sh).

## Technology Stack

- **Blockchain:** BNB Smart Chain (BSC), chain ID 56
- **Smart contracts:** Solidity 0.8.39, OpenZeppelin Contracts 5.7.0 (upgradeable, UUPS proxies), ERC-4337
  EntryPoint v0.8, Poseidon2 hashing on chain
- **Zero-knowledge:** Noir 1.0.0 circuits, UltraHonk proofs with Barretenberg 6.1.0, verified on chain
- **SDK and frontend:** TypeScript, viem 2.58.10, `@noir-lang/noir_js` and `@aztec-foundation/bb.js` for proving in the
  browser
- **Development:** Foundry (forge, anvil), pnpm, vitest

## Supported Networks

- BNB Smart Chain Mainnet (56)

## Contract Addresses

Every contract below is verified on Sourcify. The records the deploy scripts wrote are in [`contracts/deployments/`](contracts/deployments).

| Network | Contract | Address |
| --- | --- | --- |
| BNB Mainnet | STEALTH token | [`0xDD7C7E365709b68f0223347298a2f2623bFf7777`](https://bscscan.com/address/0xDD7C7E365709b68f0223347298a2f2623bFf7777) |
| BNB Mainnet | PrivateVault (proxy) | [`0x8cE50B204Dac14D08E5177681d83a2a40e00483C`](https://bscscan.com/address/0x8cE50B204Dac14D08E5177681d83a2a40e00483C) |
| BNB Mainnet | PrivateVault (implementation) | [`0xFD32bA09ba8293F0f551F6380FFF448afb5e2210`](https://bscscan.com/address/0xFD32bA09ba8293F0f551F6380FFF448afb5e2210) |
| BNB Mainnet | TransactVerifier | [`0x0499c70e75B1d76b5d030A83A7ad0E5864Ae2c5B`](https://bscscan.com/address/0x0499c70e75B1d76b5d030A83A7ad0E5864Ae2c5B) |
| BNB Mainnet | TerminalRouter (proxy) | [`0x36105259AFC88001eed01Ff56225D1c5C97e0627`](https://bscscan.com/address/0x36105259AFC88001eed01Ff56225D1c5C97e0627) |
| BNB Mainnet | TerminalRouter (implementation) | [`0xe312e6Cf94A1A75a0AdAd0645D91d9FF4e774BB6`](https://bscscan.com/address/0xe312e6Cf94A1A75a0AdAd0645D91d9FF4e774BB6) |
| BNB Mainnet | FlapAdapter (proxy) | [`0x4b57e4B34Bb4DF04761Af93243075267886c2715`](https://bscscan.com/address/0x4b57e4B34Bb4DF04761Af93243075267886c2715) |
| BNB Mainnet | FlapAdapter (implementation) | [`0x456a5057Ad22aFa80ED7689b4586b49da3d489EF`](https://bscscan.com/address/0x456a5057Ad22aFa80ED7689b4586b49da3d489EF) |
| BNB Mainnet | DepositFactory (proxy) | [`0xE0bbB601C30b869eF20DEEC51e09c6b4cCE80e99`](https://bscscan.com/address/0xE0bbB601C30b869eF20DEEC51e09c6b4cCE80e99) |
| BNB Mainnet | DepositFactory (implementation) | [`0x2c5ED0945d433A97667D4a43D09727Fa86F21f58`](https://bscscan.com/address/0x2c5ED0945d433A97667D4a43D09727Fa86F21f58) |
| BNB Mainnet | PerpsBridge (proxy) | [`0x04E5Ea92a5867518ea0723aEeA08bFa4e376c0Ff`](https://bscscan.com/address/0x04E5Ea92a5867518ea0723aEeA08bFa4e376c0Ff) |
| BNB Mainnet | PerpsBridge (implementation) | [`0x53352D6e941A6A3d600Cd7403fEc70CA8250b5e8`](https://bscscan.com/address/0x53352D6e941A6A3d600Cd7403fEc70CA8250b5e8) |
| BNB Mainnet | FeeCollector (proxy) | [`0xbD1A440453Ec39A2EAc8bc41b8CfF1390F16637B`](https://bscscan.com/address/0xbD1A440453Ec39A2EAc8bc41b8CfF1390F16637B) |
| BNB Mainnet | FeeCollector (implementation) | [`0x86f3B2813Ad660bc791015f7a7D7Cb1454B31E0a`](https://bscscan.com/address/0x86f3B2813Ad660bc791015f7a7D7Cb1454B31E0a) |
| BNB Mainnet | StealthBurner (proxy) | [`0x324E8d759907Dd6B3e4f69E3e6D68caB935589D5`](https://bscscan.com/address/0x324E8d759907Dd6B3e4f69E3e6D68caB935589D5) |
| BNB Mainnet | StealthBurner (implementation) | [`0xEf3A3F60673E31CEe48095eE5391B9f44d32A7c6`](https://bscscan.com/address/0xEf3A3F60673E31CEe48095eE5391B9f44d32A7c6) |
| BNB Mainnet | Poseidon2 hasher | [`0x44B74D528D6cd826D0CC7668Dd01673A062D150d`](https://bscscan.com/address/0x44B74D528D6cd826D0CC7668Dd01673A062D150d) |
| BNB Mainnet | Poseidon2Hash4 | [`0x16E0546d943ed93A7CE0e5D20552C594E9077dff`](https://bscscan.com/address/0x16E0546d943ed93A7CE0e5D20552C594E9077dff) |
| BNB Mainnet | AdminLib | [`0x00f2c6761f96620D5D447bb46cD1B9669cb02d91`](https://bscscan.com/address/0x00f2c6761f96620D5D447bb46cD1B9669cb02d91) |
| BNB Mainnet | MerkleTreeLib | [`0x1c4003075f8724327B5DfbaE708Bb874Eb6Dd91D`](https://bscscan.com/address/0x1c4003075f8724327B5DfbaE708Bb874Eb6Dd91D) |
| BNB Mainnet | RegistrationLib | [`0x608d95Cbadae3f72E6Bd43126eA364d8Af8C20A2`](https://bscscan.com/address/0x608d95Cbadae3f72E6Bd43126eA364d8Af8C20A2) |
| BNB Mainnet | SwapLib | [`0xb39Effb3baEdAff6224A6ef4C36Ca3d884fD8386`](https://bscscan.com/address/0xb39Effb3baEdAff6224A6ef4C36Ca3d884fD8386) |
| BNB Mainnet | Verifier RelationsLib | [`0x83946644980C69734b096A2F62bD1B9BCD26E159`](https://bscscan.com/address/0x83946644980C69734b096A2F62bD1B9BCD26E159) |
| BNB Mainnet | Verifier ZKTranscriptLib | [`0xAC2a19Fa42d65D0B222e8582F96677164043cf3E`](https://bscscan.com/address/0xAC2a19Fa42d65D0B222e8582F96677164043cf3E) |

The STEALTH token is a Flap Tax Token. stealth also calls these third-party contracts on BNB Chain: Flap's Portal,
PancakeSwap V2, WBNB, USDT, the ERC-4337 EntryPoint v0.8 and Aster's vault.

## Features

- **Shield and unshield:** move BNB, USDT or STEALTH into the vault and out to any address. A zero-knowledge proof
  shows the funds are yours without revealing which deposit they came from.
- **Private sends:** pay another stealth user inside the vault, with encrypted notes only the receiver can read.
- **Payment links and private addresses:** get paid without revealing your wallet.
- **Deposit addresses:** a one-off address that shields whatever BNB reaches it, sent from any wallet or exchange.
- **Private trading terminal:** buy and sell Flap tokens and PancakeSwap pairs straight from the shielded balance.
- **Private perps:** trade perpetuals on Aster from the shielded balance through the PerpsBridge.
- **Payment receipts and proofs of origin:** prove a payment, or that funds came from a clean deposit, without
  revealing the rest of your history.
- **Gas from the shielded balance:** private operations run as ERC-4337 operations with the vault as sender, so the
  user needs no public gas wallet.
- **Fees support STEALTH:** half of the vault's fees goes to StealthBurner, which buys STEALTH on PancakeSwap and
  burns it.
- **Limits and pause:** per-transaction and per-window caps on what leaves the vault, and roles that can pause it.

## Repository Layout

| Path | Contents |
| --- | --- |
| [`contracts/`](contracts) | Solidity contracts, Foundry tests (unit, fuzz and BSC fork) and deploy scripts |
| [`circuits/`](circuits) | Noir circuits: `transact` (every private operation), `note`, `provenance` |
| [`packages/sdk/`](packages/sdk) | TypeScript SDK: keys, note scanning, local proving, every private operation |

## Build and Test

Requires Node.js 26.15.0, pnpm 12.29.0 and Foundry.

```bash
git clone --recurse-submodules https://github.com/gostealth-sh/stealth
cd stealth
pnpm install

pnpm contracts:build
pnpm contracts:test          # fork tests read BSC_RPC from contracts/.env
pnpm sdk:test
pnpm circuits:test           # installs the pinned nargo and bb into circuits/.toolchain
```

## License

[MIT](LICENSE), except `contracts/src/verifier/TransactVerifier.sol`, generated by Barretenberg (Apache-2.0).
