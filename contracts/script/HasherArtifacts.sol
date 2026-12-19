// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

// Deploy.s.sol imports the vault, so it is built in the vault's 200-run profile, and deploys the two Poseidon2 hashers
// from their 10,000-run artifacts in out/ instead of from its own build. This file imports neither the vault nor anything
// that does, so that `forge build` always writes those artifacts at 10,000 runs.
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {Poseidon2Hash4} from "../src/Poseidon2Hash4.sol";
