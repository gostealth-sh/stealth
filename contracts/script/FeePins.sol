// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice The creation code `Deploy.deployFees` deploys for StealthBurner's and FeeCollector's implementations: keccak256
///         of the solc 0.8.39, 10,000-run build of this repository, without constructor arguments (`bytecode_hash` is
///         "none", so comments do not move them). The artifact in out/ must match these, whatever its metadata says.
///         test/FeePins.t.sol fails when a source change moves the build: update them with that change.
library FeePins {
    bytes32 internal constant STEALTH_BURNER = 0x6655db5fda9f68348393036703ac4193ce9ea3d145cff4e56a20b8c6a55b5966;
    bytes32 internal constant FEE_COLLECTOR = 0x2469b8a1af919c66f9d494b79662cfdc6b3c4179c69d5772136a623a316989f5;
}
