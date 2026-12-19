// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Poseidon2 over BN254 with four inputs, as Noir's `Poseidon2::hash(inputs, 4)`.
/// @dev The poseidon2-evm hasher contract the vault uses for the tree has no four-input hash: called with four
///      arguments, it hashes the first three under the IV of four and returns a wrong value without reverting.
interface IPoseidon2Hash4 {
    function hash_4(uint256 a, uint256 b, uint256 c, uint256 d) external view returns (uint256);
}
