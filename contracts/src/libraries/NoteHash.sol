// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {LibPoseidon2Yul} from "poseidon2-evm/bn254/yul/LibPoseidon2Yul.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {LibPoseidon2Permutation} from "./LibPoseidon2Permutation.sol";
import {IPoseidon2Hash4} from "../interfaces/IPoseidon2Hash4.sol";

/// @notice Hash definitions shared with the Noir circuits. Any change here must be mirrored in `circuits/`.
library NoteHash {
    /// @dev BN254 scalar field.
    uint256 internal constant FIELD = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

    /// @dev Domain tag for BNB note commitments: cm = H(DOMAIN_NOTE, stub, shares).
    uint256 internal constant DOMAIN_NOTE = 1;
    /// @dev Domain tag for token note commitments: cm = H(DOMAIN_ASSET_NOTE, stub, shares, asset), asset = uint160(token).
    ///      2 is the nullifier's tag.
    uint256 internal constant DOMAIN_ASSET_NOTE = 3;

    /// @notice stub = H(opk, rho, r). Built by the owner, or by the contract for automatic notes.
    function stub(uint256 opk, uint256 rho, uint256 r) internal pure returns (uint256) {
        return LibPoseidon2Yul.hash_3(opk, rho, r);
    }

    /// @notice Completes a stub with the share amount, which may only be known on-chain. A BNB note.
    function commitment(uint256 stub_, uint256 shares) internal pure returns (uint256) {
        return LibPoseidon2Yul.hash_3(DOMAIN_NOTE, stub_, shares);
    }

    /// @notice A note of `asset`, address(0) for BNB. BNB notes keep the three-input hash, so every note made
    ///         before tokens existed stays valid.
    function commitment(uint256 stub_, uint256 shares, address asset) internal pure returns (uint256) {
        if (asset == address(0)) return commitment(stub_, shares);
        return LibPoseidon2Permutation.hash_4(DOMAIN_ASSET_NOTE, stub_, shares, uint160(asset));
    }

    function node(uint256 left, uint256 right) internal pure returns (uint256) {
        return LibPoseidon2Yul.hash_2(left, right);
    }

    // Same hashes through a deployed hasher. Contracts use these so the Poseidon2 code is not
    // inlined into them (it would push the vault past the 24 KB limit).

    function stub(IPoseidon2 h, uint256 opk, uint256 rho, uint256 r) internal view returns (uint256) {
        return h.hash_3(opk, rho, r);
    }

    function commitment(IPoseidon2 h, uint256 stub_, uint256 shares) internal view returns (uint256) {
        return h.hash_3(DOMAIN_NOTE, stub_, shares);
    }

    /// @notice A note of `asset`: BNB (address(0)) through the three-input hasher, a token through the four-input
    ///         one.
    function commitment(IPoseidon2 h, IPoseidon2Hash4 h4, uint256 stub_, uint256 shares, address asset)
        internal
        view
        returns (uint256)
    {
        if (asset == address(0)) return h.hash_3(DOMAIN_NOTE, stub_, shares);
        return h4.hash_4(DOMAIN_ASSET_NOTE, stub_, shares, uint160(asset));
    }

    function node(IPoseidon2 h, uint256 left, uint256 right) internal view returns (uint256) {
        return h.hash_2(left, right);
    }
}
