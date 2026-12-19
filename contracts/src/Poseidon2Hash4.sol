// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {LibPoseidon2Permutation} from "./libraries/LibPoseidon2Permutation.sol";
import {IPoseidon2Hash4} from "./interfaces/IPoseidon2Hash4.sol";

/// @title Poseidon2Hash4
/// @notice The four-input Poseidon2 hash of token note commitments, deployed once beside the poseidon2-evm hasher.
///         Stateless, no owner.
contract Poseidon2Hash4 is IPoseidon2Hash4 {
    function hash_4(uint256 a, uint256 b, uint256 c, uint256 d) external pure returns (uint256) {
        return LibPoseidon2Permutation.hash_4(a, b, c, d);
    }
}
